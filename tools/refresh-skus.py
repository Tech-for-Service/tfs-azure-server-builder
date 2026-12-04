#!/usr/bin/env python3
"""
TFS Azure SKU Refresh
=====================

Refreshes data/armSkus.json from live Azure data:

  1. Authenticates (Azure CLI -> browser fallback, same as builder).
  2. Picks subscription.
  3. Multi-select region picker (defaults to last-used regions).
  4. For each region: pulls VM specs from Resource SKUs API and monthly
     prices from the public Retail Prices API.
  5. Joins by SKU code, computes cheapest region per SKU, and writes
     data/armSkus.json. Remembers selected regions in
     data/.skus-refresh-state.json (gitignored) for next run.

Usage:
    python tools/refresh-skus.py
"""

import contextlib
import io
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

logging.getLogger('azure').setLevel(logging.ERROR)
logging.getLogger('azure.identity').setLevel(logging.ERROR)
logging.getLogger('msal').setLevel(logging.ERROR)

try:
    from azure.identity import AzureCliCredential, InteractiveBrowserCredential
    from azure.mgmt.subscription import SubscriptionClient
    from azure.mgmt.compute import ComputeManagementClient
except ImportError as e:
    print(f"\n[ERROR] Missing required package: {e}")
    print("\nInstall with:")
    print("  pip install azure-identity azure-mgmt-subscription azure-mgmt-compute requests")
    sys.exit(1)


REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
ARM_SKUS_FILE = DATA_DIR / "armSkus.json"
STATE_FILE = DATA_DIR / ".skus-refresh-state.json"

RETAIL_PRICES_URL = "https://prices.azure.com/api/retail/prices"
HOURS_PER_MONTH = 730


class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    BOLD = '\033[1m'
    NC = '\033[0m'


def print_success(text: str) -> None:
    print(f"{Colors.GREEN}[OK] {text}{Colors.NC}")


def print_warning(text: str) -> None:
    print(f"{Colors.YELLOW}[WARNING] {text}{Colors.NC}")


def print_error(text: str) -> None:
    print(f"{Colors.RED}[ERROR] {text}{Colors.NC}")


def print_info(text: str) -> None:
    print(f"{Colors.BLUE}[INFO] {text}{Colors.NC}")


def print_header(text: str) -> None:
    print(f"\n{Colors.BOLD}{'=' * 60}{Colors.NC}")
    print(f"{Colors.BOLD}{text}{Colors.NC}")
    print(f"{Colors.BOLD}{'=' * 60}{Colors.NC}\n")


def print_subheader(text: str) -> None:
    print(f"\n{Colors.CYAN}{text}{Colors.NC}")
    print(f"{Colors.CYAN}{'-' * len(text)}{Colors.NC}")


def prompt(text: str, default: Optional[str] = None) -> str:
    if default:
        result = input(f"{text} [{default}]: ").strip()
        return result if result else default
    return input(f"{text}: ").strip()


def get_credential():
    """Authenticate using the same CLI-then-browser flow as the builder."""
    print_subheader("Authentication")
    try:
        cli_cred = AzureCliCredential()
        with contextlib.redirect_stderr(io.StringIO()):
            cli_cred.get_token("https://management.azure.com/.default")
        print_success("Using existing Azure CLI session")
        return cli_cred
    except Exception:
        print_info("Opening browser for login...")
        try:
            browser_cred = InteractiveBrowserCredential()
            browser_cred.get_token("https://management.azure.com/.default")
            print_success("Browser authentication successful")
            return browser_cred
        except Exception as e:
            print_error(f"Authentication failed: {e}")
            print_info("Try running 'az login' first")
            sys.exit(1)


def select_subscription(credential) -> Tuple[str, str]:
    print_subheader("Select Subscription")
    sub_client = SubscriptionClient(credential)
    subscriptions = list(sub_client.subscriptions.list())

    if not subscriptions:
        print_error("No subscriptions found for this account")
        sys.exit(1)

    for i, sub in enumerate(subscriptions, 1):
        print(f"  {i}. {sub.display_name} ({sub.subscription_id[:8]}...)")

    while True:
        choice = prompt("\nSelect subscription", "1")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(subscriptions):
                sub = subscriptions[idx]
                print_success(f"Selected: {sub.display_name}")
                return sub.subscription_id, sub.display_name
        except ValueError:
            pass
        print_error(f"Please enter a number between 1 and {len(subscriptions)}")


def load_state() -> Dict[str, Any]:
    if not STATE_FILE.exists():
        return {}
    try:
        with open(STATE_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print_warning(f"Could not read state file: {e}")
        return {}


def save_state(regions: List[str]) -> None:
    state = {
        "last_regions": regions,
        "last_refresh": datetime.now(timezone.utc).isoformat(),
    }
    DATA_DIR.mkdir(exist_ok=True)
    with open(STATE_FILE, 'w', encoding='utf-8') as f:
        json.dump(state, f, indent=2)


def load_tfs_enabled_regions() -> Set[str]:
    """Read data/regions.json so we can mark TFS-enabled regions in the picker."""
    regions_file = DATA_DIR / "regions.json"
    if not regions_file.exists():
        return set()
    try:
        with open(regions_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return {r['name'] for r in data.get('regions', []) if r.get('enabled')}
    except (json.JSONDecodeError, OSError, KeyError):
        return set()


def list_regions(credential, subscription_id: str) -> List[Dict[str, str]]:
    """
    Hit the locations REST endpoint at api-version=2022-12-01 directly.
    The installed azure-mgmt-subscription SDK calls an older API version that
    returns metadata=null, so we need REST to get region_type and
    physical_location for the picker.
    """
    token = credential.get_token("https://management.azure.com/.default").token
    url = (
        f"https://management.azure.com/subscriptions/{subscription_id}"
        f"/locations?api-version=2022-12-01"
    )
    resp = requests.get(url, headers={'Authorization': f'Bearer {token}'}, timeout=30)
    resp.raise_for_status()
    raw_locations = resp.json().get('value', [])

    regions = []
    for loc in raw_locations:
        metadata = loc.get('metadata') or {}
        # Skip non-physical regions (Logical regions like the 'asia' grouping)
        region_type = metadata.get('regionType')
        if region_type and region_type != 'Physical':
            continue
        regions.append({
            'name': loc.get('name'),
            'display_name': loc.get('displayName'),
            'location': metadata.get('physicalLocation', ''),
            'geography_group': metadata.get('geographyGroup', ''),
        })
    regions.sort(key=lambda r: r['display_name'])
    return regions


def parse_region_selection(raw: str, total: int) -> Optional[List[int]]:
    """Parse '1,3,5-8' into a sorted list of 0-based indices, or return None on error."""
    if not raw.strip():
        return []
    indices: Set[int] = set()
    for part in raw.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            try:
                start_str, end_str = part.split('-', 1)
                start, end = int(start_str), int(end_str)
            except ValueError:
                return None
            if start < 1 or end > total or start > end:
                return None
            indices.update(range(start - 1, end))
        else:
            try:
                n = int(part)
            except ValueError:
                return None
            if n < 1 or n > total:
                return None
            indices.add(n - 1)
    return sorted(indices)


def select_mode(regions: List[Dict[str, str]], last_used: List[str]) -> str:
    """
    Top-level mode picker. Returns one of: 'last', 'individual', 'group'.
    """
    print_subheader("How do you want to pick regions?")

    has_last = bool(last_used)
    has_groups = any(r['geography_group'] for r in regions)

    options = []
    if has_last:
        last_preview = ', '.join(last_used[:4])
        if len(last_used) > 4:
            last_preview += f", +{len(last_used) - 4} more"
        options.append(('last', f"Reuse last refresh ({last_preview})"))
    options.append(('individual', "Pick individual regions"))
    if has_groups:
        options.append(('group', "Pick by geography group (e.g. US, Europe, Asia Pacific)"))

    for i, (_, label) in enumerate(options, 1):
        print(f"  {i}. {label}")

    while True:
        choice = prompt("\nChoice", "1")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return options[idx][0]
        except ValueError:
            pass
        print_error(f"Please enter a number between 1 and {len(options)}")


def select_regions_by_group(regions: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Group regions by geography_group, let user multi-select groups, return all member regions."""
    print_subheader("Select Geography Group(s)")

    groups: Dict[str, List[Dict[str, str]]] = {}
    for r in regions:
        key = r['geography_group'] or '(uncategorized)'
        groups.setdefault(key, []).append(r)

    group_names = sorted(groups.keys())

    for i, name in enumerate(group_names, 1):
        members = groups[name]
        sample = ', '.join(m['name'] for m in members[:3])
        more = f", +{len(members) - 3} more" if len(members) > 3 else ''
        print(f"  {i:3}. {name:25} ({len(members)} regions: {sample}{more})")

    print()
    print_info("Enter comma-separated numbers and/or ranges (e.g. '1,3-4').")

    while True:
        raw = prompt("Groups").strip()
        indices = parse_region_selection(raw, len(group_names))
        if indices is None:
            print_error("Could not parse selection.")
            continue
        if not indices:
            print_error("Select at least one group.")
            continue

        selected: List[Dict[str, str]] = []
        selected_group_names = []
        for i in indices:
            name = group_names[i]
            selected.extend(groups[name])
            selected_group_names.append(name)

        # Sort regions for predictable order
        selected.sort(key=lambda r: r['name'])

        print_success(f"Selected {len(selected_group_names)} group(s) covering "
                      f"{len(selected)} region(s)")
        print_info(f"Groups: {', '.join(selected_group_names)}")
        return selected


def select_regions(regions: List[Dict[str, str]], last_used: List[str]) -> List[Dict[str, str]]:
    print_subheader("Select Regions to Refresh")

    tfs_enabled = load_tfs_enabled_regions()
    last_used_set = set(last_used)

    print("Markers: [*] last refreshed   [T] TFS-enabled in data/regions.json\n")
    for i, r in enumerate(regions, 1):
        marks = []
        marks.append('*' if r['name'] in last_used_set else ' ')
        marks.append('T' if r['name'] in tfs_enabled else ' ')
        marker = ''.join(marks)
        location = f" - {r['location']}" if r['location'] else ''
        print(f"  {i:3}. [{marker}] {r['display_name']:30} ({r['name']}){location}")

    # Build default string from last_used
    last_used_indices = [i + 1 for i, r in enumerate(regions) if r['name'] in last_used_set]
    default_str = ','.join(str(i) for i in last_used_indices) if last_used_indices else ''

    print()
    print_info("Enter comma-separated numbers and/or ranges (e.g. '1,3,5-8'). Empty = use defaults.")

    while True:
        raw = prompt("Regions", default_str)
        indices = parse_region_selection(raw, len(regions))
        if indices is None:
            print_error("Could not parse selection. Use formats like '1,3,5-8'.")
            continue
        if not indices:
            print_error("Select at least one region.")
            continue
        selected = [regions[i] for i in indices]
        print_success(f"Selected {len(selected)} region(s): "
                      f"{', '.join(r['name'] for r in selected)}")
        return selected


def fetch_region_skus(compute_client: ComputeManagementClient, region: str) -> Dict[str, Dict[str, Any]]:
    """
    Pull all available VM SKUs for a region with vCPU/RAM.

    Returns dict keyed by SKU code (e.g. 'Standard_D2als_v6') with
    {'vcpu': int, 'ram_gb': float, 'family': str}.
    Skips SKUs with location-level restrictions (not deployable).
    """
    result: Dict[str, Dict[str, Any]] = {}
    skus = compute_client.resource_skus.list(filter=f"location eq '{region}'")

    for sku in skus:
        if sku.resource_type != 'virtualMachines':
            continue

        # Skip if restricted at the location level
        if sku.restrictions:
            if any(r.type == 'Location' for r in sku.restrictions):
                continue

        capabilities = {c.name: c.value for c in (sku.capabilities or [])}
        vcpu_raw = capabilities.get('vCPUs')
        mem_raw = capabilities.get('MemoryGB')
        if not vcpu_raw or not mem_raw:
            continue

        try:
            vcpu = int(vcpu_raw)
            ram_gb = float(mem_raw)
        except ValueError:
            continue

        result[sku.name] = {
            'vcpu': vcpu,
            'ram_gb': ram_gb,
            'family': sku.family or '',
        }

    return result


def fetch_region_prices(region: str) -> Dict[str, float]:
    """
    Pull Linux on-demand monthly prices for a region from the Retail Prices API.

    Returns dict keyed by armSkuName (e.g. 'Standard_D2als_v6') -> monthly USD.
    Filters out Spot, Low Priority, and Windows entries.
    """
    prices: Dict[str, float] = {}
    # OData filter: serviceName 'Virtual Machines', armRegionName matches,
    # priceType 'Consumption', and we'll filter Linux/Spot in code.
    filter_str = (
        f"serviceName eq 'Virtual Machines' "
        f"and armRegionName eq '{region}' "
        f"and priceType eq 'Consumption'"
    )
    params = {'$filter': filter_str, 'currencyCode': 'USD'}
    url = RETAIL_PRICES_URL

    while url:
        try:
            resp = requests.get(url, params=params if url == RETAIL_PRICES_URL else None, timeout=30)
            resp.raise_for_status()
        except requests.RequestException as e:
            print_warning(f"  Retail Prices request failed for {region}: {e}")
            return prices

        data = resp.json()
        for item in data.get('Items', []):
            product = item.get('productName', '')
            meter = item.get('meterName', '')
            sku_name = item.get('armSkuName')
            unit_price = item.get('unitPrice')
            if not sku_name or unit_price is None:
                continue
            # Skip Windows, Spot, and Low Priority
            if 'Windows' in product:
                continue
            if 'Spot' in meter or 'Low Priority' in meter:
                continue

            monthly = float(unit_price) * HOURS_PER_MONTH
            # If we've seen this SKU already in this region, keep the lower price
            # (some SKUs have multiple meter entries; the lower is typically the
            # consumption rate we want).
            existing = prices.get(sku_name)
            if existing is None or monthly < existing:
                prices[sku_name] = monthly

        url = data.get('NextPageLink')

    return prices


def describe_sku(code: str, vcpu: int, ram_gb: float) -> str:
    """Generate a short description like 'AMD, 2 vCPU, 8 GB RAM (General Purpose)'."""
    # CPU vendor hint
    vendor = ''
    lower = code.lower()
    if 'a' in lower.split('_')[1] if '_' in lower else False:
        # Standard_D2als_v6 -> 'd2als' -> the 'a' suffix usually = AMD
        vendor = 'AMD'
    if 'i' in lower:
        # weak signal; leave as Intel default
        pass
    if not vendor:
        vendor = 'Intel/AMD'

    # Family hint from SKU prefix
    family_hint = 'General Purpose'
    if lower.startswith('standard_b'):
        family_hint = 'Burstable'
    elif lower.startswith('standard_d'):
        family_hint = 'General Purpose'
    elif lower.startswith('standard_e'):
        family_hint = 'Memory Optimized'
    elif lower.startswith('standard_f'):
        family_hint = 'Compute Optimized'
    elif lower.startswith('standard_l'):
        family_hint = 'Storage Optimized'
    elif lower.startswith('standard_m'):
        family_hint = 'Memory Optimized (Large)'
    elif lower.startswith('standard_n'):
        family_hint = 'GPU'

    ram_str = f"{ram_gb:g}"  # strip trailing .0
    return f"{vendor}, {vcpu} vCPU, {ram_str} GB RAM ({family_hint})"


def merge_sku_data(
    specs_by_region: Dict[str, Dict[str, Dict[str, Any]]],
    prices_by_region: Dict[str, Dict[str, float]],
) -> List[Dict[str, Any]]:
    """
    Join specs and prices across selected regions into the armSkus.json shape.

    A SKU is included if it has specs in at least one region. Pricing is
    per-region; cheapest_region/cheapest_price_usd reflect the minimum across
    regions where the SKU is both deployable and priced.
    """
    all_codes: Set[str] = set()
    for region_specs in specs_by_region.values():
        all_codes.update(region_specs.keys())

    merged: List[Dict[str, Any]] = []

    for code in sorted(all_codes):
        # Pick the first region that has specs for this SKU as the canonical
        # source for vCPU/RAM (these are SKU-level, so any region works).
        vcpu = None
        ram_gb = None
        for region, specs in specs_by_region.items():
            if code in specs:
                vcpu = specs[code]['vcpu']
                ram_gb = specs[code]['ram_gb']
                break
        if vcpu is None or ram_gb is None:
            continue

        pricing: Dict[str, float] = {}
        for region, prices in prices_by_region.items():
            if code in prices and code in specs_by_region.get(region, {}):
                pricing[region] = round(prices[code], 2)

        if pricing:
            cheapest_region = min(pricing, key=pricing.get)
            cheapest_price_usd = pricing[cheapest_region]
        else:
            cheapest_region = None
            cheapest_price_usd = None

        entry: Dict[str, Any] = {
            'code': code,
            'vcpu': vcpu,
            'ram_gb': ram_gb,
            'description': describe_sku(code, vcpu, ram_gb),
            'pricing': pricing,
            'cheapest_region': cheapest_region,
            'cheapest_price_usd': cheapest_price_usd,
            # Compat field for existing builder code paths
            'cost_month_usd': cheapest_price_usd if cheapest_price_usd is not None else 0.0,
        }
        merged.append(entry)

    return merged


def write_arm_skus(vm_sizes: List[Dict[str, Any]], regions: List[str]) -> None:
    payload = {
        '_metadata': {
            'description': 'Azure Virtual Machine SKUs (sizes) with specifications and per-region pricing',
            'last_updated': datetime.now(timezone.utc).isoformat(),
            'regions_refreshed': regions,
            'data_source': 'Azure Resource SKUs API + Azure Retail Prices API',
            'notes': 'Pricing is per-region monthly USD (hourly rate * 730). cheapest_region indicates the lowest-cost region among those refreshed.',
        },
        'vm_sizes': vm_sizes,
    }
    DATA_DIR.mkdir(exist_ok=True)
    with open(ARM_SKUS_FILE, 'w', encoding='utf-8') as f:
        json.dump(payload, f, indent=2)


def main() -> None:
    print_header("TFS Azure SKU Refresh")

    credential = get_credential()
    subscription_id, _ = select_subscription(credential)

    print_subheader("Loading Regions")
    regions = list_regions(credential, subscription_id)
    if not regions:
        print_error("No regions returned for this subscription")
        sys.exit(1)
    print_success(f"Found {len(regions)} physical region(s)")

    state = load_state()
    last_used = state.get('last_regions', [])

    mode = select_mode(regions, last_used)
    if mode == 'last':
        # Resolve last_used names against the live region list (in case a
        # region disappeared or was renamed)
        by_name = {r['name']: r for r in regions}
        selected_regions = [by_name[n] for n in last_used if n in by_name]
        missing = [n for n in last_used if n not in by_name]
        if missing:
            print_warning(f"Skipping regions no longer available: {', '.join(missing)}")
        if not selected_regions:
            print_error("None of the last-used regions are still available. Falling back to individual picker.")
            selected_regions = select_regions(regions, last_used)
        else:
            print_success(f"Reusing {len(selected_regions)} region(s): "
                          f"{', '.join(r['name'] for r in selected_regions)}")
    elif mode == 'group':
        selected_regions = select_regions_by_group(regions)
    else:  # 'individual'
        selected_regions = select_regions(regions, last_used)

    selected_names = [r['name'] for r in selected_regions]

    compute_client = ComputeManagementClient(credential, subscription_id)

    specs_by_region: Dict[str, Dict[str, Dict[str, Any]]] = {}
    prices_by_region: Dict[str, Dict[str, float]] = {}

    print_subheader("Fetching SKU Data")
    for region in selected_names:
        print_info(f"Region: {region}")

        print(f"  Specs (Resource SKUs API)...", end=' ', flush=True)
        try:
            specs = fetch_region_skus(compute_client, region)
        except Exception as e:
            print_error(f"failed: {e}")
            specs = {}
        else:
            print_success(f"{len(specs)} SKUs")
        specs_by_region[region] = specs

        print(f"  Pricing (Retail Prices API)...", end=' ', flush=True)
        prices = fetch_region_prices(region)
        print_success(f"{len(prices)} priced SKUs")
        prices_by_region[region] = prices

    print_subheader("Merging Data")
    merged = merge_sku_data(specs_by_region, prices_by_region)
    priced_count = sum(1 for s in merged if s['cheapest_price_usd'] is not None)
    print_success(f"{len(merged)} unique SKUs across selected regions ({priced_count} priced)")

    write_arm_skus(merged, selected_names)
    save_state(selected_names)

    print_success(f"Wrote {ARM_SKUS_FILE.relative_to(REPO_ROOT)}")
    print_info(f"State saved to {STATE_FILE.relative_to(REPO_ROOT)} (gitignored)")
    print()
    print_info("Next steps:")
    print_info("  - Review data/armSkus.json")
    print_info("  - Run azure-server-builder.py; new SKUs will appear in the size picker")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print()
        print_warning("Cancelled by user")
        sys.exit(130)
