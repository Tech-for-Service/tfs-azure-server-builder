"""Interactive collection of the server configuration."""

import ipaddress
import re
import secrets
import sys
from azure.mgmt.compute import ComputeManagementClient
from typing import Any, Dict, List, Optional, TYPE_CHECKING, Tuple

from . import state
from .azure_setup import get_current_public_ip
from .cloud_init import reboot_policy_for
from .config import add_scope_to_config, get_default_region_index
from .constants import COMPLIANCE_REPORTS_CONTAINER, Colors, HARDENING_REPORTS_CONTAINER, TFS_CONFIG_DIR, TFS_CONFIG_FILE
from .keys import generate_ssh_keypair, store_keys_in_keyvault
from .models import AzureEnvironment, ServerConfiguration
from .naming import (MAX_INSTANCE, WORKLOAD_RE, WORKLOAD_RULE, instance_key, next_instance, resource_names as caf_resource_names,
                     server_name as server_name_for)
from .ui import clear_screen, print_error, print_header, print_info, print_status_bar, print_success, print_warning, prompt, prompt_choice, prompt_custom_disk_config, prompt_yes_no

if TYPE_CHECKING:
    from .logs import DeploymentLog, ExecutionLog


# =============================================================================
# Main Interactive Flow - Extracted Functions
# =============================================================================

def select_workload(
    config: Dict[str, Any],
    selections: Dict[str, str],
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> Dict:
    """Prompt for the workload: the organization or application code in the name.

    Workloads are the `scopes` list in settings.yaml.
    """
    clear_screen()
    print_status_bar(selections)
    workload_options = [{**s, 'name': f"{s['code']} - {s['name']}"} for s in config['scopes']]
    if config.get('allow_custom_scope'):
        workload_options.append({'code': '_custom', 'name': 'New workload...'})

    default_idx = next((i for i, s in enumerate(config['scopes'], 1) if s.get('default')), 1)
    selected = prompt_choice(workload_options, "Workload (organization or application):", default_idx)

    if selected['code'] == '_custom':
        existing = {s['code'] for s in config['scopes']}
        custom_code = prompt(f"Enter workload code ({WORKLOAD_RULE})")
        while not WORKLOAD_RE.match(custom_code) or custom_code in existing:
            print_error(f"'{custom_code}' already exists" if custom_code in existing
                        else f"Workload code must be {WORKLOAD_RULE}")
            custom_code = prompt("Enter workload code")
        custom_name = prompt("Enter workload name (e.g. 'Acme Corp')")
        custom_desc = prompt("Enter description (e.g. 'Client project for Acme')")
        selected = add_scope_to_config(config, custom_code, custom_name, custom_desc)
    elif not WORKLOAD_RE.match(selected['code']):
        print_error(f"Workload code '{selected['code']}' in settings.yaml must be {WORKLOAD_RULE}")
        sys.exit(1)

    selections['Workload'] = selected['code']
    deploy_log.add_selection("Workload", selected['code'], selected['name'])
    if exec_log:
        exec_log.log_selection("Workload", f"{selected['code']} ({selected.get('name', '')})")
    return selected


def select_environment_region(
    config: Dict[str, Any],
    selections: Dict[str, str],
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> Tuple[Dict, Dict]:
    """Prompt for environment and region. Returns (selected_env, selected_region)."""
    # Environment
    clear_screen()
    print_status_bar(selections)
    env_options = config['environments']
    default_env_idx = next((i for i, e in enumerate(env_options, 1) if e.get('default')), 3)
    selected_env = prompt_choice(env_options, "Environment:", default_env_idx)
    selections['Env'] = selected_env['code']
    deploy_log.add_selection("Environment", selected_env['code'], selected_env['name'])
    if exec_log:
        exec_log.log_selection("Environment", f"{selected_env['code']} ({selected_env['name']})")

    # Region (not part of the name; the VM's location records it)
    clear_screen()
    print_status_bar(selections)
    # Filter to only enabled regions
    enabled_regions = [r for r in config['regions'] if r.get('enabled', True)]
    region_options = [
        {**r, 'azure_region': r['name'], 'name': f"{r['tfs_code']} - {r['display_name']} ({r['location']})"}
        for r in enabled_regions
    ]
    default_region_idx = get_default_region_index(enabled_regions, config.get('regions_metadata', {}))
    selected_region = prompt_choice(region_options, "Region:", default_region_idx)
    selections['Region'] = selected_region['tfs_code']
    deploy_log.add_selection("Region", selected_region['tfs_code'], f"{selected_region['location']}")
    if exec_log:
        exec_log.log_selection("Region", f"{selected_region['tfs_code']} - {selected_region['display_name']} ({selected_region['location']})")

    return selected_env, selected_region


def select_instance(
    selections: Dict[str, str],
    selected_workload: Dict,
    selected_env: Dict,
    used_ids: Dict[str, List[int]],
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> Tuple[int, str]:
    """Pick the instance number (next free per workload + env). Returns (instance, server_name)."""
    workload, env = selected_workload['code'], selected_env['code']
    taken = set(used_ids.get(instance_key(workload, env), []))
    suggested = next_instance(taken)

    clear_screen()
    print_status_bar(selections)
    print(f"\nServer name: {Colors.BOLD}{server_name_for(workload, env, suggested)}{Colors.NC}")
    answer = prompt(f"Press Enter to accept, or enter another instance number (1-{MAX_INSTANCE})", "")

    instance = suggested
    while answer:
        try:
            value = int(answer)
        except ValueError:
            print_error("Please enter a number")
        else:
            if not 1 <= value <= MAX_INSTANCE:
                print_error(f"Instance must be between 1 and {MAX_INSTANCE}")
            elif value in taken:
                print_error(f"{server_name_for(workload, env, value)} already exists")
            else:
                instance = value
                break
        answer = prompt(f"Instance number (1-{MAX_INSTANCE})")

    server_name = server_name_for(workload, env, instance)
    deploy_log.add_selection("Server Name", server_name)
    deploy_log.add_selection("Instance", f"{instance:03d}")
    if exec_log:
        exec_log.log_selection("Instance", f"{instance:03d}")
        exec_log.log_selection("Server Name", server_name)

    return instance, server_name


def get_available_vm_sizes(compute_client: ComputeManagementClient, location: str,
                           vm_sizes_from_config: List[Dict]) -> List[str]:
    """
    Check which VM sizes from config are actually available in the specified region.

    Args:
        compute_client: Azure Compute Management Client
        location: Azure region name (e.g., 'southcentralus')
        vm_sizes_from_config: List of VM size dictionaries from config

    Returns:
        List of available VM size codes (e.g., ['Standard_B2ms', 'Standard_D2s_v3'])
    """
    try:
        print("Checking VM size availability in region...", end=" ", flush=True)

        # Get all resource SKUs available in the subscription
        skus = compute_client.resource_skus.list(filter=f"location eq '{location}'")

        # Build set of available VM sizes (excluding restricted ones)
        available_sizes = set()
        for sku in skus:
            # Only process virtualMachines SKUs
            if sku.resource_type != 'virtualMachines':
                continue

            # Check if SKU has restrictions
            has_restrictions = False
            if sku.restrictions:
                for restriction in sku.restrictions:
                    # Check if there's a location restriction
                    if restriction.type == 'Location':
                        has_restrictions = True
                        break
                    # Check for zone restrictions (still might be available)
                    # We'll consider it available if only zone-restricted

            # If no location restrictions, it's available
            if not has_restrictions:
                available_sizes.add(sku.name)

        # Filter config VM sizes to only include available ones
        config_size_codes = {s['code'] for s in vm_sizes_from_config}
        available_from_config = config_size_codes.intersection(available_sizes)

        print_success(f"Found {len(available_from_config)}/{len(config_size_codes)} available")

        return list(available_from_config)

    except Exception as e:
        print_warning(f"Failed to check availability: {e}")
        print_info("Showing all configured VM sizes (some may be unavailable)")
        # Return all configured sizes as fallback
        return [s['code'] for s in vm_sizes_from_config]


def search_azure_vm_skus(compute_client: ComputeManagementClient, location: str,
                         query: str) -> List[Dict[str, Any]]:
    """
    Search Azure resource SKUs in a region by free-text substring.

    Match is case-insensitive substring against the SKU name (so 'D2als' matches
    'Standard_D2als_v6'). Returns SKUs that are deployable in the region (no
    location-level restrictions) with vCPU and RAM populated.
    """
    query_lower = query.strip().lower()
    if not query_lower:
        return []

    matches: List[Dict[str, Any]] = []
    skus = compute_client.resource_skus.list(filter=f"location eq '{location}'")

    for sku in skus:
        if sku.resource_type != 'virtualMachines':
            continue
        if sku.restrictions and any(r.type == 'Location' for r in sku.restrictions):
            continue
        if query_lower not in sku.name.lower():
            continue

        capabilities = {c.name: c.value for c in (sku.capabilities or [])}
        vcpu_raw = capabilities.get('vCPUs')
        ram_raw = capabilities.get('MemoryGB')
        if not vcpu_raw or not ram_raw:
            continue

        try:
            vcpu = int(vcpu_raw)
            ram_gb = float(ram_raw)
        except ValueError:
            continue

        matches.append({
            'code': sku.name,
            'vcpu': vcpu,
            'ram_gb': ram_gb,
            'cost_month_usd': 0.0,  # Unknown for manually-searched SKUs
            'cheapest_price_usd': None,
            'cheapest_region': None,
            'description': f"{vcpu} vCPU, {ram_gb:g} GB RAM (manual selection - price not fetched)",
        })

    matches.sort(key=lambda m: m['code'])
    return matches


def prompt_manual_sku_search(compute_client: ComputeManagementClient,
                             location: str,
                             location_display: str) -> Optional[Dict[str, Any]]:
    """
    Free-text SKU search prompt. Returns a vm_size-shaped dict or None if the
    user backs out.
    """
    print()
    print_info(f"Search Azure VM SKUs available in {location_display}.")
    print_info("Examples: 'D2als', 'E4s_v5', 'B2s'.  Empty input cancels.")

    while True:
        query = prompt("SKU search").strip()
        if not query:
            print_info("Search cancelled.")
            return None

        print("Querying Azure...", end=' ', flush=True)
        try:
            matches = search_azure_vm_skus(compute_client, location, query)
        except Exception as e:
            print_error(f"Search failed: {e}")
            continue
        print_success(f"{len(matches)} match(es)")

        if not matches:
            print_warning(f"No SKUs matching '{query}' are deployable in this region.")
            print_info("Try a different fragment of the SKU name.")
            continue

        # Cap display to keep things manageable
        max_display = 40
        display = matches[:max_display]
        if len(matches) > max_display:
            print_warning(f"Showing first {max_display} of {len(matches)} matches. Refine your query for fewer results.")

        print()
        for i, m in enumerate(display, 1):
            print(f"  {i:3}. {m['code']:30} {m['vcpu']}vCPU {m['ram_gb']:g}GB")
        print(f"  {len(display) + 1:3}. (search again)")
        print(f"  {len(display) + 2:3}. (cancel)")

        while True:
            choice = prompt("\nChoice").strip()
            try:
                idx = int(choice) - 1
            except ValueError:
                print_error("Enter a number.")
                continue

            if idx == len(display):  # search again
                break
            if idx == len(display) + 1:  # cancel
                return None
            if 0 <= idx < len(display):
                return display[idx]
            print_error(f"Please enter a number between 1 and {len(display) + 2}")


def find_similar_vm_sizes(target_size: Dict, available_sizes: List[Dict], max_suggestions: int = 3) -> List[Dict]:
    """
    Find similar VM sizes based on specs (vCPU, RAM, cost).

    Args:
        target_size: The unavailable size to find alternatives for
        available_sizes: List of available VM sizes
        max_suggestions: Maximum number of suggestions to return

    Returns:
        List of similar VM sizes, sorted by similarity
    """
    if not available_sizes:
        return []

    # Calculate similarity score for each available size
    scored_sizes = []
    for size in available_sizes:
        # Similarity based on:
        # - vCPU difference (weight: 40%)
        # - RAM difference (weight: 30%)
        # - Cost difference (weight: 30%)
        vcpu_diff = abs(size['vcpu'] - target_size['vcpu']) / max(size['vcpu'], target_size['vcpu'])
        ram_diff = abs(size['ram_gb'] - target_size['ram_gb']) / max(size['ram_gb'], target_size['ram_gb'])
        cost_diff = abs(size['cost_month_usd'] - target_size['cost_month_usd']) / max(size['cost_month_usd'], target_size['cost_month_usd'])

        # Lower score = more similar
        similarity_score = (vcpu_diff * 0.4) + (ram_diff * 0.3) + (cost_diff * 0.3)

        scored_sizes.append({
            'size': size,
            'score': similarity_score
        })

    # Sort by similarity (lowest score first)
    scored_sizes.sort(key=lambda x: x['score'])

    # Return top matches
    return [item['size'] for item in scored_sizes[:max_suggestions]]


def select_vm_specs(
    config: Dict[str, Any],
    selections: Dict[str, str],
    server_name: str,
    selected_env: Dict,
    selected_scope: Dict,
    selected_region: Dict,
    credential: Any,
    subscription_id: str,
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> Tuple[Dict, str, str, str, Dict, str, Dict, Dict, str, bool, Optional[str], str]:
    """
    Interactive prompts for VM specifications: size, admin, SSH keys, disk, OS, alerts.

    Args:
        config: Configuration dictionary
        selections: Dictionary tracking user selections
        server_name: Generated server name
        selected_env: Selected environment
        selected_scope: Selected workload (config 'scopes' entry)
        selected_region: Selected region
        credential: Azure credential
        subscription_id: Azure subscription ID
        deploy_log: Deployment log for recording selections
        exec_log: Optional execution log for capturing selections

    Returns:
        Tuple of (selected_size, admin_username, private_key_path, public_key,
                  selected_disk, disk_type, selected_image, tags, managed_by,
                  enable_alerts, alert_email, keyvault_name)
    """
    # 6. VM Size - Check availability first
    clear_screen()
    print_status_bar(selections, server_name)

    # Get available VM sizes in the selected region
    compute_client = ComputeManagementClient(credential, subscription_id)
    available_size_codes = get_available_vm_sizes(
        compute_client,
        selected_region['azure_region'],
        config['vm_sizes']
    )

    # Filter VM sizes to only show available ones
    available_sizes = [s for s in config['vm_sizes'] if s['code'] in available_size_codes]

    # Handle case where no sizes are available
    if not available_sizes:
        print_error(f"No configured VM sizes are available in {selected_region['display_name']}")
        print_info("This is likely a temporary Azure capacity issue.")
        print_info("Options:")
        print_info("  1. Try a different region")
        print_info("  2. Wait and try again later")
        print_info("  3. Contact Azure support")
        sys.exit(1)

    # Check if default size is unavailable and suggest alternatives
    default_size_code = selected_env['default_size']
    default_size_unavailable = default_size_code not in available_size_codes

    if default_size_unavailable:
        # Find the unavailable default size details
        default_size = next((s for s in config['vm_sizes'] if s['code'] == default_size_code), None)
        if default_size:
            print_warning(f"Default size {default_size_code} is currently unavailable in this region")

            # Find similar alternatives
            alternatives = find_similar_vm_sizes(default_size, available_sizes, max_suggestions=3)
            if alternatives:
                print_info("Recommended alternatives with similar specs:")
                for i, alt in enumerate(alternatives, 1):
                    vcpu_compare = "same" if alt['vcpu'] == default_size['vcpu'] else f"{alt['vcpu']}vCPU vs {default_size['vcpu']}vCPU"
                    ram_compare = "same" if alt['ram_gb'] == default_size['ram_gb'] else f"{alt['ram_gb']}GB vs {default_size['ram_gb']}GB"
                    cost_compare = f"${alt['cost_month_usd']:.0f}/mo vs ${default_size['cost_month_usd']:.0f}/mo"
                    print(f"  {i}. {alt['code']:18} ({vcpu_compare}, {ram_compare}, {cost_compare})")
                print()

    # Show other unavailable sizes
    unavailable_sizes = [s for s in config['vm_sizes'] if s['code'] not in available_size_codes]
    other_unavailable = [s for s in unavailable_sizes if s['code'] != default_size_code]
    if other_unavailable:
        unavailable_codes = ', '.join([s['code'] for s in other_unavailable])
        print_warning(f"Also unavailable: {unavailable_codes}")
        print()

    print(f"VM Size: (* = recommended alternative)" if default_size_unavailable else f"VM Size: (* = default for {selected_env['code']})")
    size_options = []

    # If default is unavailable, mark the best alternative with *
    best_alternative_code = None
    if default_size_unavailable:
        default_size = next((s for s in config['vm_sizes'] if s['code'] == default_size_code), None)
        if default_size:
            alternatives = find_similar_vm_sizes(default_size, available_sizes, max_suggestions=1)
            if alternatives:
                best_alternative_code = alternatives[0]['code']

    for s in available_sizes:
        # Mark either the default (if available) or the best alternative (if default unavailable)
        is_marked = (s['code'] == default_size_code) or (default_size_unavailable and s['code'] == best_alternative_code)
        marker = "*" if is_marked else " "

        # Price display: prefer cheapest_price_usd with a region hint when the
        # refresh script has populated per-region pricing; fall back to the
        # legacy cost_month_usd field for hand-curated entries.
        cheapest_price = s.get('cheapest_price_usd')
        cheapest_region_name = s.get('cheapest_region')
        if cheapest_price is not None and cheapest_region_name:
            price_str = f"~${cheapest_price:.0f}/mo (cheapest: {cheapest_region_name})"
        else:
            price_str = f"~${s['cost_month_usd']:.0f}/mo"

        ram_gb = s['ram_gb']
        ram_str = f"{ram_gb:g}"
        size_options.append({
            **s,
            'name': f"{marker} {s['code']:22} {s['vcpu']}vCPU {ram_str:>4}GB {price_str}"
        })

    # Sentinel entry for free-text SKU search (e.g. user types 'D2als')
    SEARCH_SENTINEL = '__search__'
    size_options.append({
        'code': SEARCH_SENTINEL,
        'name': f"  {'Search/enter SKU code...':22} (type a fragment like 'D2als')",
    })

    # Set default to the best alternative if original default is unavailable
    if default_size_unavailable and best_alternative_code:
        default_size_idx = next((i for i, s in enumerate(available_sizes, 1) if s['code'] == best_alternative_code), 1)
    else:
        default_size_idx = next((i for i, s in enumerate(available_sizes, 1) if s['code'] == default_size_code), 1)

    while True:
        selected_size = prompt_choice(size_options, "VM Size:", default_size_idx)
        if selected_size.get('code') != SEARCH_SENTINEL:
            break
        manual = prompt_manual_sku_search(
            compute_client,
            selected_region['azure_region'],
            selected_region['display_name'],
        )
        if manual is not None:
            selected_size = manual
            break
        # User cancelled the search; loop back to the main picker

    # Format price for logging - may be unknown for manually-searched SKUs
    cost_val = selected_size.get('cost_month_usd', 0.0)
    price_log = f"~${cost_val:.0f}/mo" if cost_val else "price n/a (manual)"
    log_detail = f"{selected_size['vcpu']}vCPU, {selected_size['ram_gb']:g}GB RAM, {price_log}"
    deploy_log.add_selection("VM Size", selected_size['code'], log_detail)
    if exec_log:
        exec_log.log_selection("VM Size", f"{selected_size['code']} ({log_detail})")

    # 7. Admin username
    clear_screen()
    print_status_bar(selections, server_name)
    admin_username = prompt("Admin username:", config['defaults']['admin_username'])
    deploy_log.add_selection("Admin Username", admin_username)
    if exec_log:
        exec_log.log_selection("Admin Username", admin_username)

    # 8. SSH keys
    private_key_path, public_key = generate_ssh_keypair(server_name, admin_username)
    deploy_log.add_metadata("SSH Key Path", private_key_path)

    # 9. OS Disk
    clear_screen()
    print_status_bar(selections, server_name)
    # Build disk options from config and add "Other" option
    disk_options = [
        {**d, 'name': f"{d['gb']} GB"}
        for d in config['disk_sizes']
    ]
    disk_options.append({'name': 'Other (custom configuration)', 'gb': None, 'is_other': True})

    default_disk_idx = next((i for i, d in enumerate(config['disk_sizes'], 1) if d.get('default')), 1)
    disk_type = selected_env['disk_redundancy']

    selected_disk = prompt_choice(disk_options, f"OS Disk Size (default: {disk_type}):", default_disk_idx)

    # Check if user selected "Other" option
    if selected_disk.get('is_other'):
        selected_disk, disk_type = prompt_custom_disk_config()

    deploy_log.add_selection("OS Disk Size", f"{selected_disk['gb']}GB", disk_type)
    if exec_log:
        exec_log.log_selection("OS Disk Size", f"{selected_disk['gb']}GB ({disk_type})")

    # 10. OS Image
    clear_screen()
    print_status_bar(selections, server_name)
    image_options = config['os_images']
    if len(image_options) == 1:
        selected_image = image_options[0]
    else:
        default_image_idx = next((i for i, img in enumerate(image_options, 1) if img.get('default')), 1)
        selected_image = prompt_choice(image_options, "OS Image:", default_image_idx)
    deploy_log.add_selection("OS Image", selected_image['name'])
    if exec_log:
        exec_log.log_selection("OS Image", selected_image['name'])

    # 11. Tags and Managed By
    clear_screen()
    print_status_bar(selections, server_name)
    env_display = selected_env['name']
    managed_by = prompt("Managed by (username):", config['defaults']['managed_by'])

    tags = {
        config['tags']['environment_tag']: env_display,
        config['tags']['scope_tag']: selected_scope['code'],
        config['tags']['managed_by_tag']: managed_by,
        config['tags']['infra_standard_tag']: config['defaults']['infra_standard_version']
    }
    deploy_log.add_selection("Managed By", managed_by)
    if exec_log:
        exec_log.log_selection("Managed By", managed_by)

    # 12. Key Vault storage
    if state.DRY_RUN:
        import secrets
        random_suffix = secrets.token_hex(4)
        keyvault_name = f"kv-{selected_scope['code']}-{random_suffix}"
        print_info(f"Dry-run: Would store SSH keys in Key Vault: {keyvault_name}")
    else:
        keyvault_name = store_keys_in_keyvault(
            credential, subscription_id, private_key_path,
            server_name, admin_username, selected_region['azure_region'], tags,
            selected_scope['code']
        )
    deploy_log.add_metadata("Key Vault", keyvault_name)

    # 13. Alerts
    clear_screen()
    print_status_bar(selections, server_name)
    enable_alerts = prompt_yes_no("Enable monitoring alerts?", config['alerts']['enabled_by_default'])

    alert_email = None
    if enable_alerts:
        alert_email = prompt("Alert notification email:")
        while not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', alert_email):
            print_error("Please enter a valid email address")
            alert_email = prompt("Alert notification email:")
        deploy_log.add_selection("Alerts Enabled", "Yes", alert_email)
        if exec_log:
            exec_log.log_selection("Alerts Enabled", f"Yes (email: {alert_email})")
    else:
        deploy_log.add_selection("Alerts Enabled", "No")
        if exec_log:
            exec_log.log_selection("Alerts Enabled", "No")

    return (selected_size, admin_username, private_key_path, public_key,
            selected_disk, disk_type, selected_image, tags, managed_by,
            enable_alerts, alert_email, keyvault_name)


def configure_ssh_and_networking(
    config: Dict[str, Any],
    selections: Dict[str, str],
    server_name: str,
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> Tuple[str, List[Dict[str, Any]]]:
    """
    Configure SSH access IP and build NSG rules.

    Args:
        config: Configuration dictionary
        selections: Dictionary tracking user selections
        server_name: Generated server name
        deploy_log: Deployment log for recording selections
        exec_log: Optional execution log for capturing selections

    Returns:
        Tuple of (user_ip, nsg_rules)
    """
    # 14. NSG - Get user IP
    clear_screen()
    print_status_bar(selections, server_name)
    detected_ip = get_current_public_ip(config)

    # Optional office/VPN address offered as the default when detection fails.
    # Empty means no default: the user must type a real IP.
    fallback_ip = config['nsg'].get('ssh_personal_fallback_ip') or None

    def ask_ip(text: str) -> str:
        while True:
            value = prompt(text, fallback_ip)
            try:
                ipaddress.ip_network(value, strict=False)
                return value
            except ValueError:
                print_error("Enter a valid IP address or CIDR (e.g. 203.0.113.10 or 203.0.113.0/28)")

    print("\nSSH Access:")
    if detected_ip:
        print(f"  Your IP: {Colors.BOLD}{detected_ip}{Colors.NC}")
        if prompt_yes_no("  Use this IP for SSH access?", True):
            user_ip = detected_ip
        else:
            user_ip = ask_ip("  Enter IP/CIDR")
    else:
        print_warning("Could not detect your IP")
        user_ip = ask_ip("  Enter IP/CIDR for SSH access")

    deploy_log.add_selection("SSH Access IP", user_ip)
    if exec_log:
        exec_log.log_selection("SSH Access IP", user_ip)

    # Cloudflare mode: only Cloudflare's edge may reach 80/443 (origin hidden behind the proxy)
    print("\nWeb Access:")
    print_info("Cloudflare mode limits HTTP/HTTPS to Cloudflare's IP ranges. Only use it when every site "
               "on this server is proxied (orange cloud) through Cloudflare.")
    cloudflare_mode = prompt_yes_no("  Restrict ports 80/443 to Cloudflare?",
                                    bool(config['nsg'].get('cloudflare_mode_default', False)))
    deploy_log.add_selection("Cloudflare Mode", "Yes" if cloudflare_mode else "No")
    if exec_log:
        exec_log.log_selection("Cloudflare Mode", "Yes" if cloudflare_mode else "No")

    nsg_rules = build_nsg_rules(config, user_ip, cloudflare_mode)

    if cloudflare_mode:
        deploy_log.add_warning("Cloudflare mode: HTTP/HTTPS only reachable via Cloudflare (IPv4 + IPv6). "
                               "Cloudflare IP lists are from tfs_builder/constants.py or settings.yaml; keep them current.")

    return user_ip, nsg_rules


def build_nsg_rules(config: Dict[str, Any], user_ip: str, cloudflare_mode: bool) -> List[Dict[str, Any]]:
    """Expand config['nsg']['rules'] placeholders into concrete NSG rules.

    A rule limited to Cloudflare (Cloudflare mode on 80/443, or an explicit
    '{cloudflare_ips}' source) gets an IPv4 rule plus an '-IPv6' twin with
    Cloudflare's IPv6 ranges, at the next priority not used by another rule.
    The VM is dual-stack, so without the twin Cloudflare->origin over IPv6
    would hit the NSG's default deny.
    """
    nsg = config['nsg']
    forge_ips = ','.join(nsg['forge_ips'])
    cloudflare_v4 = ','.join(nsg['cloudflare_ips'])
    cloudflare_v6 = ','.join(nsg.get('cloudflare_ips_v6', []))

    used_priorities = {int(rule['priority']) for rule in nsg['rules']}
    nsg_rules = []
    for rule in nsg['rules']:
        r = rule.copy()
        cloudflare_rule = False
        if r['source'] == '{user_ip}':
            r['source'] = user_ip
        elif r['source'] == '{forge_ips}':
            r['source'] = forge_ips
        elif r['source'] == '{cloudflare_ips}':
            r['source'] = cloudflare_v4
            cloudflare_rule = True
        elif cloudflare_mode and r['source'] == '*' and str(r['port']) in ('80', '443'):
            r['source'] = cloudflare_v4
            r['name'] = f"{r['name']}-Cloudflare"
            cloudflare_rule = True
        nsg_rules.append(r)

        if cloudflare_rule and cloudflare_v6:
            priority = int(r['priority']) + 1
            while priority in used_priorities:
                priority += 1
            used_priorities.add(priority)
            v6 = r.copy()
            v6['name'] = f"{r['name']}-IPv6"
            v6['priority'] = priority
            v6['source'] = cloudflare_v6
            nsg_rules.append(v6)

    return nsg_rules


def collect_server_configuration(
    config: Dict[str, Any],
    used_ids: Dict[str, List[int]],
    azure_env: AzureEnvironment,
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> ServerConfiguration:
    """
    Collect all server configuration through interactive prompts.
    Orchestrates 4 sub-functions for organized collection.

    Args:
        config: Configuration dictionary
        used_ids: Dictionary of already-used server IDs
        azure_env: Azure environment with credentials and clients
        deploy_log: Deployment log for recording configuration
        exec_log: Optional execution log for capturing user selections

    Returns:
        ServerConfiguration: Complete server configuration
    """
    selections = {}

    # Phase 1: Workload, Environment and Region
    selected_scope = select_workload(config, selections, deploy_log, exec_log)
    selected_env, selected_region = select_environment_region(config, selections, deploy_log, exec_log)

    # Phase 2: Instance number -> vm-{workload}-{env}-{nnn}
    server_id, server_name = select_instance(
        selections, selected_scope, selected_env, used_ids, deploy_log, exec_log
    )

    # Phase 3: VM Specifications
    (selected_size, admin_username, private_key_path, public_key,
     selected_disk, disk_type, selected_image, tags, managed_by,
     enable_alerts, alert_email, keyvault_name) = select_vm_specs(
        config, selections, server_name, selected_env, selected_scope,
        selected_region, azure_env.credential,
        azure_env.subscription_id, deploy_log, exec_log
    )

    # Phase 4: SSH and Networking
    user_ip, nsg_rules = configure_ssh_and_networking(
        config, selections, server_name, deploy_log, exec_log
    )

    # Build and return ServerConfiguration dataclass
    return ServerConfiguration(
        environment=selected_env,
        region=selected_region,
        scope=selected_scope,
        server_id=server_id,
        server_name=server_name,
        vm_size=selected_size,
        admin_username=admin_username,
        private_key_path=private_key_path,
        public_key=public_key,
        disk_size=selected_disk,
        disk_type=disk_type,
        os_image=selected_image,
        tags=tags,
        managed_by=managed_by,
        enable_alerts=enable_alerts,
        alert_email=alert_email,
        user_ip=user_ip,
        nsg_rules=nsg_rules,
        keyvault_name=keyvault_name,
        selections=selections
    )


def review_and_confirm_deployment(
    server_config: ServerConfiguration,
    azure_env: AzureEnvironment,
    deploy_log: 'DeploymentLog',
    config: Optional[Dict[str, Any]] = None
) -> Dict[str, str]:
    """
    Display configuration review screen and get deployment confirmation.

    Returns:
        Dict of CAF resource names (see naming.resource_names)
    """
    clear_screen()
    print_status_bar(server_config.selections, server_config.server_name)

    resource_names = caf_resource_names(server_config.server_name)

    # Display review information
    print(f"\n{Colors.BOLD}Review Configuration{Colors.NC}")
    print(f"{'─' * 40}")
    print(f"Subscription:  {azure_env.subscription_name}")
    print(f"Resource grp:  {resource_names['rg_name']}")
    print(f"Region:        {server_config.region['name']}")
    print(f"VM Size:       {server_config.vm_size['code']} ({server_config.vm_size['vcpu']}vCPU, {server_config.vm_size['ram_gb']}GB)")
    print(f"OS:            {server_config.os_image['name']}")
    print(f"Disk:          {server_config.disk_size['gb']}GB SSD ({server_config.disk_type.replace('StandardSSD_', '')})")
    print(f"Admin:         {server_config.admin_username}")
    print(f"Alerts:        {'Yes → ' + server_config.alert_email if server_config.enable_alerts else 'No'}")

    if config is not None:
        patching = config['patching']
        policy = reboot_policy_for(config, server_config.environment)
        reboot_desc = ("auto-reboot after upgrade when required" if policy == 'auto'
                       else f"flag only (FAIL after {patching['reboot_max_days']} days pending)")
        upgrade_desc = (f"weekly, cron '{patching['upgrade_schedule']}' (server time, UTC)"
                        if patching['weekly_upgrade'] else "DISABLED")
        print(f"Upgrades:      {upgrade_desc}")
        print(f"Reboots:       {reboot_desc}")
        webhook = config['notifications']['webhook_url']
        if webhook:
            print(f"FAIL alerts:   webhook → {webhook.split('/')[2]}")
        else:
            print(f"FAIL alerts:   {Colors.YELLOW}none (set notifications.webhook_url){Colors.NC}")
            deploy_log.add_warning("No failure webhook configured: verify.sh FAILs only appear in uploaded reports")

    # Display security features
    print(f"\n{Colors.BOLD}Security{Colors.NC}")
    print(f"{'─' * 40}")
    sec_items = ["Trusted Launch", "Secure Boot", "vTPM", "SSH-only auth"]
    if azure_env.encryption_at_host_enabled:
        sec_items.append("Encryption at Host")
    print(f"✓ {', '.join(sec_items)}")
    if not azure_env.encryption_at_host_enabled:
        print(f"{Colors.YELLOW}✗ Encryption at Host disabled{Colors.NC}")
        deploy_log.add_warning("Encryption at Host not enabled")

    # Log security features
    for sec_item in sec_items:
        deploy_log.add_security_feature(sec_item)

    # Display resources to create
    print(f"\n{Colors.BOLD}Resources to create:{Colors.NC} RG, VM, Disk, NIC, IPv4 + IPv6 IPs, NSG, VNet, Subnet (dual-stack)")

    # Get confirmation
    if not prompt_yes_no(f"\n{Colors.BOLD}Deploy?{Colors.NC}", False):
        print("\nCancelled.")
        sys.exit(0)

    return resource_names


def display_deployment_summary(
    server_name: str,
    public_ip_address: str,
    fqdn: Optional[str],
    private_key_path: str,
    admin_username: str,
    keyvault_name: str,
    storage_info: Dict[str, Any],
    user_ip: str,
    fallback_ip: str,
    public_ipv6_address: Optional[str] = None
):
    """Display deployment summary and next steps"""
    print_header("Deployment Complete")

    print(f"  {Colors.BOLD}Server:{Colors.NC}      {server_name}")
    print(f"  {Colors.BOLD}Public IP:{Colors.NC}   {public_ip_address}")
    if public_ipv6_address:
        print(f"  {Colors.BOLD}Public IPv6:{Colors.NC} {public_ipv6_address}")
    if fqdn:
        print(f"  {Colors.BOLD}FQDN:{Colors.NC}        {fqdn}")
    print()
    print(f"  {Colors.BOLD}SSH Command:{Colors.NC}")
    print(f"  ssh -i {private_key_path} {admin_username}@{public_ip_address}")
    print()

    print(f"  {Colors.BOLD}SSH Key Backup:{Colors.NC}")
    print(f"  Key Vault: {keyvault_name}")
    print(f"  Secrets:   {admin_username}-{server_name}-public")
    print(f"             {admin_username}-{server_name}-private")
    print()

    print(f"  {Colors.BOLD}Reports Storage:{Colors.NC}")
    print(f"  Storage:    {storage_info['name']}")
    print(f"  Hardening:  {HARDENING_REPORTS_CONTAINER}/{server_name}/  (permanent)")
    print(f"  Compliance: {COMPLIANCE_REPORTS_CONTAINER}/{server_name}/  (newest 90 kept)")
    print(f"  VM Config:  {TFS_CONFIG_FILE}  (scripts source this for storage paths)")
    print()

    print(f"  {Colors.BOLD}Managed Identity:{Colors.NC} Enabled (for Azure resource access)")
    print()

    print(f"  {Colors.BOLD}Next Steps:{Colors.NC}")
    print(f"    1. Add server to Laravel Forge")
    print(f"    2. After Forge finishes: sudo {TFS_CONFIG_DIR}/setup.sh")
    print(f"       (hardening, Redis password, weekly upgrade + verify jobs)")

    print()
    print_info(
        "Forge SSH IPs configured. If provisioning fails, compare with "
        "https://laravel.com/forge/docs/introduction (Laravel Forge IP addresses).")
    print()
