#!/usr/bin/env python3
"""
Dump raw output of the Azure 'list locations' API for inspection.

Authenticates via Azure CLI (browser fallback), picks the first subscription,
then dumps every field the SDK returns for each location. Useful for seeing
exactly what subscriptions.list_locations() gives back before depending on it
in other tooling.

Usage:
    python tools/dump-locations.py              # all locations, pretty JSON
    python tools/dump-locations.py --first 3    # only first 3 locations
    python tools/dump-locations.py --raw        # raw REST response via token
"""

import argparse
import contextlib
import io
import json
import logging
import sys
from typing import Any, Dict

logging.getLogger('azure').setLevel(logging.ERROR)
logging.getLogger('msal').setLevel(logging.ERROR)

try:
    from azure.identity import AzureCliCredential, InteractiveBrowserCredential
    from azure.mgmt.subscription import SubscriptionClient
    import requests
except ImportError as e:
    print(f"[ERROR] Missing package: {e}")
    print("Install: pip install azure-identity azure-mgmt-subscription requests")
    sys.exit(1)


def get_credential():
    try:
        cred = AzureCliCredential()
        with contextlib.redirect_stderr(io.StringIO()):
            cred.get_token("https://management.azure.com/.default")
        print("[OK] Authenticated via Azure CLI", file=sys.stderr)
        return cred
    except Exception:
        print("[INFO] Falling back to browser login...", file=sys.stderr)
        cred = InteractiveBrowserCredential()
        cred.get_token("https://management.azure.com/.default")
        return cred


def dump_via_sdk(credential, subscription_id: str, first: int = None):
    """
    The 'SDK' path. We actually call the REST endpoint directly here because
    the installed azure-mgmt-subscription (3.1.1) hits an older API version
    that returns metadata=null. The REST endpoint with api-version=2022-12-01
    populates metadata correctly. We then reshape the response into the same
    structure the SDK Location model exposes, so downstream callers can keep
    using familiar field names.
    """
    token = credential.get_token("https://management.azure.com/.default").token
    url = (
        f"https://management.azure.com/subscriptions/{subscription_id}"
        f"/locations?api-version=2022-12-01"
    )
    resp = requests.get(url, headers={'Authorization': f'Bearer {token}'}, timeout=30)
    resp.raise_for_status()
    raw_locations = resp.json().get('value', [])
    print(f"[OK] Returned {len(raw_locations)} locations", file=sys.stderr)

    items = [rest_location_to_sdk_shape(loc) for loc in raw_locations]
    if first:
        items = items[:first]

    print(json.dumps({
        'subscription_id': subscription_id,
        'count': len(items),
        'locations': items,
    }, indent=2))


def rest_location_to_sdk_shape(loc: Dict[str, Any]) -> Dict[str, Any]:
    """Map the REST response (camelCase) into the snake_case shape we expose."""
    metadata = loc.get('metadata') or {}
    paired = metadata.get('pairedRegion') or []
    return {
        'id': loc.get('id'),
        'subscription_id': loc.get('subscriptionId'),
        'name': loc.get('name'),
        'display_name': loc.get('displayName'),
        'regional_display_name': loc.get('regionalDisplayName'),
        'metadata': {
            'region_type': metadata.get('regionType'),
            'region_category': metadata.get('regionCategory'),
            'geography': metadata.get('geography'),
            'geography_group': metadata.get('geographyGroup'),
            'physical_location': metadata.get('physicalLocation'),
            'longitude': metadata.get('longitude'),
            'latitude': metadata.get('latitude'),
            'paired_region': [{'name': pr.get('name'), 'id': pr.get('id')} for pr in paired],
            'home_location': metadata.get('homeLocation'),
        } if metadata else None,
    }


def dump_raw_rest(credential, subscription_id: str, first: int = None):
    """Hit the REST endpoint directly so you can see the unmodified response."""
    token = credential.get_token("https://management.azure.com/.default").token
    url = (
        f"https://management.azure.com/subscriptions/{subscription_id}"
        f"/locations?api-version=2022-12-01"
    )
    resp = requests.get(url, headers={'Authorization': f'Bearer {token}'}, timeout=30)
    resp.raise_for_status()
    data = resp.json()

    if first and 'value' in data:
        data['value'] = data['value'][:first]
        data['_note'] = f"Truncated to first {first} entries"

    print(json.dumps(data, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--first', type=int, default=None,
                        help='Only dump the first N locations (default: all)')
    parser.add_argument('--raw', action='store_true',
                        help='Hit the REST endpoint directly instead of using the SDK')
    parser.add_argument('--subscription', default=None,
                        help='Subscription ID (default: first subscription found)')
    args = parser.parse_args()

    credential = get_credential()

    if args.subscription:
        subscription_id = args.subscription
    else:
        sub_client = SubscriptionClient(credential)
        subs = list(sub_client.subscriptions.list())
        if not subs:
            print("[ERROR] No subscriptions found", file=sys.stderr)
            sys.exit(1)
        subscription_id = subs[0].subscription_id
        print(f"[INFO] Using subscription: {subs[0].display_name} ({subscription_id})",
              file=sys.stderr)

    if args.raw:
        dump_raw_rest(credential, subscription_id, args.first)
    else:
        dump_via_sdk(credential, subscription_id, args.first)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
