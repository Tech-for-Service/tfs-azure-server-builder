"""Loading and validating config/settings.yaml plus data/*.json."""

import ipaddress
import json
import re
import sys
import yaml
from typing import Any, Dict, List

from .constants import (ARM_SKUS_FILE, CLOUDFLARE_IPV4_RANGES, CLOUDFLARE_IPV6_RANGES, CONFIG_FILE, CONFIG_FILE_OLD, Colors,
                        DEFAULT_FORGE_IPS, DEFAULT_LOCAL_PACKAGES_ALLOWED, REGIONS_FILE, VERSION)
from .ui import print_error, print_info, print_success, print_warning, prompt_yes_no
from .utils import compare_semver, parse_semver, validate_safe_identifier


REBOOT_POLICIES = ('flag', 'auto')
_CRON_FIELD = r'[0-9*,/-]+'
# Debian package names, plus * as a wildcard (verify.sh matches with bash globs)
_LOCAL_PKG_RE = re.compile(r'^[a-z0-9*][a-z0-9+.*-]*$')
_WEBHOOK_RE = re.compile(r'^https://[^\s\'"`$\\]+$')


def apply_config_defaults(config: Dict[str, Any]) -> bool:
    """Fill in settings added after schema 1.2.1 and validate them.

    Older configs keep working: every key below is optional. Values end up in
    the VM's config.env, so anything user-supplied is validated here.
    """
    patching = config.setdefault('patching', {})
    patching.setdefault('periodic_assessment', 'AutomaticByPlatform')
    patching.setdefault('patch_mode', 'ImageDefault')
    patching.setdefault('weekly_upgrade', True)
    patching.setdefault('upgrade_schedule', '30 3 * * 0')
    patching.setdefault('reboot_policy', 'flag')
    patching.setdefault('reboot_max_days', 7)

    redis = config.setdefault('redis', {})
    redis.setdefault('harden', True)
    redis.setdefault('require_password', True)

    notifications = config.setdefault('notifications', {})
    notifications.setdefault('webhook_url', '')

    reports = config.setdefault('reports', {})
    reports.setdefault('compliance_keep', 90)
    reports.setdefault('local_packages_allowed', list(DEFAULT_LOCAL_PACKAGES_ALLOWED))

    nsg = config.setdefault('nsg', {})
    nsg.setdefault('ssh_personal_fallback_ip', '')
    nsg.setdefault('forge_ips', list(DEFAULT_FORGE_IPS))
    nsg.setdefault('cloudflare_mode_default', False)
    nsg.setdefault('cloudflare_ips', list(CLOUDFLARE_IPV4_RANGES))
    nsg.setdefault('cloudflare_ips_v6', list(CLOUDFLARE_IPV6_RANGES))

    defaults = config.setdefault('defaults', {})
    defaults.setdefault('vnet_address_space_ipv6', 'auto')

    ok = True

    ipv6_space = str(defaults['vnet_address_space_ipv6'] or 'auto').strip()
    if ipv6_space.lower() != 'auto':
        try:
            net = ipaddress.ip_network(ipv6_space, strict=True)
            if net.version != 6 or net.prefixlen != 48:
                raise ValueError
        except ValueError:
            print_error("Config: defaults.vnet_address_space_ipv6 must be 'auto' or an IPv6 /48 "
                        f"network such as fd12:3456:789a::/48 (got '{ipv6_space}')")
            ok = False
    policies = [('patching.reboot_policy', patching['reboot_policy'])]
    policies += [(f"environments[{e.get('code')}].reboot_policy", e['reboot_policy'])
                 for e in config.get('environments', []) if 'reboot_policy' in e]
    for where, value in policies:
        if value not in REBOOT_POLICIES:
            print_error(f"Config: {where} must be one of {', '.join(REBOOT_POLICIES)} (got '{value}')")
            ok = False

    schedule = str(patching['upgrade_schedule']).split()
    if len(schedule) != 5 or not all(re.fullmatch(_CRON_FIELD, f) for f in schedule):
        print_error(f"Config: patching.upgrade_schedule must be a 5-field cron expression "
                    f"(got '{patching['upgrade_schedule']}')")
        ok = False

    if not isinstance(patching['reboot_max_days'], int) or patching['reboot_max_days'] < 1:
        print_error("Config: patching.reboot_max_days must be a positive integer")
        ok = False

    keep = reports['compliance_keep']
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        print_error("Config: reports.compliance_keep must be a positive integer")
        ok = False

    allowed = reports['local_packages_allowed']
    if allowed is None:
        allowed = reports['local_packages_allowed'] = []
    if not isinstance(allowed, list) or not all(isinstance(p, str) and _LOCAL_PKG_RE.match(p) for p in allowed):
        print_error("Config: reports.local_packages_allowed must be a list of package names "
                    "(lowercase letters, digits, + . - and * as a wildcard)")
        ok = False

    url = notifications['webhook_url'] or ''
    if url and not _WEBHOOK_RE.match(url):
        print_error("Config: notifications.webhook_url must be an https:// URL without quotes, spaces or '$'")
        ok = False

    for ip in nsg['forge_ips']:
        try:
            ipaddress.ip_network(ip, strict=False)
        except ValueError:
            print_error(f"Config: invalid IP/CIDR in nsg settings: '{ip}'")
            ok = False

    # Each Cloudflare list becomes its own NSG rule, so each must hold one IP version
    for key, version in (('cloudflare_ips', 4), ('cloudflare_ips_v6', 6)):
        for ip in nsg[key]:
            try:
                if ipaddress.ip_network(ip, strict=False).version != version:
                    raise ValueError
            except ValueError:
                print_error(f"Config: nsg.{key} must contain only IPv{version} CIDRs (got '{ip}')")
                ok = False

    return ok


def validate_config_schema(config: Dict[str, Any]) -> bool:
    """Validate config.json structure and schema version"""

    # Check for schema_version field
    if 'schema_version' not in config:
        print_error("Config validation failed: missing 'schema_version' field")
        print_info(f"Expected schema version: {VERSION}")
        print_info("Please update config from config/settings.yaml.example template")
        return False

    config_version = config['schema_version']

    # Validate semantic version format
    if parse_semver(config_version) is None:
        print_error(f"Config validation failed: invalid schema_version format '{config_version}'")
        print_info(f"Expected format: MAJOR.MINOR.PATCH (e.g., {VERSION})")
        return False

    # Compare versions
    comparison = compare_semver(config_version, VERSION)

    if comparison is None:
        print_error("Config validation failed: could not compare schema versions")
        return False

    if comparison < 0:
        # Same MAJOR version: newer settings are optional and get defaults in
        # apply_config_defaults(), so an older MINOR/PATCH config still loads.
        if parse_semver(config_version)[0] == parse_semver(VERSION)[0]:
            print_warning(f"Config schema version {config_version} is older than {VERSION}; "
                          "defaults will be used for newer settings")
            print_info("Compare with config/settings.yaml.example to opt in to new options")
        else:
            print_error(f"Config validation failed: schema version {config_version} is outdated")
            print_info(f"Current version: {VERSION}")
            print_info("Please update config from config/settings.yaml.example template")
            return False

    if comparison > 0:
        print_warning(f"Config schema version {config_version} is newer than supported version {VERSION}")
        print_warning("This may cause compatibility issues")
        if not prompt_yes_no("Continue anyway?", False):
            sys.exit(1)

    # Validate required top-level fields
    required_fields = [
        'environments', 'regions', 'scopes', 'vm_sizes',
        'disk_sizes', 'os_images', 'nsg', 'alerts', 'defaults',
        'security', 'patching', 'tags'
    ]

    missing_fields = [field for field in required_fields if field not in config]

    if missing_fields:
        print_error(f"Config validation failed: missing required fields: {', '.join(missing_fields)}")
        print_info("Please update config.json from example.config.json template")
        return False

    # Validate defaults section has required fields
    required_defaults = ['admin_username', 'managed_by', 'infra_standard_version', 'github_org']
    missing_defaults = [field for field in required_defaults if field not in config['defaults']]

    if missing_defaults:
        print_error(f"Config validation failed: missing required defaults: {', '.join(missing_defaults)}")
        print_info("Please update config.json from example.config.json template")
        return False

    # Validate arrays are not empty
    required_arrays = {
        'environments': config.get('environments', []),
        'regions': config.get('regions', []),
        'vm_sizes': config.get('vm_sizes', []),
        'os_images': config.get('os_images', [])
    }

    for name, array in required_arrays.items():
        if not array or len(array) == 0:
            print_error(f"Config validation failed: '{name}' array is empty")
            return False

    return True


def load_config() -> Dict[str, Any]:
    """Load and validate configuration from config/settings.yaml"""

    # Check for legacy config.json location
    if CONFIG_FILE_OLD.exists() and not CONFIG_FILE.exists():
        print_warning(f"Found legacy config file: {CONFIG_FILE_OLD}")
        print_info(f"Please migrate to new location: {CONFIG_FILE}")
        print_info("Run: python -c \"import json, yaml; yaml.dump(json.load(open('config.json')), open('config/settings.yaml', 'w'))\"")
        sys.exit(1)

    if not CONFIG_FILE.exists():
        print(f"{Colors.RED}❌ Configuration file not found: {CONFIG_FILE}{Colors.NC}")
        print_info("Please create config/settings.yaml from template:")
        print_info("  mkdir -p config")
        print_info("  cp config/settings.yaml.example config/settings.yaml")
        print_info("  # Then customize config/settings.yaml")
        sys.exit(1)

    try:
        with open(CONFIG_FILE, 'r') as f:
            config = yaml.safe_load(f)
    except yaml.YAMLError as e:
        print_error(f"Failed to parse {CONFIG_FILE}: {e}")
        print_info("Please check YAML syntax in config/settings.yaml")
        sys.exit(1)
    except Exception as e:
        print_error(f"Failed to load {CONFIG_FILE}: {e}")
        sys.exit(1)

    # Validate schema
    if not validate_config_schema(config):
        sys.exit(1)

    if not apply_config_defaults(config):
        sys.exit(1)

    # Load VM sizes from armSkus.json if it exists
    if ARM_SKUS_FILE.exists():
        try:
            with open(ARM_SKUS_FILE, 'r') as f:
                arm_skus_data = json.load(f)
                if 'vm_sizes' in arm_skus_data:
                    config['vm_sizes'] = arm_skus_data['vm_sizes']
        except json.JSONDecodeError as e:
            print_warning(f"Failed to parse {ARM_SKUS_FILE}: {e}")
            print_info("Falling back to vm_sizes from settings.yaml")
        except Exception as e:
            print_warning(f"Failed to load {ARM_SKUS_FILE}: {e}")
            print_info("Falling back to vm_sizes from settings.yaml")

    # Load regions from regions.json if it exists
    if REGIONS_FILE.exists():
        try:
            with open(REGIONS_FILE, 'r') as f:
                regions_data = json.load(f)
                if 'regions' in regions_data:
                    config['regions'] = regions_data['regions']
                    # Preserve metadata for accessing default region
                    if '_metadata' in regions_data:
                        config['regions_metadata'] = regions_data['_metadata']
        except json.JSONDecodeError as e:
            print_warning(f"Failed to parse {REGIONS_FILE}: {e}")
            print_info("Falling back to regions from settings.yaml")
        except Exception as e:
            print_warning(f"Failed to load {REGIONS_FILE}: {e}")
            print_info("Falling back to regions from settings.yaml")

    # Validate admin_username from defaults to prevent command injection
    admin_username = config.get('defaults', {}).get('admin_username', 'azureuser')
    try:
        validate_safe_identifier(admin_username, "admin_username in config")
    except ValueError as e:
        print_error(f"Configuration validation failed: {e}")
        print_info("Please fix the admin_username in config/settings.yaml")
        sys.exit(1)

    return config


def get_default_region_index(regions: List[Dict], regions_metadata: Dict) -> int:
    """Get the index (1-based) of the default region from metadata

    Args:
        regions: List of region dictionaries
        regions_metadata: Metadata dict from regions.json (may contain 'default' key)

    Returns:
        1-based index of default region, or 1 if not found
    """
    default_name = regions_metadata.get('default') if regions_metadata else None
    if default_name:
        for i, r in enumerate(regions, 1):
            if r.get('name') == default_name:
                return i
    return 1  # Fallback to first region


def save_config(config: Dict[str, Any]):
    """Save configuration to config/settings.yaml"""
    with open(CONFIG_FILE, 'w') as f:
        yaml.dump(config, f, default_flow_style=False, sort_keys=False, allow_unicode=True)


def add_scope_to_config(config: Dict[str, Any], code: str, name: str, description: str):
    """Add a new workload (config 'scopes' entry) and save"""
    new_scope = {"code": code, "name": name, "description": description}
    config['scopes'].append(new_scope)
    save_config(config)
    print_success(f"Workload '{code}' added to config/settings.yaml")
    return new_scope
