"""Version, script checksums, paths and shared Azure/VM constants."""

from pathlib import Path


# =============================================================================
# Version
# =============================================================================

# Version for both tool and config schema (Semantic Versioning: MAJOR.MINOR.PATCH)
# Tool version and schema version are kept in sync
VERSION = "1.3.0"


# =============================================================================
# Script Integrity Verification
# =============================================================================

# Expected SHA256 checksums for hardening scripts
# These protect against download corruption and man-in-the-middle attacks
#
# IMPORTANT: After editing anything in scripts/, refresh these values with:
#   python tools/update-checksums.py
# and commit the script and checksum changes together. CI runs
#   python tools/update-checksums.py --check
# Checksums are over LF line endings (what GitHub serves), not the Windows checkout.
SCRIPT_CHECKSUMS = {
    'setup.sh': '2f55847152f0ea1e0b5a3561bd471c36887b24ec01468da985c7c2178b078ad7',
    'verify.sh': '44923fe46b93da7334e606b641c05e90bdded9a7b5b83deec681cde5a77c4197'
}


# =============================================================================
# Third-party IP ranges (defaults; settings.yaml can override)
# =============================================================================

# Laravel Forge source IPs. Confirmed against
# https://laravel.com/forge/docs/introduction ("Laravel Forge IP addresses")
# on 2026-11-22. Forge emails account owners before these change.
# Packages verify.sh accepts without an apt source: repo signing keys installed from
# a downloaded .deb (debsuryorg = packages.sury.org, Forge's PHP repo). INFO, not WARN.
DEFAULT_LOCAL_PACKAGES_ALLOWED = ("debsuryorg-archive-keyring",)

DEFAULT_FORGE_IPS = (
    "45.55.124.124",
    "159.203.150.216",
    "159.203.150.232",
    "165.227.248.218",
)

# Cloudflare ranges from https://www.cloudflare.com/ips-v4 and /ips-v6
# (re-checked 2026-11-25). VMs are dual-stack, so Cloudflare mode allows both:
# Cloudflare reaches the origin over IPv6 when the site has an AAAA record.
# Re-check these lists periodically; a stale list blocks real Cloudflare traffic.
CLOUDFLARE_IPV4_RANGES = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)

CLOUDFLARE_IPV6_RANGES = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)


# =============================================================================
# Constants and Configuration
# =============================================================================

SCRIPT_DIR = Path(__file__).resolve().parent.parent


CONFIG_FILE = SCRIPT_DIR / "config" / "settings.yaml"


CONFIG_FILE_OLD = SCRIPT_DIR / "config.json"  # Legacy location


ARM_SKUS_FILE = SCRIPT_DIR / "data" / "armSkus.json"


REGIONS_FILE = SCRIPT_DIR / "data" / "regions.json"


SSH_DIR = SCRIPT_DIR / "ssh"


# ANSI Colors
class Colors:
    RED = '\033[0;31m'
    GREEN = '\033[0;32m'
    YELLOW = '\033[1;33m'
    BLUE = '\033[0;34m'
    CYAN = '\033[0;36m'
    BOLD = '\033[1m'
    NC = '\033[0m'  # No Color


# =============================================================================
# Verification Reports Storage Setup
# =============================================================================

SHARED_RG_NAME = "rg-infra-shared"


# Container for hardening reports (setup.sh) - permanent storage
HARDENING_REPORTS_CONTAINER = "tfs-hardening-reports"


# Container for compliance reports (verify.sh) - newest N per server, 5 year lifecycle backstop
COMPLIANCE_REPORTS_CONTAINER = "tfs-compliance-reports"


# Storage Blob Data Contributor role ID (Azure built-in role)
STORAGE_BLOB_DATA_CONTRIBUTOR_ROLE = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"


# Key Vault Secrets Officer role ID (Azure built-in role)
KEY_VAULT_SECRETS_OFFICER_ROLE = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7"


# Tag to identify TFS-managed shared resources (storage, key vault)
TFS_MANAGED_TAG = "TFSManaged"

# VM tag recording which builder version's pinned scripts are installed
SCRIPTS_VERSION_TAG = "TFSScripts"


TFS_CONFIG_DIR = "/etc/tfs/hardening"


TFS_CONFIG_FILE = f"{TFS_CONFIG_DIR}/config.env"
