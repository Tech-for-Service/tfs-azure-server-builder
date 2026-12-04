"""config.env, cloud-init and script-download generation for VMs."""

from datetime import datetime
from typing import Any, Dict, List, Tuple

from .constants import COMPLIANCE_REPORTS_CONTAINER, HARDENING_REPORTS_CONTAINER, SCRIPT_CHECKSUMS, TFS_CONFIG_DIR, TFS_CONFIG_FILE

# Scripts downloaded to every VM and pinned by SCRIPT_CHECKSUMS
MANAGED_SCRIPTS = ('setup.sh', 'verify.sh')


def reboot_policy_for(config: Dict[str, Any], environment: Dict[str, Any]) -> str:
    """Environment-level reboot_policy overrides patching.reboot_policy."""
    return environment.get('reboot_policy', config['patching']['reboot_policy'])


def managed_settings(config: Dict[str, Any], environment: Dict[str, Any], role_code: str) -> List[Tuple[str, str]]:
    """config.env settings derived from settings.yaml.

    Used for new builds (generate_tfs_config) and, for keys missing on older
    servers, by the --update-scripts path. Values are validated in
    config.apply_config_defaults() and never contain double quotes.
    """
    forge_ips = ' '.join(config['nsg']['forge_ips'])
    patching = config['patching']
    redis = config['redis']
    bool_str = lambda v: 'true' if v else 'false'  # noqa: E731
    return [
        # Laravel Forge
        ('ENABLE_FORGE_INTEGRATION', 'true'),
        ('ENABLE_FORGE_ROOT_MATCH', 'false'),
        ('FORGE_IPS', forge_ips),
        ('FAIL2BAN_IGNOREIP', f"127.0.0.1/8 ::1 {forge_ips}"),
        # Patching
        ('TFS_AUTO_UPGRADE', bool_str(patching['weekly_upgrade'])),
        ('TFS_UPGRADE_SCHEDULE', str(patching['upgrade_schedule'])),
        ('TFS_REBOOT_POLICY', reboot_policy_for(config, environment)),
        ('TFS_REBOOT_MAX_DAYS', str(patching['reboot_max_days'])),
        # Redis
        ('ENABLE_REDIS_HARDENING', bool_str(redis['harden'])),
        ('REDIS_BIND', '127.0.0.1 -::1'),
        # Cache servers serve other VMs, so they also listen on their private IP
        ('REDIS_BIND_PRIVATE_IP', bool_str(role_code == 'cache')),
        ('REDIS_REQUIRE_PASSWORD', bool_str(redis['require_password'])),
        # Failure notifications
        ('TFS_ALERT_WEBHOOK_URL', config['notifications']['webhook_url'] or ''),
        # Reports
        ('TFS_COMPLIANCE_KEEP', str(config['reports']['compliance_keep'])),
        ('TFS_LOCAL_PKG_ALLOW', ' '.join(config['reports']['local_packages_allowed'])),
    ]


def generate_tfs_config(server_name: str, storage_info: Dict, subscription_id: str, admin_username: str,
                        config: Dict[str, Any], environment: Dict[str, Any], role_code: str) -> str:
    """Generate TFS config file content to be written to /etc/tfs/hardening/config.env on the VM"""
    settings = '\n'.join(f'{k}="{v}"' for k, v in managed_settings(config, environment, role_code))
    config_content = f"""# TFS Azure Server Builder Configuration
# Generated: {datetime.now().isoformat()}
# This file is sourced by TFS scripts for storage configuration
# Usage: source {TFS_CONFIG_FILE}

# Server Identity
TFS_SERVER_NAME="{server_name}"
TFS_SUBSCRIPTION_ID="{subscription_id}"

# SSH Hardening Configuration
# This ensures the Azure VM admin user selected during provisioning remains SSH-allowed
# after /etc/tfs/hardening/setup.sh writes /etc/ssh/sshd_config.d/99-hardening.conf.
SSH_ADMIN_USER="{admin_username}"
SSH_USE_ALLOW_USERS="false"
SSH_PERMIT_ROOT_LOGIN="prohibit-password"

# Fail2ban Configuration
FAIL2BAN_MAXRETRY="6"
FAIL2BAN_FINDTIME="600"
FAIL2BAN_BANTIME="86400"

# Forge, patching, Redis and notification settings (from settings.yaml)
{settings}

# Storage Configuration
TFS_STORAGE_ACCOUNT="{storage_info['name']}"
TFS_STORAGE_URL="{storage_info['url']}"

# Report Containers
TFS_HARDENING_CONTAINER="{HARDENING_REPORTS_CONTAINER}"
TFS_COMPLIANCE_CONTAINER="{COMPLIANCE_REPORTS_CONTAINER}"

# Full blob paths for this server
TFS_HARDENING_PATH="{HARDENING_REPORTS_CONTAINER}/{server_name}"
TFS_COMPLIANCE_PATH="{COMPLIANCE_REPORTS_CONTAINER}/{server_name}"

# Azure Blob URLs (for azcopy or az cli)
TFS_HARDENING_BLOB_URL="{storage_info['url']}/{HARDENING_REPORTS_CONTAINER}/{server_name}"
TFS_COMPLIANCE_BLOB_URL="{storage_info['url']}/{COMPLIANCE_REPORTS_CONTAINER}/{server_name}"

# Report file naming
# Hardening:  hardening-{{hostname}}-{{timestamp}}.md (permanent)
# Compliance: compliance-{{hostname}}-{{timestamp}}.md (newest TFS_COMPLIANCE_KEEP kept)
"""
    return config_content


def script_download_snippet(github_org: str, dest_dir: str) -> str:
    """Bash that downloads the managed scripts into dest_dir and verifies the pinned checksums.

    Exits non-zero on any download or checksum failure, so nothing unverified
    is ever made executable.
    """
    base = f"https://raw.githubusercontent.com/{github_org}/tfs-azure-server-builder/main/scripts"
    lines = ['echo "Downloading hardening scripts..."']
    for name in MANAGED_SCRIPTS:
        lines.append(f"curl -fsSL --retry 3 -o {dest_dir}/{name} {base}/{name}")
    lines.append('echo "Verifying script integrity..."')
    for name in MANAGED_SCRIPTS:
        lines.append(
            f'echo "{SCRIPT_CHECKSUMS[name]}  {dest_dir}/{name}" | sha256sum -c - || {{\n'
            f'    echo "ERROR: {name} checksum verification failed - download may be corrupted, '
            f'tampered with, or main has changed since this builder version" >&2\n'
            f'    exit 1\n'
            f'}}'
        )
    return '\n'.join(lines)


def generate_tfs_cloud_init(tfs_config: str, github_org: str = "Tech-for-Service") -> str:
    """Generate cloud-init script that updates system and writes TFS config"""

    return f"""#!/bin/bash
set -e

# Update and upgrade system packages (non-interactive)
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get upgrade -y -qq -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"

# Create TFS hardening config directory and write configuration
# config.env may hold a webhook URL, so it is root-only (all TFS scripts run as root)
mkdir -p {TFS_CONFIG_DIR}
cat > {TFS_CONFIG_FILE} << 'TFSCONFIG'
{tfs_config}
TFSCONFIG
chmod 600 {TFS_CONFIG_FILE}

# Download hardening scripts from GitHub with integrity verification
{script_download_snippet(github_org, TFS_CONFIG_DIR)}

chmod +x {' '.join(f'{TFS_CONFIG_DIR}/{n}' for n in MANAGED_SCRIPTS)}

echo "TFS cloud-init complete: config written, scripts downloaded and verified"
touch /var/log/cloud-init-complete
"""
