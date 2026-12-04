"""Push the current pinned hardening scripts to existing VMs (--update-scripts).

Servers download setup.sh/verify.sh once at build time. This uses Azure Run
Command (no SSH needed) to, on each selected VM:

  1. download the scripts and verify them against this builder's SCRIPT_CHECKSUMS
  2. install them into /etc/tfs/hardening (nothing is replaced if verification fails)
  3. append config.env settings the server predates (existing values are kept)
  4. run `setup.sh --refresh-jobs` (cron jobs + unattended-upgrades only; no
     SSH/UFW/Redis changes)
  5. run verify.sh so a fresh report is uploaded
  6. set the TFSScripts tag to this builder version
"""

import re
import shlex
from typing import Any, Dict, List

from azure.mgmt.compute import ComputeManagementClient

from . import state
from .azure_setup import get_credential, select_subscription
from .cloud_init import MANAGED_SCRIPTS, managed_settings, script_download_snippet
from .constants import SCRIPTS_VERSION_TAG, TFS_CONFIG_DIR, TFS_CONFIG_FILE, VERSION, Colors
from .naming import parse_server_name
from .ui import print_error, print_header, print_info, print_success, print_warning, prompt, prompt_yes_no

# Settings that are safe to add to older servers. FORGE/FAIL2BAN keys are left
# alone: every server built so far already has them.
_BACKFILL_PREFIXES = ('TFS_AUTO_UPGRADE', 'TFS_UPGRADE_SCHEDULE', 'TFS_REBOOT_', 'ENABLE_REDIS_HARDENING',
                      'REDIS_', 'TFS_ALERT_WEBHOOK_URL', 'TFS_COMPLIANCE_KEEP',
                      'TFS_LOCAL_PKG_ALLOW')


def build_update_script(config: Dict[str, Any], environment: Dict[str, Any], role_code: str,
                        run_verify: bool = True) -> str:
    """Bash run on the VM by Run Command."""
    github_org = config['defaults'].get('github_org', 'Tech-for-Service')
    backfill = [(k, v) for k, v in managed_settings(config, environment, role_code)
                if k.startswith(_BACKFILL_PREFIXES)]
    add_lines = '\n'.join(f"add_default {k} {shlex.quote(v)}" for k, v in backfill)
    install = '\n'.join(f'install -m 0750 "$tmp/{n}" {TFS_CONFIG_DIR}/{n}' for n in MANAGED_SCRIPTS)
    verify = f"""
echo "Running verify.sh (uploads a fresh compliance report)..."
{TFS_CONFIG_DIR}/verify.sh >/dev/null 2>&1 || true
latest=$(ls -t /var/log/hardening-reports/compliance-*.md 2>/dev/null | head -1)
[ -n "$latest" ] && grep -E 'Compliance Score|Status:|FAIL:' "$latest" | sed 's/\\*//g' | head -25
""" if run_verify else ''

    return f"""#!/bin/bash
set -euo pipefail
CONF={TFS_CONFIG_FILE}
if [ ! -f "$CONF" ]; then
    echo "TFS config not found at $CONF - not a TFS-built server, skipping" >&2
    exit 2
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

{script_download_snippet(github_org, '$tmp')}

{install}
echo "Installed scripts pinned by builder v{VERSION}"

# Settings introduced after this server was built (existing values are kept)
add_default() {{
    if ! grep -q "^$1=" "$CONF"; then
        printf '%s="%s"\\n' "$1" "$2" >> "$CONF"
        echo "config.env: added $1"
    fi
}}
{add_lines}
chmod 600 "$CONF"

{TFS_CONFIG_DIR}/setup.sh --refresh-jobs
{verify}"""


def _rg_from_id(resource_id: str) -> str:
    m = re.search(r'/resourceGroups/([^/]+)/', resource_id, re.IGNORECASE)
    return m.group(1) if m else ''


def _role_from_name(vm_name: str) -> str:
    # Only legacy names ({env}-{role}-{region}-{scope}-{id}) carry a role;
    # CAF names (vm-{workload}-{env}-{nnn}) have none.
    parsed = parse_server_name(vm_name)
    return parsed['role'] if parsed else ''


def _environment_for(config: Dict[str, Any], vm_tags: Dict[str, str], vm_name: str) -> Dict[str, Any]:
    env_name = vm_tags.get(config['tags']['environment_tag'], '')
    parsed = parse_server_name(vm_name)
    code = parsed['env'] if parsed else ''
    for env in config['environments']:
        if env.get('name') == env_name or env.get('code') == code:
            return env
    return {}


def _choose(vms: List[Any], config: Dict[str, Any]) -> List[Any]:
    infra_tag = config['tags']['infra_standard_tag']
    print()
    for i, vm in enumerate(vms, 1):
        tags = vm.tags or {}
        scripts = tags.get(SCRIPTS_VERSION_TAG, 'pre-1.3.0')
        current = f"{Colors.GREEN}current{Colors.NC}" if scripts == VERSION else f"{Colors.YELLOW}{scripts}{Colors.NC}"
        print(f"  {i:3}. {vm.name:32} InfraStandard {tags.get(infra_tag, '?'):4}  scripts {current}")
    print()
    print_info("Enter numbers (e.g. 1,3,5), 'outdated' for every server not on this version, or 'all'.")
    while True:
        answer = prompt("Servers to update").strip().lower()
        if answer == 'all':
            return vms
        if answer == 'outdated':
            return [vm for vm in vms if (vm.tags or {}).get(SCRIPTS_VERSION_TAG) != VERSION]
        try:
            idx = sorted({int(x) for x in answer.replace(' ', '').split(',') if x})
            if idx and all(1 <= i <= len(vms) for i in idx):
                return [vms[i - 1] for i in idx]
        except ValueError:
            pass
        print_error(f"Enter numbers between 1 and {len(vms)}, 'outdated' or 'all'")


def run_update_scripts(config: Dict[str, Any]) -> int:
    """Interactive flow for --update-scripts. Returns a process exit code."""
    print_header("Update Scripts on Existing Servers")
    print_info(f"Pushes setup.sh/verify.sh pinned by builder v{VERSION} via Azure Run Command.")
    print_info("Requires: VM running, Azure VM agent healthy, and the scripts on GitHub main matching this builder's checksums.")

    credential = get_credential()
    subscription_id, _ = select_subscription(credential)
    compute = ComputeManagementClient(credential, subscription_id)

    infra_tag = config['tags']['infra_standard_tag']
    vms = sorted((vm for vm in compute.virtual_machines.list_all() if vm.tags and vm.tags.get(infra_tag)),
                 key=lambda v: v.name)
    if not vms:
        print_warning(f"No VMs tagged {infra_tag} found in this subscription")
        return 0

    selected = _choose(vms, config)
    if not selected:
        print_info("Nothing selected")
        return 0
    run_verify = prompt_yes_no("Run verify.sh after updating (uploads a fresh report)?", True)

    if state.DRY_RUN:
        sample = selected[0]
        print_header(f"[DRY-RUN] Script that would run on {sample.name}")
        print(build_update_script(config, _environment_for(config, sample.tags or {}, sample.name),
                                  _role_from_name(sample.name), run_verify))
        print_info(f"[DRY-RUN] Would update {len(selected)} server(s); nothing was changed")
        return 0

    if not prompt_yes_no(f"Update {len(selected)} server(s) now?", False):
        return 0

    failures = 0
    for vm in selected:
        rg = _rg_from_id(vm.id)
        tags = dict(vm.tags or {})
        role_code = _role_from_name(vm.name)
        script = build_update_script(config, _environment_for(config, tags, vm.name), role_code, run_verify)
        print(f"\n{Colors.BOLD}{vm.name}{Colors.NC} ({rg}) - running, this can take a few minutes...")
        try:
            poller = compute.virtual_machines.begin_run_command(
                rg, vm.name, {"command_id": "RunShellScript", "script": script.splitlines()})
            result = poller.result()
            output = '\n'.join((s.message or '') for s in (result.value or []))
        except Exception as e:
            print_error(f"Run Command failed: {e}")
            failures += 1
            continue

        for line in output.strip().splitlines():
            print(f"    {line}")
        # Run Command reports script failure only through the output text
        if "Installed scripts pinned by builder" not in output or "checksum verification failed" in output:
            print_error("Update did not complete - scripts on this server were left unchanged")
            failures += 1
            continue

        try:
            tags[SCRIPTS_VERSION_TAG] = VERSION
            compute.virtual_machines.begin_update(rg, vm.name, {"tags": tags}).result()
        except Exception as e:
            print_warning(f"Scripts updated but could not set {SCRIPTS_VERSION_TAG} tag: {e}")
        print_success(f"{vm.name} updated")

    print()
    if failures:
        print_error(f"{failures} of {len(selected)} server(s) failed to update")
        return 1
    print_success(f"All {len(selected)} server(s) updated to scripts v{VERSION}")
    print_info("Full hardening changes (e.g. Redis password) still need: sudo /etc/tfs/hardening/setup.sh")
    return 0
