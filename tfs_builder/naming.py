"""Resource naming, following the Azure Cloud Adoption Framework (CAF).

Every per-server resource is named {abbreviation}-{workload}-{env}-{nnn}:

    vm-trs-prd-001      rg-trs-prd-001      vnet-trs-prd-001    snet-trs-prd-001
    nsg-trs-prd-001     nic-trs-prd-001     osdisk-trs-prd-001  ag-trs-prd-001
    pip-trs-prd-001-v4  pip-trs-prd-001-v6

workload is the organization or application code (the config's `scopes`), env
is dev/stg/prd and nnn counts up per workload + environment. Region and server
role are not in the name: the VM's location and tags record them.

Abbreviations: https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/resource-abbreviations
"""

import re
from typing import Dict, Iterable, Optional

WORKLOAD_RE = re.compile(r'^[a-z][a-z0-9]{1,9}$')
WORKLOAD_RULE = "2-10 characters: lowercase letters and digits, starting with a letter"

MAX_INSTANCE = 999

_NAME_RE = re.compile(r'^vm-(?P<workload>[a-z][a-z0-9]{1,9})-(?P<env>[a-z]+)-(?P<instance>\d{3})$')
# Builder schema v1/v2: {env}-{role}-{region}-{scope}-{id}, e.g. prd-app-scu1-tfs-617
_LEGACY_RE = re.compile(r'^(?P<env>[a-z]+)-(?P<role>\w+)-(?P<region>\w+)-(?P<workload>\w+)-(?P<instance>\d{3})$')


def server_name(workload: str, env: str, instance: int) -> str:
    return f"vm-{workload}-{env}-{instance:03d}"


def instance_key(workload: str, env: str) -> str:
    """Key the instance counter runs per."""
    return f"{workload}-{env}"


def parse_server_name(name: str) -> Optional[Dict[str, str]]:
    """Split a VM name into workload, env, instance (and role/region for legacy names).

    Returns None for names neither format matches.
    """
    m = _NAME_RE.match(name)
    if m:
        return {**m.groupdict(), 'role': '', 'region': '', 'legacy': False}
    m = _LEGACY_RE.match(name)
    if m:
        return {**m.groupdict(), 'legacy': True}
    return None


def next_instance(used: Iterable[int]) -> int:
    """Lowest free instance number from 1."""
    taken = set(used)
    for n in range(1, MAX_INSTANCE + 1):
        if n not in taken:
            return n
    raise ValueError("No free instance numbers left (001-999) for this workload and environment")


def resource_names(vm_name: str) -> Dict[str, str]:
    """Names for the resources created alongside a VM named by server_name()."""
    base = vm_name[3:] if vm_name.startswith('vm-') else vm_name
    return {
        'rg_name': f"rg-{base}",
        'vnet_name': f"vnet-{base}",
        'subnet_name': f"snet-{base}",
        'nsg_name': f"nsg-{base}",
        'ip_name': f"pip-{base}-v4",
        'ip6_name': f"pip-{base}-v6",
        'nic_name': f"nic-{base}",
        'os_disk_name': f"osdisk-{base}",
        'action_group_name': f"ag-{base}",
    }
