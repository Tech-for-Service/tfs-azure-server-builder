"""Dataclasses passed between the builder phases."""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


# =============================================================================
# Data Classes
# =============================================================================

@dataclass
class AzureEnvironment:
    """Azure environment configuration and SDK clients"""
    credential: Any
    subscription_id: str
    subscription_name: str
    encryption_at_host_enabled: bool
    resource_client: Any  # ResourceManagementClient
    compute_client: Any   # ComputeManagementClient
    network_client: Any   # NetworkManagementClient
    monitor_client: Any   # MonitorManagementClient


@dataclass
class ServerConfiguration:
    """Complete server configuration from user selections"""
    environment: Dict[str, Any]
    region: Dict[str, Any]
    scope: Dict[str, Any]   # workload (config 'scopes' entry)
    server_id: int          # instance number (nnn in vm-{workload}-{env}-{nnn})
    server_name: str
    vm_size: Dict[str, Any]
    admin_username: str
    private_key_path: str
    public_key: str
    disk_size: Dict[str, Any]
    disk_type: str
    os_image: Dict[str, Any]
    tags: Dict[str, str]
    managed_by: str
    enable_alerts: bool
    alert_email: Optional[str]
    user_ip: str
    nsg_rules: List[Dict[str, Any]]
    keyvault_name: str
    selections: Dict[str, str]  # For status bar display


@dataclass
class DeploymentResult:
    """Results from Azure resource deployment"""
    storage_info: Dict[str, Any]
    public_ip_address: str
    fqdn: Optional[str]
    resource_names: Dict[str, str]  # rg_name, vnet_name, etc.
    public_ipv6_address: str = "Not yet assigned"
