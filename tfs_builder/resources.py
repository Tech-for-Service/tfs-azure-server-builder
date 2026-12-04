"""Azure resource creation (RG, network, NSG, VM, alerts)."""

import ipaddress
import secrets
import sys
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource import ResourceManagementClient
from rich.console import Console
from typing import Any, Dict, List, Optional, Tuple, TYPE_CHECKING

from . import state
from .cloud_init import generate_tfs_cloud_init, generate_tfs_config
from .constants import COMPLIANCE_REPORTS_CONTAINER, HARDENING_REPORTS_CONTAINER, SCRIPTS_VERSION_TAG, VERSION
from .logs import ApiCallTracker
from .models import AzureEnvironment, DeploymentResult, ServerConfiguration
from .storage import assign_storage_role_to_vm, setup_verification_storage
from .ui import print_error, print_header, print_info, print_success, print_warning
from .utils import retry_with_backoff

if TYPE_CHECKING:
    from .logs import DeploymentLog, ExecutionLog


# =============================================================================
# Resource Deployment
# =============================================================================

@retry_with_backoff(max_retries=3, base_delay=2, max_delay=30)
def create_resource_group(resource_client: ResourceManagementClient,
                          name: str, location: str, tags: Dict,
                          exec_log: Optional['ExecutionLog'] = None,
                          api_tracker: Optional['ApiCallTracker'] = None) -> bool:
    """Create resource group"""
    try:
        params = {"location": location, "tags": tags}

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'resource_client.resource_groups.create_or_update',
                {'resource_group_name': name, 'parameters': params}
            )

        # Skip actual call in dry-run mode
        if not state.DRY_RUN:
            resource_client.resource_groups.create_or_update(name, params)
        return True
    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create resource group: {str(e)[:200]}")
        print_error(f"Failed to create resource group: {e}")
        return False


def resolve_ipv6_space(configured: Optional[str]) -> Tuple[str, str]:
    """Return (vnet /48, subnet /64) for the VNet's IPv6 range.

    'auto' (or empty) generates an RFC 4193 unique local /48: fd + 40 random bits.
    The subnet is the first /64, the only subnet size Azure allows for IPv6.
    """
    value = str(configured or 'auto').strip()
    if value.lower() == 'auto':
        global_id = secrets.token_bytes(5)
        prefix = bytes([0xfd]) + global_id + bytes(10)
        space = ipaddress.IPv6Network((prefix, 48))
    else:
        space = ipaddress.IPv6Network(value, strict=True)
    subnet = next(space.subnets(new_prefix=64))
    return str(space), str(subnet)


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_vnet(network_client: NetworkManagementClient, rg_name: str,
                vnet_name: str, subnet_name: str, location: str,
                address_space: str, subnet_prefix: str,
                address_space_v6: str, subnet_prefix_v6: str, tags: Dict,
                exec_log: Optional['ExecutionLog'] = None,
                api_tracker: Optional['ApiCallTracker'] = None) -> bool:
    """Create dual-stack (IPv4 + IPv6) virtual network and subnet"""
    try:
        params = {
            "location": location,
            "tags": tags,
            "address_space": {"address_prefixes": [address_space, address_space_v6]},
            "subnets": [{
                "name": subnet_name,
                "address_prefixes": [subnet_prefix, subnet_prefix_v6]
            }]
        }

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'network_client.virtual_networks.begin_create_or_update',
                {'resource_group_name': rg_name, 'vnet_name': vnet_name, 'parameters': params}
            )

        # Skip actual call in dry-run mode
        if not state.DRY_RUN:
            poller = network_client.virtual_networks.begin_create_or_update(rg_name, vnet_name, params)
            poller.result()
        return True
    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create VNet: {str(e)[:200]}")
        print_error(f"Failed to create VNet: {e}")
        return False


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_nsg(network_client: NetworkManagementClient, rg_name: str,
               nsg_name: str, location: str, rules: List[Dict], tags: Dict,
               exec_log: Optional['ExecutionLog'] = None,
               api_tracker: Optional['ApiCallTracker'] = None) -> bool:
    """Create network security group with rules"""
    try:
        security_rules = []
        for rule in rules:
            security_rules.append({
                "name": rule['name'],
                "priority": rule['priority'],
                "direction": rule['direction'],
                "access": rule['access'],
                "protocol": rule['protocol'],
                "source_port_range": "*",
                "destination_port_range": rule['port'],
                "source_address_prefix": rule['source'] if ',' not in rule['source'] else None,
                "source_address_prefixes": rule['source'].split(',') if ',' in rule['source'] else None,
                "destination_address_prefix": rule['destination']
            })

        params = {
            "location": location,
            "tags": tags,
            "security_rules": security_rules
        }

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'network_client.network_security_groups.begin_create_or_update',
                {'resource_group_name': rg_name, 'nsg_name': nsg_name, 'parameters': params}
            )

        # Skip actual call in dry-run mode
        if not state.DRY_RUN:
            poller = network_client.network_security_groups.begin_create_or_update(rg_name, nsg_name, params)
            poller.result()
        return True
    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create NSG: {str(e)[:200]}")
        print_error(f"Failed to create NSG: {e}")
        return False


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_public_ip(network_client: NetworkManagementClient, rg_name: str,
                     ip_name: str, dns_label: Optional[str], location: str, tags: Dict,
                     exec_log: Optional['ExecutionLog'] = None,
                     api_tracker: Optional['ApiCallTracker'] = None,
                     ip_version: str = "IPv4") -> Optional[str]:
    """Create a Standard static public IP address (ip_version: 'IPv4' or 'IPv6').

    dns_label=None creates the IP without an Azure DNS name. The label uses
    TenantReuse scope: Azure appends a hash unique to our tenant
    ({label}-{hash}.{region}.cloudapp.azure.com), so short CAF names such as
    vm-web-prd-001 can't clash with another Azure customer's label.
    """
    try:
        params = {
            "location": location,
            "tags": tags,
            "sku": {"name": "Standard"},
            "public_ip_allocation_method": "Static",
            "public_ip_address_version": ip_version
        }
        if dns_label:
            params["dns_settings"] = {"domain_name_label": dns_label,
                                      "domain_name_label_scope": "TenantReuse"}

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'network_client.public_ip_addresses.begin_create_or_update',
                {'resource_group_name': rg_name, 'ip_name': ip_name, 'parameters': params}
            )

        # Skip actual call in dry-run mode, return placeholder ID
        if state.DRY_RUN:
            return f"/subscriptions/dry-run-subscription/resourceGroups/{rg_name}/providers/Microsoft.Network/publicIPAddresses/{ip_name}"

        poller = network_client.public_ip_addresses.begin_create_or_update(rg_name, ip_name, params)
        result = poller.result()
        return result.id
    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create {ip_version} Public IP: {str(e)[:200]}")
        print_error(f"Failed to create {ip_version} Public IP: {e}")
        return None


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_nic(network_client: NetworkManagementClient, rg_name: str,
               nic_name: str, location: str, subnet_id: str,
               public_ip_id: str, public_ip_v6_id: str, nsg_id: str, tags: Dict,
               exec_log: Optional['ExecutionLog'] = None,
               api_tracker: Optional['ApiCallTracker'] = None) -> Optional[str]:
    """Create dual-stack network interface (primary IPv4 config + IPv6 config)"""
    try:
        params = {
            "location": location,
            "tags": tags,
            "ip_configurations": [
                {
                    "name": "ipconfig1",
                    "primary": True,
                    "private_ip_address_version": "IPv4",
                    "subnet": {"id": subnet_id},
                    "public_ip_address": {"id": public_ip_id}
                },
                {
                    "name": "ipconfig-v6",
                    "primary": False,
                    "private_ip_address_version": "IPv6",
                    "subnet": {"id": subnet_id},
                    "public_ip_address": {"id": public_ip_v6_id}
                }
            ],
            "network_security_group": {"id": nsg_id}
        }

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'network_client.network_interfaces.begin_create_or_update',
                {'resource_group_name': rg_name, 'nic_name': nic_name, 'parameters': params}
            )

        # Skip actual call in dry-run mode, return placeholder ID
        if state.DRY_RUN:
            return f"/subscriptions/dry-run-subscription/resourceGroups/{rg_name}/providers/Microsoft.Network/networkInterfaces/{nic_name}"

        poller = network_client.network_interfaces.begin_create_or_update(rg_name, nic_name, params)
        result = poller.result()
        return result.id
    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create NIC: {str(e)[:200]}")
        print_error(f"Failed to create NIC: {e}")
        return None


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_vm(compute_client: ComputeManagementClient, rg_name: str,
              vm_name: str, location: str, vm_size: str, nic_id: str,
              admin_username: str, ssh_public_key: str, os_disk_name: str,
              os_disk_size: int, disk_type: str, os_image: Dict,
              cloud_init_script: Optional[str], tags: Dict, config: Dict,
              encryption_at_host: bool = True,
              exec_log: Optional['ExecutionLog'] = None,
              api_tracker: Optional['ApiCallTracker'] = None) -> bool:
    """Create virtual machine"""
    try:
        security = config['security']
        patching = config['patching']

        vm_params = {
            "location": location,
            "tags": tags,
            "hardware_profile": {"vm_size": vm_size},
            "storage_profile": {
                "image_reference": {
                    "publisher": os_image['publisher'],
                    "offer": os_image['offer'],
                    "sku": os_image['sku'],
                    "version": os_image['version']
                },
                "os_disk": {
                    "name": os_disk_name,
                    "caching": "ReadWrite",
                    "create_option": "FromImage",
                    "disk_size_gb": os_disk_size,
                    "managed_disk": {"storage_account_type": disk_type},
                    "delete_option": "Delete"
                }
            },
            "os_profile": {
                "computer_name": vm_name,
                "admin_username": admin_username,
                "linux_configuration": {
                    "disable_password_authentication": security['disable_password_auth'],
                    "ssh": {
                        "public_keys": [{
                            "path": f"/home/{admin_username}/.ssh/authorized_keys",
                            "key_data": ssh_public_key
                        }]
                    },
                    "patch_settings": {
                        "assessment_mode": patching['periodic_assessment'],
                        "patch_mode": patching['patch_mode']
                    }
                }
            },
            "network_profile": {
                "network_interfaces": [{"id": nic_id, "delete_option": "Delete"}]
            },
            "security_profile": {
                "encryption_at_host": encryption_at_host,
                "security_type": security['security_type'],
                "uefi_settings": {
                    "secure_boot_enabled": security['secure_boot'],
                    "v_tpm_enabled": security['vtpm']
                }
            },
            "diagnostics_profile": {
                "boot_diagnostics": {"enabled": True}
            },
            "identity": {
                "type": "SystemAssigned"
            }
        }

        # Add cloud-init if provided
        if cloud_init_script:
            import base64
            encoded = base64.b64encode(cloud_init_script.encode()).decode()
            vm_params["os_profile"]["custom_data"] = encoded

        # Track API call
        if api_tracker:
            api_tracker.track_call(
                'compute_client.virtual_machines.begin_create_or_update',
                {'resource_group_name': rg_name, 'vm_name': vm_name, 'parameters': vm_params}
            )

        # Skip actual call in dry-run mode
        if not state.DRY_RUN:
            poller = compute_client.virtual_machines.begin_create_or_update(
                rg_name, vm_name, vm_params
            )
            poller.result()
        return True

    except Exception as e:
        if exec_log:
            exec_log.log("ERROR", f"Failed to create VM: {str(e)[:200]}")
        print_error(f"Failed to create VM: {e}")
        return False


@retry_with_backoff(max_retries=3, base_delay=2, max_delay=30)
def create_alerts(monitor_client: MonitorManagementClient, subscription_id: str,
                  rg_name: str, vm_name: str, email: str,
                  alert_rules: List[Dict], tags: Dict, action_group_name: str) -> bool:
    """Create metric alerts for the VM"""
    try:
        # Skip actual calls in dry-run mode
        if state.DRY_RUN:
            return True

        vm_id = f"/subscriptions/{subscription_id}/resourceGroups/{rg_name}/providers/Microsoft.Compute/virtualMachines/{vm_name}"

        # Create action group
        action_group = monitor_client.action_groups.create_or_update(
            rg_name,
            action_group_name,
            {
                "location": "Global",
                "tags": tags,
                "group_short_name": "vmalerts",
                "enabled": True,
                "email_receivers": [{
                    "name": "email",
                    "email_address": email,
                    "use_common_alert_schema": True
                }]
            }
        )

        action_group_id = f"/subscriptions/{subscription_id}/resourceGroups/{rg_name}/providers/Microsoft.Insights/actionGroups/{action_group_name}"

        # Create each alert rule
        for rule in alert_rules:
            alert_name = f"{rule['name']} - {vm_name}"
            monitor_client.metric_alerts.create_or_update(
                rg_name,
                alert_name,
                {
                    "location": "Global",
                    "tags": tags,
                    "severity": 3,
                    "enabled": True,
                    "scopes": [vm_id],
                    "evaluation_frequency": "PT5M",
                    "window_size": "PT5M",
                    "criteria": {
                        "odata.type": "Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria",
                        "all_of": [{
                            "criterion_type": "StaticThresholdCriterion",
                            "name": "Metric1",
                            "metric_name": rule['metric'],
                            "metric_namespace": "Microsoft.Compute/virtualMachines",
                            "operator": rule['operator'],
                            "threshold": float(rule['threshold']),
                            "time_aggregation": rule['aggregation']
                        }]
                    },
                    "actions": [{"action_group_id": action_group_id}]
                }
            )

        return True

    except Exception as e:
        print_warning(f"Failed to create some alerts: {e}")
        return False


def deploy_azure_resources(
    server_config: ServerConfiguration,
    azure_env: AzureEnvironment,
    resource_names: Dict[str, str],
    config: Dict[str, Any],
    deploy_log: 'DeploymentLog',
    exec_log: Optional['ExecutionLog'] = None
) -> DeploymentResult:
    """
    Deploy all Azure infrastructure resources.

    Returns:
        DeploymentResult with storage info, public IP, FQDN, and resource names
    """
    print_header("Deploying Resources")

    if exec_log:
        exec_log.log("INFO", "Starting resource deployment")

    azure_location = server_config.region['azure_region']

    # Reports storage: one account per subscription, shared by every VM
    storage_info = setup_verification_storage(
        azure_env.credential, azure_env.subscription_id, azure_location
    )
    if not storage_info:
        print_error("Failed to setup verification storage")
        sys.exit(1)

    # Log storage account
    deploy_log.add_resource("Storage Account", storage_info['name'], {
        "Resource ID": storage_info['id'],
        "Location": azure_location,
        "Containers": [HARDENING_REPORTS_CONTAINER, COMPLIANCE_REPORTS_CONTAINER],
        "Purpose": "Hardening and compliance reports storage"
    })
    deploy_log.add_metadata("Storage Account", storage_info['name'])

    # Create VM-specific tags (base tags + TFS storage tags)
    # Infrastructure resources (RG, VNet, NSG, IP, NIC) get only base tags
    vm_tags = server_config.tags.copy()
    vm_tags['TFSStorageAccount'] = storage_info['name']
    vm_tags['TFSHardeningReports'] = f"{HARDENING_REPORTS_CONTAINER}/{server_config.server_name}"
    vm_tags['TFSComplianceReports'] = f"{COMPLIANCE_REPORTS_CONTAINER}/{server_config.server_name}"
    # Builder version whose pinned scripts are on the VM; --update-scripts bumps it
    vm_tags[SCRIPTS_VERSION_TAG] = VERSION

    # Generate cloud-init
    tfs_config = generate_tfs_config(
        server_config.server_name,
        storage_info,
        azure_env.subscription_id,
        server_config.admin_username,
        config,
        server_config.environment,
        '',  # no server role in schema v3 (role only enabled Redis on the private IP for 'cache')
    )
    github_org = config.get('defaults', {}).get('github_org', 'Tech-for-Service')
    cloud_init_script = generate_tfs_cloud_init(tfs_config, github_org)

    # Initialize Rich console for progress display
    console = Console()

    # Create Resource Group
    print("Creating resource group...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_resource_group') as tracker:
        if create_resource_group(azure_env.resource_client, resource_names['rg_name'], azure_location,
                                server_config.tags, exec_log, tracker):
            print_success("Done")
            deploy_log.add_resource("Resource Group", resource_names['rg_name'], {
                "Location": azure_location,
                "Tags": server_config.tags
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Resource group created: {resource_names['rg_name']}")
        else:
            sys.exit(1)

    # Create Virtual Network
    vnet_space_v6, subnet_prefix_v6 = resolve_ipv6_space(config['defaults'].get('vnet_address_space_ipv6'))
    print("Creating virtual network (IPv4 + IPv6)...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_vnet') as tracker:
        if create_vnet(azure_env.network_client, resource_names['rg_name'], resource_names['vnet_name'],
                       resource_names['subnet_name'], azure_location,
                       config['defaults']['vnet_address_space'], config['defaults']['subnet_prefix'],
                       vnet_space_v6, subnet_prefix_v6,
                       server_config.tags, exec_log, tracker):
            print_success("Done")
            subnet_id = f"/subscriptions/{azure_env.subscription_id}/resourceGroups/{resource_names['rg_name']}/providers/Microsoft.Network/virtualNetworks/{resource_names['vnet_name']}/subnets/{resource_names['subnet_name']}"
            deploy_log.add_resource("Virtual Network", resource_names['vnet_name'], {
                "Address Space": config['defaults']['vnet_address_space'],
                "Address Space (IPv6)": vnet_space_v6,
                "Subnet": resource_names['subnet_name'],
                "Subnet Prefix": config['defaults']['subnet_prefix'],
                "Subnet Prefix (IPv6)": subnet_prefix_v6
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Virtual network created: {resource_names['vnet_name']}")
        else:
            sys.exit(1)

    # Create Network Security Group
    print("Creating network security group...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_nsg') as tracker:
        if create_nsg(azure_env.network_client, resource_names['rg_name'], resource_names['nsg_name'],
                      azure_location, server_config.nsg_rules, server_config.tags, exec_log, tracker):
            print_success("Done")
            nsg_id = f"/subscriptions/{azure_env.subscription_id}/resourceGroups/{resource_names['rg_name']}/providers/Microsoft.Network/networkSecurityGroups/{resource_names['nsg_name']}"
            deploy_log.add_resource("Network Security Group", resource_names['nsg_name'], {
                "Rules": [rule['name'] for rule in server_config.nsg_rules]
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Network security group created: {resource_names['nsg_name']}")
        else:
            sys.exit(1)

    # Create Public IPs (IPv4 + IPv6)
    print("Creating public IPv4...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_public_ip') as tracker:
        public_ip_id = create_public_ip(azure_env.network_client, resource_names['rg_name'],
                                         resource_names['ip_name'], server_config.server_name.lower(),
                                         azure_location, server_config.tags, exec_log, tracker)
        if public_ip_id:
            print_success("Done")
            deploy_log.add_resource("Public IP", resource_names['ip_name'], {
                "SKU": "Standard",
                "Allocation": "Static",
                "Version": "IPv4"
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Public IP created: {resource_names['ip_name']}")
        else:
            sys.exit(1)

    # No Azure DNS name for IPv6: the cloudapp.azure.com label belongs to the IPv4 IP.
    # Use your own domain (A + AAAA records) for a name that resolves to both.
    print("Creating public IPv6...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_public_ip_v6') as tracker:
        public_ip_v6_id = create_public_ip(azure_env.network_client, resource_names['rg_name'],
                                            resource_names['ip6_name'], None,
                                            azure_location, server_config.tags, exec_log, tracker,
                                            ip_version="IPv6")
        if public_ip_v6_id:
            print_success("Done")
            deploy_log.add_resource("Public IP", resource_names['ip6_name'], {
                "SKU": "Standard",
                "Allocation": "Static",
                "Version": "IPv6"
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Public IPv6 created: {resource_names['ip6_name']}")
        else:
            sys.exit(1)

    # Create Network Interface
    print("Creating network interface...", end=" ", flush=True)
    with ApiCallTracker(exec_log, deploy_log, 'create_nic') as tracker:
        nic_id = create_nic(azure_env.network_client, resource_names['rg_name'], resource_names['nic_name'],
                            azure_location, subnet_id, public_ip_id, public_ip_v6_id, nsg_id,
                            server_config.tags, exec_log, tracker)
        if nic_id:
            print_success("Done")
            deploy_log.add_resource("Network Interface", resource_names['nic_name'], {
                "Subnet": resource_names['subnet_name'],
                "Public IP": resource_names['ip_name'],
                "Public IPv6": resource_names['ip6_name'],
                "NSG": resource_names['nsg_name']
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Network interface created: {resource_names['nic_name']}")
        else:
            sys.exit(1)

    # Create Virtual Machine (longest operation - use spinner)
    with ApiCallTracker(exec_log, deploy_log, 'create_vm') as tracker:
        with console.status("[bold cyan]Creating virtual machine (this may take several minutes)...", spinner="dots") as status:
            vm_created = create_vm(azure_env.compute_client, resource_names['rg_name'], server_config.server_name,
                         azure_location, server_config.vm_size['code'], nic_id,
                         server_config.admin_username, server_config.public_key,
                         resource_names['os_disk_name'], server_config.disk_size['gb'],
                         server_config.disk_type, server_config.os_image,
                         cloud_init_script, vm_tags, config,
                         azure_env.encryption_at_host_enabled, exec_log, tracker)

        if vm_created:
            print_success("Virtual machine created")
            deploy_log.add_resource("Virtual Machine", server_config.server_name, {
                "VM Size": server_config.vm_size['code'],
                "vCPU": server_config.vm_size['vcpu'],
                "RAM (GB)": server_config.vm_size['ram_gb'],
                "Location": azure_location,
                "OS Image": server_config.os_image['name'],
                "OS Disk Name": resource_names['os_disk_name'],
                "OS Disk Size": f"{server_config.disk_size['gb']} GB",
                "Disk Type": server_config.disk_type,
                "Admin Username": server_config.admin_username,
                "Security Type": "TrustedLaunch",
                "Secure Boot": "Enabled",
                "vTPM": "Enabled",
                "Encryption at Host": "Enabled" if azure_env.encryption_at_host_enabled else "Disabled",
                "Managed Identity": "Enabled"
            }, api_calls=tracker.get_api_calls())
            if exec_log:
                exec_log.log("SUCCESS", f"Virtual machine created: {server_config.server_name}")
        else:
            sys.exit(1)

    # Assign storage role to VM's managed identity
    if not state.DRY_RUN:
        print("Assigning storage permissions to VM...", end=" ", flush=True)
        vm = azure_env.compute_client.virtual_machines.get(resource_names['rg_name'], server_config.server_name)
        if vm.identity and vm.identity.principal_id:
            if not assign_storage_role_to_vm(
                azure_env.credential, azure_env.subscription_id,
                vm.identity.principal_id, storage_info['id']
            ):
                print_warning("Storage role assignment may have failed - verify manually")
        else:
            print_warning("VM managed identity not found - verify manually")
    else:
        print_info("[DRY-RUN] Would assign Storage Blob Data Contributor role to VM's managed identity")

    # Create Alerts
    if server_config.enable_alerts:
        print("Configuring alerts...", end=" ", flush=True)
        if create_alerts(azure_env.monitor_client, azure_env.subscription_id,
                         resource_names['rg_name'], server_config.server_name,
                         server_config.alert_email, config['alerts']['rules'],
                         server_config.tags, resource_names['action_group_name']):
            print_success("Done")
            deploy_log.add_resource("Metric Alerts", "Alert Configuration", {
                "Email": server_config.alert_email,
                "Alert Rules": [rule['name'] for rule in config['alerts']['rules']]
            })
        else:
            print_warning("Some alerts may not have been created")
            deploy_log.add_warning("Some alerts may not have been created")

    # Get Public IP address
    if not state.DRY_RUN:
        public_ip_info = azure_env.network_client.public_ip_addresses.get(resource_names['rg_name'], resource_names['ip_name'])
        public_ip_address = public_ip_info.ip_address
        fqdn = public_ip_info.dns_settings.fqdn if public_ip_info.dns_settings else None
        public_ip_v6_info = azure_env.network_client.public_ip_addresses.get(resource_names['rg_name'], resource_names['ip6_name'])
        public_ipv6_address = public_ip_v6_info.ip_address
    else:
        # Placeholder values for dry-run
        public_ip_address = "203.0.113.1"  # RFC 5737 TEST-NET-1 placeholder
        fqdn = f"{server_config.server_name.lower()}-<hash>.{server_config.region['azure_region']}.cloudapp.azure.com"
        public_ipv6_address = "2001:db8::1"  # RFC 3849 documentation placeholder

    # Add final metadata to log
    deploy_log.add_metadata("Public IP Address", public_ip_address or "Not yet assigned")
    deploy_log.add_metadata("Public IPv6 Address", public_ipv6_address or "Not yet assigned")
    if fqdn:
        deploy_log.add_metadata("FQDN", fqdn)

    return DeploymentResult(
        storage_info=storage_info,
        public_ip_address=public_ip_address or "Not yet assigned",
        fqdn=fqdn,
        resource_names=resource_names,
        public_ipv6_address=public_ipv6_address or "Not yet assigned"
    )
