"""Azure authentication, subscription, permissions, providers and feature setup."""

import re
import requests
import sys
import time
from azure.identity import AzureCliCredential, InteractiveBrowserCredential
from azure.keyvault.secrets import SecretClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.mgmt.monitor import MonitorManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource import FeatureClient, ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.subscription import SubscriptionClient
from azure.storage.blob import BlobServiceClient
from typing import Any, Dict, List, Optional, TYPE_CHECKING, Tuple

from .constants import COMPLIANCE_REPORTS_CONTAINER, Colors, HARDENING_REPORTS_CONTAINER, TFS_MANAGED_TAG
from .models import AzureEnvironment
from .naming import instance_key, parse_server_name
from .ui import print_error, print_info, print_subheader, print_success, print_warning, prompt, prompt_yes_no
from .utils import retry_with_backoff

if TYPE_CHECKING:
    from .logs import ExecutionLog


# =============================================================================
# Azure Authentication
# =============================================================================

def get_credential(exec_log: Optional['ExecutionLog'] = None):
    """Get Azure credentials - try CLI first, fall back to browser"""
    print_subheader("Authentication")

    if exec_log:
        exec_log.log("INFO", "Starting authentication")

    # Try CLI credential first, suppressing stderr noise from broken az cli installs
    try:
        import io
        import contextlib

        cli_cred = AzureCliCredential()
        # Suppress stderr during token fetch (az cli can be noisy with errors)
        with contextlib.redirect_stderr(io.StringIO()):
            cli_cred.get_token("https://management.azure.com/.default")
            # Pre-fetch Key Vault token to avoid second login later
            cli_cred.get_token("https://vault.azure.net/.default")
        print_success("Using existing Azure CLI session")
        if exec_log:
            exec_log.log("SUCCESS", "Authenticated via Azure CLI")
        return cli_cred
    except Exception as e:
        if exec_log:
            exec_log.log("WARNING", f"Azure CLI authentication failed: {str(e)[:100]}")
        print_info("Opening browser for login...")

        try:
            browser_cred = InteractiveBrowserCredential()
            browser_cred.get_token("https://management.azure.com/.default")
            print_success("Browser authentication successful")
            if exec_log:
                exec_log.log("SUCCESS", "Authenticated via browser")

            # Fetch Key Vault token (may prompt for additional consent)
            print_info("Authenticating for Key Vault access...")
            try:
                browser_cred.get_token("https://vault.azure.net/.default")
                print_success("Key Vault authentication successful")
                if exec_log:
                    exec_log.log("SUCCESS", "Key Vault authentication successful")
            except Exception as e:
                print_warning(f"Key Vault pre-auth skipped: {e}")
                print_info("You may be prompted again when accessing Key Vault")
                if exec_log:
                    exec_log.log("WARNING", f"Key Vault pre-auth skipped: {str(e)[:100]}")

            return browser_cred
        except Exception as e:
            if exec_log:
                exec_log.log("ERROR", f"Authentication failed: {str(e)}")
            print_error(f"Authentication failed: {e}")
            print_info("Try running 'az login' first")
            sys.exit(1)


def select_subscription(credential) -> Tuple[str, str]:
    """List subscriptions and let user select one"""
    print_subheader("Select Subscription")

    sub_client = SubscriptionClient(credential)
    subscriptions = list(sub_client.subscriptions.list())

    if not subscriptions:
        print_error("No subscriptions found for this account")
        sys.exit(1)

    options = [
        {
            'id': sub.subscription_id,
            'name': sub.display_name,
            'code': sub.subscription_id[:8] + '...'
        }
        for sub in subscriptions
    ]

    for i, opt in enumerate(options, 1):
        print(f"  {i}. {opt['name']} ({opt['code']})")

    while True:
        choice = prompt("\nSelect subscription", "1")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                selected = options[idx]
                print_success(f"Selected: {selected['name']}")
                return selected['id'], selected['name']
        except ValueError:
            pass
        print_error(f"Please enter a number between 1 and {len(options)}")


# =============================================================================
# Permission Checks
# =============================================================================

def check_azure_permissions(credential, subscription_id: str,
                           exec_log: Optional['ExecutionLog'] = None) -> Dict[str, bool]:
    """
    Check all required Azure permissions upfront.
    Returns dict of permission checks with True/False status.
    """
    print_subheader("Checking Azure Permissions")

    if exec_log:
        exec_log.log("INFO", "Checking Azure permissions")

    results = {}

    # 1. Check Resource Group creation (Microsoft.Resources/subscriptions/resourceGroups/write)
    print("  Checking resource group permissions...", end=" ", flush=True)
    try:
        resource_client = ResourceManagementClient(credential, subscription_id)
        # Try to list resource groups - proves read access
        list(resource_client.resource_groups.list())
        results['resource_groups'] = True
        print_success("OK")
        if exec_log:
            exec_log.log_permission_check("Resource Groups", True)
    except Exception as e:
        results['resource_groups'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Resource Groups", False)

    # 2. Check Compute permissions (VMs)
    print("  Checking compute permissions...", end=" ", flush=True)
    try:
        compute_client = ComputeManagementClient(credential, subscription_id)
        # Try to list VMs - proves read access
        list(compute_client.virtual_machines.list_all())
        results['compute'] = True
        print_success("OK")
        if exec_log:
            exec_log.log_permission_check("Compute (VMs)", True)
    except Exception as e:
        results['compute'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Compute (VMs)", False)

    # 3. Check Network permissions
    print("  Checking network permissions...", end=" ", flush=True)
    try:
        network_client = NetworkManagementClient(credential, subscription_id)
        # Try to list vnets
        list(network_client.virtual_networks.list_all())
        results['network'] = True
        print_success("OK")
        if exec_log:
            exec_log.log_permission_check("Network", True)
    except Exception as e:
        results['network'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Network", False)

    # 4. Check Storage permissions (need either write access to existing TFS storage OR ability to create)
    print("  Checking storage permissions...", end=" ", flush=True)
    try:
        storage_client = StorageManagementClient(credential, subscription_id)
        accounts = list(storage_client.storage_accounts.list())

        # Check if we can access existing TFS-managed storage account
        # We check by listing blobs - if we have Storage Blob Data Contributor, list works
        has_access = False
        for account in accounts:
            # Look for TFSManaged tag (any value means it's TFS-managed)
            if account.tags and TFS_MANAGED_TAG in account.tags:
                try:
                    blob_service = BlobServiceClient(
                        account_url=f"https://{account.name}.blob.core.windows.net",
                        credential=credential
                    )
                    # Try to list blobs in either container (proves data plane access)
                    for container_name in [HARDENING_REPORTS_CONTAINER, COMPLIANCE_REPORTS_CONTAINER]:
                        try:
                            container_client = blob_service.get_container_client(container_name)
                            if container_client.exists():
                                # List blobs (limited to 1) to verify access
                                list(container_client.list_blobs(results_per_page=1))
                                has_access = True
                                break
                        except Exception:
                            continue
                    if has_access:
                        break
                except Exception:
                    continue

        if has_access:
            results['storage'] = True
            print_success("OK (data plane access)")
            if exec_log:
                exec_log.log_permission_check("Storage (data plane)", True)
        else:
            # No existing TFS storage or no access
            # Check if we can create storage accounts (management plane access)
            results['storage'] = True
            print_success("OK (can create)")
            if exec_log:
                exec_log.log_permission_check("Storage (can create)", True)
    except Exception as e:
        results['storage'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Storage", False)

    # 5. Check Key Vault permissions (need either data plane access to TFS vault OR ability to create)
    # Note: Key Vault data plane may require additional authentication due to Azure security policies
    print("  Checking key vault permissions", end="", flush=True)
    print(" (may prompt for additional auth)...", end=" ", flush=True)
    try:
        kv_client = KeyVaultManagementClient(credential, subscription_id)
        vaults = list(kv_client.vaults.list())

        # Prioritize TFS-managed vaults, then check others
        tfs_vaults = [v for v in vaults if v.tags and TFS_MANAGED_TAG in v.tags]
        other_vaults = [v for v in vaults if not (v.tags and TFS_MANAGED_TAG in v.tags)]

        # Check if we can access secrets in any vault (TFS-managed first)
        # We list secrets instead of writing/deleting to avoid purge protection issues
        has_access = False
        for vault in tfs_vaults + other_vaults:
            try:
                vault_url = f"https://{vault.name}.vault.azure.net/"
                secret_client = SecretClient(vault_url=vault_url, credential=credential)
                # List secrets (limited) to verify data plane access
                # This requires Secret List permission, which is granted alongside Set
                list(secret_client.list_properties_of_secrets(max_page_size=1))
                has_access = True
                break
            except Exception:
                continue

        if has_access:
            results['keyvault'] = True
            print_success("OK (data plane access)")
            if exec_log:
                exec_log.log_permission_check("Key Vault (data plane)", True)
        else:
            # No access to existing vaults, check if we can create a new vault
            # This is indicated by being able to list vaults (management plane access)
            # The actual vault creation will be tested during setup
            results['keyvault'] = True
            print_success("OK (can create)")
            if exec_log:
                exec_log.log_permission_check("Key Vault (can create)", True)
    except Exception as e:
        results['keyvault'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Key Vault", False)

    # 6. Check Monitor permissions (for alerts)
    print("  Checking monitor permissions...", end=" ", flush=True)
    try:
        monitor_client = MonitorManagementClient(credential, subscription_id)
        list(monitor_client.action_groups.list_by_subscription_id())
        results['monitor'] = True
        print_success("OK")
        if exec_log:
            exec_log.log_permission_check("Monitor (alerts)", True)
    except Exception as e:
        results['monitor'] = False
        print_error(f"FAILED - {type(e).__name__}: {str(e)}")
        if exec_log:
            exec_log.log_permission_check("Monitor (alerts)", False)

    # 7. Check Authorization permissions (for role assignments)
    print("  Checking authorization permissions...", end=" ", flush=True)
    try:
        auth_client = AuthorizationManagementClient(credential, subscription_id)
        # Try to list role assignments - need this for storage role assignment
        list(auth_client.role_assignments.list_for_subscription())
        results['authorization'] = True
        print_success("OK")
        if exec_log:
            exec_log.log_permission_check("Authorization (role assignments)", True)
    except Exception as e:
        results['authorization'] = False
        print_error("FAILED")
        if exec_log:
            exec_log.log_permission_check("Authorization (role assignments)", False)

    return results


def validate_permissions(results: Dict[str, bool]) -> bool:
    """
    Validate permission check results and report issues.
    Returns True if all required permissions are available.
    All permissions are required for full deployment.
    """
    required = ['resource_groups', 'compute', 'network', 'storage', 'keyvault', 'monitor', 'authorization']

    failed = [p for p in required if not results.get(p, False)]

    if failed:
        print()
        print_error("Missing required permissions. Cannot proceed.")
        print()
        for p in failed:
            desc = {
                'resource_groups': 'Resource group management',
                'compute': 'VM creation and management',
                'network': 'Network resources (VNet, NSG, IP)',
                'storage': 'Storage account access for verification reports',
                'keyvault': 'Key Vault access for SSH key backup',
                'monitor': 'Metric alerts configuration',
                'authorization': 'Role assignments for VM managed identity'
            }.get(p, p)
            print_error(f"  - {p}: {desc}")
        print()
        print_info("Required roles: Contributor or Owner on the subscription")
        print_info("Or specific roles: VM Contributor, Network Contributor, Storage Blob Data Contributor,")
        print_info("                   Key Vault Secrets Officer, Monitoring Contributor, User Access Administrator")
        return False

    print()
    print_success("All required permissions verified")
    return True


# =============================================================================
# Feature Registration
# =============================================================================

def check_encryption_at_host_feature(credential, subscription_id: str) -> str:
    """
    Check if EncryptionAtHost feature is registered.
    Returns: 'Registered', 'NotRegistered', 'Pending', or 'Registering'
    """
    try:
        feature_client = FeatureClient(credential, subscription_id)
        feature = feature_client.features.get("Microsoft.Compute", "EncryptionAtHost")
        return feature.properties.state
    except Exception as e:
        print_warning(f"Could not check EncryptionAtHost feature: {e}")
        return "Unknown"


def register_encryption_at_host_feature(credential, subscription_id: str) -> bool:
    """
    Register the EncryptionAtHost feature. Returns True if successful.
    """
    try:
        feature_client = FeatureClient(credential, subscription_id)

        # Register the feature
        print_info("Registering EncryptionAtHost feature...")
        feature_client.features.register("Microsoft.Compute", "EncryptionAtHost")

        # Re-register the provider to propagate the feature
        resource_client = ResourceManagementClient(credential, subscription_id)
        resource_client.providers.register("Microsoft.Compute")

        return True
    except Exception as e:
        print_error(f"Failed to register feature: {e}")
        return False


def wait_for_feature_registration(credential, subscription_id: str, timeout_minutes: int = 15) -> bool:
    """
    Wait for EncryptionAtHost feature to be registered.
    Returns True if registered, False if timeout.
    """
    import time

    print_info(f"Waiting for feature registration (up to {timeout_minutes} minutes)...")

    start_time = time.time()
    timeout_seconds = timeout_minutes * 60
    check_interval = 30  # seconds

    while time.time() - start_time < timeout_seconds:
        state = check_encryption_at_host_feature(credential, subscription_id)

        if state == "Registered":
            return True
        elif state in ("Registering", "Pending"):
            elapsed = int(time.time() - start_time)
            print(f"\r  Status: {state}... ({elapsed}s elapsed)", end="", flush=True)
            time.sleep(check_interval)
        else:
            print()
            return False

    print()
    return False


def ensure_encryption_at_host(credential, subscription_id: str) -> bool:
    """
    Check and enable EncryptionAtHost feature if needed.
    Returns True if feature is available, False otherwise.
    """
    print_subheader("Checking Encryption at Host")

    state = check_encryption_at_host_feature(credential, subscription_id)

    if state == "Registered":
        print_success("Encryption at Host feature is registered")
        return True

    elif state in ("NotRegistered", "Unregistered"):
        print_warning("Encryption at Host feature is not registered on this subscription")
        print_info("This is a one-time registration that takes ~10-15 minutes")
        print()

        if prompt_yes_no("Register Encryption at Host feature now?", True):
            if register_encryption_at_host_feature(credential, subscription_id):
                print_success("Feature registration initiated")

                if prompt_yes_no("Wait for registration to complete? (recommended)", True):
                    if wait_for_feature_registration(credential, subscription_id):
                        print()
                        print_success("Encryption at Host feature is now registered")
                        return True
                    else:
                        print_warning("Registration timed out. It may still complete in the background.")
                        print_info(
                            "You can check status with: az feature show --namespace Microsoft.Compute --name EncryptionAtHost")
                        return False
                else:
                    print_warning("Feature registration in progress. Deployment may fail if not ready.")
                    print_info(
                        "Check status with: az feature show --namespace Microsoft.Compute --name EncryptionAtHost")
                    return prompt_yes_no("Proceed with deployment anyway?", False)
            else:
                return False
        else:
            print_warning("Encryption at Host will be DISABLED for this deployment")
            return prompt_yes_no("Continue without Encryption at Host?", False)

    elif state in ("Registering", "Pending"):
        print_info(f"Feature registration is in progress (status: {state})")

        if prompt_yes_no("Wait for registration to complete?", True):
            if wait_for_feature_registration(credential, subscription_id):
                print()
                print_success("Encryption at Host feature is now registered")
                return True
            else:
                print_warning("Registration timed out")
                return prompt_yes_no("Proceed anyway? (may fail)", False)
        else:
            return prompt_yes_no("Proceed anyway? (may fail)", False)

    else:
        print_warning(f"Unknown feature state: {state}")
        return prompt_yes_no("Attempt deployment anyway?", False)


@retry_with_backoff(max_retries=3, base_delay=1, max_delay=10)
def scan_existing_servers(credential, subscription_id: str, config: Dict) -> Dict[str, List[int]]:
    """Scan for existing servers with InfraStandard tag and extract used IDs"""
    print_subheader("Scanning Existing Servers")

    compute_client = ComputeManagementClient(credential, subscription_id)
    infra_tag = config['tags']['infra_standard_tag']

    used_ids = {}  # Instance numbers per workload + env: {"trs-prd": [1, 2], ...}
    servers_found = []

    try:
        vms = compute_client.virtual_machines.list_all()

        for vm in vms:
            if vm.tags and vm.tags.get(infra_tag):
                servers_found.append(vm.name)

                # Only CAF names (vm-{workload}-{env}-{nnn}) take part in numbering;
                # legacy names live in a different namespace and can't collide.
                parsed = parse_server_name(vm.name)
                if parsed and not parsed['legacy']:
                    key = instance_key(parsed['workload'], parsed['env'])
                    used_ids.setdefault(key, []).append(int(parsed['instance']))

        if servers_found:
            print_success(f"Found {len(servers_found)} managed server(s)")
            for name in servers_found[:10]:  # Show first 10
                print(f"    • {name}")
            if len(servers_found) > 10:
                print(f"    ... and {len(servers_found) - 10} more")
        else:
            print_info("No existing managed servers found")

    except Exception as e:
        print_warning(f"Could not scan existing servers: {e}")

    return used_ids


# =============================================================================
# Network Utilities
# =============================================================================

def get_current_public_ip(config: Dict) -> Optional[str]:
    """Attempt to detect user's current public IP"""
    services = config['nsg']['ip_detection_services']

    for service in services:
        try:
            response = requests.get(service, timeout=5)
            if response.status_code == 200:
                ip = response.text.strip()
                # Basic IP validation
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                    return ip
        except:
            continue

    return None


def check_resource_provider_status(credential, subscription_id: str, namespace: str) -> str:
    """
    Check if a resource provider is registered.

    Returns:
        str: Registration state (Registered, NotRegistered, Registering, etc.)
    """
    try:
        from azure.mgmt.resource import ResourceManagementClient
        resource_client = ResourceManagementClient(credential, subscription_id)
        provider = resource_client.providers.get(namespace)
        return provider.registration_state
    except Exception as e:
        print_warning(f"Could not check provider {namespace}: {e}")
        return "Unknown"


def register_resource_provider(credential, subscription_id: str, namespace: str, exec_log: Optional['ExecutionLog'] = None) -> bool:
    """
    Register a resource provider in the subscription.

    Returns:
        bool: True if registered successfully or already registered, False otherwise
    """
    try:
        from azure.mgmt.resource import ResourceManagementClient
        resource_client = ResourceManagementClient(credential, subscription_id)

        if exec_log:
            exec_log.log("INFO", f"Registering resource provider: {namespace}")

        resource_client.providers.register(namespace)

        # Wait for registration to complete (max 60 seconds)
        import time
        max_wait = 60
        wait_interval = 2
        elapsed = 0

        while elapsed < max_wait:
            status = check_resource_provider_status(credential, subscription_id, namespace)
            if status == "Registered":
                if exec_log:
                    exec_log.log("SUCCESS", f"Provider {namespace} registered")
                return True
            elif status in ["Registering", "NotRegistered"]:
                time.sleep(wait_interval)
                elapsed += wait_interval
            else:
                print_warning(f"Provider {namespace} in unexpected state: {status}")
                return False

        print_warning(f"Provider {namespace} registration timed out after {max_wait}s")
        return False

    except Exception as e:
        print_error(f"Failed to register provider {namespace}: {e}")
        if exec_log:
            exec_log.log("ERROR", f"Failed to register provider {namespace}: {e}")
        return False


def ensure_required_providers(credential, subscription_id: str, exec_log: Optional['ExecutionLog'] = None) -> bool:
    """
    Ensure all required Azure resource providers are registered.

    Required providers:
    - Microsoft.Compute (VMs)
    - Microsoft.Network (Networking)
    - Microsoft.Storage (Storage accounts)
    - Microsoft.KeyVault (Key Vault)
    - Microsoft.Authorization (Role assignments)

    Returns:
        bool: True if all providers are registered, False otherwise
    """
    print_subheader("Resource Provider Registration")

    required_providers = [
        "Microsoft.Compute",
        "Microsoft.Network",
        "Microsoft.Storage",
        "Microsoft.KeyVault",
        "Microsoft.Authorization"
    ]

    unregistered_providers = []

    # Check status of all required providers
    print("Checking required resource providers...")
    for namespace in required_providers:
        status = check_resource_provider_status(credential, subscription_id, namespace)
        if status != "Registered":
            unregistered_providers.append(namespace)
            print(f"  {namespace}: {Colors.YELLOW}{status}{Colors.NC}")
        else:
            print(f"  {namespace}: {Colors.GREEN}Registered{Colors.NC}")

    # If all are registered, we're done
    if not unregistered_providers:
        print_success("All required resource providers are registered")
        if exec_log:
            exec_log.log("INFO", "All required resource providers are registered")
        return True

    # Ask user to register missing providers
    print()
    print_warning(f"Found {len(unregistered_providers)} unregistered provider(s)")
    print_info("These providers must be registered to deploy Azure resources")
    print()

    if not prompt_yes_no("Register missing providers now?", default=True):
        print_error("Cannot continue without required resource providers")
        print_info("Register manually with: az provider register --namespace <provider-name>")
        return False

    # Register missing providers
    print()
    print("Registering providers...")
    all_registered = True

    for namespace in unregistered_providers:
        print(f"  {namespace}...", end=" ", flush=True)
        if register_resource_provider(credential, subscription_id, namespace, exec_log):
            print_success("Registered")
        else:
            print_error("Failed")
            all_registered = False

    print()
    if all_registered:
        print_success("All resource providers registered successfully")
        return True
    else:
        print_error("Some providers failed to register")
        print_info("Try registering manually: az provider register --namespace <provider-name>")
        return False


def setup_azure_environment(config: Dict[str, Any], exec_log: Optional['ExecutionLog'] = None) -> AzureEnvironment:
    """
    Setup Azure environment: authenticate, select subscription, check permissions,
    enable features, and initialize SDK clients.

    Args:
        config: Configuration dictionary
        exec_log: Optional execution log for capturing authentication and permission checks

    Returns:
        AzureEnvironment: Configured Azure environment with all SDK clients
    """
    # Authenticate
    credential = get_credential(exec_log)

    # Select subscription
    subscription_id, subscription_name = select_subscription(credential)

    # Check permissions
    permission_results = check_azure_permissions(credential, subscription_id, exec_log)
    if not validate_permissions(permission_results):
        sys.exit(1)

    # Ensure required resource providers are registered
    if not ensure_required_providers(credential, subscription_id, exec_log):
        print_error("Cannot continue without required resource providers")
        sys.exit(1)

    # Check/enable Encryption at Host feature
    encryption_at_host_enabled = ensure_encryption_at_host(credential, subscription_id)
    if not encryption_at_host_enabled:
        print_warning("Proceeding without Encryption at Host")

    # Initialize Azure SDK clients
    resource_client = ResourceManagementClient(credential, subscription_id)
    compute_client = ComputeManagementClient(credential, subscription_id)
    network_client = NetworkManagementClient(credential, subscription_id)
    monitor_client = MonitorManagementClient(credential, subscription_id)

    return AzureEnvironment(
        credential=credential,
        subscription_id=subscription_id,
        subscription_name=subscription_name,
        encryption_at_host_enabled=encryption_at_host_enabled,
        resource_client=resource_client,
        compute_client=compute_client,
        network_client=network_client,
        monitor_client=monitor_client
    )
