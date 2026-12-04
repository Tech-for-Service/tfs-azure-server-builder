"""Shared reports storage account, containers and role assignments."""

import secrets
import time
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.storage.blob import BlobServiceClient
from typing import Any, Dict, Optional, TYPE_CHECKING

from . import state
from .constants import COMPLIANCE_REPORTS_CONTAINER, HARDENING_REPORTS_CONTAINER, SHARED_RG_NAME, STORAGE_BLOB_DATA_CONTRIBUTOR_ROLE, TFS_MANAGED_TAG
from .keys import get_current_user_object_id
from .ui import print_error, print_info, print_subheader, print_success, print_warning
from .utils import retry_with_backoff

if TYPE_CHECKING:
    from .logs import DeploymentLog


@retry_with_backoff(max_retries=4, base_delay=5, max_delay=90)
def assign_storage_role_to_current_user(credential, subscription_id: str, storage_account_id: str) -> bool:
    """Assign Storage Blob Data Contributor to the signed-in builder principal.

    This grants the local builder user data-plane write access so deployment logs
    can be uploaded to Blob Storage. This is separate from the VM managed identity
    role assignment used later by setup.sh and verify.sh.
    """
    import uuid

    principal_id = get_current_user_object_id(credential)
    if not principal_id:
        print_warning("Could not determine current signed-in principal - skipping local storage role assignment")
        print_info("Deployment log upload may fail unless your user already has Storage Blob Data Contributor")
        return False

    auth_client = AuthorizationManagementClient(credential, subscription_id)
    role_definition_id = f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{STORAGE_BLOB_DATA_CONTRIBUTOR_ROLE}"

    try:
        print("Ensuring current user has Storage Blob Data Contributor...", end=" ", flush=True)
        auth_client.role_assignments.create(
            scope=storage_account_id,
            role_assignment_name=str(uuid.uuid4()),
            parameters={
                "role_definition_id": role_definition_id,
                "principal_id": principal_id
            }
        )
        print_success("Role assignment submitted")
        return True
    except Exception as e:
        if "RoleAssignmentExists" in str(e):
            print_success("Current user already has Storage Blob Data Contributor role")
            return True

        print_warning(f"Could not assign Storage Blob Data Contributor to current user: {e}")
        print_info("Deployment can continue, but deployment log upload may fail until this role is granted")
        print_storage_role_manual_fix(principal_id, storage_account_id)
        return False


def print_storage_role_manual_fix(principal_id: str, storage_account_id: str) -> None:
    """Print the manual command needed to grant local blob upload access."""
    print_info("Manual fix:")
    print_info('  az role assignment create --role "Storage Blob Data Contributor" \\')
    print_info(f"    --assignee-object-id {principal_id} --scope {storage_account_id}")


def test_storage_blob_write_access(credential, storage_account_name: str) -> bool:
    """Return True if the current credential can write and delete a test blob."""
    import uuid
    from azure.storage.blob import BlobServiceClient

    account_url = f"https://{storage_account_name}.blob.core.windows.net"
    blob_service = BlobServiceClient(account_url=account_url, credential=credential)
    container_client = blob_service.get_container_client(HARDENING_REPORTS_CONTAINER)

    if not container_client.exists():
        blob_service.create_container(HARDENING_REPORTS_CONTAINER)

    blob_name = f".access-test/{uuid.uuid4()}.txt"
    blob_client = container_client.get_blob_client(blob_name)
    blob_client.upload_blob("storage access test", overwrite=True)
    blob_client.delete_blob()
    return True


def wait_for_storage_blob_write_access(credential, storage_account_name: str, timeout_seconds: int = 240, interval_seconds: int = 15) -> bool:
    """Wait for Storage Blob Data Contributor to propagate to blob data-plane access."""
    import time

    deadline = time.time() + timeout_seconds
    attempt = 1
    last_error = None

    while time.time() < deadline:
        try:
            if test_storage_blob_write_access(credential, storage_account_name):
                print_success("Verified blob write access for current user")
                return True
        except Exception as e:
            last_error = e
            remaining = int(deadline - time.time())
            if remaining <= 0:
                break
            print_info(f"Waiting for blob role propagation ({remaining}s remaining, attempt {attempt})...")
            time.sleep(interval_seconds)
            attempt += 1

    if last_error:
        print_warning(f"Blob write access was not available after waiting: {last_error}")
    else:
        print_warning("Blob write access was not available after waiting")
    return False


def ensure_current_user_storage_write_access(credential, subscription_id: str, storage_account_id: str, storage_account_name: str) -> bool:
    """Assign the local user blob write role if possible, then verify actual data-plane write access."""
    principal_id = get_current_user_object_id(credential)

    # Try current access first. This avoids unnecessary role assignment calls.
    try:
        if test_storage_blob_write_access(credential, storage_account_name):
            print_success("Current user already has blob write access")
            return True
    except Exception:
        pass

    role_attempted = assign_storage_role_to_current_user(credential, subscription_id, storage_account_id)

    if wait_for_storage_blob_write_access(credential, storage_account_name):
        return True

    print_warning("Current user still does not have verified blob write access")
    if principal_id:
        print_storage_role_manual_fix(principal_id, storage_account_id)
    if role_attempted:
        print_info("If the role was just assigned, Azure RBAC propagation may need a few more minutes.")
        print_info("Rerun the builder or re-upload the saved local deployment log after propagation completes.")
    return False


STORAGE_NAME_PREFIX = "sttfsreports"  # CAF 'st' + purpose; no hyphens allowed


def generate_storage_account_name() -> str:
    """Generate a globally unique CAF-style storage account name.

    sttfsreports + 12 random lowercase alphanumerics = 24 chars (Azure max).
    """
    import string

    charset = string.ascii_lowercase + string.digits
    random_suffix = ''.join(secrets.choice(charset) for _ in range(24 - len(STORAGE_NAME_PREFIX)))
    return f"{STORAGE_NAME_PREFIX}{random_suffix}"


def find_existing_reports_storage(credential, subscription_id: str) -> Optional[Dict]:
    """Find the subscription's TFS reports storage account (TFSManaged tag).

    One account serves every VM in the subscription; blobs are separated by
    server name inside the containers. Older builders made one account per
    scope: when several exist, the oldest is used for new servers and the
    others are listed so they can be consolidated. Existing VMs keep uploading
    to the account in their config.env.
    """
    storage_client = StorageManagementClient(credential, subscription_id)

    try:
        accounts = [a for a in storage_client.storage_accounts.list()
                    if a.tags and TFS_MANAGED_TAG in a.tags]
    except Exception as e:
        print_warning(f"Could not list storage accounts: {e}")
        return None

    if not accounts:
        return None

    accounts.sort(key=lambda a: (a.creation_time is None, a.creation_time, a.name))
    chosen = accounts[0]
    if len(accounts) > 1:
        others = ', '.join(a.name for a in accounts[1:])
        print_warning(f"{len(accounts)} TFS reports storage accounts in this subscription; "
                      f"using the oldest, {chosen.name}")
        print_info(f"Others (still used by the VMs that point at them): {others}")

    return {
        'name': chosen.name,
        'id': chosen.id,
        'url': f"https://{chosen.name}.blob.core.windows.net"
    }


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_reports_storage(credential, subscription_id: str, location: str) -> Optional[Dict]:
    """Create storage account with containers for reports and lifecycle policy"""
    storage_client = StorageManagementClient(credential, subscription_id)
    resource_client = ResourceManagementClient(credential, subscription_id)

    # Ensure shared RG exists
    try:
        resource_client.resource_groups.create_or_update(
            SHARED_RG_NAME,
            {"location": location}
        )
        print_success(f"Resource group '{SHARED_RG_NAME}' ready")
    except Exception as e:
        print_error(f"Could not create resource group: {e}")
        return None

    storage_name = generate_storage_account_name()

    # One account per subscription, found again by its TFSManaged tag
    try:
        print(f"Creating storage account '{storage_name}'...")
        poller = storage_client.storage_accounts.begin_create(
            SHARED_RG_NAME,
            storage_name,
            {
                "location": location,
                "sku": {"name": "Standard_LRS"},
                "kind": "StorageV2",
                "tags": {
                    TFS_MANAGED_TAG: "true",
                },
                "properties": {
                    "minimum_tls_version": "TLS1_2",
                    "allow_blob_public_access": False,
                    "network_acls": {
                        "default_action": "Allow"
                    }
                }
            }
        )
        poller.result()
        print_success(f"Storage account '{storage_name}' created")
    except Exception as e:
        print_error(f"Could not create storage account: {e}")
        return None

    # Create containers
    try:
        blob_service = BlobServiceClient(
            account_url=f"https://{storage_name}.blob.core.windows.net",
            credential=credential
        )

        # Create hardening reports container (permanent storage)
        try:
            blob_service.create_container(HARDENING_REPORTS_CONTAINER)
            print_success(f"Container '{HARDENING_REPORTS_CONTAINER}' created")
        except Exception as e:
            if "ContainerAlreadyExists" not in str(e):
                print_warning(f"Could not create container: {e}")

        # Create compliance reports container (5 year lifecycle)
        try:
            blob_service.create_container(COMPLIANCE_REPORTS_CONTAINER)
            print_success(f"Container '{COMPLIANCE_REPORTS_CONTAINER}' created")
        except Exception as e:
            if "ContainerAlreadyExists" not in str(e):
                print_warning(f"Could not create container: {e}")

    except Exception as e:
        print_warning(f"Could not create containers: {e}")

    # Set lifecycle policy for compliance reports container (5 year retention)
    try:
        storage_client.management_policies.create_or_update(
            SHARED_RG_NAME,
            storage_name,
            "default",
            {
                "policy": {
                    "rules": [
                        {
                            "name": "compliance-reports-5year-retention",
                            "enabled": True,
                            "type": "Lifecycle",
                            "definition": {
                                "filters": {
                                    "prefix_match": [f"{COMPLIANCE_REPORTS_CONTAINER}/"],
                                    "blob_types": ["blockBlob"]
                                },
                                "actions": {
                                    "base_blob": {
                                        "delete": {
                                            "days_after_modification_greater_than": 1825
                                        }
                                    }
                                }
                            }
                        }
                    ]
                }
            }
        )
        print_success("Lifecycle policy configured (5 year retention for compliance reports)")
    except Exception as e:
        print_warning(f"Could not set lifecycle policy: {e}")
        print_info("You may need to configure lifecycle rules manually in Azure Portal")

    storage_id = f"/subscriptions/{subscription_id}/resourceGroups/{SHARED_RG_NAME}/providers/Microsoft.Storage/storageAccounts/{storage_name}"

    # Give the signed-in builder user verified data-plane access so container creation and
    # deployment-log upload can work with Microsoft Entra authentication.
    ensure_current_user_storage_write_access(credential, subscription_id, storage_id, storage_name)
    ensure_containers_exist(credential, storage_name)

    return {
        'name': storage_name,
        'id': storage_id,
        'url': f"https://{storage_name}.blob.core.windows.net"
    }


def ensure_containers_exist(credential, storage_name: str) -> None:
    """Ensure both report containers exist in the storage account"""
    try:
        blob_service = BlobServiceClient(
            account_url=f"https://{storage_name}.blob.core.windows.net",
            credential=credential
        )

        for container_name in [HARDENING_REPORTS_CONTAINER, COMPLIANCE_REPORTS_CONTAINER]:
            container_client = blob_service.get_container_client(container_name)
            if not container_client.exists():
                try:
                    blob_service.create_container(container_name)
                    print_success(f"Container '{container_name}' created")
                except Exception as e:
                    if "ContainerAlreadyExists" not in str(e):
                        print_warning(f"Could not create container '{container_name}': {e}")
    except Exception as e:
        print_warning(f"Could not verify containers: {e}")


def setup_verification_storage(credential, subscription_id: str, location: str) -> Optional[Dict]:
    """Find or create the subscription's reports storage account (required step).

    One account per subscription, shared by every workload and environment.
    """
    print_subheader("Verification Reports Storage")

    # In dry-run mode, return placeholder storage info
    if state.DRY_RUN:
        placeholder_name = f"{STORAGE_NAME_PREFIX}dryrun"
        print_info(f"[DRY-RUN] Would find or create the subscription's reports storage account ({STORAGE_NAME_PREFIX}...)")
        return {
            'name': placeholder_name,
            'id': f"/subscriptions/{subscription_id}/resourceGroups/{SHARED_RG_NAME}/providers/Microsoft.Storage/storageAccounts/{placeholder_name}",
            'url': f"https://{placeholder_name}.blob.core.windows.net"
        }

    print("Checking for existing reports storage...")
    existing = find_existing_reports_storage(credential, subscription_id)

    if existing:
        print_success(f"Found reports storage: {existing['name']}")
        # Ensure the signed-in builder user has verified blob data-plane write access for deployment-log upload.
        ensure_current_user_storage_write_access(credential, subscription_id, existing['id'], existing['name'])
        # Ensure both containers exist (in case storage predates dual-container setup).
        ensure_containers_exist(credential, existing['name'])
        return existing

    # Create new storage (required)
    print_info("No existing reports storage found - creating new storage account")
    return create_reports_storage(credential, subscription_id, location)


@retry_with_backoff(max_retries=4, base_delay=3, max_delay=90)
def assign_storage_role_to_vm(credential, subscription_id: str, vm_principal_id: str,
                               storage_account_id: str) -> bool:
    """Assign Storage Blob Data Contributor role to VM's managed identity"""
    import uuid

    auth_client = AuthorizationManagementClient(credential, subscription_id)

    role_definition_id = f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{STORAGE_BLOB_DATA_CONTRIBUTOR_ROLE}"

    try:
        auth_client.role_assignments.create(
            scope=storage_account_id,
            role_assignment_name=str(uuid.uuid4()),
            parameters={
                "role_definition_id": role_definition_id,
                "principal_id": vm_principal_id,
                "principal_type": "ServicePrincipal"
            }
        )
        print_success("Assigned Storage Blob Data Contributor role to VM")
        return True
    except Exception as e:
        if "RoleAssignmentExists" in str(e):
            print_success("Storage role assignment already exists")
            return True
        print_warning(f"Could not assign storage role: {e}")
        return False


def save_deployment_artifacts(
    deploy_log: 'DeploymentLog',
    server_name: str,
    storage_account_name: str,
    storage_account_id: str,
    credential: Any,
    subscription_id: str
) -> bool:
    """Save deployment log locally and upload to Azure Blob"""
    print_subheader("Saving Deployment Log")

    # Save locally
    local_log_path = deploy_log.save_locally(server_name)
    if local_log_path:
        print_success(f"Saved locally: {local_log_path}")
    else:
        print_warning("Failed to save deployment log locally")

    # Upload to Azure Blob
    print("Uploading deployment log to Azure Blob...", end=" ", flush=True)
    if deploy_log.upload_to_blob(storage_account_name, server_name, credential, subscription_id, storage_account_id):
        print_success("Done")
        print_info(f"Blob location: {HARDENING_REPORTS_CONTAINER}/{server_name}/deployment-{server_name}-*.md")
        print()
        return True
    else:
        print_warning("Failed to upload deployment log to Azure Blob")
        print()
        return False
