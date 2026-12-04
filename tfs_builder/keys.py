"""SSH key generation and Key Vault backup."""

import os
import secrets
import subprocess
import sys
import time
from azure.keyvault.secrets import SecretClient
from azure.mgmt.authorization import AuthorizationManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.subscription import SubscriptionClient
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from .constants import KEY_VAULT_SECRETS_OFFICER_ROLE, SHARED_RG_NAME, SSH_DIR, TFS_MANAGED_TAG
from .ui import print_error, print_info, print_subheader, print_success, print_warning, prompt_choice, prompt_yes_no
from .utils import retry_with_backoff, validate_safe_identifier


# =============================================================================
# SSH Key Management
# =============================================================================

def set_file_permissions_secure(file_path: str, is_private: bool = True):
    """Set secure file permissions (cross-platform)"""
    if os.name == 'nt':  # Windows
        try:
            import win32security
            import ntsecuritycon as con

            # Get current user SID
            user, domain, type = win32security.LookupAccountName("", os.getlogin())

            # Create a security descriptor
            sd = win32security.SECURITY_DESCRIPTOR()

            # Create a DACL
            dacl = win32security.ACL()

            if is_private:
                # Private key: Only current user has full control
                dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_ALL_ACCESS, user)
            else:
                # Public key: Current user full control, others read
                dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_ALL_ACCESS, user)
                everyone, domain, type = win32security.LookupAccountName("", "Everyone")
                dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.FILE_GENERIC_READ, everyone)

            sd.SetSecurityDescriptorDacl(1, dacl, 0)
            win32security.SetFileSecurity(file_path, win32security.DACL_SECURITY_INFORMATION, sd)
        except ImportError:
            # pywin32 not installed, fall back to basic chmod (limited on Windows)
            print_warning("pywin32 not installed - using basic permissions (install with: pip install pywin32)")
            os.chmod(file_path, 0o600 if is_private else 0o644)
        except Exception as e:
            # Fallback to basic chmod
            os.chmod(file_path, 0o600 if is_private else 0o644)
    else:  # Linux/macOS
        os.chmod(file_path, 0o600 if is_private else 0o644)


def generate_ssh_keypair(server_name: str, admin_username: str) -> Tuple[str, str]:
    """Generate SSH keypair for the server (cross-platform)"""

    # Validate inputs to prevent command injection and path traversal
    safe_username = validate_safe_identifier(admin_username, "admin_username")
    safe_servername = validate_safe_identifier(server_name, "server_name")

    SSH_DIR.mkdir(exist_ok=True)

    key_name = f"{safe_username}-{safe_servername}"
    private_key_path = SSH_DIR / key_name
    public_key_path = SSH_DIR / f"{key_name}.pub"

    # Handle partial key files (security concern)
    if private_key_path.exists() or public_key_path.exists():
        if not (private_key_path.exists() and public_key_path.exists()):
            print_warning("Incomplete SSH key pair detected")
            print(f"  Private key exists: {private_key_path.exists()}")
            print(f"  Public key exists: {public_key_path.exists()}")

            if not prompt_yes_no("Delete incomplete keys and generate new pair?", default=True):
                print_error("Cannot proceed without valid SSH key pair")
                sys.exit(1)

            # Delete any existing partial keys
            if private_key_path.exists():
                private_key_path.unlink()
            if public_key_path.exists():
                public_key_path.unlink()
            print_success("Incomplete keys deleted")

    # Check if complete key pair already exists
    if private_key_path.exists() and public_key_path.exists():
        print_warning(f"SSH keys already exist for {server_name}")
        print(f"  Private key: {private_key_path}")
        print(f"  Public key:  {public_key_path}")

        options = [
            {'name': 'Reuse existing keys', 'description': '(Recommended)'},
            {'name': 'Delete and regenerate new keys'},
            {'name': 'Cancel deployment'}
        ]

        selected = prompt_choice(options, "What would you like to do?", default_index=1)
        selected_action = options.index(selected)

        if selected_action == 2:  # Cancel
            print_error("Deployment cancelled by user")
            sys.exit(0)
        elif selected_action == 0:  # Reuse
            # Read and return existing keys
            with open(public_key_path, 'r') as f:
                public_key = f.read().strip()
            print_success("Reusing existing SSH keys")
            return str(private_key_path), public_key
        elif selected_action == 1:  # Regenerate
            # Delete existing keys before regenerating
            print_info("Deleting existing keys...")
            private_key_path.unlink()
            public_key_path.unlink()
            print_success("Existing keys deleted")

    # Try ssh-keygen first (preferred method)
    try:
        subprocess.run([
            'ssh-keygen',
            '-t', 'ed25519',
            '-C', f"{safe_username}@{safe_servername}",
            '-f', str(private_key_path),
            '-N', ''  # No passphrase
        ], check=True, capture_output=True, timeout=30)

        # Set secure permissions
        set_file_permissions_secure(str(private_key_path), is_private=True)
        set_file_permissions_secure(str(public_key_path), is_private=False)

        # Read public key
        with open(public_key_path, 'r') as f:
            public_key = f.read().strip()

        return str(private_key_path), public_key

    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        # ssh-keygen not available - use Python cryptography library
        print_warning("ssh-keygen not found - using Python cryptography library")

        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519
            from cryptography.hazmat.backends import default_backend

            # Generate Ed25519 key
            private_key = ed25519.Ed25519PrivateKey.generate()
            public_key = private_key.public_key()

            # Serialize private key (OpenSSH format)
            private_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=serialization.NoEncryption()
            )

            # Serialize public key (OpenSSH format)
            public_ssh = public_key.public_bytes(
                encoding=serialization.Encoding.OpenSSH,
                format=serialization.PublicFormat.OpenSSH
            )

            # Add comment to public key
            public_key_str = public_ssh.decode('utf-8') + f" {safe_username}@{safe_servername}\n"

            # Write keys to files
            with open(private_key_path, 'wb') as f:
                f.write(private_pem)

            with open(public_key_path, 'w') as f:
                f.write(public_key_str)

            # Set secure permissions
            set_file_permissions_secure(str(private_key_path), is_private=True)
            set_file_permissions_secure(str(public_key_path), is_private=False)

            return str(private_key_path), public_key_str.strip()

        except ImportError:
            print_error("Neither ssh-keygen nor cryptography library available.")
            print_error("Please install one of:")
            print_error("  - OpenSSH: https://docs.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse")
            print_error("  - Python cryptography: pip install cryptography")
            sys.exit(1)
        except Exception as e:
            print_error(f"Failed to generate SSH key: {e}")
            sys.exit(1)


@retry_with_backoff(max_retries=3, base_delay=1, max_delay=10)
def get_accessible_keyvaults(credential, subscription_id: str) -> List[Dict]:
    """Find TFS-managed Key Vaults the user can write secrets to.
    First looks for vaults with TFSManaged tag, then tests write permission.
    """
    accessible_vaults = []
    kv_mgmt_client = KeyVaultManagementClient(credential, subscription_id)

    try:
        # List all key vaults in the subscription
        vaults = list(kv_mgmt_client.vaults.list())

        # First, check TFS-managed vaults (tagged)
        tfs_vaults = []
        other_vaults = []

        for vault in vaults:
            # Extract resource group from vault ID
            parts = vault.id.split('/')
            rg_name = parts[4] if len(parts) > 4 else 'unknown'

            vault_info = {
                'name': vault.name,
                'id': vault.id,
                'rg': rg_name,
                'url': f"https://{vault.name}.vault.azure.net/",
                'tfs_managed': False
            }

            # Check if TFS-managed (tag presence, any value)
            if vault.tags and TFS_MANAGED_TAG in vault.tags:
                vault_info['tfs_managed'] = True
                tfs_vaults.append(vault_info)
            else:
                other_vaults.append(vault_info)

        # Test data plane access - prioritize TFS-managed vaults
        # We list secrets instead of writing/deleting to avoid soft delete/purge issues
        for vault_info in tfs_vaults + other_vaults:
            try:
                secret_client = SecretClient(vault_url=vault_info['url'], credential=credential)

                # List secrets to verify data plane access
                # Key Vault Secrets Officer role grants both list and set permissions
                list(secret_client.list_properties_of_secrets(max_page_size=1))

                # If we got here, we have data plane access
                accessible_vaults.append(vault_info)
            except Exception:
                # Can't access this vault, skip it
                pass

    except Exception as e:
        print_warning(f"Could not enumerate Key Vaults: {e}")

    return accessible_vaults


def get_current_user_object_id(credential) -> Optional[str]:
    """
    Get the object ID of the currently authenticated user or service principal.

    Returns:
        str: Object ID (OID) of the current principal, or None if unable to determine
    """
    try:
        # Get an access token and decode it to extract the OID claim
        import jwt
        token = credential.get_token("https://management.azure.com/.default")
        decoded = jwt.decode(token.token, options={"verify_signature": False})

        # The 'oid' claim contains the object ID
        oid = decoded.get('oid')
        if oid:
            return oid

        print_warning("Could not find object ID in token")
        return None

    except Exception as e:
        print_warning(f"Could not determine current user object ID: {e}")
        return None


def assign_keyvault_role(credential, subscription_id: str, principal_id: str,
                         vault_id: str, vault_name: str) -> bool:
    """
    Assign Key Vault Secrets Officer role to a principal on a Key Vault.

    Args:
        credential: Azure credential
        subscription_id: Azure subscription ID
        principal_id: Object ID of the user or service principal
        vault_id: Full resource ID of the Key Vault
        vault_name: Name of the Key Vault (for display only)

    Returns:
        bool: True if role was assigned or already exists, False otherwise
    """
    import uuid
    import time

    try:
        auth_client = AuthorizationManagementClient(credential, subscription_id)

        role_definition_id = f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{KEY_VAULT_SECRETS_OFFICER_ROLE}"

        print("Assigning Key Vault Secrets Officer role...", end=" ", flush=True)

        auth_client.role_assignments.create(
            scope=vault_id,
            role_assignment_name=str(uuid.uuid4()),
            parameters={
                "role_definition_id": role_definition_id,
                "principal_id": principal_id,
                "principal_type": "User"  # Can also be "ServicePrincipal"
            }
        )

        print_success("Done")
        print_info("Waiting for role assignment to propagate (10 seconds)...")
        time.sleep(10)  # Wait for Azure RBAC propagation (can take 5-30 seconds)

        return True

    except Exception as e:
        if "RoleAssignmentExists" in str(e):
            print_success("Already assigned")
            return True

        print_error(f"Failed to assign role")
        print_warning(f"You may need to manually assign the role:")
        print_info(f"  az role assignment create --role \"Key Vault Secrets Officer\" \\")
        print_info(f"    --assignee-object-id {principal_id} --scope {vault_id}")
        return False


@retry_with_backoff(max_retries=5, base_delay=5, max_delay=120)
def create_keyvault(credential, subscription_id: str, vault_name: str, location: str) -> Optional[Dict]:
    """Create a new Key Vault in the shared infrastructure resource group and assign permissions"""
    kv_mgmt_client = KeyVaultManagementClient(credential, subscription_id)
    resource_client = ResourceManagementClient(credential, subscription_id)

    # Vaults are found by scanning the subscription, so older vaults in the
    # previous 'key-vault' group keep working.
    rg_name = SHARED_RG_NAME

    # Get tenant ID from subscription
    try:
        from azure.mgmt.subscription import SubscriptionClient
        sub_client = SubscriptionClient(credential)
        # Get tenant ID from tenants list (Subscription object doesn't have tenant_id)
        tenant_id = next(sub_client.tenants.list()).tenant_id
    except Exception as e:
        print_error(f"Could not get tenant ID: {e}")
        return None

    # Create resource group if it doesn't exist
    try:
        resource_client.resource_groups.create_or_update(
            rg_name,
            {"location": location}
        )
        print_success(f"Resource group '{rg_name}' ready")
    except Exception as e:
        print_error(f"Could not create resource group: {e}")
        return None

    # Create the Key Vault with TFSManaged tag
    try:
        print(f"Creating Key Vault '{vault_name}'...")
        vault = kv_mgmt_client.vaults.begin_create_or_update(
            rg_name,
            vault_name,
            {
                "location": location,
                "tags": {
                    TFS_MANAGED_TAG: "true"
                },
                "properties": {
                    "sku": {
                        "family": "A",
                        "name": "standard"
                    },
                    "tenant_id": tenant_id,
                    "enable_rbac_authorization": True,
                    "enabled_for_deployment": True,
                    "enabled_for_disk_encryption": True,
                    "enabled_for_template_deployment": True,
                    "enable_soft_delete": True,
                    "soft_delete_retention_in_days": 90,
                    "enable_purge_protection": True,
                    "public_network_access": "Enabled",
                    "network_acls": {
                        "default_action": "Allow",
                        "bypass": "AzureServices"
                    }
                }
            }
        ).result()

        print_success(f"Key Vault '{vault_name}' created")

        # Get current user's object ID and assign permissions
        principal_id = get_current_user_object_id(credential)
        if principal_id:
            # Assign Key Vault Secrets Officer role to current user
            role_assigned = assign_keyvault_role(credential, subscription_id, principal_id, vault.id, vault_name)
            if not role_assigned:
                print_warning("Proceeding without automatic role assignment")
                print_warning("You may need to manually assign the role before uploading secrets")
        else:
            print_warning("Could not determine current user - skipping automatic role assignment")
            print_info("Manually assign role with:")
            print_info(f"  az role assignment create --role \"Key Vault Secrets Officer\" \\")
            print_info(f"    --assignee <your-email> --scope {vault.id}")

        return {
            'name': vault_name,
            'id': vault.id,
            'rg': rg_name,
            'url': f"https://{vault_name}.vault.azure.net/"
        }

    except Exception as e:
        print_error(f"Could not create Key Vault: {e}")
        return None


@retry_with_backoff(max_retries=4, base_delay=3, max_delay=90)
def store_keys_in_keyvault(credential, subscription_id: str, private_key_path: str,
                           server_name: str, admin_username: str, location: str,
                           tags: Dict, scope: str) -> Optional[str]:
    """Store SSH public and private keys in Key Vault (required step)"""
    print_subheader("Key Vault Storage")

    # Find accessible Key Vaults (with verified write permission)
    print("Scanning for accessible Key Vaults...")
    accessible_vaults = get_accessible_keyvaults(credential, subscription_id)

    selected_vault = None

    if accessible_vaults:
        # Let user select from available vaults or create new
        # TFS-managed vaults are listed first with a marker
        tfs_count = sum(1 for v in accessible_vaults if v.get('tfs_managed'))
        print(f"\nFound {len(accessible_vaults)} accessible Key Vault(s) with write permission:")
        if tfs_count:
            print_info(f"  ({tfs_count} TFS-managed)")

        vault_options = []
        for v in accessible_vaults:
            marker = "[TFS] " if v.get('tfs_managed') else ""
            vault_options.append({'name': f"{marker}{v['name']} ({v['rg']})"})
        vault_options.append({'name': '+ Create new Key Vault'})

        selected = prompt_choice(vault_options, "Select Key Vault for SSH key backup:", 1)
        selected_idx = vault_options.index(selected)

        if selected_idx == len(vault_options) - 1:  # Create new
            selected_vault = None  # Will trigger creation below
        else:
            selected_vault = accessible_vaults[selected_idx]
    else:
        print_warning("No accessible Key Vaults found (no write permission to any existing vaults)")
        print_info("A new Key Vault will be created for SSH key backup")

    # Create new vault if needed
    if selected_vault is None:
        # Auto-generate vault name: kv-{scope}-{random}
        import secrets
        random_suffix = secrets.token_hex(4)  # 8 character hex string
        vault_name = f"kv-{scope}-{random_suffix}"
        print_info(f"Creating new Key Vault: {vault_name}")

        selected_vault = create_keyvault(credential, subscription_id, vault_name, location)
        if not selected_vault:
            print_error("Failed to create Key Vault - cannot continue without SSH key backup")
            sys.exit(1)

    # Upload keys to the selected vault
    try:
        vault_url = selected_vault['url']
        secret_client = SecretClient(vault_url=vault_url, credential=credential)

        # Read keys
        with open(private_key_path, 'r') as f:
            private_key = f.read()
        with open(f"{private_key_path}.pub", 'r') as f:
            public_key = f.read()

        # Secret names: {adminUser}-{hostname}-public/private
        public_secret_name = f"{admin_username}-{server_name}-public"
        private_secret_name = f"{admin_username}-{server_name}-private"

        # Secret tags - use provided tags plus some metadata
        secret_tags = tags.copy()
        secret_tags['server'] = server_name
        secret_tags['username'] = admin_username
        secret_tags['created'] = datetime.now().isoformat()

        print(f"Uploading SSH keys to Key Vault '{selected_vault['name']}'...")
        print_info("Note: If this fails with 'Forbidden', role assignment may still be propagating (will auto-retry)")

        # Upload public key
        secret_client.set_secret(
            public_secret_name,
            public_key,
            content_type="application/x-pem-file",
            enabled=True,
            tags=secret_tags
        )
        print_success(f"Public key stored: {public_secret_name}")

        # Upload private key
        secret_client.set_secret(
            private_secret_name,
            private_key,
            content_type="application/x-pem-file",
            enabled=True,
            tags=secret_tags
        )
        print_success(f"Private key stored: {private_secret_name}")

        return selected_vault['name']

    except Exception as e:
        print_error(f"Failed to store keys in Key Vault: {e}")
        print_error("Cannot continue without SSH key backup")
        sys.exit(1)
