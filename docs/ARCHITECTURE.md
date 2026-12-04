# Architecture

Technical architecture and design decisions for the TFS Azure Server Builder.

## System Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Your Workstation                                   │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │  azure-server-builder.py                                             │   │
│  │  - Authenticates via Azure CLI                                       │   │
│  │  - Creates VM, networking, storage                                   │   │
│  │  - Generates SSH keys, stores in Key Vault                          │   │
│  │  - Writes cloud-init with /etc/tfs/hardening/config.env             │   │
│  └──────────────────────────────┬──────────────────────────────────────┘   │
└─────────────────────────────────┼───────────────────────────────────────────┘
                                  │ Creates
                                  ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                           Azure Subscription                                 │
│                                                                              │
│  ┌──────────────────────┐  ┌──────────────────────┐  ┌─────────────────┐   │
│  │  Resource Group      │  │  rg-infra-shared     │  │  rg-infra-shared│   │
│  │  (per server)        │  │  (shared)            │  │  (shared)       │   │
│  │                      │  │                      │  │                 │   │
│  │  - VM                │  │  Storage Account     │  │  Key Vault      │   │
│  │  - NIC               │  │  └─ tfs-hardening-   │  │  └─ SSH keys    │   │
│  │  - Public IP         │  │     reports/         │  │                 │   │
│  │  - NSG               │  │  └─ tfs-compliance-  │  │                 │   │
│  │  - VNet/Subnet       │  │     reports/         │  │                 │   │
│  │  - OS Disk           │  │                      │  │                 │   │
│  └──────────┬───────────┘  └──────────▲───────────┘  └─────────────────┘   │
│             │                         │                                      │
│             │ Managed Identity        │ Uploads reports                      │
│             └─────────────────────────┘                                      │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Component Responsibilities

### Builder (azure-server-builder.py)

**Runs on:** Your workstation (Windows, macOS, Linux)
**Language:** Python 3.8+
**Auth:** Azure CLI credential or browser login

| Responsibility | Details |
|----------------|---------|
| VM Provisioning | Creates VM with Trusted Launch, Encryption at Host |
| Networking | Dual-stack VNet/Subnet (IPv4 + IPv6 /48, subnet /64), NSG with Forge IPs, static public IPv4 + IPv6 |
| SSH Keys | Generates ed25519 keypair, stores in Key Vault |
| Storage Setup | Creates/finds shared storage account with TFSManaged tag |
| Role Assignment | Grants VM's Managed Identity access to storage |
| Cloud-init | Writes `/etc/tfs/hardening/config.env`, downloads scripts |

### Hardening Scripts (scripts/)

**Runs on:** Target VM (Ubuntu)
**Language:** Bash
**Auth:** VM's Managed Identity

| Script | Purpose | Frequency |
|--------|---------|-----------|
| `setup.sh` | Apply all hardening | Once, after Forge |
| `verify.sh` | Check compliance, upload report | Weekly (cron) |

## Data Flow

### VM Creation

```
1. User runs builder
2. Builder authenticates to Azure
3. Creates/finds shared storage (tagged TFSManaged)
4. Creates Key Vault or uses existing
5. Generates SSH keypair, uploads to Key Vault
6. Creates Resource Group with all networking
7. Creates VM with:
   - Managed Identity enabled
   - Cloud-init that writes /etc/tfs/hardening/config.env and downloads scripts
   - Tags for environment, workload (Scope), storage paths
8. Assigns Storage Blob Data Contributor to VM
9. Outputs connection info
```

### Hardening Flow

```
1. Forge provisions server (PHP, Nginx, etc.)
2. Admin SSHs in, runs setup.sh
3. setup.sh:
   - Installs fail2ban, ufw, auditd, azure-cli
   - Applies SSH, kernel, firewall hardening
   - Creates weekly cron job
   - Runs initial verification
4. verify.sh (weekly):
   - Checks all security settings
   - Generates .txt report
   - Uses Managed Identity to upload to Azure Blob
```

## Key Design Decisions

### Why Run Hardening After Forge?

Forge needs root access during provisioning. If we lock down SSH before Forge runs, provisioning fails. The hardening runs after Forge completes, then disables root SSH.

### Why Managed Identity for Storage?

- No credentials stored on servers
- Works in any Azure tenant
- Automatic token refresh
- Scoped to specific storage account

### Why Two Storage Containers?

| Container | Content | Retention |
|-----------|---------|-----------|
| `tfs-hardening-reports` | Hardening reports from setup.sh | Permanent (audit trail) |
| `tfs-compliance-reports` | Weekly compliance checks from verify.sh | Newest 90 per server (pruned by verify.sh after each upload); 5-year lifecycle backstop |

Hardening reports are permanent for audit/forensics. verify.sh keeps the newest `reports.compliance_keep` (default 90) compliance reports per server and deletes older ones after each upload. The 5-year lifecycle policy remains as a backstop, e.g. for reports of deleted servers.

Report file naming:
- Hardening: `hardening-{hostname}-{timestamp}.txt`
- Compliance: `compliance-{hostname}-{timestamp}.txt`

### Why TFSManaged Tag?

Storage accounts and Key Vaults are tagged with `TFSManaged: true`. This allows:
- Quick lookup without hardcoding names
- Multiple TFS projects can share infrastructure
- Easy to find all TFS-managed resources

### Why /etc/tfs/hardening/config.env?

- Bash-sourceable format (`source /etc/tfs/hardening/config.env`)
- Contains all paths scripts need
- Written by cloud-init at VM creation
- Scripts don't need to discover storage details

## Resource Naming

### Per-Server Resources

Azure CAF format `<abbreviation>-<workload>-<env>-<nnn>` (see `tfs_builder/naming.py`).
All in resource group `rg-<workload>-<env>-<nnn>`:

| Resource | Example |
|----------|---------|
| Resource Group | `rg-tfs-prd-001` |
| VM (and Linux hostname) | `vm-tfs-prd-001` |
| OS Disk | `osdisk-tfs-prd-001` |
| NIC | `nic-tfs-prd-001` |
| Public IP (IPv4) | `pip-tfs-prd-001-v4` (DNS `vm-tfs-prd-001-<hash>.<region>.cloudapp.azure.com`, TenantReuse scope) |
| Public IP (IPv6) | `pip-tfs-prd-001-v6` (no Azure DNS name; use your own domain's AAAA record) |
| NSG | `nsg-tfs-prd-001` |
| VNet | `vnet-tfs-prd-001` |
| Subnet | `snet-tfs-prd-001` |
| Action Group (alerts) | `ag-tfs-prd-001` |

Servers built before InfraStandard v3 keep their old names (`prd-app-scu1-tfs-617`, RG of the same name).

### Shared Resources

| Resource | Location | Purpose |
|----------|----------|---------|
| Storage Account `sttfsreports<random>` | `rg-infra-shared` | Reports storage, one per subscription |
| Key Vault `kv-<workload>-<random>` | `rg-infra-shared` (older vaults: `key-vault`) | SSH key backup |

## VM Tags

```json
{
  "InfraStandard": "v1",
  "Environment": "Production",
  "Scope": "tfs",
  "Role": "app",
  "ManagedBy": "Forge",
  "TFSStorageAccount": "sttfsreportsa3b5c7d9e1f2",
  "TFSHardeningReports": "tfs-hardening-reports/vm-tfs-prd-001",
  "TFSComplianceReports": "tfs-compliance-reports/vm-tfs-prd-001"
}
```

## Config File Format

`/etc/tfs/hardening/config.env` on each VM:

```bash
# Server Identity
TFS_SERVER_NAME="vm-tfs-prd-001"
TFS_SUBSCRIPTION_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

# Storage Configuration
TFS_STORAGE_ACCOUNT="sttfsreportsa3b5c7d9e1f2"
TFS_STORAGE_URL="https://sttfsreportsa3b5c7d9e1f2.blob.core.windows.net"

# Report Containers
TFS_HARDENING_CONTAINER="tfs-hardening-reports"
TFS_COMPLIANCE_CONTAINER="tfs-compliance-reports"

# Full blob paths for this server
TFS_HARDENING_PATH="tfs-hardening-reports/vm-tfs-prd-001"
TFS_COMPLIANCE_PATH="tfs-compliance-reports/vm-tfs-prd-001"

# Azure Blob URLs
TFS_HARDENING_BLOB_URL="https://...blob.core.windows.net/tfs-hardening-reports/vm-tfs-prd-001"
TFS_COMPLIANCE_BLOB_URL="https://...blob.core.windows.net/tfs-compliance-reports/vm-tfs-prd-001"
```

## Security Model

### Network Layer
- Azure NSG restricts inbound to 22, 80, 443
- SSH only from user IP + Forge IPs
- UFW on VM as defense-in-depth

### Authentication Layer
- SSH key-only (password disabled)
- Keys stored in Azure Key Vault
- Forge uses its own key after provisioning

### Authorization Layer
- VM Managed Identity for Azure access
- Scoped to specific storage account
- No credentials on disk

### Monitoring Layer
- Auditd for system events
- Fail2ban for brute force protection
- Weekly compliance verification
- Reports uploaded to central storage

## Multi-Tenant Support

Each Azure tenant can use this framework independently:

```
TFS Subscription          Client A Subscription
├── Storage Account       ├── Storage Account
├── Key Vault            ├── Key Vault
└── VMs                  └── VMs
    └── Reports → Storage     └── Reports → Storage
```

No cross-tenant access required. Each VM reports to its own subscription's storage.
