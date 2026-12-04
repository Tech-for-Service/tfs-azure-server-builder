# CLAUDE.md

This file provides context for AI assistants working on this project.

## Project Summary

TFS Azure Server Builder creates hardened Azure VMs for Laravel Forge with automated security verification. It has two parts:

1. **Builder** (`azure-server-builder.py` → `tfs_builder/` package) - Python CLI that creates Azure VMs and updates scripts on existing ones
2. **Scripts** (`scripts/`) - Bash scripts that run on VMs for hardening

## Key Files

| File | Purpose |
|------|---------|
| `azure-server-builder.py` | Entry point; dependency check, then `tfs_builder.cli.main()` |
| `tfs_builder/` | Builder package: `cli`, `prompts`, `azure_setup`, `keys`, `storage`, `resources`, `cloud_init`, `updater`, `config`, `logs`, `ui`, `utils`, `models`, `constants`, `state` |
| `tools/update-checksums.py` | Refreshes `SCRIPT_CHECKSUMS` after script edits (`--check` in CI) |
| `config/settings.yaml` | User configuration (gitignored, copy from example) |
| `config/settings.yaml.example` | Template configuration (YAML format) |
| `scripts/setup.sh` | One-time hardening script (Bash) - installs packages, applies hardening |
| `scripts/verify.sh` | Weekly verification script (Bash) - checks compliance, uploads reports |
| `docs/POST-SETUP.md` | Step-by-step guide for verifying first VM setup |
| `docs/ARCHITECTURE.md` | System design details |
| `docs/SCRIPTS.md` | Hardening script reference |

## Data Files

| File | Purpose |
|------|---------|
| `data/regions.json` | Azure regions with TFS metadata (enabled, locations, codes) |
| `data/armSkus.json` | VM sizes with specs and pricing |

### data/regions.json Structure
- **Metadata**: Contains `default` region name and data source info
- **Regions array**: All Azure regions with:
  - `enabled`: Controls visibility in TFS builder
  - `country`: ISO 3166-1 alpha-2 country code
  - `name`: Azure region name (e.g., "eastus")
  - `display_name`: Human-readable name (e.g., "East US")
  - `location`: Physical location (e.g., "Virginia")
  - `tfs_code`: 4-character TFS shorthand (3 letters + 1 number, e.g., "eus1")

### data/armSkus.json Structure
- **Metadata**: Data source and pricing notes
- **vm_sizes array**: VM SKUs with code, vcpu, ram_gb, cost_month_usd, description

## Important Constants

In `tfs_builder/constants.py`:

```python
SHARED_RG_NAME = "rg-infra-shared"
HARDENING_REPORTS_CONTAINER = "tfs-hardening-reports"
COMPLIANCE_REPORTS_CONTAINER = "tfs-compliance-reports"
TFS_MANAGED_TAG = "TFSManaged"  # Tag for shared resources (storage, key vault)
TFS_CONFIG_DIR = "/etc/tfs/hardening"
TFS_CONFIG_FILE = "/etc/tfs/hardening/config.env"
```

Note: `TFSManaged` tag identifies shared TFS resources (value is "true"). The `InfraStandard` tag on VMs tracks the builder schema version (e.g., "v1").

## Naming Conventions

Names follow the Azure Cloud Adoption Framework (CAF); all rules live in `tfs_builder/naming.py`.

Server name format: `vm-<workload>-<env>-<nnn>` (InfraStandard `v3`)

Example: `vm-tfs-prd-001`

- workload: organization or application code, 2-10 lowercase letters/digits (the `scopes` list in settings.yaml; VM tag `Scope`)
- env: dev, stg, prd
- nnn: 001-999, next free number per workload + environment
- Region and role are not in the name (region = VM location; there is no server role any more)

Per-server resources swap the `vm` prefix for the CAF abbreviation: `rg-`, `vnet-`, `snet-`, `nsg-`, `nic-`, `osdisk-`, `ag-`, and `pip-...-v4` / `pip-...-v6`.
Shared: `rg-infra-shared` (reports storage + new Key Vaults), storage `sttfsreports<12 random>`, Key Vault `kv-<workload>-<8 hex>`.

Legacy servers (InfraStandard v1/v2) keep `{env}-{role}-{region}-{scope}-{id}` names, e.g. `prd-app-scu1-tfs-617`; `naming.parse_server_name()` reads both.

## Workflow

```
1. User runs azure-server-builder.py on their workstation
2. Builder creates Azure VM with:
   - Managed Identity enabled
   - Cloud-init that writes /etc/tfs/hardening/config.env and downloads scripts
   - Tags for environment, workload (`Scope`), managed-by
   - SSH keys backed up to Key Vault
3. User adds VM to Laravel Forge (Custom VPS)
4. User SSHs in, runs: sudo -i && cd /tmp
5. User runs Forge's provisioning script (from Forge UI)
6. After Forge completes, user runs: sudo /etc/tfs/hardening/setup.sh
7. Weekly: weekly-upgrade.sh (cron.d) upgrades all packages; verify.sh (cron.weekly) checks compliance
   and patch status, uploads reports to Azure Blob, and POSTs to the webhook on any FAIL
8. Script changes reach existing servers via: python azure-server-builder.py --update-scripts
```

## Storage Architecture

Builder finds or creates one storage account per subscription, tagged `TFSManaged: true`, in `rg-infra-shared`:

| Container | Purpose | Retention |
|-----------|---------|-----------|
| `tfs-hardening-reports` | Hardening reports from setup.sh | Permanent |
| `tfs-compliance-reports` | Weekly compliance from verify.sh | Newest 90 per server (`reports.compliance_keep`, pruned by verify.sh); 5-year lifecycle backstop |

VMs upload via Managed Identity - no credentials on servers.

Report file naming:
- Hardening: `hardening-{hostname}-{timestamp}.txt`
- Compliance: `compliance-{hostname}-{timestamp}.txt`

## Config Written to VMs

Cloud-init writes `/etc/tfs/hardening/config.env` and downloads scripts:

```bash
# config.env contents:
TFS_SERVER_NAME="vm-tfs-prd-001"
TFS_STORAGE_ACCOUNT="sttfsreportsa3b5c7d9e1f2"
TFS_STORAGE_URL="https://....blob.core.windows.net"
TFS_HARDENING_CONTAINER="tfs-hardening-reports"
TFS_COMPLIANCE_CONTAINER="tfs-compliance-reports"
# ... more paths
```

Scripts source this file for storage details. Cloud-init also downloads `setup.sh` and `verify.sh` from GitHub and verifies their SHA256 checksums to detect corruption or tampering.

## Security Features

### Builder Creates
- Trusted Launch with Secure Boot and vTPM
- Encryption at Host
- SSH key-only auth (keys in Key Vault)
- NSG with Forge IPs pre-allowed
- Managed Identity for Azure access
- Script integrity verification (SHA256 checksums)

### Scripts Apply
- SSH hardening (no root, modern ciphers)
- UFW firewall (22, 80, 443)
- Fail2ban (3 failures = 24hr ban)
- Kernel hardening (sysctl)
- Auditd (90-day retention)

## Key Design Decisions

1. **Hardening runs AFTER Forge** - Forge needs root during provisioning
2. **Managed Identity for uploads** - No credentials on servers
3. **Two containers** - Hardening (permanent) vs compliance (newest 90 per server)
4. **TFSManaged tag** - Easy lookup of TFS-managed resources
5. **TCP forwarding enabled** - Needed for database tunnels
6. **Script integrity verification** - SHA256 checksums prevent corruption/tampering during download

## Important Constraints

- **Reports storage**: one account per subscription (found by the `TFSManaged` tag; oldest wins if several). Name `sttfsreports` + 12 random chars = 24 (Azure max)
- **Instance numbers**: 001-999 per workload + environment
- **NSG rule priorities**: Start at 310 to avoid Azure reserved priority ranges (100-199)
- **Server name format**: `vm-{workload}-{env}-{nnn}` (e.g., "vm-tfs-prd-001")
- **Public IPv4 DNS label**: `TenantReuse` scope, so the FQDN is `{vm-name}-{hash}.{region}.cloudapp.azure.com`
- **Every VM is dual-stack**: IPv4 + IPv6 static public IPs, VNet/subnet and NIC

## Security Maintenance

### Updating Hardening Scripts
When modifying `setup.sh` or `verify.sh`:
1. Edit scripts locally
2. Refresh checksums: `python tools/update-checksums.py` (rewrites `SCRIPT_CHECKSUMS` in `tfs_builder/constants.py`; hashes LF content)
3. Push to main (VMs download from main), then roll out with `python azure-server-builder.py --update-scripts`
4. Commit script changes and checksum updates together
5. Never push script changes without updating checksums

### SSH Key Management
- Keys are automatically backed up to Azure Key Vault
- Private keys stored locally in `~/.ssh/tfs-azure-keys/`
- Key format: `{username}-{servername}` (e.g., "azureuser-vm-tfs-prd-001")
- Keys use Ed25519 algorithm for security and performance

### Managed Identity Permissions
- VMs require "Storage Blob Data Contributor" role on storage account
- Role assignment happens automatically during VM creation
- Required for uploading hardening/compliance reports without credentials
- Verify with: `az role assignment list --assignee {vm-principal-id}`

## Common Tasks

### Adding a new config option
1. Add to `config/settings.yaml.example`
2. Add a default + validation in `apply_config_defaults()` (`tfs_builder/config.py`) so older configs keep loading
3. Update relevant function that uses it

### Updating Azure regions or VM sizes
1. Edit `data/regions.json` or `data/armSkus.json` directly
2. For regions: set `enabled: true` for regions to offer users
3. Default region is set in `_metadata.default` (references region `name` field)

### Refreshing VM SKUs from live Azure data
Run `python tools/refresh-skus.py` to rebuild `data/armSkus.json` from Azure:
1. Authenticates via Azure CLI (browser fallback)
2. Multi-select region picker, defaults to last-used regions
3. Pulls specs from Resource SKUs API + monthly prices from Retail Prices API
4. Writes per-region `pricing` dict plus `cheapest_region` / `cheapest_price_usd`
5. Preserves `cost_month_usd` as a compat field (= cheapest price)

Last-selected regions are remembered in `data/.skus-refresh-state.json` (gitignored).

### Manual SKU entry in the builder
The VM size picker includes a "Search/enter SKU code" option. Typing a fragment
like `D2als` queries live Azure SKUs for the selected region and lets the user
pick any deployable size, even one not in `armSkus.json`. Pricing is shown as
"n/a (manual)" for these — the user already knows the cost or can refresh first.

### Modifying hardening scripts
1. Edit `scripts/setup.sh` or `scripts/verify.sh`
2. Run `python tools/update-checksums.py`
3. Commit `tfs_builder/constants.py` with the scripts; push; run `--update-scripts` for existing servers
4. Commit script changes and checksum updates together
5. Update `docs/SCRIPTS.md` if needed

### Adding a new report field
1. Edit `scripts/verify.sh` to collect/check it
2. Update report format section in `docs/SCRIPTS.md`

### Changing storage structure
1. Update constants in `tfs_builder/constants.py`
2. Update `generate_tfs_config()` / `managed_settings()` in `tfs_builder/cloud_init.py`
3. Update scripts that read the config

## Testing

### Automated Tests

The project has automated tests that run in CI/CD:

```bash
# Install test dependencies
pip install -r requirements-dev.txt

# Run all tests
pytest

# Run with coverage
pytest --cov=tfs_builder --cov-report=html

# Lint scripts (pip install shellcheck-py gives a Windows binary)
shellcheck scripts/*.sh
```

Tests use `settings.yaml.example` and fake Azure clients; they never touch Azure or the local `config/settings.yaml`.
CI (`.github/workflows/test.yml`): checksum check + pytest on Python 3.11 and latest 3.x, shellcheck (must be clean), and a verify.sh smoke run on Ubuntu.

See `tests/README.md` for what each test file covers.

### Manual Testing

**Test builder without deploying (dry-run mode):**
```bash
python azure-server-builder.py --dry-run
```
This simulates the entire deployment flow without creating Azure resources.

**Test builder with actual deployment:**
```bash
python azure-server-builder.py
```

For hardening scripts, test on a VM:

```bash
# On a test VM
sudo /etc/tfs/hardening/setup.sh
sudo /etc/tfs/hardening/verify.sh
cat /var/log/hardening-reports/*.txt
```

## Dependencies

Builder (Python):
- azure-identity
- azure-mgmt-resource, compute, network, storage, keyvault, monitor, authorization
- azure-keyvault-secrets
- azure-storage-blob
- requests
- pyyaml
- rich (for progress bars)

Scripts (Bash):
- fail2ban, ufw, auditd (installed by setup.sh)
- azure-cli (installed by setup.sh for uploads)
