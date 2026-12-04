# TFS Azure Server Builder

Provision hardened Azure VMs for Laravel Forge with automated security verification.

## What This Does

1. **Builder** (Python) - Creates Azure VMs with security best practices
2. **Hardening Scripts** (Bash) - Apply and verify server security after Forge provisions

## Quick Start

```bash
# Clone
git clone https://github.com/Tech-for-Service/tfs-azure-server-builder.git
cd tfs-azure-server-builder

# Configure
mkdir -p config
cp config/settings.yaml.example config/settings.yaml
# Edit config/settings.yaml with your workloads (scopes), regions, etc.

# Run builder
python azure-server-builder.py
```

## Workflow

```
1. Run builder       → Creates Azure VM with Managed Identity
2. Add to Forge      → Forge provisions PHP, Nginx, MySQL, etc.
3. Run setup.sh      → Applies hardening (fail2ban, UFW, auditd, SSH)
4. Weekly upgrade    → Upgrades all packages (all repos), reboot per policy
5. Weekly verify.sh  → Checks compliance + patch status, uploads report, webhook on FAIL
```

## Requirements

- **Azure CLI** - `az login` before running
- **Python 3.8+** - For the builder script
- **ssh-keygen** - Pre-installed on macOS, Linux, Windows 10+

## Project Structure

```
tfs-azure-server-builder/
├── azure-server-builder.py         # Entry point (Python)
├── tfs_builder/                    # Builder package
│   ├── cli.py                # main(): argument handling and the build flow
│   ├── prompts.py            # Interactive server configuration
│   ├── azure_setup.py        # Auth, subscription, permissions, providers, server IDs
│   ├── keys.py               # SSH keys + Key Vault backup
│   ├── storage.py            # Shared reports storage + role assignments
│   ├── resources.py          # RG, network, NSG, VM, alerts
│   ├── cloud_init.py         # config.env + cloud-init generation
│   ├── updater.py            # --update-scripts for existing servers
│   ├── config.py             # settings.yaml loading/validation
│   ├── logs.py, ui.py, utils.py, models.py, constants.py, state.py
├── tools/
│   ├── update-checksums.py   # Refresh pinned script checksums (run after editing scripts/)
│   └── refresh-skus.py       # Rebuild data/armSkus.json from Azure
├── builder.bat                     # Windows launcher (deployment)
├── builder-dry-run.bat             # Windows launcher (preview mode)
├── config/
│   ├── settings.yaml               # Your configuration (gitignored)
│   └── settings.yaml.example       # Template configuration (YAML)
├── ssh/                            # Generated SSH keys (gitignored)
├── scripts/                        # Server-side scripts (Bash)
│   ├── setup.sh              # One-time hardening
│   └── verify.sh             # Weekly verification
├── docs/
│   ├── POST-SETUP.md         # First VM setup guide
│   ├── ARCHITECTURE.md       # System design details
│   ├── SCRIPTS.md            # Hardening script reference
│   └── MAINTENANCE.md        # Ongoing maintenance
└── CLAUDE.md                  # AI assistant context
```

## Server Naming

Names follow the [Azure Cloud Adoption Framework](https://learn.microsoft.com/azure/cloud-adoption-framework/ready/azure-best-practices/resource-naming).

Format: `vm-<workload>-<env>-<nnn>`

Example: `vm-tfs-prd-001`

| Part | Values | Description |
|------|--------|-------------|
| workload | 2-10 lowercase letters/digits | Organization or application (`scopes` in settings.yaml) |
| env | dev, stg, prd | Environment |
| nnn | 001-999 | Next free number per workload + environment |

The server's other resources use the same suffix with their CAF abbreviation:
`rg-tfs-prd-001`, `vnet-`, `snet-`, `nsg-`, `nic-`, `osdisk-`, `ag-`, `pip-tfs-prd-001-v4` / `-v6`.
Region is the VM's location and isn't part of the name. Servers built before
InfraStandard v3 keep their old `{env}-{role}-{region}-{scope}-{id}` names.

## Security Features

### VM Creation (Builder)
- Trusted Launch with Secure Boot and vTPM
- Encryption at Host
- SSH key-only authentication
- NSG with Forge IPs pre-configured; optional Cloudflare-only HTTP/HTTPS
- Managed Identity for Azure resource access
- SSH keys backed up to Key Vault

### Server Hardening (Scripts)
- SSH hardening (no root, key-only, modern ciphers)
- UFW firewall (22, 80, 443)
- Fail2ban (3 failures = 24hr ban)
- Kernel hardening (sysctl)
- Auditd (90-day retention)
- Redis bound to loopback, password (with confirmation)
- Daily security updates + weekly full upgrade of every repo; reboot policy flag/auto
- Weekly compliance + patch-status reports to Azure Blob; webhook alert on any FAIL

## Reports Storage

The builder creates shared storage for all VMs:

| Container | Purpose | Retention |
|-----------|---------|-----------|
| `tfs-hardening-reports` | Builder logs, initial hardening | Permanent |
| `tfs-compliance-reports` | Weekly compliance checks | Newest 90 per server |

VMs use Managed Identity to upload reports - no credentials stored on servers.

## Adding to Laravel Forge

After VM deployment:

1. Copy public IP from builder output
2. In Forge: Servers → Create Server → Custom VPS
3. Enter IP, username (default: `svcops`), port 22
4. SSH into the server and prepare for Forge provisioning:
   ```bash
   # Switch to root with interactive shell
   sudo -i

   # Change to /tmp directory
   cd /tmp
   ```
5. Run Forge's provisioning command (shown in Forge UI)
6. After Forge completes, SSH in and run:
   ```bash
   sudo /etc/tfs/hardening/setup.sh
   ```

## Configuration

Edit `config/settings.yaml` to customize:

| Section | Purpose |
|---------|---------|
| `environments` | dev/stg/prd settings, disk redundancy |
| `regions` | Azure regions with short codes |
| `scopes` | Workloads (organization/application codes) used in server names |
| `vm_sizes` | Available sizes with pricing |
| `nsg.rules` | Firewall rules |
| `nsg.cloudflare_ips` / `nsg.cloudflare_ips_v6` | IPv4 / IPv6 ranges used by Cloudflare mode |
| `patching` | Weekly upgrade schedule, reboot policy |
| `redis` | Redis hardening options |
| `notifications.webhook_url` | Where VMs report FAILs |
| `alerts.rules` | Metric alert thresholds |

## Fleet Management

Find all managed servers:
```bash
az vm list --query "[?tags.InfraStandard].{Name:name, RG:resourceGroup, Std:tags.InfraStandard, Scripts:tags.TFSScripts}" -o table
```

`InfraStandard` v2 = built with weekly patching, patch-status checks and notifications.
`TFSScripts` = builder version of the scripts on the server (missing = before 1.3.0).

Push updated scripts to existing servers:
```bash
python azure-server-builder.py --update-scripts
```

Find TFS-managed storage:
```bash
az storage account list --query "[?tags.TFSManaged].name" -o tsv
```

## Documentation

- [Post-Setup Guide](docs/POST-SETUP.md) - Step-by-step verification checklist for your first VM
- [Maintenance Guide](docs/MAINTENANCE.md) - Server maintenance, updates, compliance checks, and Key Vault access
- [Architecture](docs/ARCHITECTURE.md) - System design and decisions
- [Scripts Reference](docs/SCRIPTS.md) - Hardening script details

## Troubleshooting

### Encryption at Host Not Registered
The builder detects this and offers to register. Takes ~10-15 minutes.

### Forge Can't Connect
1. Check VM is running: `az vm show -g <rg> -n <vm> --query powerState`
2. Verify NSG has Forge IPs (45.55.124.124, 159.203.150.216, etc.)

### SSH Locked Out After Hardening
Use Azure Serial Console or "Reset password" blade to recover.

## License

MIT
