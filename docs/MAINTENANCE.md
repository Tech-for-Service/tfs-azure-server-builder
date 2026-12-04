# Server Maintenance Guide

This guide covers routine maintenance tasks for hardened Azure VMs running Laravel Forge. It's designed for handoff scenarios where someone new takes over server management.

---

## Table of Contents

1. [Compliance Verification](#compliance-verification)
2. [Why These Standards Matter](#why-these-standards-matter)
3. [Server Restarts](#server-restarts)
4. [OS Updates with Azure Update Manager](#os-updates-with-azure-update-manager)
5. [SSH Key Management with Key Vault](#ssh-key-management-with-key-vault)
6. [Troubleshooting Common Issues](#troubleshooting-common-issues)

---

## Compliance Verification

### Running the Verification Script

The compliance verification script runs automatically via cron (weekly on Sundays at 2 AM), but you can run it manually:

```bash
# SSH into the server
ssh svcops@<server-ip>

# Run the verification script
sudo /etc/tfs/hardening/verify.sh
```

### Understanding the Report

The script checks 10 sections and generates a compliance report:

1. **System Information** - Server details, VM size, location
2. **Encryption at Rest** - Encryption at Host, SSE, Trusted Launch features
3. **SSH Hardening** - SSH configuration (no root login, key-only auth, etc.)
4. **Firewall (UFW)** - Port rules (22, 80, 443)
5. **Fail2ban** - Intrusion prevention status
6. **User Configuration** - User accounts, sudo access, login activity
7. **Kernel Hardening** - Security-focused sysctl parameters
8. **Audit Logging** - Auditd configuration and retention
9. **Service Verification** - Nginx, PHP-FPM, MySQL, Redis, Supervisor
10. **Summary** - Overall compliance score

**Compliance Score Calculation:**
```
Score = (Passed Checks ÷ Total Checks) × 100%
```
- ✅ **Passed**: Security control is properly configured
- ❌ **Failed**: Security control is missing or misconfigured
- ⚠️ **Warnings**: Informational only, does not affect score

**Compliance Thresholds:**
- **90%+**: ✅ Compliant
- **70-89%**: ⚠️ Partially Compliant
- **<70%**: ❌ Non-Compliant

### Where Reports Are Stored

Reports are stored in two locations:

**Local (30-day retention):**
```
/var/log/hardening-reports/compliance-<hostname>-<timestamp>.md
```

**Azure Blob Storage (newest 90 compliance reports per server):**
```
Container: tfs-compliance-reports
Path: <hostname>/compliance-<hostname>-<timestamp>.md
```

### Viewing Reports in Azure Portal

1. Go to **Storage Accounts** → Find your compliance storage account
2. Navigate to **Containers** → `tfs-compliance-reports`
3. Browse to your server's folder (e.g., `vm-tfs-prd-001/`)
4. Download and view the Markdown reports

**Tip:** The storage account may have tags or naming conventions that identify it as part of your infrastructure. Ask your team lead or check documentation for the specific storage account name.

### Expected Compliance State

A properly configured server should show:
- ✅ **100% compliance** (all checks passed)
- ℹ️ **INFO entries**: forge user NOPASSWD sudo rules (required for Laravel Forge functionality)

---

## Why These Standards Matter

### Security Best Practices

| Standard | Why It Matters | Resource Impact |
|----------|----------------|-----------------|
| **Encryption at Host** | Encrypts data in transit between VM and Azure Storage. Protects against physical disk theft at Azure datacenter. | Minimal CPU overhead (~1-2%) |
| **SSH Hardening** | Prevents brute force attacks and unauthorized access. Key-only auth eliminates password guessing. | None |
| **UFW Firewall** | Defense-in-depth alongside Azure NSG. Blocks unauthorized network access at OS level. | None (stateful firewall) |
| **Fail2ban** | Automatically blocks IPs after 3 failed SSH attempts for 24 hours. Reduces attack surface. | Minimal (~10MB RAM) |
| **Kernel Hardening** | Disables unnecessary network features (IP forwarding, ICMP redirects). Enables ASLR and SYN cookies. | None |
| **Auditd** | Logs security events for forensic analysis. 90-day retention for compliance and incident response. | ~50-100MB disk, minimal CPU |

### Forge NOPASSWD Sudo Rules

Laravel Forge requires **scoped NOPASSWD sudo access** for the `forge` user to:
- Reload PHP-FPM after code deployments
- Restart Nginx when updating site configurations
- Manage Supervisor processes for Laravel queues
- Update Composer dependencies

These rules are:
- ✅ **Scoped to specific commands** (principle of least privilege)
- ✅ **Required for Forge functionality**
- ✅ **Industry standard** for managed Laravel hosting

---

## Server Restarts

### Graceful Restart

**When to use:** Routine maintenance, applying kernel updates, or after configuration changes.

```bash
# SSH into the server
ssh svcops@<server-ip>

# Graceful restart (gives services time to shut down cleanly)
sudo reboot

# Alternative: Schedule restart for specific time
sudo shutdown -r +5  # Restart in 5 minutes
sudo shutdown -r 23:00  # Restart at 11 PM
```

**What happens during restart:**
1. All services receive SIGTERM (graceful shutdown signal)
2. Running processes complete current operations
3. VM restarts and services auto-start via systemd
4. Typical downtime: **30-60 seconds**

### Force Restart (Azure Portal)

**When to use:** Server is unresponsive to SSH or hung processes.

1. Go to **Azure Portal** → **Virtual Machines** → Select your VM
2. Click **Restart** (top toolbar)
3. Confirm the restart

**Note:** This is equivalent to pressing the physical reset button. Use only when the server is unresponsive.

### Verifying Services After Restart

```bash
# Check all critical services
sudo systemctl status nginx php8.3-fpm mysql redis-server supervisor fail2ban ufw auditd ssh
```

### Avoiding Unexpected Restarts

**Unattended Upgrades:** By default, Ubuntu does **not** auto-reboot after kernel updates. This is intentional to avoid unexpected downtime for production web servers.

Check if a reboot is required:
```bash
# Check if reboot is needed
ls /var/run/reboot-required 2>/dev/null && echo "Reboot required" || echo "No reboot needed"

# See which packages require reboot
cat /var/run/reboot-required.pkgs 2>/dev/null
```

**Best Practice:** Schedule reboots during maintenance windows after verifying all code deployments are complete.

---

## OS Updates with Azure Update Manager

Azure Update Manager provides centralized patch management for Azure VMs. It replaces the legacy "Update Management" solution.

### Accessing Azure Update Manager

1. Go to **Azure Portal** → **Azure Update Manager**
2. Or navigate to your VM → **Updates** blade

### Viewing Update Status

**For a single VM:**
1. Go to **Virtual Machines** → Select your VM
2. Click **Updates** in the left menu
3. View available updates categorized as:
   - **Critical**: Security patches (apply immediately)
   - **Security**: Security-related updates
   - **Other**: Feature updates, package updates

**For all VMs:**
1. Go to **Azure Update Manager**
2. Click **Machines** to see all VMs and their update status
3. Filter by resource group, tags, or compliance state

### Installing Updates Manually (One-Time)

**For a single VM:**
1. Go to **Virtual Machines** → Select your VM → **Updates**
2. Click **One-time update**
3. Select update classifications:
   - ☑️ **Critical** (recommended)
   - ☑️ **Security** (recommended)
   - ☐ **Other** (optional - may include non-security updates)
4. Review the list of updates
5. Click **Install now**

**Maintenance window:** Updates install immediately and may take 10-30 minutes depending on the number of packages.

**Reboot behavior:**
- Update Manager can auto-reboot if configured
- Default: **No auto-reboot** (you control when to restart)

### Scheduling Automatic Updates (Maintenance Configurations)

**Create a maintenance schedule:**
1. Go to **Azure Update Manager** → **Maintenance Configurations**
2. Click **+ Create**
3. Configure:
   - **Name**: `weekly-security-updates` (example)
   - **Region**: Match your VM region (e.g., South Central US)
   - **Maintenance scope**: Guest (OS updates)
   - **Schedule**: Weekly on Sunday at 3 AM (example)
   - **Reboot setting**:
     - `IfRequired` - Reboot only if kernel/critical updates require it
     - `Never` - Never reboot (you'll manually restart later)
     - `Always` - Always reboot after updates
4. **Select updates**: Critical + Security
5. **Assign VMs**: Select VMs to include in this schedule
6. Click **Create**

**Best Practice for Production Servers:**
- **Reboot setting**: `Never` or `IfRequired`
- **Schedule**: Off-peak hours (3-5 AM on weekends)
- **Pre/Post scripts**: Optional - run verification scripts before/after

### Pre/Post Update Scripts

You can configure scripts to run before/after updates:

**Example pre-update script:**
```bash
#!/bin/bash
# Take a snapshot or notify monitoring system
echo "Starting update at $(date)" >> /var/log/update-log.txt
```

**Example post-update script:**
```bash
#!/bin/bash
# Run compliance verification
/etc/tfs/hardening/verify.sh
echo "Completed update at $(date)" >> /var/log/update-log.txt
```

Upload scripts to Azure Storage and configure them in **Maintenance Configuration** → **Pre/Post tasks**.

### Monitoring Update History

**View update history for a VM:**
1. Go to **Virtual Machines** → Select your VM → **Updates**
2. Click **Update history**
3. View:
   - Date/time of update runs
   - Updates installed
   - Reboot status
   - Success/failure status

**View logs on the server:**
```bash
# Update Manager agent logs
sudo cat /var/log/azure/Microsoft.CPlat.Core.LinuxPatchExtension/events.log

# APT update logs
sudo cat /var/log/apt/history.log
sudo cat /var/log/dpkg.log
```

### Manual Update Commands (SSH)

If you prefer to update via SSH:

```bash
# Update package lists
sudo apt update

# View available updates
sudo apt list --upgradable

# Install security updates only
sudo apt upgrade -y

# Install all updates (including non-security)
sudo apt full-upgrade -y

# Clean up old packages
sudo apt autoremove -y
sudo apt autoclean
```

**Check if reboot is needed:**
```bash
ls /var/run/reboot-required && cat /var/run/reboot-required.pkgs
```

### Update Best Practices

1. **Critical/Security updates**: Install within 7 days of release
2. **Test in staging first**: If you have dev/staging environments, test updates there first
3. **Schedule during low-traffic periods**: Use maintenance windows
4. **Verify after updates**: Run `/etc/tfs/hardening/verify.sh` after updates
5. **Monitor for issues**: Check application logs and error rates after updates
6. **Keep kernel updated**: Kernel updates require a reboot but are critical for security

### Excluding Packages from Updates

If a specific package causes issues, you can hold it:

```bash
# Hold a package (prevent updates)
sudo apt-mark hold <package-name>

# Example: Hold PHP version
sudo apt-mark hold php8.3-fpm

# View held packages
sudo apt-mark showhold

# Unhold a package
sudo apt-mark unhold <package-name>
```

**Warning:** Only hold packages temporarily. Holding security-critical packages (like `openssl`, `openssh-server`) creates vulnerabilities.

---

## SSH Key Management with Key Vault

SSH keys for managed VMs are backed up to **Azure Key Vault** during VM provisioning for disaster recovery and team access.

### Key Vault Overview

**Key Vault Name:** Typically `kv-tfs-<random-suffix>` or similar naming convention

**What's stored:**
- **Secret name**: `ssh-<username>-<servername>` (e.g., `ssh-svcops-vm-tfs-prd-001`)
- **Secret value**: The private SSH key (PEM format)
- **Tags**:
  - `Server`: VM name
  - `Username`: Key username
  - `CreatedBy`: Provisioning automation

### Accessing SSH Keys

**Required permissions:**
- **Key Vault Secrets User** (read-only)
- **Key Vault Secrets Officer** (read/write)

**Via Azure Portal:**
1. Go to **Azure Portal** → **Key Vaults** → Select your Key Vault
2. Click **Secrets** in the left menu
3. Search for your server name (e.g., `vm-tfs-prd-001`)
4. Click the secret → Click current version
5. Click **Show Secret Value** to view the private key
6. Copy the key and save to a local file (e.g., `~/.ssh/server-key`)

**Via Azure CLI:**
```bash
# Login to Azure
az login

# List all Key Vaults (optionally filter by tags if your infrastructure uses them)
az keyvault list -o table

# Get the key vault name
KV_NAME="kv-tfs-abc123xyz"

# List all SSH keys in the vault
az keyvault secret list --vault-name "$KV_NAME" --query "[].{Name:name}" -o table

# Download a specific SSH key
az keyvault secret show --vault-name "$KV_NAME" --name "ssh-svcops-vm-tfs-prd-001" --query "value" -o tsv > ~/.ssh/server-key

# Set correct permissions
chmod 600 ~/.ssh/server-key

# Use the key to SSH
ssh -i ~/.ssh/server-key svcops@<server-ip>
```

### Granting Key Vault Access to New Team Members

**Via Azure Portal:**
1. Go to **Key Vaults** → Select the TFS Key Vault
2. Click **Access control (IAM)** in the left menu
3. Click **+ Add** → **Add role assignment**
4. Select role:
   - **Key Vault Secrets User** (read-only, recommended for most users)
   - **Key Vault Secrets Officer** (read/write, for administrators)
5. Click **Next**
6. Click **+ Select members**
7. Search for the user's email or name
8. Click **Select** → **Review + assign**

**Via Azure CLI:**
```bash
# Get the user's Object ID
USER_EMAIL="newuser@company.com"
USER_OBJECT_ID=$(az ad user show --id "$USER_EMAIL" --query id -o tsv)

# Get the Key Vault resource ID
KV_NAME="kv-tfs-abc123xyz"
KV_ID=$(az keyvault show --name "$KV_NAME" --query id -o tsv)

# Grant read access
az role assignment create \
  --assignee "$USER_OBJECT_ID" \
  --role "Key Vault Secrets User" \
  --scope "$KV_ID"
```

### Adding Your Own SSH Keys to a VM

If you want to add your personal SSH key to a server:

**1. Generate a key pair (if you don't have one):**
```bash
ssh-keygen -t ed25519 -C "your-email@company.com"
```

**2. Copy your public key to the server:**
```bash
# Using an existing key to authenticate initially
ssh-copy-id -i ~/.ssh/id_ed25519.pub -o "IdentityFile ~/.ssh/server-key" svcops@<server-ip>
```

**3. Verify you can SSH with your key:**
```bash
ssh -i ~/.ssh/id_ed25519 svcops@<server-ip>
```

**4. (Optional) Back up your key to Key Vault:**
```bash
KV_NAME="kv-tfs-abc123xyz"
SECRET_NAME="ssh-yourname-<servername>"

az keyvault secret set \
  --vault-name "$KV_NAME" \
  --name "$SECRET_NAME" \
  --file ~/.ssh/id_ed25519 \
  --tags Server="<servername>" Username="yourname"
```

### Key Rotation Best Practices

**When to rotate SSH keys:**
- Employee leaves the company
- Key is suspected to be compromised
- Annual security review (optional, not required for SSH keys)

**How to rotate:**
1. Generate new SSH keys on your workstation
2. Add new public key to server: `ssh-copy-id -i ~/.ssh/new-key.pub svcops@<server-ip>`
3. Test new key: `ssh -i ~/.ssh/new-key svcops@<server-ip>`
4. Remove old key from server: Edit `~/.ssh/authorized_keys` and delete the old key line
5. Update Key Vault with new key (optional)
6. Securely delete old private key from your workstation

### Lost SSH Key Recovery

**If you lose your local SSH key:**

1. Download from Key Vault (see [Accessing SSH Keys](#accessing-ssh-keys) above)
2. Or use **Azure Serial Console** (emergency access):
   - Go to **Azure Portal** → **Virtual Machines** → Select your VM
   - Click **Serial console** in the left menu (under Support + troubleshooting)
   - Login with username/password (if configured) or use single-user mode
3. Or use **Azure Run Command**:
   - Go to **Virtual Machines** → Select your VM → **Run command**
   - Select **RunShellScript**
   - Add your new public key to `/home/svcops/.ssh/authorized_keys`

**Prevention:** Keep private keys backed up securely (Key Vault, password manager, encrypted USB drive).

---

## Troubleshooting Common Issues

### Server is Unreachable via SSH

**Symptoms:** `Connection timed out` or `Connection refused` when trying to SSH.

**Diagnosis:**
1. **Check VM is running:**
   ```bash
   az vm show -g <resource-group> -n <vm-name> --query "powerState" -o tsv
   ```
   Expected: `VM running`

2. **Check NSG allows SSH from your IP:**
   - Go to **Virtual Machines** → Select your VM → **Networking**
   - Verify inbound rule for port 22 allows your IP
   - Or temporarily add your IP to the NSG

3. **Check UFW on the server:**
   - Use **Azure Serial Console** to login
   - Run: `sudo ufw status`
   - Verify port 22 is allowed

**Resolution:**
- If VM is stopped: Start it via Azure Portal or `az vm start`
- If NSG blocks your IP: Add your IP to the NSG rules
- If UFW blocks SSH: `sudo ufw allow 22/tcp`
- If SSH service is down: `sudo systemctl start ssh`

### Compliance Score is Low

**Symptoms:** Verification script shows <90% compliance.

**Diagnosis:**
1. Run verification: `sudo /etc/tfs/hardening/verify.sh`
2. Review the report for ❌ **Failed** checks
3. Common issues:
   - SSH service not running
   - UFW not enabled
   - Fail2ban not running
   - Kernel parameters not applied

**Resolution:**
- Check service status: `sudo systemctl status <service-name>`
- Restart failed services: `sudo systemctl restart <service-name>`
- Review logs: `sudo journalctl -u <service-name>`

### Weekly Reports Not Uploading to Azure Blob

**Symptoms:** Reports are saved locally (`/var/log/hardening-reports/`) but not appearing in Azure Blob Storage.

**Diagnosis:**
1. **Check Managed Identity permissions:**
   ```bash
   # Get VM's principal ID
   az vm show -g <resource-group> -n <vm-name> --query identity.principalId -o tsv

   # Check role assignments
   az role assignment list --assignee <principal-id> --query "[?roleDefinitionName=='Storage Blob Data Contributor']"
   ```

2. **Check Azure CLI is installed:**
   ```bash
   ssh svcops@<server-ip>
   which az
   ```

3. **Test Managed Identity authentication:**
   ```bash
   az login --identity
   ```

**Resolution:**
- If Managed Identity missing permissions: Assign "Storage Blob Data Contributor" role to the VM's Managed Identity
- If Azure CLI missing: Install via `curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash`
- If cron job not running: Check `/var/spool/cron/crontabs/root` or `/etc/cron.weekly/` for scheduled job

### High CPU Usage After Updates

**Symptoms:** CPU usage is consistently high (>80%) after installing updates.

**Diagnosis:**
1. **Check running processes:**
   ```bash
   top
   # or
   htop
   ```

2. **Common culprits:**
   - `php-fpm` - Too many PHP workers, check `/etc/php/8.3/fpm/pool.d/www.conf`
   - `mysqld` - Slow queries, check slow query log
   - `node` - Laravel queue workers or npm processes

**Resolution:**
- **PHP-FPM tuning**: Adjust `pm.max_children` based on available RAM
- **MySQL tuning**: Run `mysqltuner` script for recommendations
- **Laravel queues**: Check Supervisor config for too many workers
- **If persistent**: Consider resizing VM to larger SKU

### Disk Space Running Low

**Symptoms:** `df -h` shows `/` partition >80% full.

**Diagnosis:**
1. **Find large directories:**
   ```bash
   sudo du -h --max-depth=1 / | sort -hr | head -20
   ```

2. **Common space consumers:**
   - `/var/log` - Application logs
   - `/var/lib/mysql` - Database files
   - `/home/forge` - Application code, vendor folders
   - `/tmp` - Temporary files

**Resolution:**
```bash
# Clean up old logs
sudo journalctl --vacuum-time=7d
sudo find /var/log -name "*.gz" -mtime +30 -delete

# Clean up APT cache
sudo apt autoclean
sudo apt autoremove -y

# Clean up old compliance reports (script keeps 30 days)
sudo find /var/log/hardening-reports -name "*.md" -mtime +30 -delete

# If still low: Expand disk in Azure Portal
```

### Expanding Disk Space

**In Azure Portal:**
1. Go to **Virtual Machines** → Select your VM
2. **Stop the VM** (required for disk expansion)
3. Go to **Disks** in the left menu
4. Click the OS disk name
5. Click **Size + performance**
6. Select a larger size (can only increase, not decrease)
7. Click **Resize**
8. **Start the VM**

**On the server (expand filesystem):**
```bash
# Check current size
df -h /

# Expand the partition (for Azure managed disks)
sudo growpart /dev/sda 1

# Resize the filesystem
sudo resize2fs /dev/sda1

# Verify new size
df -h /
```

---

## Quick Reference Commands

### Daily Operations
```bash
# Check server status
sudo systemctl status nginx php8.3-fpm mysql

# View application logs
sudo tail -f /var/log/nginx/error.log
sudo journalctl -u php8.3-fpm -f

# Check resource usage
htop
df -h
free -h
```

### Weekly Maintenance
```bash
# Run compliance check
sudo /etc/tfs/hardening/verify.sh

# Check for updates
sudo apt update && sudo apt list --upgradable

# Review failed login attempts
sudo fail2ban-client status sshd
```

### Monthly Tasks
```bash
# Review disk space trends
df -h

# Check audit logs
sudo aureport --summary

# Verify backups (if configured)
# Check Azure Backup or snapshot status in Portal
```

### Emergency Access
```bash
# Azure Serial Console (when SSH fails)
# Portal → VM → Serial console

# Azure Run Command (execute commands remotely)
# Portal → VM → Run command → RunShellScript

# Force restart (when server is hung)
# Portal → VM → Restart
```

---

## Additional Resources

- **Azure Update Manager Documentation**: https://learn.microsoft.com/en-us/azure/update-manager/
- **Key Vault RBAC Roles**: https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide
- **Laravel Forge Documentation**: https://forge.laravel.com/docs
- **Ubuntu Security Notices**: https://ubuntu.com/security/notices

---

**Last Updated:** January 2026
**Document Version:** 1.0
