# Post-Setup Guide

This guide helps you verify that all automation ran correctly after creating your first VM with the TFS Azure Server Builder.

## Table of Contents
- [Overview](#overview)
- [Phase 1: Post-Builder Setup](#phase-1-post-builder-setup)
- [Phase 2: Post-Cloud-Init Setup](#phase-2-post-cloud-init-setup)
- [Phase 3: Post-Forge Setup](#phase-3-post-forge-setup)
- [Phase 4: Post-Hardening Setup](#phase-4-post-hardening-setup)
- [Troubleshooting](#troubleshooting)

---

## Overview

The TFS Azure Server Builder workflow has 4 phases:

1. **Builder** - Creates Azure resources (VM, network, storage, etc.)
2. **Cloud-init** - Runs on first boot (updates system, writes config, downloads scripts)
3. **Forge** - Laravel Forge provisions the server (PHP, Nginx, MySQL, etc.)
4. **Hardening** - You manually run `/etc/tfs/hardening/setup.sh`

Each phase has specific setup steps and verification checks below.

---

## Phase 1: Post-Builder Setup

### What Just Happened
The Python builder script created Azure resources for your VM.

### Azure Portal Checks

#### 1. Resource Group
```bash
# Via Azure CLI
az group show --name rg-<workload>-<env>-<nnn> --output table
```

**Verify:**
- [ ] Resource group exists
- [ ] Location matches selected region
- [ ] Tags include: `Environment`, `Scope`, `Role`, `ManagedBy`, `InfraStandard`

#### 2. Virtual Machine
```bash
# Via Azure CLI
az vm show --resource-group rg-<workload>-<env>-<nnn> \
  --name <servername> --output json
```

**Verify:**
- [ ] VM is running (`powerState: "VM running"`)
- [ ] VM size matches what you selected
- [ ] OS disk size and type are correct
- [ ] Security features enabled:
  - [ ] `securityProfile.securityType: "TrustedLaunch"`
  - [ ] `securityProfile.uefiSettings.secureBootEnabled: true`
  - [ ] `securityProfile.uefiSettings.vTpmEnabled: true`
  - [ ] `securityProfile.encryptionAtHost: true`
- [ ] Managed Identity is enabled (`identity.type: "SystemAssigned"`)
- [ ] Tags match your selections

#### 3. Network Security Group (NSG)
```bash
# Via Azure CLI
az network nsg rule list \
  --resource-group rg-<workload>-<env>-<nnn> \
  --nsg-name nsg-<workload>-<env>-<nnn> --output table
```

**Verify:**
- [ ] HTTP (port 80) rule exists - priority 310
- [ ] HTTPS (port 443) rule exists - priority 320
- [ ] SSH-Personal (port 22) rule exists - priority 330, source = your IP
- [ ] SSH-Forge (port 22) rule exists - priority 340, source = Forge IPs

#### 4. Public IP Address and DNS Name
```bash
# Via Azure CLI
az network public-ip show \
  --resource-group rg-<workload>-<env>-<nnn> \
  --name pip-<servername> --output json
```

**Verify:**
- [ ] Public IP exists and is allocated
- [ ] SKU is `Standard`
- [ ] Allocation method is `Static`
- [ ] Note the IP address - you'll need it for Forge
- [ ] DNS name is configured (optional): `dnsSettings.fqdn`
  - Format: `<dns-label>.<region>.cloudapp.azure.com`
  - If not set and you want one, configure it:
    ```bash
    az network public-ip update \
      --resource-group rg-<workload>-<env>-<nnn> \
      --name pip-<servername> \
      --dns-name <unique-dns-label>
    ```

#### 5. Key Vault (SSH Keys)
```bash
# Via Azure CLI
az keyvault secret list --vault-name kv-<workload>-<random> --output table
```

**Verify:**
- [ ] Key Vault exists (name format: `kv-<workload>-<random>`)
- [ ] Contains two secrets for your server:
  - [ ] `<username>-<servername>-private`
  - [ ] `<username>-<servername>-public`
- [ ] Private key is also saved locally in `~/.ssh/tfs-azure-keys/`

#### 6. Shared Storage Account
```bash
# Via Azure CLI
az storage account show --name <storage-account-name> --output json

# List containers
az storage container list --account-name <storage-account-name> --output table
```

**Verify:**
- [ ] Storage account exists (name format: `sttfsreports<12-random-chars>`; older ones `tfs<21-random-chars>`), one per subscription
- [ ] Tagged with `TFSManaged: true`
- [ ] Located in `rg-infra-shared` resource group
- [ ] Contains containers:
  - [ ] `tfs-hardening-reports`
  - [ ] `tfs-compliance-reports`

#### 7. Managed Identity Permissions
```bash
# Get VM's principal ID first
VM_PRINCIPAL_ID=$(az vm show --resource-group rg-<workload>-<env>-<nnn> \
  --name <servername> --query identity.principalId -o tsv)

# Check role assignment
az role assignment list --assignee $VM_PRINCIPAL_ID --output table
```

**Verify:**
- [ ] VM has "Storage Blob Data Contributor" role on storage account
- [ ] Scope is the storage account resource ID

#### 8. Monitoring Alerts (if enabled)
```bash
# Via Azure CLI
az monitor metrics alert list \
  --resource-group rg-<workload>-<env>-<nnn> --output table
```

**Verify (if you enabled alerts):**
- [ ] Alert rules created for: CPU, Memory, Disk IOPS, VM Availability, Network
- [ ] Action group exists with your email address

---

## Phase 2: Post-Cloud-Init Setup

### What Just Happened
Cloud-init ran on first boot, updated the system, wrote TFS config, and downloaded scripts.

### SSH into Your VM
```bash
# Use the private key from ~/.ssh/tfs-azure-keys/
ssh -i ~/.ssh/tfs-azure-keys/<username>-<servername> \
  <username>@<public-ip>
```

### Verify Cloud-Init Completed

#### 1. Check cloud-init status
```bash
# Check if cloud-init finished
cloud-init status --long
```

**Expected output:**
```
status: done
```

**Verify:**
- [ ] Status is `done` (not `running` or `error`)
- [ ] Check completion marker: `ls -l /var/log/cloud-init-complete`

#### 2. Check cloud-init logs
```bash
# View cloud-init output
sudo cat /var/log/cloud-init-output.log

# Check for errors
sudo grep -i error /var/log/cloud-init-output.log
```

**Verify:**
- [ ] Log contains: "TFS cloud-init complete: config written, scripts downloaded and verified"
- [ ] No checksum verification errors
- [ ] No download errors

#### 3. Verify TFS configuration file
```bash
# Check config file exists
cat /etc/tfs/hardening/config.env
```

**Verify:**
- [ ] File exists and is readable
- [ ] Contains these variables:
  - [ ] `TFS_SERVER_NAME`
  - [ ] `TFS_STORAGE_ACCOUNT`
  - [ ] `TFS_STORAGE_URL`
  - [ ] `TFS_HARDENING_CONTAINER`
  - [ ] `TFS_COMPLIANCE_CONTAINER`
  - [ ] `TFS_HARDENING_REPORTS_DIR`
  - [ ] `TFS_COMPLIANCE_REPORTS_DIR`

#### 4. Verify hardening scripts downloaded
```bash
# Check scripts exist
ls -lh /etc/tfs/hardening/
```

**Verify:**
- [ ] `setup.sh` exists and is executable (`-rwxr-xr-x`)
- [ ] `verify.sh` exists and is executable (`-rwxr-xr-x`)
- [ ] `config.env` exists and is readable (`-rw-r--r--`)

#### 5. Verify system updates
```bash
# Check when system was last updated
stat /var/lib/apt/periodic/update-success-stamp

# Check for pending updates
sudo apt update && apt list --upgradable
```

**Verify:**
- [ ] System was updated during cloud-init (timestamp matches VM creation)
- [ ] No critical security updates pending

#### 6. Configure Ubuntu Pro / ESM (Optional but Recommended)
Ubuntu Pro provides Extended Security Maintenance (ESM) for packages beyond standard support.

```bash
# Check Ubuntu Pro status
sudo pro status

# If not attached, attach with your token
# Get free token for up to 5 machines: https://ubuntu.com/pro
sudo pro attach <your-token>

# Enable ESM services
sudo pro enable esm-infra
sudo pro enable esm-apps

# Verify ESM is active
sudo pro status
```

**Verify:**
- [ ] Ubuntu Pro is attached (or you've noted to do this later)
- [ ] ESM Infra enabled (extended security for main/restricted packages)
- [ ] ESM Apps enabled (extended security for universe packages)
- [ ] Check available updates: `sudo apt update && apt list --upgradable`
- [ ] ESM updates will show as `esm-infra` or `esm-apps` source

**Note:** Ubuntu Pro is free for personal use (up to 5 machines). For production servers, consider getting a token even if you don't attach immediately.

---

## Phase 3: Post-Forge Setup

### Running Forge Provisioning

**IMPORTANT:** Before running Forge's provisioning script, you must:

1. Switch to root with an interactive shell:
   ```bash
   sudo -i
   ```

2. Change to the `/tmp` directory:
   ```bash
   cd /tmp
   ```

3. Now download and run Forge's provisioning script as shown in the Forge UI

This ensures Forge's provisioning script runs in the correct environment with proper permissions.

### What Just Happened
You added the VM to Laravel Forge, and Forge provisioned the server with web stack components.

### Verify Forge Provisioning

#### 1. Check Forge user created
```bash
# Should be in /etc/passwd
grep forge /etc/passwd
```

**Verify:**
- [ ] `forge` user exists
- [ ] Home directory is `/home/forge`

#### 2. Check web server installed
```bash
# Check Nginx
nginx -v
sudo systemctl status nginx

# Check PHP
php -v
php-fpm8.3 -v  # or your PHP version
sudo systemctl status php8.3-fpm
```

**Verify:**
- [ ] Nginx is installed and running
- [ ] PHP and PHP-FPM are installed and running
- [ ] Versions match what Forge provisioned

#### 3. Check database (if installed)
```bash
# Check MySQL
mysql --version
sudo systemctl status mysql
```

**Verify:**
- [ ] MySQL is installed and running (if you selected database server)

#### 4. Check SSL/certificates
```bash
# Check if certbot/acme.sh installed
which certbot
which acme.sh
```

**Verify:**
- [ ] SSL tools are available for certificate management

#### 5. Check Forge directories
```bash
# Check default site structure
ls -la /home/forge/
ls -la /home/forge/default/
```

**Verify:**
- [ ] `/home/forge/` directory exists
- [ ] Default site directory created

---

## Phase 4: Post-Hardening Setup

### What Just Happened
You ran `/etc/tfs/hardening/setup.sh` to apply security hardening.

### Run Hardening Script
```bash
# Run as root
sudo /etc/tfs/hardening/setup.sh
```

Watch the output - it should show sections for:
1. Package installation
2. SSH hardening
3. UFW firewall
4. Fail2ban
5. Kernel hardening
6. Auditd
7. Weekly verification cron
8. Hardening report upload

### Verify Hardening Applied

#### 1. Check SSH hardening
```bash
# Check hardening config exists
sudo cat /etc/ssh/sshd_config.d/99-hardening.conf

# Verify SSH is still working and config is valid
sudo sshd -t
```

**Verify:**
- [ ] Hardening config file exists
- [ ] Contains: `PermitRootLogin no`
- [ ] Contains: `PasswordAuthentication no`
- [ ] Contains: `PubkeyAuthentication yes`
- [ ] Contains modern ciphers/KEX algorithms
- [ ] `AllowTcpForwarding yes` (needed for database tunnels)
- [ ] SSH config test passes (`sudo sshd -t` returns no errors)

#### 2. Check UFW firewall
```bash
# Check UFW status
sudo ufw status verbose
```

**Verify:**
- [ ] UFW is active
- [ ] Ports 22, 80, 443 are allowed
- [ ] Default policy: deny incoming, allow outgoing

#### 3. Check Fail2ban
```bash
# Check Fail2ban status
sudo systemctl status fail2ban

# Check SSH jail is active
sudo fail2ban-client status sshd
```

**Verify:**
- [ ] Fail2ban is active and running
- [ ] SSH jail is enabled
- [ ] Configuration: 3 failures = 24hr ban (default)

#### 4. Check kernel hardening
```bash
# Check sysctl hardening config
sudo cat /etc/sysctl.d/99-hardening.conf

# Verify settings are applied
sudo sysctl -a | grep -E 'net.ipv4.ip_forward|kernel.randomize_va_space'
```

**Verify:**
- [ ] Hardening config file exists
- [ ] IP forwarding disabled: `net.ipv4.ip_forward = 0`
- [ ] ASLR enabled: `kernel.randomize_va_space = 2`
- [ ] SYN cookies enabled: `net.ipv4.tcp_syncookies = 1`

#### 5. Check Auditd
```bash
# Check auditd status
sudo systemctl status auditd

# Check audit rules loaded
sudo auditctl -l
```

**Verify:**
- [ ] Auditd is active and running
- [ ] Audit rules are loaded (should show rules for sensitive files)
- [ ] Log retention configured for 90 days

#### 6. Check weekly verification cron
```bash
# Check cron job exists
sudo cat /etc/cron.weekly/hardening-verify

# Check it's executable
ls -l /etc/cron.weekly/hardening-verify
```

**Verify:**
- [ ] Cron file exists
- [ ] File is executable (`-rwxr-xr-x`)
- [ ] Points to `/etc/tfs/hardening/verify.sh`

#### 7. Check hardening report uploaded
```bash
# Check local report directory
ls -l /var/log/hardening-reports/

# Check Azure upload (requires az CLI configured)
az storage blob list \
  --account-name <storage-account> \
  --container-name tfs-hardening-reports \
  --prefix "$(hostname)/" \
  --output table
```

**Verify:**
- [ ] Local report created in `/var/log/hardening-reports/`
- [ ] Report uploaded to Azure Blob Storage
- [ ] Blob path: `tfs-hardening-reports/<servername>/hardening-<servername>-<timestamp>.md`

#### 8. Test managed identity Azure access
```bash
# Test if VM can access storage using managed identity
# This verifies the role assignment worked
az login --identity

az storage blob list \
  --account-name <storage-account> \
  --container-name tfs-hardening-reports \
  --auth-mode login \
  --output table
```

**Verify:**
- [ ] Managed identity login succeeds
- [ ] Can list blobs in hardening reports container
- [ ] No authentication errors

#### 9. Run verification script manually
```bash
# Run weekly verification script now to test it
sudo /etc/tfs/hardening/verify.sh
```

**Verify:**
- [ ] Script completes without errors
- [ ] Creates compliance report in `/var/log/hardening-reports/`
- [ ] Uploads report to `tfs-compliance-reports` container
- [ ] All compliance checks pass (green/OK status)

---

## Troubleshooting

### Cloud-Init Issues

**Problem:** Cloud-init status shows `error` or `degraded`

**Solution:**
```bash
# Check detailed error logs
sudo cat /var/log/cloud-init-output.log
sudo journalctl -u cloud-init -b

# Common issues:
# 1. Script checksum mismatch - scripts may have been updated
#    Fix: Update SCRIPT_CHECKSUMS in builder
# 2. Network timeout downloading scripts
#    Fix: Check GitHub connectivity, retry cloud-init
```

**Problem:** Scripts not downloaded or checksums failed

**Solution:**
```bash
# Manually download and verify
cd /etc/tfs/hardening/
sudo curl -fsSL -o setup.sh https://raw.githubusercontent.com/Tech-for-Service/tfs-azure-server-builder/main/scripts/setup.sh
sudo curl -fsSL -o verify.sh https://raw.githubusercontent.com/Tech-for-Service/tfs-azure-server-builder/main/scripts/verify.sh
sudo chmod +x setup.sh verify.sh

# Verify checksums manually
sha256sum setup.sh verify.sh
# Compare with SCRIPT_CHECKSUMS in builder
```

---

### Managed Identity Issues

**Problem:** Cannot upload reports to Azure Storage

**Solution:**
```bash
# 1. Verify managed identity is enabled
az vm show --resource-group rg-<workload>-<env>-<nnn> \
  --name <servername> --query identity

# 2. Check role assignment
VM_PRINCIPAL_ID=$(az vm show --resource-group rg-<workload>-<env>-<nnn> \
  --name <servername> --query identity.principalId -o tsv)

az role assignment list --assignee $VM_PRINCIPAL_ID --output table

# 3. If missing, add role manually
STORAGE_ID=$(az storage account show --name <storage-account> --query id -o tsv)
az role assignment create \
  --assignee $VM_PRINCIPAL_ID \
  --role "Storage Blob Data Contributor" \
  --scope $STORAGE_ID
```

---

### SSH Hardening Issues

**Problem:** Locked out of SSH after hardening

**Solution:**
- Use Azure Serial Console or Bastion to access VM
- Check `/etc/ssh/sshd_config.d/99-hardening.conf`
- Verify your user is in `AllowUsers` directive
- Check: `sudo sshd -t` for config errors
- Restart SSH: `sudo systemctl restart sshd`

**Problem:** SSH config test fails

**Solution:**
```bash
# Check for syntax errors
sudo sshd -t

# Common issues:
# - Duplicate AllowUsers directives (Forge + hardening)
# - Conflicting settings in main sshd_config
# - Invalid cipher/KEX algorithm names

# Temporarily disable hardening config
sudo mv /etc/ssh/sshd_config.d/99-hardening.conf /tmp/
sudo systemctl restart sshd
# Fix and restore
```

---

### Firewall Issues

**Problem:** Cannot access web server after UFW enabled

**Solution:**
```bash
# Check UFW rules
sudo ufw status verbose

# Ensure HTTP/HTTPS are allowed
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw reload

# If still blocked, check NSG rules in Azure Portal
```

---

### Fail2ban Issues

**Problem:** Accidentally banned yourself

**Solution:**
```bash
# Use Azure Serial Console to access VM
# Unban your IP
sudo fail2ban-client set sshd unbanip <your-ip>

# Or disable jail temporarily
sudo fail2ban-client stop sshd
```

---

### Report Upload Issues

**Problem:** Reports not uploading to Azure Storage

**Solution:**
```bash
# 1. Check managed identity login works
az login --identity

# 2. Test manual upload
echo "test" > /tmp/test.txt
az storage blob upload \
  --account-name <storage-account> \
  --container-name tfs-hardening-reports \
  --name test.txt \
  --file /tmp/test.txt \
  --auth-mode login

# 3. Check storage account firewall settings
az storage account show --name <storage-account> --query networkRuleSet

# 4. If firewall blocks VM, add network rule
az storage account network-rule add \
  --account-name <storage-account> \
  --vnet-name vnet-<workload>-<env>-<nnn> \
  --subnet default
```

---

## Quick Verification Script

Save this as `verify-first-vm.sh` and run it for a quick check:

```bash
#!/bin/bash
# Quick verification script for first VM

echo "=== Phase 2: Cloud-Init ==="
echo -n "Cloud-init complete: "
[[ -f /var/log/cloud-init-complete ]] && echo "✓" || echo "✗"

echo -n "Config file exists: "
[[ -f /etc/tfs/hardening/config.env ]] && echo "✓" || echo "✗"

echo -n "Scripts downloaded: "
[[ -x /etc/tfs/hardening/setup.sh ]] && echo "✓" || echo "✗"

echo -n "Ubuntu Pro attached: "
sudo pro status | grep -q "esm-infra.*enabled" && echo "✓" || echo "○ (optional)"

echo ""
echo "=== Phase 3: Forge ==="
echo -n "Forge user exists: "
id forge &>/dev/null && echo "✓" || echo "✗"

echo -n "Nginx running: "
systemctl is-active nginx &>/dev/null && echo "✓" || echo "✗"

echo -n "PHP running: "
pgrep php-fpm &>/dev/null && echo "✓" || echo "✗"

echo ""
echo "=== Phase 4: Hardening ==="
echo -n "SSH hardening: "
[[ -f /etc/ssh/sshd_config.d/99-hardening.conf ]] && echo "✓" || echo "✗"

echo -n "UFW active: "
sudo ufw status | grep -q "Status: active" && echo "✓" || echo "✗"

echo -n "Fail2ban running: "
systemctl is-active fail2ban &>/dev/null && echo "✓" || echo "✗"

echo -n "Auditd running: "
systemctl is-active auditd &>/dev/null && echo "✓" || echo "✗"

echo -n "Weekly cron exists: "
[[ -x /etc/cron.weekly/hardening-verify ]] && echo "✓" || echo "✗"

echo -n "Hardening report exists: "
[[ -n "$(ls -A /var/log/hardening-reports/ 2>/dev/null)" ]] && echo "✓" || echo "✗"

echo ""
echo "=== Managed Identity ==="
echo -n "Azure login works: "
az login --identity &>/dev/null && echo "✓" || echo "✗"
```

---

## Summary Checklist

Use this quick checklist for future VMs:

### After Builder Completes
- [ ] VM is running in Azure Portal
- [ ] Public IP allocated and DNS name configured (optional)
- [ ] NSG has 4 rules (HTTP, HTTPS, SSH-Personal, SSH-Forge)
- [ ] SSH keys in Key Vault
- [ ] Managed Identity role assigned
- [ ] Storage account exists with hardening/compliance containers

### After SSH Access
- [ ] Cloud-init completed (`/var/log/cloud-init-complete` exists)
- [ ] TFS config file exists (`/etc/tfs/hardening/config.env`)
- [ ] Scripts downloaded and executable
- [ ] Ubuntu Pro/ESM configured (recommended)

### After Forge Provisioning
- [ ] Forge user exists
- [ ] Nginx running
- [ ] PHP running
- [ ] Can access default site via HTTP

### After Hardening Script
- [ ] SSH hardening applied
- [ ] UFW active
- [ ] Fail2ban running
- [ ] Auditd running
- [ ] Weekly cron configured
- [ ] Hardening report uploaded to Azure
- [ ] Verification script runs successfully

---

## Next Steps

Once verification is complete:

1. **Document your server** - Note IP address, DNS name, credentials, purpose
2. **Configure DNS** (if not done):
   - Set Azure DNS label for easy access: `<server>.southcentralus.cloudapp.azure.com`
   - Or point your custom domain A record to the public IP
3. **Deploy your application** - Use Forge to deploy sites
4. **Set up monitoring** - Configure alert email if not done during creation
5. **Enable Ubuntu Pro/ESM** - Get extended security updates (free for 5 machines)
6. **Schedule maintenance** - Plan for weekly compliance review
7. **Test backups** - Verify your backup strategy works
8. **Security scan** - Run external security scan (nmap, SSL Labs, etc.)

---

**Questions or Issues?**

If you encounter issues not covered here, check:
- `docs/ARCHITECTURE.md` - System design details
- `docs/SCRIPTS.md` - Hardening script reference
- Azure logs and diagnostics in Azure Portal
- `/var/log/cloud-init-output.log` on the VM
