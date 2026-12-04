# Hardening Scripts Reference

Detailed documentation for the server-side hardening scripts.

## Overview

| Script | Purpose | Run As | Frequency |
|--------|---------|--------|-----------|
| `setup.sh` | Apply all hardening | root | Once, after Forge (safe to rerun) |
| `verify.sh` | Check compliance, report, notify on FAIL | root | Weekly (cron) |
| `weekly-upgrade.sh` | Upgrade all packages | root | Weekly (cron), written by setup.sh |

All scripts read configuration from `/etc/tfs/hardening/config.env`.

## setup.sh

**Location:** `/etc/tfs/hardening/setup.sh`
**Run:** `sudo /etc/tfs/hardening/setup.sh`
**Idempotent:** Yes (safe to run multiple times)

### What It Does

| Step | Action | Files Created |
|------|--------|---------------|
| 1 | Install packages | - |
| 2 | SSH hardening | `/etc/ssh/sshd_config.d/99-hardening.conf` |
| 3 | UFW setup | UFW rules |
| 4 | Fail2ban config | `/etc/fail2ban/jail.local` |
| 5 | Kernel hardening | `/etc/sysctl.d/99-hardening.conf` |
| 6 | Auditd rules | `/etc/audit/rules.d/hardening.rules` |
| 7 | Redis hardening (if installed) | `/etc/redis/redis.conf`, `/etc/tfs/hardening/redis-password` |
| 8 | Daily security updates | `/etc/apt/apt.conf.d/20auto-upgrades`, `52tfs-unattended-upgrades` |
| 9 | Weekly upgrade job | `/etc/tfs/hardening/weekly-upgrade.sh`, `/etc/cron.d/tfs-weekly-upgrade` |
| 10 | Weekly verify job | `/etc/cron.weekly/hardening-verify` |
| 11 | Initial verify | Runs verify.sh |

`setup.sh --refresh-jobs` runs only steps 8-10. The builder's `--update-scripts`
uses it on existing servers, so it never changes SSH, firewall or Redis settings.

### Redis Hardening

Runs only when `/etc/redis/redis.conf` and a Redis service exist.

- `bind 127.0.0.1 -::1` and `protected-mode yes`. Cache-role servers
  (`REDIS_BIND_PRIVATE_IP=true`) also bind their private IP so app servers can reach them.
- If no `requirepass` is set and `REDIS_REQUIRE_PASSWORD=true`, setup.sh **asks** before
  generating one, because every site that uses Redis then needs `REDIS_PASSWORD` in its
  `.env`. Without a terminal it skips the password (set `TFS_REDIS_PASSWORD_CONFIRM=yes`
  to allow it non-interactively). The password is saved root-only in
  `/etc/tfs/hardening/redis-password`; an existing password is never changed.
- If Redis fails to restart, the previous config is restored.

### Patching

| Layer | What | When |
|-------|------|------|
| Ubuntu unattended-upgrades | Security updates from the Ubuntu archive | Daily |
| `weekly-upgrade.sh` | `apt-get upgrade --with-new-pkgs` across **all** repos (Forge's PHP, nginx, Redis, Node PPAs included). `--force-confold` keeps existing config files; packages are never removed | `TFS_UPGRADE_SCHEDULE` (default Sunday 03:30 UTC) |
| Azure Update Manager | Assessment only (`patch_mode: ImageDefault`) | Periodic |

The weekly job logs to `/var/log/tfs-upgrade.log`, records its result in
`/var/lib/tfs/last-upgrade.env` (read by verify.sh) and POSTs to the webhook if it fails.

Reboots follow `TFS_REBOOT_POLICY`:

- `flag` (default): no automatic reboot. verify.sh WARNs while a reboot is pending and
  FAILs (which sends a notification) after `TFS_REBOOT_MAX_DAYS` days.
- `auto`: reboot 2 minutes after the weekly upgrade when `/var/run/reboot-required` exists.

### Packages Installed

- `fail2ban` - Brute force protection
- `ufw` - Host firewall
- `auditd` - System auditing
- `azure-cli` - For blob uploads via Managed Identity

### SSH Hardening

Creates `/etc/ssh/sshd_config.d/99-hardening.conf`:

```
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers svcops forge
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
AllowTcpForwarding yes
AllowAgentForwarding no
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
LogLevel VERBOSE
```

**Why AllowTcpForwarding yes?** Needed for database tunnels (TablePlus, etc.).

### UFW Configuration

```
Default: deny incoming, allow outgoing
Allow: 22/tcp (SSH)
Allow: 80/tcp (HTTP)
Allow: 443/tcp (HTTPS)
```

### Fail2ban Configuration

Creates `/etc/fail2ban/jail.local`:

```ini
[DEFAULT]
bantime = 86400
findtime = 600
maxretry = 3

[sshd]
enabled = true
banaction = ufw

[nginx-http-auth]
enabled = true

[nginx-limit-req]
enabled = true
maxretry = 5
```

- 3 failed attempts in 10 minutes = 24 hour ban
- Uses UFW for banning (not iptables directly)

### Kernel Hardening

Creates `/etc/sysctl.d/99-hardening.conf`:

```
net.ipv4.ip_forward=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.all.accept_redirects=0
net.ipv4.tcp_syncookies=1
net.ipv4.tcp_max_syn_backlog=2048
net.ipv4.conf.all.rp_filter=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv6.conf.all.forwarding=0
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.all.accept_source_route=0
kernel.randomize_va_space=2
fs.suid_dumpable=0
kernel.dmesg_restrict=1
```

The IPv6 settings (plus their `default.` variants) cover dual-stack VMs.
`accept_ra` is left at its default on purpose: Azure delivers the IPv6 default
route by router advertisement, so disabling it breaks IPv6.

### Auditd Rules

Creates `/etc/audit/rules.d/hardening.rules`:

```
# Authentication files
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers

# SSH config
-w /etc/ssh/sshd_config -p wa -k sshd_config

# Privileged commands
-a always,exit -F path=/usr/bin/sudo -F perm=x -k privileged
-a always,exit -F path=/usr/bin/su -F perm=x -k privileged

# User management
-w /usr/sbin/useradd -p x -k user_modification
-w /usr/sbin/usermod -p x -k user_modification
-w /usr/sbin/userdel -p x -k user_modification
```

Retention: 90 days of logs.

## verify.sh

**Location:** `/etc/tfs/hardening/verify.sh`
**Run:** `sudo /etc/tfs/hardening/verify.sh`
**Scheduled:** Weekly via `/etc/cron.weekly/hardening-verify`

### What It Checks

| Section | Checks |
|---------|--------|
| System Info | Hostname, OS, kernel, uptime, Azure VM metadata |
| Encryption | SSE, Encryption at Host, Secure Boot, vTPM |
| SSH | Root disabled, password disabled, allowed users, ciphers |
| Firewall | UFW active, IPv6 filtering on (`IPV6=yes`), correct ports open, global IPv6 address(es) listed |
| Fail2ban | Service running, jail status, ban counts |
| Users | Sudo users, NOPASSWD entries, empty passwords, UID 0 |
| Kernel | All sysctl parameters applied (IPv6 ones WARN instead of FAIL on servers hardened before they were added) |
| Auditd | Service running, rule count |
| Services | Nginx, PHP-FPM, MySQL or MariaDB, PostgreSQL clusters, Redis, Supervisor |
| Patch status | Updates waiting (and how many are security), held packages, last weekly upgrade result/age, unattended-upgrades on, reboot pending (and for how long), repo files disabled / commented out / pointing at another Ubuntu release, installed packages with no update source (WARN, except those in `TFS_LOCAL_PKG_ALLOW`, which are INFO) |
| Versions & Redis | nginx, PHP CLI/FPM, Redis, Node, MySQL/MariaDB, PostgreSQL versions; Redis listening addresses and whether a password is required |

### Report Retention

After a successful upload, verify.sh lists this server's reports in the compliance
container (`<server-name>/compliance-*`) and deletes all but the newest
`TFS_COMPLIANCE_KEEP` (default 90, by upload time). A failed listing or delete is a WARN
and never blocks the run. The storage account's 5-year lifecycle rule still applies,
which cleans up reports of servers that no longer run verify.sh.

### Failure Notifications

When `TFS_ALERT_WEBHOOK_URL` is set, verify.sh POSTs JSON after the upload if any check
FAILed (including a failed upload):

```json
{"text": "[vm-tfs-prd-001] FAIL: 2 compliance check(s) failed\n- ...", "server": "...", "title": "...", "details": "..."}
```

The `text` field works as-is with Slack incoming webhooks; Teams / Power Automate flows can
read the fields and forward to email. Without a webhook, verify.sh writes a warning to the
report saying nobody is notified. A server that stops running verify.sh entirely sends
nothing; check report freshness in storage for that.

### Report Output

Plain text report saved to `/var/log/hardening-reports/`:

```
================================================================================
HARDENING VERIFICATION REPORT
================================================================================
Server: vm-tfs-prd-001
Date: 2025-12-18 03:00:01 UTC
--------------------------------------------------------------------------------

[SECTION] SYSTEM INFORMATION
Hostname: vm-tfs-prd-001
OS: Ubuntu 24.04.1 LTS
Kernel: 6.8.0-1234-azure
...

[SECTION] SSH CONFIGURATION
[PASS] Root login disabled
[PASS] Password authentication disabled
[PASS] Only approved users allowed: svcops forge
...

================================================================================
SUMMARY
================================================================================
Total Checks: 42
Passed: 40
Failed: 2
Compliance: 95%
================================================================================
```

### File Naming

```
/var/log/hardening-reports/
├── hardening-vm-tfs-prd-001-20251218-143022.txt   # From setup.sh (permanent)
├── compliance-vm-tfs-prd-001-20251218-150000.txt  # From verify.sh (weekly)
├── compliance-vm-tfs-prd-001-20251225-030001.txt  # Weekly checks
└── compliance-vm-tfs-prd-001-20260101-030001.txt
```

Format: `{type}-{hostname}-{YYYYMMDD-HHMMSS}.txt`

Local reports older than 30 days are automatically deleted by verify.sh.

### Azure Upload

Scripts upload reports using the VM's Managed Identity:

```bash
# Sources config for storage details
source /etc/tfs/hardening/config.env

# setup.sh uploads to hardening container (permanent)
az storage blob upload \
  --account-name "$TFS_STORAGE_ACCOUNT" \
  --container-name "$TFS_HARDENING_CONTAINER" \
  --name "$TFS_SERVER_NAME/hardening-${HOSTNAME}-${TIMESTAMP}.txt" \
  --file "/var/log/hardening-reports/hardening-${HOSTNAME}-${TIMESTAMP}.txt" \
  --auth-mode login

# verify.sh uploads to compliance container (keeps newest 90 per server)
az storage blob upload \
  --account-name "$TFS_STORAGE_ACCOUNT" \
  --container-name "$TFS_COMPLIANCE_CONTAINER" \
  --name "$TFS_SERVER_NAME/compliance-${HOSTNAME}-${TIMESTAMP}.txt" \
  --file "/var/log/hardening-reports/compliance-${HOSTNAME}-${TIMESTAMP}.txt" \
  --auth-mode login
```

## Configuration File

`/etc/tfs/hardening/config.env` is created by cloud-init during VM provisioning:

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

# Patching (from settings.yaml patching.*)
TFS_AUTO_UPGRADE="true"
TFS_UPGRADE_SCHEDULE="30 3 * * 0"
TFS_REBOOT_POLICY="flag"
TFS_REBOOT_MAX_DAYS="7"

# Redis (from settings.yaml redis.*; private-IP bind for the cache role)
ENABLE_REDIS_HARDENING="true"
REDIS_BIND="127.0.0.1 -::1"
REDIS_BIND_PRIVATE_IP="false"
REDIS_REQUIRE_PASSWORD="true"

# Notifications (from settings.yaml notifications.webhook_url)
TFS_ALERT_WEBHOOK_URL=""

# Uploaded compliance reports kept per server (settings.yaml reports.compliance_keep)
TFS_COMPLIANCE_KEEP="90"

# Packages with no apt source reported as INFO instead of WARN; * is a wildcard
# (settings.yaml reports.local_packages_allowed)
TFS_LOCAL_PKG_ALLOW="debsuryorg-archive-keyring"
```

Scripts source this file: `source /etc/tfs/hardening/config.env`. It is root-only (600)
because it can hold the webhook URL.

## Updating Scripts on Existing Servers

Servers download `setup.sh` and `verify.sh` once, at build time, pinned by the
builder's checksums. To roll a script change out to servers that already exist:

```bash
python tools/update-checksums.py              # after editing scripts/ - refresh the pins
git commit -am "..." && git push              # scripts must be on main before servers fetch them
python azure-server-builder.py --update-scripts --dry-run   # show what will run
python azure-server-builder.py --update-scripts             # pick servers: numbers, 'outdated' or 'all'
```

Through Azure Run Command (no SSH), each selected VM downloads the scripts and checks them
against the builder's pinned checksums, then installs them. It adds any config.env settings
the server predates and keeps existing values. It runs `setup.sh --refresh-jobs`, optionally
runs verify.sh, and sets the VM tag `TFSScripts` to the builder version. A checksum mismatch
leaves the server's scripts unchanged. Hardening changes (for example the Redis password)
still need a manual `sudo /etc/tfs/hardening/setup.sh`.

## Cron Jobs

| Job | File | When |
|-----|------|------|
| Weekly upgrade | `/etc/cron.d/tfs-weekly-upgrade` → `/etc/tfs/hardening/weekly-upgrade.sh` | `TFS_UPGRADE_SCHEDULE` (default `30 3 * * 0`) |
| Weekly verify | `/etc/cron.weekly/hardening-verify` → `/etc/tfs/hardening/verify.sh` | cron.weekly (Sunday ~06:47) |

The upgrade runs first so the weekly report reflects it.

## Manual Commands

```bash
# Apply hardening (one-time)
sudo /etc/tfs/hardening/setup.sh

# Run verification manually
sudo /etc/tfs/hardening/verify.sh

# View latest report
cat /var/log/hardening-reports/$(ls -t /var/log/hardening-reports/*.txt | head -1)

# Check fail2ban status
sudo fail2ban-client status sshd

# Check UFW status
sudo ufw status verbose

# Check auditd rules
sudo auditctl -l

# Unban an IP
sudo fail2ban-client set sshd unbanip <IP>

# View recent audit events
sudo ausearch -ts recent
```

## Troubleshooting

### Upload Fails: "Managed Identity authentication failed"

```bash
# Check Managed Identity is enabled
curl -H "Metadata:true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/"

# Check role assignment
az role assignment list --assignee $(curl -s -H "Metadata:true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01" | jq -r '.compute.vmId')
```

### SSH Locked Out

1. Use Azure Serial Console (Portal → VM → Serial Console)
2. Or use "Reset password" blade to add recovery key
3. Edit `/etc/ssh/sshd_config.d/99-hardening.conf`
4. Restart SSH: `systemctl restart sshd`

### Fail2ban Not Banning

```bash
# Check service status
sudo systemctl status fail2ban

# Check jail status
sudo fail2ban-client status sshd

# Check logs
sudo tail -f /var/log/fail2ban.log
```

### UFW Blocking Something

```bash
# Check status
sudo ufw status verbose

# Add port temporarily
sudo ufw allow <port>/tcp

# Check logs
sudo tail -f /var/log/ufw.log
```

## Design Decisions

### Why No AIDE?

AIDE (file integrity monitoring) generates too many false positives on active deployment servers. Every deploy triggers alerts. The noise makes it useless.

### Why Local Weekly Upgrades Instead of Azure AutomaticByPlatform?

With `patch_mode: ImageDefault`, Azure only *assesses*; it installs nothing. Switching to
`AutomaticByPlatform` would install only Ubuntu-archive security/critical updates (not the
PHP, nginx, Redis and Node packages Forge installs from other repos) and reboot on Azure's
schedule. The local weekly job covers every repo and leaves reboots to `TFS_REBOOT_POLICY`.

### Why 90-Day Auditd Retention?

Balance between forensics capability and disk space. 90 days covers most incident investigation windows.

### Why AllowTcpForwarding?

Database tools like TablePlus use SSH tunnels. Disabling TCP forwarding breaks this common workflow.

