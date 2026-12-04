# ADR 001: Keep TCP Forwarding Enabled (Accept OpenSSH Default)

## Status
Accepted

## Context
Laravel Forge servers often need to connect to remote databases, particularly Azure Database for MySQL/PostgreSQL or other cloud-hosted database services. These connections require SSH tunneling capabilities for secure database access from local development machines.

Without TCP forwarding enabled, developers cannot create SSH tunnels like:
```bash
ssh -L 3306:remote-db.mysql.database.azure.com:3306 user@forge-server
```

This limitation would significantly impact the developer experience and make database administration more difficult.

**Important**: `AllowTcpForwarding` defaults to `yes` in OpenSSH. Many hardening guides recommend setting it to `no` to reduce attack surface.

## Decision
We **explicitly keep the OpenSSH default** (`AllowTcpForwarding yes`) rather than hardening it to `no`.

This is documented (but not changed from default) in `scripts/setup.sh` during the SSH hardening phase.

## Consequences

### Positive
- Developers can create SSH tunnels for secure database access
- Standard workflows with database clients (TablePlus, MySQL Workbench, etc.) work seamlessly
- No additional VPN or bastion host infrastructure required
- Maintains compatibility with Laravel Forge's expected server capabilities

### Negative
- Slight increase in potential attack surface if SSH credentials are compromised
- Could be used for port forwarding to other internal resources

### Mitigation
- SSH access is restricted to:
  - Forge IP addresses (hardcoded in NSG rules)
  - User's personal IP address (detected at deployment time)
  - SSH key authentication only (password auth disabled)
- Fail2ban monitors SSH login attempts (3 failures = 24-hour ban)
- AllowAgentForwarding remains disabled (more dangerous than TCP forwarding)

## Alternatives Considered

### 1. Disable TCP Forwarding (Set to "no" for hardening)
**Rejected** - Many security hardening guides (CIS, DISA STIG) recommend `AllowTcpForwarding no` to minimize attack surface. However, this would break common developer workflows and database administration tasks that are essential for Laravel Forge servers.

### 2. Use Azure Bastion or VPN
**Rejected** - Adds significant cost (~$140/month for Bastion) and complexity for a capability that's standard in web server deployments

### 3. Allow only specific ports via PermitOpen
**Rejected** - Too restrictive and would require constant updates as database endpoints change

## References
- [SSH TCP Forwarding Documentation](https://man.openbsd.org/sshd_config#AllowTcpForwarding)
- Laravel Forge documentation on database tunneling
- `scripts/setup.sh` - SSH hardening section
