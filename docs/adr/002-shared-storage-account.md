# ADR 002: Shared Storage Account for Compliance Reports

## Status
Accepted

## Context
Each VM deployment needs to store hardening and compliance reports in Azure Blob Storage. We had two architectural options:

1. Create a dedicated storage account per VM
2. Create a shared storage account per scope/region

Creating individual storage accounts per VM would result in:
- High Azure costs (storage accounts have minimum charges ~$0.50/month each)
- Management overhead (100+ storage accounts for large deployments)
- Scattered compliance data across many accounts
- Difficult compliance auditing and reporting

## Decision
We use a **shared storage account** per **subscription + scope** combination, tagged with `TFSManaged: true` and `Scope: {scope_code}`.

### Scope Isolation
Storage accounts are isolated by scope (organization/client identifier):
- **Same subscription + same scope** (e.g., "TTG") → All servers share one storage account
- **Same subscription + different scope** (e.g., "TRP") → Separate storage account
- **Environment doesn't matter** → dev/stg/prd servers within the same scope share storage

**Example:**
- Subscription A, Scope "TTG", Environment "dev" → Storage Account: `tfsa3b5c7...` (tagged `Scope: TTG`)
- Subscription A, Scope "TTG", Environment "prd" → **Same storage account** `tfsa3b5c7...`
- Subscription A, Scope "TRP", Environment "prd" → **Different storage account** `tfsm9n8p7...` (tagged `Scope: TRP`)

### Naming Convention
Storage accounts are named using a simple pattern that maximizes uniqueness:
```
tfs{21 random lowercase alphanumeric characters}
Example: tfsa3b5c7d9e1f2g4h6i8j0k
```

**Rationale**: Azure storage account names are highly restrictive (3-24 chars, lowercase alphanumeric only, globally unique). Rather than trying to embed semantic information (scope, region, purpose) into the limited namespace, we:
- Use the full 24-character limit for maximum randomness (lowest collision probability)
- Store all semantic information in Azure **tags** (scope, region, purpose, `TFSManaged: true`)
- Keep the name generation logic simple with no edge cases

Storage account structure:
```
Storage Account: tfsa3b5c7d9e1f2g4h6i8j0k (name is opaque, tags contain metadata)
├── Container: tfs-hardening-reports/
│   ├── prd-app-scu-tfs-617/
│   │   ├── deployment-prd-app-scu-tfs-617-20250115-143022.md
│   │   ├── hardening-prd-app-scu-tfs-617-20250115-150000.txt
│   ├── prd-db-scu-tfs-618/
│   │   └── ...
├── Container: tfs-compliance-reports/
│   ├── prd-app-scu-tfs-617/
│   │   ├── compliance-prd-app-scu-tfs-617-20250115-120000.txt
│   │   ├── compliance-prd-app-scu-tfs-617-20250122-120000.txt
```

VMs access storage using their **Managed Identity** with "Storage Blob Data Contributor" role assigned to the specific storage account.

## Consequences

### Positive
- **Cost efficiency**: Share storage account costs across all VMs in scope (~$0.50/month total vs $50+/month for 100 VMs)
- **Centralized compliance**: All reports for a scope in one location
- **Easy auditing**: Compliance officers can review all servers from single storage account
- **Simplified lifecycle management**: Single lifecycle policy applies retention rules
- **Better organization**: Reports grouped by server in blob virtual directories
- **No credential management**: VMs use Managed Identity (no keys/SAS tokens on servers)

### Negative
- **Shared resource dependency**: If storage account is deleted, all VMs in scope lose report upload capability
- **Permission scope**: VMs have write access to entire storage account (mitigated by RBAC at container level in future)
- **Naming conflicts**: Must ensure server names are unique (already enforced by ID system)

### Mitigation
- `TFSManaged: true` tag makes it easy to identify and protect these shared resources
- Storage account is created in separate resource group (`rg-infra-shared`) from VMs
- Lifecycle policy prevents unbounded growth (5-year retention on compliance reports)
- Builder script checks for existing storage accounts before creating new ones

## Alternatives Considered

### 1. One storage account per VM
**Rejected** - High cost ($50+/month for 100 VMs) and management overhead

### 2. One global storage account for all scopes
**Rejected** - Would mix dev/staging/production data; violates separation of concerns

### 3. Log Analytics Workspace instead of Blob Storage
**Rejected** - More expensive (~$2.30/GB ingestion) and overkill for simple compliance reports

### 4. No storage, only local files
**Rejected** - Reports would be lost if VM is deleted; no centralized compliance auditing

## References
- `azure-server-builder.py:1343` - `create_reports_storage()` function
- `azure-server-builder.py:58-60` - Container name constants
- `scripts/verify.sh` - Report upload logic
- Azure Storage pricing: https://azure.microsoft.com/en-us/pricing/details/storage/blobs/
