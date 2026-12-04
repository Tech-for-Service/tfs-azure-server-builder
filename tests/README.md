# Tests

```bash
pip install -r requirements-dev.txt
pytest                                   # all tests
pytest --cov=tfs_builder --cov-report=html
```

Tests never contact Azure and never read your `config/settings.yaml`: they use
`config/settings.yaml.example` (see `conftest.py`) and fake Azure clients.
`dry_run` sets `state.DRY_RUN`, under which the `create_*` functions only record
the request they would send.

| File | Covers |
|------|--------|
| `test_naming.py` | CAF names `vm-{workload}-{env}-{nnn}` and derived resource names, parsing of new and legacy names, workload code rules, instance numbering and the instance prompt |
| `test_config.py` | `settings.yaml.example` against the schema, `apply_config_defaults()` defaults and rejection of bad values, `data/regions.json` and `data/armSkus.json` structure |
| `test_security.py` | `validate_safe_identifier()`, storage account names, semver, pinned script checksums, cloud-init checksum verification, quote-safety of `config.env` values |
| `test_network.py` | NSG rule expansion (incl. Cloudflare IPv4 + IPv6 twins), IPv6 address space, dual-stack VNet / public IPs / NIC requests, tenant-scoped DNS label |
| `test_azure_lookups.py` | Server scan for instance numbers, one reports storage account per subscription (oldest wins) |
| `test_updater.py` | `--update-scripts` helpers: role/env from old and new names, config.env backfill, verify step |
| `test_verify_local_pkgs.py` | `verify.sh`'s `filter_local_pkgs()` (the `TFS_LOCAL_PKG_ALLOW` allowlist, wildcards) in bash |
| `test_verify_prune.py` | `verify.sh`'s `prune_remote_reports()` in bash with a stubbed `az` (skipped if bash isn't available) |

When you change behaviour, add or update the test next to it. After editing
anything in `scripts/`, run `python tools/update-checksums.py` or
`test_security.py` fails.
