# GitHub Actions CI

## `test.yml` - Tests

Runs on every push and pull request to `main` and `develop`, and on demand
(**Actions → Tests → Run workflow**).

| Job | What it checks |
|-----|----------------|
| **Python tests** (3.11 and latest 3.x) | `tools/update-checksums.py --check` (pinned script SHA256s are current), then `pytest` over `tests/` with coverage. Coverage HTML is uploaded as an artifact from the 3.x run. |
| **Shellcheck** | Lints `scripts/*.sh`. Must be clean, warnings included. |
| **verify.sh smoke test** | `bash -n` on both scripts, then runs `verify.sh` on a plain Ubuntu runner with a mock `config.env`. Many checks FAIL by design (the runner isn't hardened); the job fails only if verify.sh crashes before writing a complete report. The report is uploaded as an artifact. |

None of the jobs contact Azure or need secrets.

## Status Badge

```markdown
![Tests](https://github.com/Tech-for-Service/tfs-azure-server-builder/actions/workflows/test.yml/badge.svg)
```

## Running the same checks locally

```bash
pip install -r requirements-dev.txt

python tools/update-checksums.py --check
pytest

# Shellcheck (pip-packaged binary works on Windows too)
pip install shellcheck-py
shellcheck scripts/*.sh
```

See `tests/README.md` for what the tests cover.
