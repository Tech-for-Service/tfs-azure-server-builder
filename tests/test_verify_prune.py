"""verify.sh's prune_remote_reports(), run in bash against a stubbed `az` CLI."""

import re
import shutil
import subprocess

import pytest

from conftest import ROOT

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")

HARNESS = r'''
check_info() { echo "INFO: $*"; }
check_warn() { echo "WARN: $*"; }
check_pass() { echo "PASS: $*"; }
TFS_STORAGE_ACCOUNT=acct
TFS_COMPLIANCE_CONTAINER=tfs-compliance-reports
TFS_SERVER_NAME=vm-trs-prd-001
# Stub: `az storage blob list` prints $COUNT names oldest first (as --query sorts them);
# `az storage blob delete` records the deleted name on fd 3 (verify.sh discards az's stdout).
exec 3>&1
az() {
    if [[ "$3" == "list" ]]; then
        [[ "${LIST_FAILS:-}" == 1 ]] && return 1
        for ((i = 1; i <= COUNT; i++)); do printf 'vm-trs-prd-001/compliance-%03d.md\n' "$i"; done
    elif [[ "$3" == "delete" ]]; then
        while [[ $# -gt 0 ]]; do [[ "$1" == --name ]] && echo "DELETED: $2" >&3; shift; done
    fi
}
'''


def _function_source():
    text = (ROOT / "scripts" / "verify.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"^prune_remote_reports\(\) \{\n.*?^\}\n", text, re.MULTILINE | re.DOTALL)
    assert m, "prune_remote_reports() not found in verify.sh"
    return m.group(0)


def _run(count, keep, list_fails=False):
    script = (HARNESS + _function_source() +
              f"COUNT={count}\nTFS_COMPLIANCE_KEEP='{keep}'\nLIST_FAILS={int(list_fails)}\nprune_remote_reports\n")
    result = subprocess.run([BASH, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    deleted = [line.split(": ", 1)[1] for line in result.stdout.splitlines() if line.startswith("DELETED: ")]
    return deleted, result.stdout


def test_deletes_oldest_beyond_limit():
    deleted, out = _run(95, 90)
    assert deleted == [f"vm-trs-prd-001/compliance-{i:03d}.md" for i in range(1, 6)]
    assert "PASS: Pruned 5" in out


@pytest.mark.parametrize("count", [0, 1, 90])
def test_nothing_deleted_at_or_under_limit(count):
    deleted, out = _run(count, 90)
    assert deleted == []
    assert f"Uploaded reports: {count}" in out


@pytest.mark.parametrize("keep", ["0", "abc", "-1", ""])
def test_invalid_limit_skips_pruning(keep):
    deleted, out = _run(5, keep)
    assert deleted == []
    assert "WARN:" in out


def test_list_failure_is_a_warning():
    deleted, out = _run(95, 90, list_fails=True)
    assert deleted == []
    assert "WARN: Could not list" in out
