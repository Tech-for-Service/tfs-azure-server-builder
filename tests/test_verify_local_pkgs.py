"""verify.sh's filter_local_pkgs(): the TFS_LOCAL_PKG_ALLOW allowlist, run in bash."""

import re
import shutil
import subprocess

import pytest

from conftest import ROOT

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _function_source():
    text = (ROOT / "scripts" / "verify.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"^filter_local_pkgs\(\) \{\n.*?^\}\n", text, re.MULTILINE | re.DOTALL)
    assert m, "filter_local_pkgs() not found in verify.sh"
    return m.group(0)


def _filter(want, allow, pkgs, cwd=None):
    script = ("set -euo pipefail\n" + _function_source() +
              f"TFS_LOCAL_PKG_ALLOW='{allow}'\nfilter_local_pkgs {want} {' '.join(pkgs)}\n")
    result = subprocess.run([BASH, "-c", script], capture_output=True, text=True, cwd=cwd)
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


PKGS = ["debsuryorg-archive-keyring", "custom-tool", "nodesource-keyring"]


def test_default_allows_sury_keyring_only():
    assert _filter("allowed", "debsuryorg-archive-keyring", PKGS) == ["debsuryorg-archive-keyring"]
    assert _filter("other", "debsuryorg-archive-keyring", PKGS) == ["custom-tool", "nodesource-keyring"]


def test_wildcard():
    assert _filter("allowed", "*-keyring", PKGS) == ["debsuryorg-archive-keyring", "nodesource-keyring"]
    assert _filter("other", "*-keyring", PKGS) == ["custom-tool"]


def test_empty_allowlist_allows_nothing():
    assert _filter("allowed", "", PKGS) == []
    assert _filter("other", "", PKGS) == PKGS


def test_no_packages():
    assert _filter("allowed", "*", []) == []
    assert _filter("other", "*", []) == []


def test_wildcard_not_expanded_against_files(tmp_path):
    # A file matching the pattern in the cwd must not replace the pattern itself
    (tmp_path / "zz-keyring").write_text("")
    assert _filter("allowed", "*-keyring", PKGS, cwd=tmp_path) == ["debsuryorg-archive-keyring", "nodesource-keyring"]
