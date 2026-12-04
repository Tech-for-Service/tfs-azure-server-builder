"""Input validation, random names, script checksums and generated cloud-init."""

import hashlib
import re
import subprocess
import sys

import pytest

from tfs_builder.cloud_init import MANAGED_SCRIPTS, generate_tfs_cloud_init, generate_tfs_config, managed_settings
from tfs_builder.constants import SCRIPT_CHECKSUMS
from tfs_builder.storage import STORAGE_NAME_PREFIX, generate_storage_account_name
from tfs_builder.utils import compare_semver, parse_semver, validate_safe_identifier

from conftest import ROOT


@pytest.mark.parametrize("value", ["svcops", "azure_user", "vm-trs-prd-001"])
def test_safe_identifiers_accepted(value):
    assert validate_safe_identifier(value, "field") == value


@pytest.mark.parametrize("value", ["", "user; rm -rf /", "../etc", "a/b", "a\\b", "$(id)", "a b", "x" * 65])
def test_unsafe_identifiers_rejected(value):
    with pytest.raises(ValueError):
        validate_safe_identifier(value, "field")


def test_storage_account_name_format():
    names = {generate_storage_account_name() for _ in range(50)}
    assert len(names) == 50  # random suffix
    for name in names:
        assert len(name) == 24  # Azure maximum
        assert name.startswith(STORAGE_NAME_PREFIX)
        assert re.fullmatch(r"[a-z0-9]{3,24}", name)  # Azure storage name rules


def test_semver():
    assert parse_semver("1.3.0") == (1, 3, 0)
    assert parse_semver("1.3") is None
    assert compare_semver("1.2.9", "1.3.0") == -1
    assert compare_semver("1.3.0", "1.3.0") == 0
    assert compare_semver("2.0.0", "1.9.9") == 1


@pytest.mark.parametrize("name", MANAGED_SCRIPTS)
def test_pinned_checksums_match_scripts(name):
    # Hashes are over LF content, as served by GitHub
    data = (ROOT / "scripts" / name).read_bytes().replace(b"\r\n", b"\n")
    assert SCRIPT_CHECKSUMS[name] == hashlib.sha256(data).hexdigest(), \
        "Run: python tools/update-checksums.py"


def test_update_checksums_check_mode_passes():
    result = subprocess.run([sys.executable, str(ROOT / "tools" / "update-checksums.py"), "--check"],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def _tfs_config(config):
    env = config["environments"][0]
    storage = {"name": "sttfsreportsabc123def456", "url": "https://sttfsreportsabc123def456.blob.core.windows.net"}
    return generate_tfs_config("vm-trs-prd-001", storage, "sub-id", "svcops", config, env, "")


def test_cloud_init_verifies_every_script(config):
    script = generate_tfs_cloud_init(_tfs_config(config))
    for name in MANAGED_SCRIPTS:
        assert f'echo "{SCRIPT_CHECKSUMS[name]}  /etc/tfs/hardening/{name}" | sha256sum -c -' in script
    assert "chmod 600 /etc/tfs/hardening/config.env" in script
    # Checks run before the scripts are made executable
    assert script.index("sha256sum -c") < script.index("chmod +x")


def test_config_env_values_are_quote_safe(config):
    # config.env is sourced by bash as root: no value may break out of its quotes
    for key, value in managed_settings(config, config["environments"][0], ""):
        assert re.fullmatch(r"[A-Z0-9_]+", key)
        assert not any(c in value for c in '"`$\\'), (key, value)


def test_config_env_contents(config):
    text = _tfs_config(config)
    assert 'TFS_SERVER_NAME="vm-trs-prd-001"' in text
    assert 'TFS_COMPLIANCE_PATH="tfs-compliance-reports/vm-trs-prd-001"' in text
    assert 'TFS_COMPLIANCE_KEEP="90"' in text
    assert 'TFS_LOCAL_PKG_ALLOW="debsuryorg-archive-keyring"' in text
    assert 'REDIS_BIND_PRIVATE_IP="false"' in text
