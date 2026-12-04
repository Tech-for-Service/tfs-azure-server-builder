"""settings.yaml.example, data/*.json and config validation (tfs_builder/config.py)."""

import json
import re

import pytest

from tfs_builder.config import apply_config_defaults, validate_config_schema
from tfs_builder.constants import REGIONS_FILE, ARM_SKUS_FILE, VERSION
from tfs_builder.naming import WORKLOAD_RE


def test_example_matches_tool_version(example_config):
    assert example_config["schema_version"] == VERSION


def test_example_passes_schema_validation(example_config):
    assert validate_config_schema(example_config)


def test_example_workloads_are_valid_codes(example_config):
    codes = [s["code"] for s in example_config["scopes"]]
    assert codes and all(WORKLOAD_RE.match(c) for c in codes)
    assert len(codes) == len(set(codes))


def test_example_has_no_roles(example_config):
    # Schema v3 dropped server roles; the builder must not require them
    assert "roles" not in example_config
    assert "role_tag" not in example_config["tags"]


def test_nsg_priorities_unique_and_outside_reserved_range(example_config):
    priorities = [int(r["priority"]) for r in example_config["nsg"]["rules"]]
    assert len(priorities) == len(set(priorities))
    assert all(p >= 300 for p in priorities)


def test_defaults_fill_missing_sections():
    config = {"environments": []}
    assert apply_config_defaults(config)
    assert config["reports"]["compliance_keep"] == 90
    assert config["reports"]["local_packages_allowed"] == ["debsuryorg-archive-keyring"]
    assert config["patching"]["reboot_policy"] == "flag"
    assert config["defaults"]["vnet_address_space_ipv6"] == "auto"
    assert config["nsg"]["forge_ips"] and config["nsg"]["cloudflare_ips_v6"]


def test_defaults_keep_existing_values(config):
    config["reports"]["compliance_keep"] = 52
    assert apply_config_defaults(config)
    assert config["reports"]["compliance_keep"] == 52


@pytest.mark.parametrize("path,value", [
    (("reports", "compliance_keep"), 0),
    (("reports", "compliance_keep"), -5),
    (("reports", "compliance_keep"), "90"),
    (("reports", "compliance_keep"), True),
    (("reports", "local_packages_allowed"), "debsuryorg-archive-keyring"),
    (("reports", "local_packages_allowed"), ["Bad Name"]),
    (("reports", "local_packages_allowed"), ["pkg;rm -rf /"]),
    (("reports", "local_packages_allowed"), ['pkg"']),
    (("patching", "reboot_policy"), "sometimes"),
    (("patching", "upgrade_schedule"), "every sunday"),
    (("patching", "reboot_max_days"), 0),
    (("notifications", "webhook_url"), "http://example.com/hook"),
    (("notifications", "webhook_url"), 'https://example.com/"; rm -rf /'),
    (("defaults", "vnet_address_space_ipv6"), "fd12:3456:789a::/64"),
    (("defaults", "vnet_address_space_ipv6"), "10.0.0.0/16"),
])
def test_invalid_values_rejected(config, path, value):
    section, key = path
    config[section][key] = value
    assert not apply_config_defaults(config)


def test_cloudflare_lists_must_match_ip_version(config):
    config["nsg"]["cloudflare_ips"] = ["2400:cb00::/32"]
    assert not apply_config_defaults(config)


def test_older_minor_schema_loads(example_config):
    major = VERSION.split(".")[0]
    example_config["schema_version"] = f"{major}.0.0"
    assert validate_config_schema(example_config)


def test_older_major_schema_rejected(example_config):
    example_config["schema_version"] = "0.9.0"
    assert not validate_config_schema(example_config)


def test_missing_required_section_rejected(example_config):
    del example_config["scopes"]
    assert not validate_config_schema(example_config)


def test_regions_json():
    data = json.loads(REGIONS_FILE.read_text(encoding="utf-8"))
    regions = data["regions"]
    names = [r["name"] for r in regions]
    assert len(names) == len(set(names))
    assert data["_metadata"]["default"] in names
    assert any(r["enabled"] for r in regions)
    for r in regions:
        assert re.fullmatch(r"[a-z]{3}\d", r["tfs_code"]), r
        assert re.fullmatch(r"[A-Z]{2}", r["country"]), r
        assert r["display_name"] and r["location"]


def test_arm_skus_json():
    sizes = json.loads(ARM_SKUS_FILE.read_text(encoding="utf-8"))["vm_sizes"]
    assert sizes
    for s in sizes:
        assert s["code"].startswith("Standard_"), s
        assert s["vcpu"] > 0 and s["ram_gb"] > 0
        assert s["cost_month_usd"] >= 0
