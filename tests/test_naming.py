"""CAF server and resource naming (tfs_builder/naming.py) and instance selection."""

import pytest

from tfs_builder import naming, prompts


def test_server_name_pads_instance():
    assert naming.server_name("trs", "prd", 1) == "vm-trs-prd-001"
    assert naming.server_name("tfs", "dev", 42) == "vm-tfs-dev-042"


def test_resource_names_use_caf_abbreviations():
    names = naming.resource_names("vm-trs-prd-001")
    assert names == {
        "rg_name": "rg-trs-prd-001",
        "vnet_name": "vnet-trs-prd-001",
        "subnet_name": "snet-trs-prd-001",
        "nsg_name": "nsg-trs-prd-001",
        "ip_name": "pip-trs-prd-001-v4",
        "ip6_name": "pip-trs-prd-001-v6",
        "nic_name": "nic-trs-prd-001",
        "os_disk_name": "osdisk-trs-prd-001",
        "action_group_name": "ag-trs-prd-001",
    }


def test_resource_names_fit_azure_limits():
    # Longest possible name: 10-char workload. NIC/NSG/PIP limit is 80, RG 90, VM (Linux) 64.
    names = naming.resource_names(naming.server_name("a" * 10, "prd", 999))
    assert all(len(n) <= 64 for n in names.values())


def test_parse_caf_name():
    assert naming.parse_server_name("vm-trs-prd-012") == {
        "workload": "trs", "env": "prd", "instance": "012", "role": "", "region": "", "legacy": False,
    }


def test_parse_legacy_name():
    parsed = naming.parse_server_name("prd-cache-scu1-tfs-617")
    assert parsed["legacy"] is True
    assert (parsed["env"], parsed["role"], parsed["region"], parsed["workload"], parsed["instance"]) == \
        ("prd", "cache", "scu1", "tfs", "617")


@pytest.mark.parametrize("name", ["", "random-name", "vm-trs-prd-1", "vm-trs-prd-0001", "vm-1trs-prd-001"])
def test_parse_rejects_other_names(name):
    assert naming.parse_server_name(name) is None


@pytest.mark.parametrize("code", ["tfs", "ab", "trs2", "abcdefghij"])
def test_valid_workloads(code):
    assert naming.WORKLOAD_RE.match(code)


@pytest.mark.parametrize("code", ["a", "abcdefghijk", "1abc", "TRS", "t-rs", "t_rs", ""])
def test_invalid_workloads(code):
    assert not naming.WORKLOAD_RE.match(code)


def test_next_instance_fills_gaps():
    assert naming.next_instance([]) == 1
    assert naming.next_instance([1, 2, 4]) == 3
    assert naming.next_instance(range(1, 10)) == 10


def test_next_instance_exhausted():
    with pytest.raises(ValueError):
        naming.next_instance(range(1, naming.MAX_INSTANCE + 1))


class _Log:
    def add_selection(self, *args):
        pass


def _select(monkeypatch, answers, used):
    replies = iter(answers)
    monkeypatch.setattr(prompts, "prompt", lambda *a, **k: next(replies))
    monkeypatch.setattr(prompts, "clear_screen", lambda: None)
    monkeypatch.setattr(prompts, "print_status_bar", lambda *a, **k: None)
    return prompts.select_instance({}, {"code": "trs"}, {"code": "prd"}, used, _Log())


def test_select_instance_accepts_suggestion(monkeypatch):
    assert _select(monkeypatch, [""], {"trs-prd": [1, 2]}) == (3, "vm-trs-prd-003")


def test_select_instance_rejects_taken_and_out_of_range(monkeypatch):
    # 2 is taken, 0 and 1000 are out of range, "x" is not a number; 7 is accepted
    assert _select(monkeypatch, ["2", "0", "1000", "x", "7"], {"trs-prd": [1, 2]}) == (7, "vm-trs-prd-007")


def test_select_instance_counts_per_workload_and_env(monkeypatch):
    # Numbers used by other workloads or environments don't matter
    assert _select(monkeypatch, [""], {"trs-dev": [1], "tfs-prd": [1]}) == (1, "vm-trs-prd-001")
