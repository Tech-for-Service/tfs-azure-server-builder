"""Subscription scans with fake Azure clients: server numbering and reports storage."""

from datetime import datetime, timezone
from types import SimpleNamespace

from tfs_builder import azure_setup, storage


def _vm(name, tags):
    return SimpleNamespace(name=name, tags=tags)


def test_scan_counts_only_caf_names_per_workload_and_env(monkeypatch, config):
    infra = config["tags"]["infra_standard_tag"]
    vms = [
        _vm("vm-trs-prd-001", {infra: "v3"}),
        _vm("vm-trs-prd-003", {infra: "v3"}),
        _vm("vm-trs-dev-001", {infra: "v3"}),
        _vm("prd-app-scu1-trs-617", {infra: "v2"}),   # legacy: separate namespace
        _vm("vm-trs-prd-002", None),                   # not builder-managed
    ]

    class Compute:
        def __init__(self, *a):
            self.virtual_machines = SimpleNamespace(list_all=lambda: vms)

    monkeypatch.setattr(azure_setup, "ComputeManagementClient", Compute)
    used = azure_setup.scan_existing_servers(None, "sub", config)
    assert used == {"trs-prd": [1, 3], "trs-dev": [1]}


def _account(name, created, tags):
    return SimpleNamespace(name=name, id=f"/subscriptions/s/resourceGroups/rg-infra-shared/providers/"
                                         f"Microsoft.Storage/storageAccounts/{name}",
                           creation_time=created, tags=tags)


def _fake_storage(monkeypatch, accounts):
    class Client:
        def __init__(self, *a):
            self.storage_accounts = SimpleNamespace(list=lambda: accounts)

    monkeypatch.setattr(storage, "StorageManagementClient", Client)


def test_one_reports_account_per_subscription_oldest_wins(monkeypatch):
    t = lambda y: datetime(y, 1, 1, tzinfo=timezone.utc)  # noqa: E731
    _fake_storage(monkeypatch, [
        _account("tfsnewer", t(2025), {"TFSManaged": "true", "Scope": "ttg"}),
        _account("tfsolder", t(2023), {"TFSManaged": "true", "Scope": "trs"}),
        _account("unrelated", t(2020), {"Owner": "someone"}),
        _account("untagged", t(2019), None),
    ])
    found = storage.find_existing_reports_storage(None, "sub")
    assert found["name"] == "tfsolder"  # any workload's account is reused
    assert found["url"] == "https://tfsolder.blob.core.windows.net"


def test_no_reports_account(monkeypatch):
    _fake_storage(monkeypatch, [_account("unrelated", None, {"Owner": "x"})])
    assert storage.find_existing_reports_storage(None, "sub") is None


def test_dry_run_storage_placeholder(dry_run):
    info = storage.setup_verification_storage(None, "sub", "eastus")
    assert info["name"].startswith(storage.STORAGE_NAME_PREFIX)
    assert "/resourceGroups/rg-infra-shared/" in info["id"]
