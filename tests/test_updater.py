"""--update-scripts helpers: old and new server names, config.env backfill."""

from tfs_builder import updater


def test_role_only_from_legacy_names():
    assert updater._role_from_name("prd-cache-scu1-tfs-617") == "cache"
    assert updater._role_from_name("vm-trs-prd-001") == ""
    assert updater._role_from_name("something-else") == ""


def test_environment_from_tag_or_name(config):
    envs = {e["code"]: e for e in config["environments"]}
    env_tag = config["tags"]["environment_tag"]
    assert updater._environment_for(config, {}, "vm-trs-stg-003") == envs["stg"]
    assert updater._environment_for(config, {}, "prd-app-scu1-tfs-617") == envs["prd"]
    assert updater._environment_for(config, {env_tag: "Development"}, "unparseable") == envs["dev"]
    assert updater._environment_for(config, {}, "unparseable") == {}


def test_resource_group_from_id():
    vm_id = "/subscriptions/s/resourceGroups/rg-trs-prd-001/providers/Microsoft.Compute/virtualMachines/vm-trs-prd-001"
    assert updater._rg_from_id(vm_id) == "rg-trs-prd-001"


def test_update_script_backfills_new_settings(config):
    config["reports"]["compliance_keep"] = 52
    script = updater.build_update_script(config, config["environments"][0], "", run_verify=False)
    assert "add_default TFS_COMPLIANCE_KEEP 52" in script
    assert "add_default TFS_LOCAL_PKG_ALLOW debsuryorg-archive-keyring" in script
    assert "add_default TFS_REBOOT_POLICY" in script
    # Forge settings are never rewritten on existing servers
    assert "add_default FORGE_IPS" not in script
    assert "sha256sum -c" in script
    assert "verify.sh" not in script.split("--refresh-jobs", 1)[1]


def test_update_script_runs_verify_when_asked(config):
    script = updater.build_update_script(config, config["environments"][0], "", run_verify=True)
    assert "/etc/tfs/hardening/verify.sh" in script.split("--refresh-jobs", 1)[1]
