"""NSG rules and dual-stack (IPv4 + IPv6) networking requests."""

import ipaddress

import pytest

from tfs_builder import prompts, resources


class Tracker:
    """Stands in for ApiCallTracker: records the request each create_* would send."""

    def __init__(self):
        self.calls = []

    def track_call(self, method, params):
        self.calls.append((method, params))

    @property
    def params(self):
        return self.calls[-1][1]["parameters"]


def _rules_by_name(rules):
    return {r["name"]: r for r in rules}


def test_nsg_placeholders_expanded(config):
    rules = _rules_by_name(prompts.build_nsg_rules(config, "203.0.113.5", cloudflare_mode=False))
    assert rules["SSH-Personal"]["source"] == "203.0.113.5"
    assert rules["SSH-Forge"]["source"] == ",".join(config["nsg"]["forge_ips"])
    assert rules["HTTP"]["source"] == "*" and rules["HTTPS"]["source"] == "*"
    assert not any("{" in r["source"] for r in rules.values())


def test_cloudflare_mode_adds_ipv6_twins(config):
    rules = prompts.build_nsg_rules(config, "203.0.113.5", cloudflare_mode=True)
    by_name = _rules_by_name(rules)
    for web in ("HTTP", "HTTPS"):
        v4 = by_name[f"{web}-Cloudflare"]
        v6 = by_name[f"{web}-Cloudflare-IPv6"]
        assert v4["source"] == ",".join(config["nsg"]["cloudflare_ips"])
        assert v6["source"] == ",".join(config["nsg"]["cloudflare_ips_v6"])
        assert v4["port"] == v6["port"]
    priorities = [int(r["priority"]) for r in rules]
    assert len(priorities) == len(set(priorities))
    # SSH rules untouched
    assert by_name["SSH-Personal"]["source"] == "203.0.113.5"


def test_ipv6_space_auto_is_unique_local():
    space, subnet = resources.resolve_ipv6_space("auto")
    net, snet = ipaddress.IPv6Network(space), ipaddress.IPv6Network(subnet)
    assert net.prefixlen == 48 and snet.prefixlen == 64
    assert net.subnet_of(ipaddress.IPv6Network("fd00::/8"))
    assert snet.subnet_of(net)
    assert resources.resolve_ipv6_space("auto")[0] != space  # random per VNet


def test_ipv6_space_fixed():
    assert resources.resolve_ipv6_space("fd12:3456:789a::/48") == ("fd12:3456:789a::/48", "fd12:3456:789a::/64")


def test_vnet_is_dual_stack(dry_run):
    t = Tracker()
    assert resources.create_vnet(None, "rg", "vnet", "snet", "eastus", "10.0.0.0/16", "10.0.0.0/24",
                                 "fd12:3456:789a::/48", "fd12:3456:789a::/64", {}, None, t)
    assert t.params["address_space"]["address_prefixes"] == ["10.0.0.0/16", "fd12:3456:789a::/48"]
    assert t.params["subnets"][0]["address_prefixes"] == ["10.0.0.0/24", "fd12:3456:789a::/64"]


def test_public_ipv4_has_tenant_scoped_dns_label(dry_run):
    t = Tracker()
    assert resources.create_public_ip(None, "rg", "pip-trs-prd-001-v4", "vm-trs-prd-001", "eastus", {}, None, t)
    assert t.params["public_ip_address_version"] == "IPv4"
    assert t.params["sku"] == {"name": "Standard"}
    assert t.params["public_ip_allocation_method"] == "Static"
    assert t.params["dns_settings"] == {"domain_name_label": "vm-trs-prd-001",
                                        "domain_name_label_scope": "TenantReuse"}


def test_public_ipv6_without_dns_label(dry_run):
    t = Tracker()
    assert resources.create_public_ip(None, "rg", "pip-trs-prd-001-v6", None, "eastus", {}, None, t,
                                      ip_version="IPv6")
    assert t.params["public_ip_address_version"] == "IPv6"
    assert "dns_settings" not in t.params


def test_nic_has_ipv4_and_ipv6_configs(dry_run):
    t = Tracker()
    assert resources.create_nic(None, "rg", "nic", "eastus", "subnet-id", "pip4-id", "pip6-id", "nsg-id", {}, None, t)
    configs = t.params["ip_configurations"]
    assert [(c["private_ip_address_version"], c["primary"], c["public_ip_address"]["id"]) for c in configs] == \
        [("IPv4", True, "pip4-id"), ("IPv6", False, "pip6-id")]


@pytest.mark.parametrize("bad", ["not-an-ip", "300.1.1.1"])
def test_ssh_ip_prompt_rejects_invalid(monkeypatch, config, bad):
    replies = iter([bad, "198.51.100.0/28"])
    monkeypatch.setattr(prompts, "get_current_public_ip", lambda cfg: None)
    monkeypatch.setattr(prompts, "prompt", lambda *a, **k: next(replies))
    monkeypatch.setattr(prompts, "prompt_yes_no", lambda *a, **k: False)
    monkeypatch.setattr(prompts, "clear_screen", lambda: None)
    monkeypatch.setattr(prompts, "print_status_bar", lambda *a, **k: None)

    class Log:
        def add_selection(self, *a): pass
        def add_warning(self, *a): pass

    user_ip, _ = prompts.configure_ssh_and_networking(config, {}, "vm-trs-prd-001", Log())
    assert user_ip == "198.51.100.0/28"
