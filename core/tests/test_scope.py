from datetime import datetime, timezone

import pytest

from turboharness.policy.scope import (
    ActionClass as A,
    ScopeConfig,
    ScopeEngine,
    Tier,
    Verdict as V,
    parse_target,
)


def engine(**extra) -> ScopeEngine:
    base = {
        "engagement": "t",
        "in_scope": {"cidrs": ["10.20.0.0/16"], "domains": ["*.app.client.com", "portal.client.com"]},
        "excluded": {"cidrs": ["10.20.99.0/24", "10.20.5.7/32"], "domains": ["payroll.app.client.com"]},
        "auth_dependency": {"domains": ["login.microsoftonline.com"], "cidrs": ["10.20.1.10/32"]},
        "third_party_infra": {"domains": ["*.cloudflare.com"], "cidrs": ["104.16.0.0/13"]},
    }
    kill = extra.pop("kill", lambda: False)
    clock = extra.pop("clock", lambda: datetime(2026, 12, 3, tzinfo=timezone.utc))
    base.update(extra)
    return ScopeEngine(ScopeConfig.model_validate(base), kill_switch=kill, clock=clock)


def verdict(e: ScopeEngine, target: str, action: A) -> tuple[Tier, V]:
    d = e.evaluate(target, action)
    return d.tier, d.verdict


def test_in_scope_matrix():
    e = engine()
    assert verdict(e, "10.20.3.4", A.active_safe) == (Tier.in_scope, V.allow)
    assert verdict(e, "10.20.3.4", A.intrusive) == (Tier.in_scope, V.ask)
    assert verdict(e, "10.20.3.4", A.destructive) == (Tier.in_scope, V.deny)


def test_excluded_beats_in_scope():
    e = engine()
    for action in A:
        assert verdict(e, "10.20.99.15", action) == (Tier.excluded, V.deny)
    assert verdict(e, "10.20.5.7", A.passive) == (Tier.excluded, V.deny)
    assert e.evaluate("10.20.99.15", A.passive).rule == "excluded:10.20.99.0/24"


def test_unknown_asks_for_active_and_denies_intrusive():
    e = engine()
    assert verdict(e, "8.8.8.8", A.passive) == (Tier.unknown, V.allow)
    assert verdict(e, "8.8.8.8", A.active_safe) == (Tier.unknown, V.ask)
    assert verdict(e, "8.8.8.8", A.intrusive) == (Tier.unknown, V.deny)


def test_sso_can_be_traversed_but_not_tested():
    e = engine()
    assert verdict(e, "login.microsoftonline.com", A.auth_traverse) == (Tier.auth_dependency, V.allow)
    assert verdict(e, "login.microsoftonline.com", A.active_safe) == (Tier.auth_dependency, V.deny)
    # more specific entry inside an in-scope range wins
    assert verdict(e, "10.20.1.10", A.active_safe) == (Tier.auth_dependency, V.deny)
    assert verdict(e, "10.20.1.11", A.active_safe) == (Tier.in_scope, V.allow)


def test_cdn_is_never_targeted_directly():
    e = engine()
    assert verdict(e, "edge.cloudflare.com", A.active_safe) == (Tier.third_party_infra, V.deny)
    assert verdict(e, "104.16.1.1", A.active_safe) == (Tier.third_party_infra, V.deny)
    assert verdict(e, "104.16.1.1", A.passive) == (Tier.third_party_infra, V.allow)


def test_domain_wildcards():
    e = engine()
    assert verdict(e, "api.app.client.com", A.active_safe) == (Tier.in_scope, V.allow)
    assert verdict(e, "Portal.Client.com.", A.active_safe) == (Tier.in_scope, V.allow)
    # wildcard does not match the bare suffix, nor a look-alike
    assert verdict(e, "app.client.com", A.active_safe)[0] is Tier.unknown
    assert verdict(e, "evilapp.client.com", A.active_safe)[0] is Tier.unknown
    assert verdict(e, "app.client.com.evil.net", A.active_safe)[0] is Tier.unknown
    assert verdict(e, "payroll.app.client.com", A.passive) == (Tier.excluded, V.deny)


def test_partition_trims_exclusions_and_out_of_scope():
    e = engine()
    part = e.partition("10.20.98.0/23", A.active_safe)
    assert part.networks(V.allow) == ["10.20.98.0/24"]
    assert part.networks(V.deny) == ["10.20.99.0/24"]

    part = e.partition("10.20.5.0/29", A.active_safe)
    assert "10.20.5.7/32" in part.networks(V.deny)
    assert sorted(part.networks(V.allow)) == ["10.20.5.0/30", "10.20.5.4/31", "10.20.5.6/32"]

    part = e.partition("10.16.0.0/12", A.active_safe)  # much wider than scope
    assert "10.20.99.0/24" in part.networks(V.deny)
    assert part.networks(V.ask)  # the unknown remainder
    allowed = part.networks(V.allow)
    assert allowed and all(a.startswith("10.20.") for a in allowed)


def test_partition_covers_request_exactly():
    import ipaddress

    e = engine()
    part = e.partition("10.20.0.0/16", A.active_safe)
    total = sum(ipaddress.ip_network(p.network).num_addresses for p in part.pieces)
    assert total == 65536
    assert e.evaluate("10.20.0.0/16", A.active_safe).verdict is V.deny  # worst part


def test_window():
    late = lambda: datetime(2027, 1, 1, tzinfo=timezone.utc)
    e = engine(window={"not_after": "2026-12-19T18:00:00+00:00"}, clock=late)
    d = e.evaluate("10.20.3.4", A.active_safe)
    assert (d.verdict, d.rule) == (V.deny, "window")
    assert e.evaluate("10.20.3.4", A.passive).verdict is V.allow
    assert e.partition("10.20.3.0/24", A.active_safe).networks(V.allow) == []


def test_kill_switch_denies_everything():
    e = engine(kill=lambda: True)
    assert e.evaluate("10.20.3.4", A.passive).rule == "kill_switch"
    assert e.evaluate("portal.client.com", A.passive).verdict is V.deny
    assert e.partition("10.20.3.0/24", A.active_safe).networks(V.allow) == []


def test_matrix_overrides_are_bounded():
    e = engine(matrix={"unknown": {"active_safe": "deny"}})
    assert e.evaluate("8.8.8.8", A.active_safe).verdict is V.deny
    with pytest.raises(ValueError):
        engine(matrix={"in_scope": {"destructive": "allow"}})
    with pytest.raises(ValueError):
        engine(matrix={"excluded": {"passive": "allow"}})


def test_bad_targets_rejected():
    for bad in ["10.0.0.1; rm -rf /", "-oN", "10.0.0.1-50", "http://x", "", "999.1.1.1"]:
        with pytest.raises(ValueError):
            parse_target(bad)


def test_ipv6():
    e = engine(in_scope={"cidrs": ["fd00:20::/32"]}, excluded={"cidrs": ["fd00:20::dead/128"]})
    assert e.evaluate("fd00:20::1", A.active_safe).verdict is V.allow
    assert e.evaluate("fd00:20::dead", A.active_safe).verdict is V.deny
    assert e.evaluate("10.20.3.4", A.active_safe).tier is Tier.unknown
