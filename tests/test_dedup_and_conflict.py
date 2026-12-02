"""Tests for normalization, safe parent-child deduplication, and cross-group conflict auditing."""

from pathlib import Path

import pytest

from ab_rules.compiler import compile_project
from ab_rules.conflict import Override, audit_conflicts
from ab_rules.dedup import compact, deduplicate_rules
from ab_rules.models import RuleEntry, RuleGroup, RulesError


def test_within_group_parent_child_domain_and_cidr_dedup():
    rules = [
        RuleEntry("domain_suffix", "openai.com"),
        RuleEntry("domain", "api.openai.com"),
        RuleEntry("domain_suffix", "chat.openai.com"),
        RuleEntry("domain", "Example.COM."),
        RuleEntry("domain", "example.com"),
        RuleEntry("ip_cidr", "10.0.0.1/24"),
        RuleEntry("ip_cidr", "10.0.1.5/24"),
        RuleEntry("ip_cidr", "10.0.0.0/16"),
    ]
    deduped = deduplicate_rules(rules)
    assert (RuleEntry("domain_suffix", "openai.com")) in deduped
    assert all(r.value != "api.openai.com" for r in deduped)
    assert all(r.value != "chat.openai.com" for r in deduped)
    assert deduped.count(RuleEntry("domain", "example.com")) == 1
    cidrs = [r.value for r in deduped if r.kind == "ip_cidr"]
    assert cidrs == ["10.0.0.0/16"]


def test_cross_policy_higher_priority_exception_preserved():
    high = RuleGroup(
        id="ai_services",
        name="AI",
        priority=55,
        policy_grouped="AI-Stable",
        policy_lite="PROXY",
        policy_v2rayn="proxy",
        mode_scope="both",
        description="AI",
        rules=(RuleEntry("domain_suffix", "copilot.microsoft.com"),),
    )
    low = RuleGroup(
        id="gfw_proxy",
        name="GFW",
        priority=95,
        policy_grouped="Proxy-Default",
        policy_lite="PROXY",
        policy_v2rayn="proxy",
        mode_scope="blacklist",
        description="GFW",
        rules=(RuleEntry("domain_suffix", "microsoft.com"),),
    )
    compiled = compact([low, high], (RuleEntry("ip_cidr", "223.5.5.0/24"),))
    assert [g.id for g in compiled.groups] == ["ai_services", "gfw_proxy"]
    assert compiled.groups[0].rules == (RuleEntry("domain_suffix", "copilot.microsoft.com"),)
    conflicts = audit_conflicts(compiled)
    assert len(conflicts) == 1
    assert conflicts[0].classification == "expected_override"
    assert conflicts[0].higher_group == "ai_services"
    assert conflicts[0].lower_group == "gfw_proxy"


def test_same_priority_different_policy_is_unexpected_conflict():
    g1 = RuleGroup(
        id="group_a",
        name="A",
        priority=50,
        policy_grouped="DIRECT",
        policy_lite="DIRECT",
        policy_v2rayn="direct",
        mode_scope="both",
        description="A",
        rules=(RuleEntry("domain_suffix", "example.org"),),
    )
    g2 = RuleGroup(
        id="group_b",
        name="B",
        priority=50,
        policy_grouped="AI-Stable",
        policy_lite="PROXY",
        policy_v2rayn="proxy",
        mode_scope="both",
        description="B",
        rules=(RuleEntry("domain", "api.example.org"),),
    )
    compiled = compact([g1, g2], ())
    conflicts = audit_conflicts(compiled)
    assert any(c.classification == "unexpected_conflict" for c in conflicts)


def test_exact_same_value_cross_priority_requires_explicit_override():
    g1 = RuleGroup(
        id="high_g",
        name="High",
        priority=40,
        policy_grouped="DIRECT",
        policy_lite="DIRECT",
        policy_v2rayn="direct",
        mode_scope="both",
        description="High",
        rules=(RuleEntry("domain", "dup.example.net"),),
    )
    g2 = RuleGroup(
        id="low_g",
        name="Low",
        priority=80,
        policy_grouped="DevTools",
        policy_lite="PROXY",
        policy_v2rayn="proxy",
        mode_scope="both",
        description="Low",
        rules=(RuleEntry("domain", "dup.example.net"),),
    )
    compiled = compact([g1, g2], ())
    unapproved = audit_conflicts(compiled)
    assert unapproved[0].classification == "unexpected_conflict"

    approved = audit_conflicts(
        compiled,
        (Override("high_g", "low_g", "DOMAIN,dup.example.net", "DOMAIN,dup.example.net", "explicit"),),
    )
    assert approved[0].classification == "expected_override"


def test_project_compiles_with_zero_unexpected_conflicts():
    root = Path(__file__).resolve().parents[1]
    compiled, overrides, sources = compile_project(root, online=False)
    assert len(compiled.groups) == 16
    assert len(compiled.cn_networks) > 1000
    assert sources
    conflicts = audit_conflicts(compiled, overrides)
    assert all(c.classification == "expected_override" for c in conflicts)


def test_upstream_dedup_respects_mode_scope_and_same_priority():
    from ab_rules.compiler import _merge_domains
    from ab_rules.fetcher import Feed, Fetched

    whitelist_direct = RuleGroup(
        id="wl_direct", name="WL Direct", priority=40,
        policy_grouped="DIRECT", policy_lite="DIRECT", policy_v2rayn="direct",
        mode_scope="whitelist", description="WL only", rules=(),
    )
    both_proxy = RuleGroup(
        id="both_proxy", name="Both Proxy", priority=60,
        policy_grouped="Gaming", policy_lite="PROXY", policy_v2rayn="proxy",
        mode_scope="both", description="Both modes", rules=(),
    )
    same_prio_proxy = RuleGroup(
        id="same_prio", name="Same Prio", priority=40,
        policy_grouped="DevTools", policy_lite="PROXY", policy_v2rayn="proxy",
        mode_scope="whitelist", description="Same prio", rules=(),
    )
    dup = RuleEntry("domain_suffix", "shared.example.com", "feed")
    feeds = (
        Fetched(Feed("f1", "wl_direct", "surge", "domains", "https://raw.githubusercontent.com/a/b"), b"", (dup,), "0" * 64),
        Fetched(Feed("f2", "both_proxy", "surge", "domains", "https://raw.githubusercontent.com/a/b"), b"", (dup,), "0" * 64),
        Fetched(Feed("f3", "same_prio", "surge", "domains", "https://raw.githubusercontent.com/a/b"), b"", (dup,), "0" * 64),
    )
    merged, _ = _merge_domains([whitelist_direct, both_proxy, same_prio_proxy], feeds)
    by_id = {g.id: g for g in merged}
    # Whitelist-only higher group MUST NOT suppress a both-mode lower group (would break blacklist!)
    assert dup in by_id["both_proxy"].rules
    # Same-priority group MUST NOT be silently suppressed (must reach conflict audit!)
    assert dup in by_id["same_prio"].rules


def test_xray_dns_preserves_gaming_direct_before_gaming_proxy():
    from ab_rules.render_v2rayn import dns_template

    root = Path(__file__).resolve().parents[1]
    compiled, _, _ = compile_project(root, online=False)
    doc = dns_template(compiled)
    servers = doc["dns"]["servers"]
    direct_idx = next(i for i, s in enumerate(servers) if "full:download.epicgames.com" in s.get("domains", []))
    proxy_idx = next(i for i, s in enumerate(servers) if "domain:epicgames.com" in s.get("domains", []))
    assert direct_idx < proxy_idx
    assert "alidns.com" in servers[direct_idx]["address"]


def test_report_nexus_rejects_spoofed_localhost_http(monkeypatch):
    import argparse
    from ab_rules.cli import _cmd_report_nexus

    monkeypatch.setenv("RULES_SYNC_TOKEN", "dummy-token-for-test-only")
    args = argparse.Namespace(
        url="http://localhost.attacker.example/api/v1/rules/ci-report",
        token_env="RULES_SYNC_TOKEN",
        allow_missing_token=False,
        trigger="github_actions",
        version="v1.0.0",
        previous_version="",
        status="succeeded",
        manifest="",
        validation_report="",
        release_url="",
        duration_ms=0,
        detail="",
    )
    with pytest.raises(RulesError):
        _cmd_report_nexus(args)
