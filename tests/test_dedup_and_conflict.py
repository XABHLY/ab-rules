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
