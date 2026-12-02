"""Normalize and compact rules only within their original group."""

import ipaddress
from collections.abc import Iterable
from dataclasses import replace

from .models import IP_KINDS, CompiledRuleset, RuleEntry, RuleGroup
from .parser import ancestors, entry


def deduplicate_rules(rules: Iterable[RuleEntry]) -> list[RuleEntry]:
    unique: dict[tuple[str, str], RuleEntry] = {}
    for rule in rules:
        canonical = entry(rule.kind, rule.value, rule.source)
        unique.setdefault((canonical.kind, canonical.value), canonical)
    suffixes = {rule.value for rule in unique.values() if rule.kind == "domain_suffix"}
    result = []
    for rule in unique.values():
        if rule.kind in IP_KINDS:
            continue
        if rule.kind in {"domain", "domain_suffix"}:
            parents = iter(ancestors(rule.value))
            if rule.kind == "domain_suffix":
                next(parents)
            if any(parent in suffixes for parent in parents):
                continue
        result.append(rule)
    for kind in IP_KINDS:
        networks = {ipaddress.ip_network(rule.value): rule for rule in unique.values() if rule.kind == kind}
        for network in ipaddress.collapse_addresses(networks):
            if network in networks:
                result.append(networks[network])
            else:
                result.append(entry(kind, str(network), "merged"))
    return sorted(result, key=lambda rule: (rule.kind, rule.value))


def compact(groups: Iterable[RuleGroup], cn_networks: tuple[RuleEntry, ...], excluded: int = 0) -> CompiledRuleset:
    ordered = sorted(groups, key=lambda group: (group.priority, group.id))
    normalized = tuple(replace(group, rules=tuple(deduplicate_rules(group.rules))) for group in ordered)
    cn = tuple(deduplicate_rules(cn_networks))
    removed = sum(len(before.rules) - len(after.rules) for before, after in zip(ordered, normalized)) + (
        len(cn_networks) - len(cn)
    )
    return CompiledRuleset(normalized, cn, removed, excluded)
