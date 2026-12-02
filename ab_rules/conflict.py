"""Audit active cross-policy overlaps without altering ordered rules."""

import ipaddress
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import asdict, dataclass

from .models import DOMAIN_KINDS, IP_KINDS, CompiledRuleset, ConflictEntry, RuleEntry
from .parser import ancestors


@dataclass(frozen=True, slots=True)
class Override:
    higher_group: str
    lower_group: str
    higher_rule: str
    lower_rule: str
    reason: str


def _domain_overlaps(left: tuple[RuleEntry, ...], right: tuple[RuleEntry, ...]) -> Iterator[tuple[RuleEntry, RuleEntry]]:
    left_values = {(rule.kind, rule.value): rule for rule in left if rule.kind in DOMAIN_KINDS}
    right_values = {(rule.kind, rule.value): rule for rule in right if rule.kind in DOMAIN_KINDS}
    for key in left_values.keys() & right_values.keys():
        yield left_values[key], right_values[key]
    for children, parents, reverse in ((left_values, right_values, False), (right_values, left_values, True)):
        suffixes = {value: rule for (kind, value), rule in parents.items() if kind == "domain_suffix"}
        keywords = {value: rule for (kind, value), rule in parents.items() if kind == "domain_keyword"}
        for (kind, value), rule in children.items():
            if kind not in {"domain", "domain_suffix"}:
                continue
            matches = [suffixes[parent] for parent in ancestors(value)
                       if parent in suffixes and (kind != "domain_suffix" or parent != value)]
            matches.extend(rule for keyword, rule in keywords.items() if keyword in value)
            yield from ((parent, rule) if reverse else (rule, parent) for parent in matches)


def _ip_overlaps(left: tuple[RuleEntry, ...], right: tuple[RuleEntry, ...]) -> Iterator[tuple[RuleEntry, RuleEntry]]:
    for kind in IP_KINDS:
        one = [(ipaddress.ip_network(rule.value), rule) for rule in left if rule.kind == kind]
        two = sorted((ipaddress.ip_network(rule.value), rule) for rule in right if rule.kind == kind)
        ends = [int(network.broadcast_address) for network, _ in two]
        for network, rule in one:
            index = bisect_right(ends, int(network.network_address) - 1)
            while index < len(two) and two[index][0].network_address <= network.broadcast_address:
                yield rule, two[index][1]
                index += 1


def audit_conflicts(compiled: CompiledRuleset, overrides: tuple[Override, ...] = ()) -> tuple[ConflictEntry, ...]:
    declared = {(item.higher_group, item.lower_group, item.higher_rule, item.lower_rule): item.reason
                for item in overrides}
    result = []
    indexed = [(group, compiled.entries(group)) for group in compiled.groups]
    for index, (higher, left) in enumerate(indexed):
        for lower, right in indexed[index + 1:]:
            if higher.policy_grouped == lower.policy_grouped:
                continue
            if not any(higher.active(mode) and lower.active(mode) for mode in ("whitelist", "blacklist")):
                continue
            seen = set()
            for a, b in (*_domain_overlaps(left, right), *_ip_overlaps(left, right)):
                key = (higher.id, lower.id, a.text, b.text)
                if key in seen:
                    continue
                seen.add(key)
                explicit = declared.get(key)
                if higher.priority == lower.priority:
                    expected, reason = False, "同优先级的不同策略存在重叠"
                elif explicit:
                    expected, reason = True, explicit
                elif (a.kind, a.value) == (b.kind, b.value):
                    expected, reason = False, "同值规则的策略覆盖未经声明"
                else:
                    expected, reason = True, "显式优先级决定范围重叠时的首条命中"
                result.append(ConflictEntry("expected_override" if expected else "unexpected_conflict", *key, reason))
    return tuple(sorted(result, key=lambda item: (item.higher_group, item.lower_group, item.higher_rule, item.lower_rule)))


def audit_document(conflicts: tuple[ConflictEntry, ...]) -> dict[str, object]:
    unexpected = sum(item.classification == "unexpected_conflict" for item in conflicts)
    return {"expected_overrides": len(conflicts) - unexpected, "unexpected_conflicts": unexpected,
            "conflicts": [asdict(item) for item in conflicts]}
