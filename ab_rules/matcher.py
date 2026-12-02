"""First-match simulation on normalized hosts and IP literals."""

import ipaddress
from typing import cast

from .models import CompiledRuleset, MatchResult, Mode, RuleEntry, RulesError
from .parser import domain_name, in_suffix
from .security import check_scalar


def _matches(rule: RuleEntry, target: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    if address is not None:
        kind = "ip_cidr" if address.version == 4 else "ip_cidr6"
        return rule.kind == kind and address in ipaddress.ip_network(rule.value)
    if rule.kind == "domain":
        return target == rule.value
    if rule.kind == "domain_suffix":
        return in_suffix(target, rule.value)
    return rule.kind == "domain_keyword" and rule.value in target


def match_target(compiled: CompiledRuleset, target: str, mode: Mode = "whitelist") -> MatchResult:
    if mode not in ("whitelist", "blacklist"):
        raise RulesError("模式必须为 whitelist 或 blacklist")
    check_scalar(target)
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        address = None
    normalized = str(address) if address else domain_name(target)
    for group in compiled.for_mode(mode):
        for rule in group.rules:
            candidates = compiled.cn_networks if rule.kind == "geoip" and address else (rule,)
            if any(_matches(candidate, normalized, address) for candidate in candidates):
                return MatchResult(normalized, mode, rule.text, group.id, group.policy_grouped, group.priority,
                                   f"按优先级 {group.priority} 命中「{group.name}」，走 {group.policy_grouped}。",
                                   group.policy_lite, group.policy_v2rayn)
    outbound = "Proxy-Default" if mode == "whitelist" else "DIRECT"
    lite, v2 = ("PROXY", "proxy") if mode == "whitelist" else ("DIRECT", "direct")
    return MatchResult(normalized, mode, "FINAL", "final", outbound, None,
                       f"无规则命中，使用 {mode} 兜底走 {outbound}。", lite, v2)
