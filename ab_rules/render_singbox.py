"""sing-box version 3 rule sets and modern standalone routing profiles."""

from pathlib import Path
from typing import Any

from .fetcher import run_singbox
from .io import write_json
from .models import DOMAIN_KINDS, IP_KINDS, CompiledRuleset, Mode, RuleEntry
from .render_v2rayn import DNS_SYSTEM_GROUPS


def buckets(entries: tuple[RuleEntry, ...]) -> list[dict[str, list[str]]]:
    domains: dict[str, list[str]] = {}
    networks: list[str] = []
    for rule in entries:
        if rule.kind in DOMAIN_KINDS:
            domains.setdefault(rule.kind, []).append(rule.value)
        elif rule.kind in IP_KINDS:
            networks.append(rule.value)
    return ([domains] if domains else []) + ([{"ip_cidr": networks}] if networks else [])


def _dns(compiled: CompiledRuleset, mode: Mode) -> dict[str, object]:
    rules: list[dict[str, Any]] = []
    for group in compiled.for_mode(mode):
        for match in buckets(tuple(rule for rule in group.rules if rule.kind in DOMAIN_KINDS)):
            if group.policy_v2rayn == "block":
                rules.append({**match, "action": "reject"})
                continue
            server = "local" if group.id in DNS_SYSTEM_GROUPS else (
                "cn-doh" if group.policy_v2rayn == "direct" else "global-doh"
            )
            rules.append({**match, "action": "route", "server": server})
    return {
        "servers": [
            {"type": "local", "tag": "local"},
            {"type": "udp", "tag": "cn-bootstrap", "server": "223.5.5.5"},
            {"type": "https", "tag": "cn-doh", "server": "dns.alidns.com", "path": "/dns-query",
             "domain_resolver": "cn-bootstrap"},
            {"type": "https", "tag": "global-doh", "server": "1.1.1.1", "path": "/dns-query", "detour": "proxy"},
        ],
        "rules": rules,
        "final": "global-doh" if mode == "whitelist" else "cn-doh",
        "strategy": "prefer_ipv4",
    }


def profile(compiled: CompiledRuleset, mode: Mode, *, binary_rules: bool) -> dict[str, object]:
    rule_sets = []
    rules: list[dict[str, object]] = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    for group in compiled.for_mode(mode):
        directory, suffix, fmt = ("srs", "srs", "binary") if binary_rules else ("rule-sets", "json", "source")
        rule_sets.append({"tag": group.id, "type": "local", "format": fmt, "path": f"{directory}/{group.id}.{suffix}"})
        rule = {"rule_set": [group.id]}
        rules.append({**rule, "action": "reject"} if group.policy_v2rayn == "block" else
                     {**rule, "action": "route", "outbound": group.policy_v2rayn})
    return {
        "log": {"level": "warn"},
        "dns": _dns(compiled, mode),
        "inbounds": [{"type": "mixed", "tag": "local-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 10808, "version": "5"},
        ],
        "route": {"rule_set": rule_sets, "rules": rules, "final": "proxy" if mode == "whitelist" else "direct",
                  "default_domain_resolver": {"server": "cn-doh" if mode == "blacklist" else "global-doh"}},
    }


def render_singbox(compiled: CompiledRuleset, directory: Path, *, binary: str | None = None,
                   binary_rules: bool | None = None) -> None:
    use_binary = bool(binary) if binary_rules is None else binary_rules
    sets = []
    for group in compiled.groups:
        source = directory / "rule-sets" / f"{group.id}.json"
        write_json(source, {"version": 3, "rules": buckets(compiled.entries(group))})
        binary_file = directory / "srs" / f"{group.id}.srs"
        if binary:
            binary_file.parent.mkdir(parents=True, exist_ok=True)
            run_singbox(binary, "rule-set", "compile", str(source), "-o", str(binary_file))
        path, fmt = (binary_file, "binary") if use_binary else (source, "source")
        sets.append({"tag": group.id, "type": "local", "format": fmt, "path": path.relative_to(directory).as_posix()})
    write_json(directory / "v2rayn-singbox-ruleset-manifest.json", sets)
    modes: tuple[Mode, ...] = ("whitelist", "blacklist")
    for mode in modes:
        write_json(directory / f"ab-rules-singbox-1.14-{mode}.json", profile(compiled, mode, binary_rules=use_binary))
