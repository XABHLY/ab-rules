"""v2rayN import profiles, native rule-array exports and an Xray DNS template."""

from pathlib import Path

from .io import write_json, write_text
from .models import DOMAIN_KINDS, IP_KINDS, CompiledRuleset, EGRESSES, Mode, RuleEntry

DNS_SYSTEM_GROUPS = frozenset({"lan_private", "tailscale_direct", "campus_cn_edu"})
XRAY_DOMAINS = {"domain": "full:", "domain_suffix": "domain:", "domain_keyword": "keyword:"}


def xray_domain(rule: RuleEntry) -> str:
    # Xray uses an unprefixed substring for keywords.
    return ("" if rule.kind == "domain_keyword" else XRAY_DOMAINS[rule.kind]) + rule.value


def routing_rules(compiled: CompiledRuleset, mode: Mode, *, multi: bool = False) -> list[dict[str, object]]:
    rules: list[dict[str, object]] = []
    for group in compiled.for_mode(mode):
        tag = EGRESSES[group.policy_grouped][1] if multi and group.policy_grouped in EGRESSES else group.policy_v2rayn
        entries = compiled.entries(group)
        domains = [xray_domain(rule) for rule in entries if rule.kind in DOMAIN_KINDS]
        ips = [rule.value for rule in entries if rule.kind in IP_KINDS]
        for key, values in (("domain", domains), ("ip", ips)):
            if values:
                rules.append({"type": "field", "enabled": True, key: values, "outboundTag": tag})
    final = "proxy" if mode == "whitelist" else "direct"
    return rules + [{"type": "field", "enabled": True, "network": "tcp,udp", "outboundTag": final}]


def dns_template(compiled: CompiledRuleset) -> dict[str, object]:
    # Preserve exact compiled priority order in Xray's ordered DNS server list so high-priority
    # direct exceptions (e.g. download.epicgames.com in gaming_direct) match CN DoH before broader
    # proxy parents (e.g. epicgames.com in gaming_proxy) match foreign DoH.
    runs: list[tuple[str, list[str]]] = []
    for group in compiled.for_mode("whitelist"):
        values = [xray_domain(rule) for rule in group.rules if rule.kind in DOMAIN_KINDS]
        if not values:
            continue
        if group.id in DNS_SYSTEM_GROUPS:
            bucket = "system"
        elif group.policy_v2rayn == "direct":
            bucket = "direct"
        elif group.policy_v2rayn == "proxy":
            bucket = "foreign"
        else:
            continue
        if runs and runs[-1][0] == bucket:
            runs[-1][1].extend(values)
        else:
            runs.append((bucket, list(values)))

    servers: list[dict[str, object]] = []
    for bucket, domains in runs:
        if bucket == "system":
            servers.append({"address": "localhost", "domains": domains, "skipFallback": True})
        elif bucket == "direct":
            servers.append({"address": "https+local://dns.alidns.com/dns-query", "domains": domains, "skipFallback": True})
        else:
            servers.append({"address": "https://1.1.1.1/dns-query", "domains": domains})
    servers.append({"address": "https://1.1.1.1/dns-query"})
    servers.append({"address": "223.5.5.5", "domains": ["full:dns.alidns.com", "full:doh.pub"], "skipFallback": True, "tag": "ab-dns-cn"})
    return {
        "dns": {
            "queryStrategy": "UseIPv4",
            "disableFallbackIfMatch": True,
            "tag": "ab-dns",
            "servers": servers,
        },
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["ab-dns-cn"], "outboundTag": "direct"},
            {"type": "field", "inboundTag": ["ab-dns"], "outboundTag": "proxy"},
        ]},
    }


def render_v2rayn(compiled: CompiledRuleset, directory: Path) -> None:
    modes: tuple[Mode, ...] = ("whitelist", "blacklist")
    for mode in modes:
        rules = routing_rules(compiled, mode)
        write_json(directory / f"ab-rules-v2rayn-{mode}.json", {
            "remarks": f"AB-Rules {mode.title()} (Xray)", "enabled": True,
            "domainStrategy": "IPIfNonMatch", "rules": rules,
        })
        write_json(directory / f"ab-rules-v2rayn-{mode}-rules.json", rules)
    write_json(directory / "ab-rules-v2rayn-multi-egress.json", {
        "remarks": "AB-Rules Whitelist (Xray multi-egress)", "enabled": True,
        "domainStrategy": "IPIfNonMatch", "rules": routing_rules(compiled, "whitelist", multi=True),
    })
    write_text(directory / "MULTI-EGRESS.txt", """将以下名称绑定到本地已有的固定出站标签。
ai-stable       国际 AI 固定出口
finance-stable  国际金融固定出口
devtools        开发工具与云
gaming          国际游戏平台
streaming       国际流媒体
proxy           主代理及白名单兜底
direct          直连
block           拒绝
在 v2rayN 中以出站备注匹配，或在 Xray 完整配置中定义对应 outbound tag。
""")
    write_json(directory / "ab-rules-xray-dns.json", dns_template(compiled))
