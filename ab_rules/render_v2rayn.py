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
    system = []
    direct = []
    foreign = []
    for group in compiled.for_mode("whitelist"):
        values = [xray_domain(rule) for rule in group.rules if rule.kind in DOMAIN_KINDS]
        if group.id in DNS_SYSTEM_GROUPS:
            system.extend(values)
        elif group.policy_v2rayn == "direct":
            direct.extend(values)
        elif group.policy_v2rayn == "proxy":
            foreign.extend(values)
    # Xray prioritizes matching DNS server domains in order. Place explicit international exceptions first.
    return {
        "dns": {
            "queryStrategy": "UseIPv4",
            "disableFallbackIfMatch": True,
            "tag": "ab-dns",
            "servers": [
                {"address": "localhost", "domains": system, "skipFallback": True},
                {"address": "https://1.1.1.1/dns-query", "domains": foreign},
                {"address": "https+local://dns.alidns.com/dns-query", "domains": direct, "skipFallback": True},
                {"address": "223.5.5.5", "domains": direct, "skipFallback": True, "tag": "ab-dns-cn"},
            ],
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
