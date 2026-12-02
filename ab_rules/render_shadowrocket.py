"""Shadowrocket grouped and lite profiles with equivalent inline and hosted rules."""

from pathlib import Path

from .io import write_text
from .models import IP_KINDS, CompiledRuleset, EGRESSES, Mode, RuleEntry

DEFAULT_BASE_URL = "https://ab.080618.xyz/rules/dist/shadowrocket/lists"

GENERAL = """[General]
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local, *.ts.net, *.edu.cn, captive.apple.com
tun-excluded-routes = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32
dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query, 223.5.5.5, 119.29.29.29
fallback-dns-server = https://1.1.1.1/dns-query, https://8.8.8.8/dns-query
always-real-ip = *.ts.net, *.edu.cn, *.local, *.lan, *.home.arpa, stun.*, time.*, *.ntp.org, captive.apple.com
ipv6 = false
dns-fallback-system = false
dns-direct-fallback-proxy = true
prefer-ipv6 = false"""

GROUPS = """[Proxy Group]
🤖 AI-Stable = select, PROXY, policy-regex-filter=(?i)(US|JP|SG|TW|美国|日本|新加坡|台湾)
💳 Finance-Stable = select, PROXY, DIRECT, policy-regex-filter=(?i)(US|HK|SG|JP|美国|香港|新加坡|日本)
🛠️ DevTools = select, PROXY
🎮 Gaming = select, PROXY
🎬 Streaming = select, PROXY
🚀 Proxy-Default = select, PROXY"""


def shadow_rule(rule: RuleEntry, policy: str | None = None) -> str:
    kind = "IP-CIDR6" if rule.kind == "ip_cidr6" else rule.text.split(",", 1)[0]
    fields = [kind, rule.value]
    if policy is not None:
        fields.append(policy)
    if rule.kind in (*IP_KINDS, "geoip"):
        fields.append("no-resolve")
    return ",".join(fields)


def render_shadowrocket(compiled: CompiledRuleset, directory: Path, base_url: str) -> None:
    # Preserve compact native GEOIP,CN,DIRECT,no-resolve in Shadowrocket for low iOS RAM usage.
    entries = {group.id: group.rules for group in compiled.groups}
    for group in compiled.groups:
        lines = [f"# AB-Rules {group.id}", *(shadow_rule(rule) for rule in entries[group.id])]
        write_text(directory / "lists" / f"{group.id}.list", "\n".join(lines) + "\n")

    def grouped_name(policy: str) -> str:
        return EGRESSES[policy][0] if policy in EGRESSES else policy

    modes: tuple[Mode, ...] = ("whitelist", "blacklist")
    for mode in modes:
        for grouped in (True, False):
            preset = "grouped" if grouped else "lite"
            final = (grouped_name("Proxy-Default") if grouped else "PROXY") if mode == "whitelist" else "DIRECT"
            for remote in (False, True):
                lines = [GENERAL, ""]
                if grouped:
                    lines.extend((GROUPS, ""))
                lines.append("[Rule]")
                for group in compiled.for_mode(mode):
                    policy = grouped_name(group.policy_grouped) if grouped else group.policy_lite
                    # Hosted profiles keep the local safety, opt-out and high-priority exceptions inline.
                    if remote and group.priority > 65:
                        lines.append(f"RULE-SET,{base_url}/{group.id}.list,{policy}")
                    else:
                        lines.extend(shadow_rule(rule, policy) for rule in entries[group.id])
                lines.append(f"FINAL,{final}")
                suffix = "-remote" if remote else ""
                write_text(directory / f"ab-rules-sr-{preset}-{mode}{suffix}.conf", "\n".join(lines) + "\n")
