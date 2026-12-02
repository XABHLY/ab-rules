"""Canonical, client-independent routing rules."""

from dataclasses import dataclass
from typing import Literal

Mode = Literal["whitelist", "blacklist"]
Scope = Literal["both", "whitelist", "blacklist"]
RuleKind = Literal["domain", "domain_suffix", "domain_keyword", "ip_cidr", "ip_cidr6", "geoip"]
RULE_KINDS = ("domain", "domain_suffix", "domain_keyword", "ip_cidr", "ip_cidr6", "geoip")
DOMAIN_KINDS = RULE_KINDS[:3]
IP_KINDS = RULE_KINDS[3:5]
EGRESSES = {
    "AI-Stable": ("🤖 AI-Stable", "ai-stable"),
    "Finance-Stable": ("💳 Finance-Stable", "finance-stable"),
    "DevTools": ("🛠️ DevTools", "devtools"),
    "Gaming": ("🎮 Gaming", "gaming"),
    "Streaming": ("🎬 Streaming", "streaming"),
    "Proxy-Default": ("🚀 Proxy-Default", "proxy"),
}
POLICIES = {"DIRECT": ("DIRECT", "direct"), "REJECT": ("REJECT", "block"),
            "PROXY": ("PROXY", "proxy"), **{key: ("PROXY", "proxy") for key in EGRESSES}}


class RulesError(ValueError):
    """An actionable error that contains no raw untrusted input."""


@dataclass(frozen=True, slots=True, order=True)
class RuleEntry:
    kind: RuleKind
    value: str
    source: str = "custom"

    @property
    def text(self) -> str:
        return f"{self.kind.upper().replace('_', '-')},{self.value}"


@dataclass(frozen=True, slots=True)
class RuleGroup:
    id: str
    name: str
    priority: int
    policy_grouped: str
    policy_lite: str
    policy_v2rayn: str
    mode_scope: Scope
    description: str
    rules: tuple[RuleEntry, ...]
    allowlist: tuple[str, ...] = ()

    def active(self, mode: Mode) -> bool:
        return self.mode_scope in ("both", mode)


@dataclass(frozen=True, slots=True)
class CompiledRuleset:
    groups: tuple[RuleGroup, ...]
    cn_networks: tuple[RuleEntry, ...] = ()
    removed_duplicates: int = 0
    excluded_upstream: int = 0

    def for_mode(self, mode: Mode) -> tuple[RuleGroup, ...]:
        return tuple(group for group in self.groups if group.active(mode))

    def entries(self, group: RuleGroup) -> tuple[RuleEntry, ...]:
        return tuple(entry for entry in group.rules if entry.kind != "geoip") + (
            self.cn_networks if any(entry.kind == "geoip" for entry in group.rules) else ()
        )


@dataclass(frozen=True, slots=True)
class ConflictEntry:
    classification: Literal["expected_override", "unexpected_conflict"]
    higher_group: str
    lower_group: str
    higher_rule: str
    lower_rule: str
    reason: str


@dataclass(frozen=True, slots=True)
class MatchResult:
    target: str
    mode: Mode
    rule: str
    category: str
    outbound: str
    priority: int | None
    explanation: str
    policy_lite: str
    policy_v2rayn: str
