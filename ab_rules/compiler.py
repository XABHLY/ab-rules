"""Combine checked local inputs with explicitly selected upstream snapshots."""

import re
from bisect import bisect_left
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, cast

from .conflict import Override, audit_conflicts
from .dedup import compact
from .fetcher import Fetched, configuration, fetch_feeds
from .io import sha256
from .models import CompiledRuleset, IP_KINDS, RuleEntry, RuleGroup, RuleKind, RulesError
from .parser import ancestors, entry, excludes, parse_external, parse_group, parse_group_file, read_text
from .security import check_scalar

VERSION_PATTERN = r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}"
CORE_GROUPS = frozenset((
    "lan_private", "tailscale_direct", "tailscale_control", "campus_cn_edu", "reject_lite", "finance_cn",
    "finance_global", "ai_cn_direct", "ai_services", "dev_tools", "gaming_direct", "gaming_proxy",
    "streaming_cn", "streaming_global", "cn_direct", "gfw_proxy",
))


def version_name(version: str) -> str:
    if not isinstance(version, str) or not re.fullmatch(VERSION_PATTERN, version) or version == "stable":
        raise RulesError("版本号格式无效")
    return version


def _overrides(config: list[Any], groups: set[str]) -> tuple[Override, ...]:
    result = []
    for item in config:
        if not isinstance(item, dict) or set(item) != {
            "higher_group", "lower_group", "higher_rule", "lower_rule", "reason"
        } or not all(isinstance(value, str) for value in item.values()):
            raise RulesError("覆盖声明字段无效")
        if item["higher_group"] not in groups or item["lower_group"] not in groups:
            raise RulesError("覆盖声明引用未知规则组")
        for value in item.values():
            check_scalar(value)
        result.append(Override(**item))
    if len({(row.higher_group, row.lower_group, row.higher_rule, row.lower_rule) for row in result}) != len(result):
        raise RulesError("重复的覆盖声明")
    return tuple(result)


def _merge_domains(groups: list[RuleGroup], feeds: tuple[Fetched, ...]) -> tuple[list[RuleGroup], int]:
    exact: dict[str, set[str]] = {}
    suffixes: dict[str, set[str]] = {}
    priorities = {group.id: group.priority for group in groups}
    policies = {group.id: group.policy_grouped for group in groups}
    for group in groups:
        for rule in group.rules:
            if rule.kind in {"domain", "domain_suffix"}:
                index = exact if rule.kind == "domain" else suffixes
                index.setdefault(rule.value, set()).add(group.id)
    reversed_names = sorted((".".join(reversed(name.split("."))), name) for name in exact.keys() | suffixes.keys())
    reversed_keys = [key for key, _ in reversed_names]

    def reserved(rule: RuleEntry, group: RuleGroup) -> bool:
        other = (exact.get(rule.value, set()) | suffixes.get(rule.value, set()))
        if any(policies[key] != group.policy_grouped for key in other):
            return True
        if any(policies[key] != group.policy_grouped and priorities[key] >= group.priority
               for parent in ancestors(rule.value) for key in suffixes.get(parent, ())):
            # A narrow imported rule must not steal an explicitly owned custom parent.
            return True
        if rule.kind == "domain_suffix":
            prefix = ".".join(reversed(rule.value.split("."))) + "."
            start = bisect_left(reversed_keys, prefix)
            stop = bisect_left(reversed_keys, prefix + "\uffff")
            for _, name in reversed_names[start:stop]:
                owners = exact.get(name, set()) | suffixes.get(name, set())
                if any(policies[key] != group.policy_grouped and priorities[key] >= group.priority for key in owners):
                    return True
        return False

    def mode_covered(prior_mode: str, candidate_mode: str) -> bool:
        return prior_mode == "both" or prior_mode == candidate_mode

    result = []
    excluded = 0
    claimed: dict[tuple[str, str], list[tuple[int, str, str]]] = {}
    for group in sorted(groups, key=lambda item: (item.priority, item.id)):
        additions = []
        for fetched in feeds:
            if fetched.feed.group != group.id or fetched.feed.strategy != "domains":
                continue
            for rule in fetched.entries:
                prior_owners = claimed.get((rule.kind, rule.value), ())
                suppressed_by_prior = any(
                    prior_priority < group.priority
                    and prior_policy != group.policy_grouped
                    and mode_covered(prior_mode, group.mode_scope)
                    for prior_priority, prior_policy, prior_mode in prior_owners
                )
                if excludes(rule, group.allowlist) or reserved(rule, group) or suppressed_by_prior:
                    excluded += 1
                else:
                    additions.append(rule)
                    claimed.setdefault((rule.kind, rule.value), []).append(
                        (group.priority, group.policy_grouped, group.mode_scope)
                    )
        result.append(replace(group, rules=group.rules + tuple(additions)))
    return result, excluded


def compile_project(root: Path, *, online: bool = False, binary: str | None = None
                    ) -> tuple[CompiledRuleset, tuple[Override, ...], dict[str, str]]:
    config_path = root / "config/sources.yaml"
    config, feeds = configuration(config_path)
    files = sorted((root / "rules/custom").glob("*.yaml"))
    groups = [parse_group_file(path) for path in files]
    names = {group.id for group in groups}
    if len(names) != len(groups) or not CORE_GROUPS <= names:
        raise RulesError("缺少核心规则组或规则组 ID 重复")
    if any(feed.group not in names for feed in feeds):
        raise RulesError("上游源引用未知规则组")
    if config["tailscale_control_policy"] == "PROXY":
        groups = [replace(group, policy_grouped="PROXY", policy_lite="PROXY", policy_v2rayn="proxy")
                  if group.id == "tailscale_control" else group for group in groups]
    overrides = _overrides(config["overrides"], names)
    snapshot = root / "rules/vendor/cn_ip.list"
    network_feeds = [feed for feed in feeds if feed.strategy == "geoip_cn"]
    if len(network_feeds) != 1 or network_feeds[0].group != "cn_direct":
        raise RulesError("需要恰好一个 CN GeoIP 来源")
    sources = {path.relative_to(root).as_posix(): sha256(path) for path in (config_path, snapshot, *files)}
    if online:
        fetched = fetch_feeds(feeds, root / ".cache/upstreams", binary)
        sources.update({item.feed.id: item.sha256 for item in fetched})
        networks = next(item.entries for item in fetched if item.feed.strategy == "geoip_cn")
        groups, excluded = _merge_domains(groups, fetched)
    else:
        networks = parse_external(read_text(snapshot), "domains", "cn_snapshot")
        excluded = 0
    if {rule.kind for rule in networks} != set(IP_KINDS):
        raise RulesError("CN GeoIP 快照必须包含 IPv4 与 IPv6")
    if any(rule.kind == "geoip" for group in groups if group.id != "cn_direct" for rule in group.rules):
        raise RulesError("GEOIP 底座只能用于 cn_direct")
    # Audit raw custom rules BEFORE upstream merging & parent-child compression so no upstream feed
    # or intra-group dedup can ever mask an undeclared custom-vs-custom conflict.
    raw_custom = CompiledRuleset(tuple(sorted(groups, key=lambda item: (item.priority, item.id))), networks, 0, 0)
    custom_only = CompiledRuleset(
        tuple(
            replace(group, rules=tuple(rule for rule in group.rules if rule.source == "custom"))
            for group in raw_custom.groups
        ),
        networks,
        0,
        0,
    )
    if any(item.classification == "unexpected_conflict" for item in audit_conflicts(custom_only, overrides)):
        raise RulesError("手工规则存在未声明冲突（压缩合并前拦截）")
    return compact(groups, networks, excluded), overrides, sources


def snapshot_document(compiled: CompiledRuleset, overrides: tuple[Override, ...]) -> dict[str, object]:
    groups = []
    for group in compiled.groups:
        row = asdict(group)
        row["rules"] = [[rule.kind, rule.value, rule.source] for rule in group.rules]
        groups.append(row)
    return {"schema": 1, "groups": groups, "cn_networks": [[x.kind, x.value, x.source] for x in compiled.cn_networks],
            "removed_duplicates": compiled.removed_duplicates, "excluded_upstream": compiled.excluded_upstream,
            "overrides": [asdict(item) for item in overrides]}


def load_snapshot(data: Any) -> tuple[CompiledRuleset, tuple[Override, ...]]:
    if not isinstance(data, dict) or set(data) != {
        "schema", "groups", "cn_networks", "removed_duplicates", "excluded_upstream", "overrides"
    } or type(data["schema"]) is not int or data["schema"] != 1 or any(
        type(data[key]) is not int or data[key] < 0 for key in ("removed_duplicates", "excluded_upstream")
    ):
        raise RulesError("编译快照 Schema 无效")
    if not isinstance(data["groups"], list) or not isinstance(data["overrides"], list):
        raise RulesError("编译快照列表无效")

    def rows(raw: Any) -> tuple[RuleEntry, ...]:
        if not isinstance(raw, list):
            raise RulesError("编译快照规则列表无效")
        result = []
        for item in raw:
            if not isinstance(item, list) or len(item) != 3 or not all(isinstance(value, str) for value in item):
                raise RulesError("编译快照规则字段无效")
            kind, value, source = item
            check_scalar(source)
            rule = entry(cast(RuleKind, kind), value, source)
            if rule.value != value:
                raise RulesError("编译快照含未规范化的规则")
            result.append(rule)
        return tuple(result)

    groups = []
    for item in data["groups"]:
        if not isinstance(item, dict) or "rules" not in item:
            raise RulesError("编译快照规则组无效")
        rules = rows(item["rules"])
        indexed: dict[str, list[str]] = {}
        for rule in rules:
            indexed.setdefault(rule.kind, []).append(rule.value)
        parsed = parse_group({**item, "rules": indexed})
        if [(rule.kind, rule.value) for rule in parsed.rules] != [(rule.kind, rule.value) for rule in rules]:
            raise RulesError("编译快照含被 allowlist 排除的规则")
        groups.append(replace(parsed, rules=rules))
    names = {group.id for group in groups}
    networks = rows(data["cn_networks"])
    if len(names) != len(groups) or not CORE_GROUPS <= names or {rule.kind for rule in networks} != set(IP_KINDS):
        raise RulesError("编译快照缺少规则组或 CN 网络")
    normalized = compact(groups, networks)
    if normalized.groups != tuple(groups) or normalized.cn_networks != networks:
        raise RulesError("编译快照顺序或去重无效")
    compiled = replace(normalized, removed_duplicates=data["removed_duplicates"], excluded_upstream=data["excluded_upstream"])
    return compiled, _overrides(data["overrides"], names)
