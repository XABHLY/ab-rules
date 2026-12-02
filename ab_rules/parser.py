"""Parse checked source data into canonical domain, CIDR and GEOIP entries."""

import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any, cast

import yaml

from .models import DOMAIN_KINDS, IP_KINDS, POLICIES, RULE_KINDS, RuleEntry, RuleGroup, RuleKind, RulesError, Scope
from .security import MAX_TEXT_BYTES, check_scalar, check_text

ID_PATTERN = r"[a-z][a-z0-9_]{0,47}"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
KIND_NAMES = {kind.upper().replace("_", "-"): kind for kind in RULE_KINDS}
KIND_NAMES["IP6-CIDR"] = "ip_cidr6"


class UniqueLoader(yaml.SafeLoader):
    """Reject aliases and duplicate keys in rule data."""

    def compose_node(self, parent: Any, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent) or getattr(self.peek_event(), "anchor", None):
            raise RulesError("YAML 不允许锚点或别名")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        result: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise RulesError("YAML 键必须是唯一的字符串")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def read_text(path: Path) -> str:
    if path.stat().st_size > MAX_TEXT_BYTES:
        raise RulesError(f"源文件超过大小上限: {path.name}")
    return path.read_bytes().decode("utf-8-sig")


def load_yaml(text: str, *, allow_urls: bool = False) -> Any:
    check_text(text, allow_urls=allow_urls)
    try:
        return yaml.load(text, Loader=UniqueLoader)
    except (yaml.YAMLError, RecursionError):
        raise RulesError("YAML 格式无效") from None


def domain_name(value: str) -> str:
    check_scalar(value)
    try:
        result = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise RulesError("域名 IDNA 编码无效") from None
    if len(result) > 253 or any(not LABEL.fullmatch(part) for part in result.split(".")):
        raise RulesError("域名格式无效")
    return result


def entry(kind: RuleKind, value: str, source: str = "custom") -> RuleEntry:
    if not isinstance(value, str):
        raise RulesError("规则值必须为字符串")
    check_scalar(value)
    if kind in ("domain", "domain_suffix"):
        normalized = domain_name(value)
    elif kind == "domain_keyword":
        normalized = value.lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,252}", normalized):
            raise RulesError("域名关键词无效")
    elif kind in IP_KINDS:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise RulesError("CIDR 格式无效") from None
        if "/" not in value or network.version != (4 if kind == "ip_cidr" else 6):
            raise RulesError("CIDR 地址族与规则类型不符")
        normalized = str(network)
    elif kind == "geoip" and value.upper() == "CN":
        normalized = "CN"
    else:
        raise RulesError("不支持的规则类型或 GEOIP 代码")
    return RuleEntry(kind, normalized, source)


def ancestors(domain: str) -> Iterable[str]:
    yield domain
    while "." in domain:
        domain = domain.split(".", 1)[1]
        yield domain


def in_suffix(domain: str, suffix: str) -> bool:
    return domain == suffix or domain.endswith("." + suffix)


def excludes(rule: RuleEntry, protected: Iterable[str]) -> bool:
    """Remove reject predicates that could also catch protected names or their children."""
    if rule.kind not in DOMAIN_KINDS:
        return False
    for name in protected:
        if rule.kind == "domain_keyword" or in_suffix(rule.value, name):
            return True
        if rule.kind == "domain_suffix" and in_suffix(name, rule.value):
            return True
    return False


def parse_group(data: Any) -> RuleGroup:
    required = {"id", "name", "priority", "policy_grouped", "policy_lite", "policy_v2rayn",
                "mode_scope", "description", "rules"}
    if not isinstance(data, dict) or required - data.keys() or data.keys() - required - {"allowlist"}:
        raise RulesError("规则组字段不完整或含未知字段")
    for key in required - {"rules", "priority"}:
        if not isinstance(data[key], str):
            raise RulesError("规则组字段必须为字符串")
        check_scalar(data[key])
    if not re.fullmatch(ID_PATTERN, data["id"]) or type(data["priority"]) is not int or not 1 <= data["priority"] <= 1000:
        raise RulesError("规则组 ID 或优先级无效")
    if POLICIES.get(data["policy_grouped"]) != (data["policy_lite"], data["policy_v2rayn"]):
        raise RulesError("策略组与简版、v2rayN 策略映射不一致")
    if data["mode_scope"] not in ("both", "whitelist", "blacklist"):
        raise RulesError("mode_scope 无效")
    raw_allowlist = data.get("allowlist", [])
    if not isinstance(raw_allowlist, list) or not all(isinstance(name, str) for name in raw_allowlist):
        raise RulesError("allowlist 必须为域名列表")
    allowlist = tuple(sorted({domain_name(name) for name in raw_allowlist}))
    rules = data["rules"]
    if not isinstance(rules, dict) or set(rules) - set(RULE_KINDS):
        raise RulesError("未知规则字段")
    parsed = []
    for kind, values in rules.items():
        if not isinstance(values, list):
            raise RulesError("规则值必须为列表")
        parsed.extend(entry(cast(RuleKind, kind), value) for value in values)
    return RuleGroup(
        data["id"], data["name"], data["priority"], data["policy_grouped"], data["policy_lite"],
        data["policy_v2rayn"], cast(Scope, data["mode_scope"]), data["description"],
        tuple(rule for rule in parsed if not excludes(rule, allowlist)), allowlist,
    )


def parse_group_file(path: Path) -> RuleGroup:
    try:
        return parse_group(load_yaml(read_text(path)))
    except (ValueError, UnicodeError) as error:
        raise RulesError(f"{path.name}: {error}") from None


def parse_list_item(line: str, source: str, *, strict: bool = True) -> RuleEntry | None:
    check_scalar(line)
    parts = [part.strip() for part in line.split(",")]
    if len(parts) > 1:
        kind = KIND_NAMES.get(parts[0].upper())
        if kind is None or len(parts) > 3 or (len(parts) == 3 and parts[2].lower() != "no-resolve"):
            if not strict:
                return None
            raise RulesError("不支持的列表规则或规则含额外字段")
        return entry(cast(RuleKind, kind), parts[1], source)
    if ":" in line:
        prefix, value = line.split(":", 1)
        if prefix in {"full", "domain", "keyword"}:
            return entry({"full": "domain", "domain": "domain_suffix", "keyword": "domain_keyword"}[prefix], value, source)
        if "/" not in line:
            if not strict:
                return None
            raise RulesError("不支持的列表前缀")
    if "/" in line:
        return entry("ip_cidr6" if ":" in line else "ip_cidr", line, source)
    return entry("domain_suffix", line.removeprefix("+.").removeprefix("*."), source)


def parse_external(text: str, fmt: str, source: str, *, strict: bool = True) -> tuple[RuleEntry, ...]:
    check_text(text, upstream_comments=True)
    if fmt == "clash":
        document = load_yaml(text)
        if not isinstance(document, dict) or set(document) != {"payload"}:
            raise RulesError("Clash 规则必须包含 payload 列表")
        items = document["payload"]
    else:
        items = [line.strip() for line in text.splitlines()
                 if line.strip() and not line.lstrip().startswith(("#", "//", ";"))]
    if not isinstance(items, list) or not all(isinstance(line, str) for line in items):
        raise RulesError("外部规则必须为字符串列表")
    result = []
    for number, line in enumerate(items, 1):
        try:
            rule = parse_list_item(line, source, strict=strict)
        except RulesError:
            raise RulesError(f"{source} 第 {number} 条规则值无效") from None
        if rule is not None:
            result.append(rule)
    return tuple(result)


def parse_rules_file(path: Path, group: str = "external") -> list[RuleEntry]:
    """Parse an external list without assigning routing policy."""
    return list(parse_external(read_text(path), "clash" if path.suffix in {".yaml", ".yml"} else "list", group))
