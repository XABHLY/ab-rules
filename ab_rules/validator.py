"""Five release gates for complete and internally consistent artifacts."""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from .artifacts import AUDIT, MANIFEST, REPORT, SNAPSHOT, SUMS, checksum_text, counts, fingerprints, render_clients
from .compiler import CORE_GROUPS, load_snapshot, version_name
from .conflict import audit_conflicts, audit_document
from .fetcher import decode_srs, run_singbox
from .io import read_json, scratch, sha256
from .matcher import match_target
from .models import CompiledRuleset, Mode, RulesError
from .parser import load_yaml, read_text
from .security import check_https, scan_directory_for_secrets

VALIDATION_REPORT = "validation_report.json"
DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(slots=True)
class ValidationResult:
    gates: dict[str, bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    unexpected_conflicts: int = 0
    fluctuation_tripped: bool = False
    singbox_verified: bool = False
    golden_cases: int = 0
    manifest_sha256: str = ""


def _count_schema(manifest: Any) -> dict[str, dict[str, int]]:
    if not isinstance(manifest, dict) or type(manifest.get("schema")) is not int or manifest["schema"] != 1:
        raise RulesError("manifest Schema 无效")
    groups = manifest.get("groups")
    if not isinstance(groups, dict) or not CORE_GROUPS <= groups.keys():
        raise RulesError("manifest 缺少核心规则组")
    for group in groups.values():
        if not isinstance(group, dict) or set(group) != {"rules", "domains", "networks"} or any(
            type(n) is not int or n < 0 for n in group.values()
        ) or group["rules"] != group["domains"] + group["networks"]:
            raise RulesError("manifest 分类计数无效")
    total = manifest.get("total_rules")
    if type(total) is not int or total != sum(group["rules"] for group in groups.values()):
        raise RulesError("manifest 总计数无效")
    return groups


def assert_baseline(manifest: Any, baseline: Any | None) -> None:
    current = _count_schema(manifest)
    for key in sorted(CORE_GROUPS):
        if current[key]["rules"] == 0:
            raise RulesError(f"核心组为空: {key}")
    if baseline is None:
        return
    previous = _count_schema(baseline)
    for key in sorted(CORE_GROUPS):
        for metric in ("rules", "domains", "networks"):
            before, after = previous[key][metric], current[key][metric]
            if before and after * 10 < before * 7:
                raise RulesError(f"核心组 {key} 的 {metric} 从 {before} 降至 {after}，跌幅超过 30%")


def assert_goldens(compiled: CompiledRuleset, path: Path) -> int:
    content = load_yaml(read_text(path))
    if not isinstance(content, list) or len(content) < 35:
        raise RulesError("黄金用例应至少包含 35 条")
    exercised = set()
    seen = set()
    for item in content:
        if not isinstance(item, dict) or not {"target", "mode", "category", "outbound"} <= item.keys() or (
            item.keys() - {"target", "mode", "category", "outbound", "rule", "policy_configurable"}
        ) or not all(isinstance(item[key], str) for key in item if key != "policy_configurable"):
            raise RulesError("黄金用例字段无效")
        if item["mode"] not in ("whitelist", "blacklist") or (item["target"], item["mode"]) in seen:
            raise RulesError("黄金用例模式无效或重复")
        seen.add((item["target"], item["mode"]))
        actual = match_target(compiled, item["target"], cast(Mode, item["mode"]))
        expected = item["outbound"]
        if item.get("policy_configurable") is True and item["category"] == "tailscale_control":
            expected = next(group.policy_grouped for group in compiled.groups if group.id == "tailscale_control")
        if actual.category != item["category"] or actual.outbound != expected or (
            "rule" in item and actual.rule != item["rule"]
        ):
            raise RulesError(f"黄金用例失败: {actual.target} ({actual.mode}) 命中 {actual.category}/{actual.outbound}")
        exercised.add(actual.category)
    if not CORE_GROUPS <= exercised:
        raise RulesError("黄金用例未覆盖全部核心组")
    return len(content)


def _verify_schema(directory: Path, manifest: dict[str, Any], compiled: CompiledRuleset) -> None:
    if set(manifest) != {
        "schema", "version", "commit_sha", "groups", "total_rules", "base_url", "input_mode",
        "sources", "singbox_compiled", "files",
    }:
        raise RulesError("manifest 字段无效")
    version_name(manifest["version"])
    commit = manifest["commit_sha"]
    if not isinstance(commit, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})?", commit):
        raise RulesError("manifest 提交摘要无效")
    base_url = check_https(manifest["base_url"])
    if manifest["input_mode"] not in ("online", "offline") or type(manifest["singbox_compiled"]) is not bool:
        raise RulesError("manifest 构建参数无效")
    sources = manifest["sources"]
    if not isinstance(sources, dict) or not sources or not all(
        isinstance(digest, str) and DIGEST.fullmatch(digest) for digest in sources.values()
    ):
        raise RulesError("manifest 上游摘要无效")
    if _count_schema(manifest) != counts(compiled):
        raise RulesError("manifest 分类计数与 IR 不一致")
    files = fingerprints(directory, frozenset({MANIFEST, SUMS}))
    if files != manifest["files"]:
        raise RulesError("产物缺失、多余或 SHA-256 校验失败")
    if read_text(directory / SUMS) != checksum_text({**files, MANIFEST: sha256(directory / MANIFEST)}):
        raise RulesError("SHA256SUMS 与实际文件不一致")
    # Replay typed renderers for complete grammar/field validation, including route order and references.
    # This also verifies that each client uses the same compiled rule predicates.
    with scratch(directory.parent, "validate") as reference:
        render_clients(compiled, reference, base_url, binary_rules=manifest["singbox_compiled"])
        expected_files = fingerprints(reference, frozenset())
    expected_names = set(expected_files) | {AUDIT, REPORT, SNAPSHOT, "UPSTREAM-NOTICES.md"}
    if manifest["singbox_compiled"]:
        expected_names.update(f"v2rayn/sing-box/srs/{group.id}.srs" for group in compiled.groups)
    if set(files) != expected_names or any(files[key] != digest for key, digest in expected_files.items()):
        raise RulesError("客户端产物语法、Schema 或规则顺序不符合编译快照")


def _verify_binary(directory: Path, compiled: CompiledRuleset, manifest: dict[str, Any], binary: str | None) -> None:
    if binary is None:
        raise RulesError("真实 sing-box 校验需要 --singbox-bin 或 PATH 中的 sing-box")
    folder = directory / "v2rayn/sing-box"
    if manifest["singbox_compiled"]:
        for group in compiled.groups:
            srs = folder / "srs" / f"{group.id}.srs"
            source = folder / "rule-sets" / f"{group.id}.json"
            with scratch(directory.parent, "srs-check") as stage:
                rebuilt = stage / srs.name
                run_singbox(binary, "rule-set", "compile", str(source), "-o", str(rebuilt))
                if sha256(srs) != sha256(rebuilt):
                    # Different supported Go/compiler versions may serialize equivalent data differently.
                    original = decode_srs(binary, srs.read_bytes(), stage)
                    reference = decode_srs(binary, rebuilt.read_bytes(), stage)
                    if original != reference:
                        raise RulesError(f"{group.id} 的 SRS 与源规则不一致")
                else:
                    decode_srs(binary, srs.read_bytes(), stage)
    for mode in ("whitelist", "blacklist"):
        run_singbox(binary, "check", "-c", f"ab-rules-singbox-1.14-{mode}.json", cwd=folder)


def validate(directory: Path, goldens: Path, *, baseline: Path | None = None, binary: str | None = None
             ) -> ValidationResult:
    result = ValidationResult()
    directory = directory.absolute()
    try:
        scan_directory_for_secrets(directory)
        result.gates["secrets"] = True
    except (ValueError, OSError) as error:
        result.gates["secrets"] = False
        result.errors.append(str(error))
        return result
    try:
        manifest = read_json(directory / MANIFEST)
        result.manifest_sha256 = sha256(directory / MANIFEST)
        compiled, overrides = load_snapshot(read_json(directory / SNAPSHOT))
        _verify_schema(directory, manifest, compiled)
        result.gates["schema"] = True
    except (ValueError, OSError) as error:
        result.gates["schema"] = False
        result.errors.append(str(error))
        return result
    try:
        assert_baseline(manifest, read_json(baseline) if baseline else None)
        result.gates["fluctuation"] = True
    except (ValueError, OSError) as error:
        result.gates["fluctuation"] = False
        result.fluctuation_tripped = True
        result.errors.append(str(error))
    try:
        audit = audit_document(audit_conflicts(compiled, overrides))
        result.unexpected_conflicts = cast(int, audit["unexpected_conflicts"])
        if audit != read_json(directory / AUDIT) or result.unexpected_conflicts:
            raise RulesError("冲突审计不一致或存在未声明冲突")
        report = read_json(directory / REPORT)
        if report != {
            "version": manifest["version"], "input_mode": manifest["input_mode"],
            "removed_duplicates": compiled.removed_duplicates, "excluded_upstream": compiled.excluded_upstream,
            "expected_overrides": audit["expected_overrides"], "unexpected_conflicts": audit["unexpected_conflicts"],
            "singbox_compiled": manifest["singbox_compiled"], "validation_required": True,
        }:
            raise RulesError("构建报告与 manifest 或冲突审计不一致")
        result.gates["conflicts"] = True
    except (ValueError, OSError) as error:
        result.gates["conflicts"] = False
        result.errors.append(str(error))
    try:
        result.golden_cases = assert_goldens(compiled, goldens)
        result.gates["goldens"] = True
    except (ValueError, OSError) as error:
        result.gates["goldens"] = False
        result.errors.append(str(error))
    try:
        _verify_binary(directory, compiled, manifest, binary)
        result.gates["singbox"] = result.singbox_verified = True
    except (ValueError, OSError) as error:
        result.gates["singbox"] = False
        result.errors.append(str(error))
    return result
