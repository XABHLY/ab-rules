"""Build, hash and stage the client deliverables as one local release."""

import os
import shutil
from pathlib import Path
from typing import Any

from .compiler import compile_project, snapshot_document, version_name
from .conflict import audit_conflicts, audit_document
from .io import scratch, sha256, write_json, write_text
from .models import DOMAIN_KINDS, IP_KINDS, CompiledRuleset, RulesError
from .render_shadowrocket import render_shadowrocket
from .render_singbox import render_singbox
from .render_v2rayn import render_v2rayn
from .security import check_https, scan_directory_for_secrets

MANIFEST = "manifest.json"
SUMS = "SHA256SUMS.txt"
SNAPSHOT = "compiled_rules.json"
AUDIT = "conflict_audit.json"
REPORT = "build_report.json"
NOTICES = """# AB-Rules data attribution

AB-Rules source code and original rules are under the MIT license.
The CN IP snapshot was decoded from SagerNet/sing-geoip geoip-cn.srs.
Online builds also draw public routing identifiers from blackmatrix7/ios_rule_script,
Loyalsoldier/v2ray-rules-dat and SagerNet/sing-geosite. Source hashes are in the manifest.
Upstream data and tools retain their respective licenses and attribution.
See https://github.com/SagerNet/sing-geoip and https://github.com/SagerNet/sing-geosite.
See https://github.com/Loyalsoldier/v2ray-rules-dat and https://github.com/blackmatrix7/ios_rule_script.
"""


def fingerprints(directory: Path, ignored: frozenset[str]) -> dict[str, str]:
    return {
        path.relative_to(directory).as_posix(): sha256(path)
        for path in sorted(directory.rglob("*"), key=lambda item: item.relative_to(directory).as_posix())
        if path.is_file() and path.relative_to(directory).as_posix() not in ignored
    }


def checksum_text(files: dict[str, str]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(files.items()))


def counts(compiled: CompiledRuleset) -> dict[str, dict[str, int]]:
    result = {}
    for group in compiled.groups:
        effective = compiled.entries(group)
        result[group.id] = {
            "rules": len(effective),
            "domains": sum(rule.kind in DOMAIN_KINDS for rule in effective),
            "networks": sum(rule.kind in IP_KINDS for rule in effective),
        }
    return result


def render_clients(compiled: CompiledRuleset, target: Path, base_url: str, *,
                   binary: str | None = None, binary_rules: bool | None = None) -> None:
    render_shadowrocket(compiled, target / "shadowrocket", base_url)
    render_v2rayn(compiled, target / "v2rayn/xray")
    render_singbox(compiled, target / "v2rayn/sing-box", binary=binary, binary_rules=binary_rules)


def build(root: Path, version: str, base_url: str, *, online: bool, binary: str | None) -> dict[str, Any]:
    root = root.resolve()
    version_name(version)
    base_url = check_https(base_url).rstrip("/")
    audit_dir = root / ".ab-rules-audit"
    audit_dir.mkdir(exist_ok=True)
    target = root / "dist"
    if target.is_symlink() or target.is_junction() or (target.exists() and not target.is_dir()):
        raise RulesError("dist 必须为当前工作区的普通目录")
    compiled, overrides, source_hashes = compile_project(root, online=online, binary=binary)
    audit = audit_document(audit_conflicts(compiled, overrides))
    write_json(audit_dir / AUDIT, audit)
    group_counts = counts(compiled)
    commit = os.getenv("GITHUB_SHA", "")
    if commit and (len(commit) not in (40, 64) or any(char not in "0123456789abcdef" for char in commit)):
        raise RulesError("GITHUB_SHA 格式无效")
    report = {
        "version": version, "input_mode": "online" if online else "offline",
        "removed_duplicates": compiled.removed_duplicates, "excluded_upstream": compiled.excluded_upstream,
        "expected_overrides": audit["expected_overrides"], "unexpected_conflicts": audit["unexpected_conflicts"],
        "singbox_compiled": bool(binary), "validation_required": True,
    }
    write_json(audit_dir / REPORT, report)
    if audit["unexpected_conflicts"]:
        raise RulesError("发现未声明的策略冲突，详见 .ab-rules-audit/conflict_audit.json")
    if any(item["rules"] == 0 for item in group_counts.values()):
        raise RulesError("规则组条目为空")
    with scratch(root, "build") as stage:
        product = stage / "product"
        render_clients(compiled, product, base_url, binary=binary)
        write_json(product / SNAPSHOT, snapshot_document(compiled, overrides), compact=True)
        write_json(product / AUDIT, audit)
        write_json(product / REPORT, report)
        write_text(product / "UPSTREAM-NOTICES.md", NOTICES)
        files = fingerprints(product, frozenset())
        manifest = {
            "schema": 1, "version": version, "commit_sha": commit,
            "groups": group_counts, "total_rules": sum(item["rules"] for item in group_counts.values()),
            "base_url": base_url, "input_mode": report["input_mode"], "sources": source_hashes,
            "singbox_compiled": bool(binary), "files": files,
        }
        write_json(product / MANIFEST, manifest)
        write_text(product / SUMS, checksum_text({**files, MANIFEST: sha256(product / MANIFEST)}))
        scan_directory_for_secrets(product)
        write_json(audit_dir / MANIFEST, manifest)
        # Keep previous dist outside the auto-cleaned scratch dir so restore never gets wiped on failure.
        backup = root / f".dist.prev.{os.getpid()}"
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
        moved_previous = False
        if target.exists():
            target.replace(backup)
            moved_previous = True
        try:
            product.replace(target)
        except OSError:
            if moved_previous and backup.exists() and not target.exists():
                backup.replace(target)
            raise
        if moved_previous and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
    return manifest
