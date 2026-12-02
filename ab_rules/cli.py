"""Command-line interface for building, validating, matching and reporting AB-Rules."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Sequence, cast

import httpx

from .artifacts import AUDIT, MANIFEST, SNAPSHOT, build
from .compiler import compile_project, load_snapshot
from .fetcher import find_singbox
from .io import read_json, sha256, write_json
from .matcher import match_target
from .models import Mode, RulesError
from .render_shadowrocket import DEFAULT_BASE_URL
from .security import check_https, check_scalar
from .validator import VALIDATION_REPORT, validate


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _cmd_build(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    binary = find_singbox(args.singbox_bin)
    started = time.monotonic()
    manifest = build(
        root,
        args.version,
        args.base_url,
        online=bool(args.fetch_upstream),
        binary=binary,
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    summary = {
        "ok": True,
        "version": manifest["version"],
        "input_mode": manifest["input_mode"],
        "total_rules": manifest["total_rules"],
        "groups": len(manifest["groups"]),
        "files": len(manifest["files"]),
        "singbox_compiled": manifest["singbox_compiled"],
        "duration_ms": elapsed_ms,
        "dist": str(root / "dist"),
    }
    _print_json(summary)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    dist_dir = Path(args.dist_dir)
    if not dist_dir.is_absolute():
        dist_dir = (root / dist_dir).resolve()
    goldens = Path(args.goldens)
    if not goldens.is_absolute():
        goldens = (root / goldens).resolve()
    baseline = None
    if args.baseline_manifest:
        baseline = Path(args.baseline_manifest)
        if not baseline.is_absolute():
            baseline = (root / baseline).resolve()
    binary = find_singbox(args.singbox_bin)
    result = validate(dist_dir, goldens, baseline=baseline, binary=binary)
    payload = asdict(result)
    payload["ok"] = all(result.gates.values()) and not result.errors and len(result.gates) == 6
    if args.report_out:
        out_path = Path(args.report_out)
        if not out_path.is_absolute():
            out_path = (root / out_path).resolve()
        write_json(out_path, payload)
    else:
        audit_dir = root / ".ab-rules-audit"
        audit_dir.mkdir(exist_ok=True)
        write_json(audit_dir / VALIDATION_REPORT, payload)
    _print_json(payload)
    return 0 if payload["ok"] else 1


def _cmd_match(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    snapshot_path = Path(args.snapshot) if args.snapshot else (root / "dist" / SNAPSHOT)
    if snapshot_path.is_file():
        compiled, _ = load_snapshot(read_json(snapshot_path))
    else:
        compiled, _, _ = compile_project(root, online=False)
    res = match_target(compiled, args.target, cast(Mode, args.mode))
    _print_json(asdict(res))
    return 0


def _cmd_report_nexus(args: argparse.Namespace) -> int:
    token = os.environ.get(args.token_env, "").strip()
    if not token:
        print(f"Skipping Nexus report: environment variable {args.token_env} is empty.", file=sys.stderr)
        return 0 if args.allow_missing_token else 2

    url = args.url.strip()
    from urllib.parse import urlsplit
    parsed = urlsplit(url)
    if parsed.username is not None or parsed.password is not None or not parsed.hostname:
        raise RulesError("AB Nexus 回报地址格式无效或包含凭据")
    if parsed.scheme == "http":
        if parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise RulesError("AB Nexus 回报地址必须使用 HTTPS（仅允许本地回环测试使用 HTTP）")
    elif parsed.scheme == "https":
        check_https(url)
    else:
        raise RulesError("AB Nexus 回报地址必须使用 HTTPS（或本地回环测试地址）")
    check_scalar(args.version)

    manifest: dict[str, Any] = {}
    manifest_sha = ""
    if args.manifest and Path(args.manifest).is_file():
        manifest_path = Path(args.manifest)
        manifest = read_json(manifest_path)
        manifest_sha = sha256(manifest_path)

    validation: dict[str, Any] = {}
    if args.validation_report and Path(args.validation_report).is_file():
        validation = read_json(Path(args.validation_report))

    category_counts = {
        key: int(val["rules"])
        for key, val in manifest.get("groups", {}).items()
        if isinstance(val, dict) and isinstance(val.get("rules"), int)
    }
    payload: dict[str, Any] = {
        "trigger": args.trigger,
        "version": args.version,
        "commit_sha": manifest.get("commit_sha") or os.environ.get("GITHUB_SHA", ""),
        "manifest_sha256": manifest_sha or validation.get("manifest_sha256", ""),
        "status": args.status,
        "previous_version": args.previous_version or None,
        "total_rules": int(manifest.get("total_rules", 0)),
        "category_counts": category_counts,
        "gates_passed": bool(validation.get("ok", args.status == "succeeded")),
        "unexpected_conflicts": int(validation.get("unexpected_conflicts", 0)),
        "fluctuation_tripped": bool(validation.get("fluctuation_tripped", False)),
        "singbox_verified": bool(validation.get("singbox_verified", manifest.get("singbox_compiled", False))),
        "duration_ms": max(0, int(args.duration_ms)),
        "release_url": args.release_url or None,
        "detail": (args.detail or "; ".join(validation.get("errors", [])))[:2000],
    }

    with httpx.Client(timeout=15.0, trust_env=False, follow_redirects=False) as client:
        resp = client.post(
            url,
            json=payload,
            headers={"X-Rules-Sync-Token": token, "Content-Type": "application/json"},
        )
        resp.raise_for_status()
        _print_json({"ok": True, "http_status": resp.status_code})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ab-rules", description="AB-Rules smart routing build & validation CLI")
    parser.add_argument("--root", default=".", help="Project root directory (default: current directory)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Compile rules and emit Shadowrocket, v2rayN and sing-box artifacts")
    p_build.add_argument("--version", required=True, help="Release version label (e.g. v1.0.0 or v2026.12.01)")
    p_build.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Hosted Shadowrocket list base HTTPS URL")
    p_build.add_argument("--fetch-upstream", action="store_true", help="Fetch enabled upstream feeds online")
    p_build.add_argument("--singbox-bin", default=None, help="Path to sing-box 1.12+/1.14 binary")

    p_val = sub.add_parser("validate", help="Run all release quality gates against built artifacts")
    p_val.add_argument("--dist-dir", default="dist", help="Directory containing built release artifacts")
    p_val.add_argument("--goldens", default="tests/golden_cases.yaml", help="Golden routing test suite YAML")
    p_val.add_argument("--baseline-manifest", default=None, help="Previous stable manifest.json for drop check")
    p_val.add_argument("--singbox-bin", default=None, help="Path to sing-box binary for SRS and config check")
    p_val.add_argument("--report-out", default=None, help="Optional path to write validation_report.json")

    p_match = sub.add_parser("match", help="Simulate first-match routing for a domain or IP literal")
    p_match.add_argument("target", help="Domain name or IPv4/IPv6 address")
    p_match.add_argument("--mode", choices=("whitelist", "blacklist"), default="whitelist")
    p_match.add_argument("--snapshot", default=None, help="Optional compiled_rules.json snapshot path")

    p_rep = sub.add_parser("report-nexus", help="Report CI build or rollback outcome to AB Nexus")
    p_rep.add_argument("--url", required=True, help="AB Nexus POST /api/v1/rules/ci-report endpoint")
    p_rep.add_argument("--token-env", default="RULES_SYNC_TOKEN", help="Env var holding RULES_SYNC_TOKEN")
    p_rep.add_argument("--allow-missing-token", action="store_true", help="Exit 0 when token env is unset")
    p_rep.add_argument("--trigger", choices=("github_actions", "manual", "rollback", "dagu_mirror"), default="github_actions")
    p_rep.add_argument("--version", required=True)
    p_rep.add_argument("--previous-version", default="")
    p_rep.add_argument("--status", choices=("succeeded", "failed", "rolled_back"), required=True)
    p_rep.add_argument("--manifest", default="")
    p_rep.add_argument("--validation-report", default="")
    p_rep.add_argument("--release-url", default="")
    p_rep.add_argument("--duration-ms", type=int, default=0)
    p_rep.add_argument("--detail", default="")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            return _cmd_build(args)
        if args.command == "validate":
            return _cmd_validate(args)
        if args.command == "match":
            return _cmd_match(args)
        if args.command == "report-nexus":
            return _cmd_report_nexus(args)
    except (RulesError, httpx.HTTPError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
