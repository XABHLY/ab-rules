"""End-to-end build, renderer, fluctuation circuit-breaker, and sing-box 1.14 binary verification tests."""

import copy
import json
import os
import shutil
from pathlib import Path

import pytest

from ab_rules.artifacts import MANIFEST, build
from ab_rules.fetcher import find_singbox
from ab_rules.models import RulesError
from ab_rules.render_shadowrocket import DEFAULT_BASE_URL
from ab_rules.validator import assert_baseline, assert_goldens, validate
from ab_rules.compiler import compile_project

ROOT = Path(__file__).resolve().parents[1]
LOCAL_SINGBOX = Path(r"E:\v2rayN-windows-64-desktop\v2rayN-windows-64\bin\sing_box\sing-box.exe")


def _get_singbox() -> str | None:
    if LOCAL_SINGBOX.is_file():
        return str(LOCAL_SINGBOX)
    return find_singbox(None)


def test_golden_cases_suite_passes():
    compiled, _, _ = compile_project(ROOT, online=False)
    count = assert_goldens(compiled, ROOT / "tests/golden_cases.yaml")
    assert count >= 40


def test_fluctuation_circuit_breaker_blocks_30pct_drop():
    baseline = {
        "schema": 1,
        "groups": {
            gid: {"rules": 100, "domains": 90, "networks": 10}
            for gid in (
                "lan_private", "tailscale_direct", "tailscale_control", "campus_cn_edu", "reject_lite",
                "finance_cn", "finance_global", "ai_cn_direct", "ai_services", "dev_tools",
                "gaming_direct", "gaming_proxy", "streaming_cn", "streaming_global", "cn_direct", "gfw_proxy",
            )
        },
        "total_rules": 1600,
    }
    ok_current = copy.deepcopy(baseline)
    ok_current["groups"]["ai_services"] = {"rules": 75, "domains": 65, "networks": 10}
    ok_current["total_rules"] = 1575
    assert_baseline(ok_current, baseline)

    tripped = copy.deepcopy(baseline)
    tripped["groups"]["ai_services"] = {"rules": 60, "domains": 50, "networks": 10}
    tripped["total_rules"] = 1560
    with pytest.raises(RulesError, match="跌幅超过 30%"):
        assert_baseline(tripped, baseline)


def test_full_build_and_five_gate_validation(tmp_path: Path):
    # Copy repo inputs into an isolated workspace so tests never mutate tracked dist unexpectedly
    work = tmp_path / "repo"
    shutil.copytree(ROOT / "config", work / "config")
    shutil.copytree(ROOT / "rules", work / "rules")
    singbox_bin = _get_singbox()

    manifest = build(work, "v1.0.0-test", DEFAULT_BASE_URL, online=False, binary=singbox_bin)
    dist = work / "dist"
    assert (dist / MANIFEST).is_file()
    assert (dist / "SHA256SUMS.txt").is_file()
    assert (dist / "conflict_audit.json").is_file()

    # Check Shadowrocket profiles & DNS anti-leak invariants
    sr_grouped = (dist / "shadowrocket/ab-rules-sr-grouped-whitelist.conf").read_text(encoding="utf-8")
    assert "skip-proxy" in sr_grouped
    assert "100.64.0.0/10" in sr_grouped
    assert "*.ts.net" in sr_grouped
    assert "*.edu.cn" in sr_grouped
    assert "https://dns.alidns.com/dns-query" in sr_grouped
    assert "https://1.1.1.1/dns-query" in sr_grouped
    assert "AI-Stable = select" in sr_grouped
    assert "Finance-Stable = select" in sr_grouped
    assert "url-test" not in sr_grouped
    assert "GEOIP,CN,DIRECT,no-resolve" in sr_grouped

    # Check v2rayN Xray native import schema
    v2_wl = json.loads((dist / "v2rayn/xray/ab-rules-v2rayn-whitelist.json").read_text(encoding="utf-8"))
    assert v2_wl["enabled"] is True
    assert v2_wl["remarks"].startswith("AB-Rules")
    assert isinstance(v2_wl["rules"], list) and len(v2_wl["rules"]) > 10
    assert all(r["outboundTag"] in {"direct", "proxy", "block"} for r in v2_wl["rules"])

    # Check sing-box 1.14 modern syntax (no legacy geoip/geosite)
    sb_wl = json.loads((dist / "v2rayn/sing-box/ab-rules-singbox-1.14-whitelist.json").read_text(encoding="utf-8"))
    assert sb_wl["route"]["rules"][0] == {"action": "sniff"}
    assert sb_wl["route"]["rules"][1] == {"protocol": "dns", "action": "hijack-dns"}
    assert "geoip" not in json.dumps(sb_wl["route"])
    assert "geosite" not in json.dumps(sb_wl["route"])

    if singbox_bin:
        assert manifest["singbox_compiled"] is True
        assert (dist / "v2rayn/sing-box/srs/ai_services.srs").is_file()
        assert (dist / "v2rayn/sing-box/srs/cn_direct.srs").is_file()
        result = validate(dist, ROOT / "tests/golden_cases.yaml", baseline=dist / MANIFEST, binary=singbox_bin)
        assert result.errors == []
        assert all(result.gates.values())
        assert result.singbox_verified is True
        assert result.unexpected_conflicts == 0
        assert result.golden_cases >= 40
