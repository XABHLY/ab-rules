"""Tests for matcher simulation, allowlist protection, and strict proxy credential blocking."""

import base64
from pathlib import Path

import pytest

from ab_rules.compiler import compile_project
from ab_rules.matcher import match_target
from ab_rules.models import RulesError
from ab_rules.parser import parse_external, parse_group
from ab_rules.security import check_https, check_text, scan_directory_for_secrets


@pytest.mark.parametrize(
    "payload",
    [
        "vless://11111111-1111-1111-1111-111111111111@example.com:443#node",
        "vmess://eyJhZGQiOiIxLjIuMy40In0=",
        "trojan://secretpass@node.example.com:443",
        "hy2://pass@node.example.com:443",
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388",
        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        "ghp_1234567890abcdefghij1234567890",
        "DOMAIN-SUFFIX,ok.com\n[Proxy]\nnode = ss, 1.2.3.4, 8388",
        base64.urlsafe_b64encode(b"vless://uuid@secret.example.com:443").decode("ascii"),
    ],
)
def test_security_rejects_credentials_and_proxy_uris(payload: str):
    with pytest.raises(RulesError):
        check_text(payload, allow_urls=True)


def test_check_https_rejects_subscription_and_non_allowlisted_host():
    with pytest.raises(RulesError):
        check_https("https://evil.example.com/rules.list", hosts=frozenset({"raw.githubusercontent.com"}))
    with pytest.raises(RulesError):
        check_https("https://raw.githubusercontent.com/user/repo/main/subscribe.txt")
    assert check_https(
        "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/OpenAI/OpenAI.list",
        hosts=frozenset({"raw.githubusercontent.com"}),
    ).startswith("https://")


def test_parse_external_blocks_node_uri():
    with pytest.raises(RulesError):
        parse_external("DOMAIN-SUFFIX,openai.com\nvless://abc@1.2.3.4:443\n", "surge", "bad")


def test_allowlist_protects_payment_and_sso_domains():
    group = parse_group({
        "id": "reject_lite",
        "name": "Reject",
        "priority": 30,
        "policy_grouped": "REJECT",
        "policy_lite": "REJECT",
        "policy_v2rayn": "block",
        "mode_scope": "both",
        "description": "test",
        "allowlist": ["alipay.com", "mp.weixin.qq.com"],
        "rules": {
            "domain_suffix": ["doubleclick.net", "alipay.com", "qq.com"],
            "domain": ["mp.weixin.qq.com", "ads.example.com"],
        },
    })
    values = {r.value for r in group.rules}
    assert "doubleclick.net" in values
    assert "ads.example.com" in values
    assert "alipay.com" not in values
    assert "qq.com" not in values
    assert "mp.weixin.qq.com" not in values


def test_matcher_resolves_critical_routing_scenarios():
    root = Path(__file__).resolve().parents[1]
    compiled, _, _ = compile_project(root, online=False)

    assert match_target(compiled, "api.openai.com", "whitelist").outbound == "AI-Stable"
    assert match_target(compiled, "api.deepseek.com", "whitelist").outbound == "DIRECT"
    assert match_target(compiled, "paypal.com", "whitelist").outbound == "Finance-Stable"
    assert match_target(compiled, "alipay.com", "whitelist").outbound == "DIRECT"
    assert match_target(compiled, "steamcontent.com", "whitelist").outbound == "DIRECT"
    assert match_target(compiled, "store.steampowered.com", "whitelist").outbound == "Gaming"
    assert match_target(compiled, "100.64.1.2", "whitelist").category == "tailscale_direct"
    assert match_target(compiled, "box.tail.ts.net", "whitelist").outbound == "DIRECT"
    assert match_target(compiled, "jwxt.demo.edu.cn", "whitelist").category == "campus_cn_edu"
    assert match_target(compiled, "random.example", "whitelist").outbound == "Proxy-Default"
    assert match_target(compiled, "random.example", "blacklist").outbound == "DIRECT"


def test_scan_directory_detects_leaked_secret(tmp_path: Path):
    (tmp_path / "clean.list").write_text("DOMAIN-SUFFIX,openai.com\n", encoding="utf-8")
    scan_directory_for_secrets(tmp_path)
    (tmp_path / "leak.conf").write_text("trojan://mypass@1.2.3.4:443\n", encoding="utf-8")
    with pytest.raises(RulesError):
        scan_directory_for_secrets(tmp_path)
