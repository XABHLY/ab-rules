"""Fetch and decode bounded upstream rule data from the two approved hosts."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from .io import scratch
from .models import DOMAIN_KINDS, IP_KINDS, RuleEntry, RulesError
from .parser import ID_PATTERN, entry, load_yaml, parse_external, read_text
from .security import check_https, check_text

ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com", "cdn.jsdelivr.net"})
DOWNLOAD_LIMIT = 10 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class Feed:
    id: str
    group: str
    format: str
    strategy: str
    url: str


@dataclass(frozen=True, slots=True)
class Fetched:
    feed: Feed
    data: bytes
    entries: tuple[RuleEntry, ...]
    sha256: str


def configuration(path: Path) -> tuple[dict[str, Any], tuple[Feed, ...]]:
    data = load_yaml(read_text(path), allow_urls=True)
    if not isinstance(data, dict) or set(data) != {"tailscale_control_policy", "overrides", "feeds"}:
        raise RulesError("上游配置字段无效")
    if data["tailscale_control_policy"] not in ("DIRECT", "PROXY") or not isinstance(data["overrides"], list):
        raise RulesError("Tailscale 控制面策略或覆盖声明无效")
    if not isinstance(data["feeds"], list):
        raise RulesError("feeds 必须为列表")
    feeds = []
    for item in data["feeds"]:
        if not isinstance(item, dict) or set(item) != {"id", "group", "format", "strategy", "url"}:
            raise RulesError("上游源字段无效")
        feed = Feed(**item)
        if not all(isinstance(value, str) for value in item.values()) or not (
            re.fullmatch(ID_PATTERN, feed.id) and re.fullmatch(ID_PATTERN, feed.group)
            and feed.format in {"surge", "clash", "domains", "srs", "reference"}
            and feed.strategy in {"domains", "geoip_cn", "reference"}
            and (feed.strategy != "geoip_cn" or feed.format == "srs")
            and (feed.format != "reference" or feed.strategy == "reference")
        ):
            raise RulesError("上游源格式、ID 或策略无效")
        check_https(feed.url, hosts=ALLOWED_HOSTS)
        feeds.append(feed)
    if len({feed.id for feed in feeds}) != len(feeds):
        raise RulesError("存在重复的上游源 ID")
    return data, tuple(feeds)


def find_singbox(value: str | None = None) -> str | None:
    supplied = value or os.environ.get("SINGBOX_BIN")
    if supplied:
        path = Path(supplied)
        if not path.is_file():
            raise RulesError("指定的 sing-box 二进制文件不存在")
        return str(path.resolve())
    return shutil.which("sing-box")


def run_singbox(binary: str, *args: str, cwd: Path | None = None) -> str:
    try:
        result = subprocess.run(
            [binary, "--disable-color", *args], cwd=cwd, capture_output=True,
            encoding="utf-8", errors="replace", timeout=90, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        raise RulesError(f"sing-box {args[0]} 执行失败或超时") from None
    output = result.stdout + result.stderr
    if result.returncode or re.search(r"(?i)deprecated|\bwarn(?:ing)?\b", output):
        diagnostic = " ".join(output.split())[:500]
        try:
            check_text(diagnostic, allow_urls=True)
        except RulesError:
            diagnostic = "诊断信息已过滤"
        raise RulesError(f"sing-box {args[0]} 失败或发出警告: {diagnostic}")
    return output


def download(feed: Feed, client: httpx.Client) -> bytes:
    url = check_https(feed.url, hosts=ALLOWED_HOSTS)
    try:
        with client.stream("GET", url, follow_redirects=False, headers={"Accept-Encoding": "identity"}) as response:
            response.raise_for_status()
            length = response.headers.get("content-length")
            if length is not None and (not length.isdecimal() or int(length) > DOWNLOAD_LIMIT):
                raise RulesError(f"{feed.id} 下载超过 10 MiB")
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise RulesError(f"{feed.id} 返回了不支持的 HTTP 内容编码")
            data = bytearray()
            for chunk in response.iter_raw():
                if len(data) + len(chunk) > DOWNLOAD_LIMIT:
                    raise RulesError(f"{feed.id} 下载超过 10 MiB")
                data.extend(chunk)
    except httpx.HTTPError:
        raise RulesError(f"{feed.id} 下载失败或上游返回非成功状态") from None
    if not data:
        raise RulesError(f"{feed.id} 下载为空")
    return bytes(data)


def decode_srs(binary: str, data: bytes, directory: Path) -> dict[str, Any]:
    if data[:3] != b"SRS" or len(data) < 5 or data[3] not in (1, 2, 3, 4, 5):
        raise RulesError("上游 SRS 文件头无效")
    with scratch(directory, "decode") as temp:
        source, output = temp / "rules.srs", temp / "rules.json"
        source.write_bytes(data)
        run_singbox(binary, "rule-set", "decompile", str(source), "-o", str(output), cwd=temp)
        text = read_text(output)
    check_text(text)
    document = json.loads(text)
    if not isinstance(document, dict) or not isinstance(document.get("rules"), list):
        raise RulesError("SRS 反编译结构无效")
    return document


def _srs_entries(feed: Feed, document: dict[str, Any]) -> tuple[RuleEntry, ...]:
    result = []
    for rule in document["rules"]:
        if not isinstance(rule, dict):
            raise RulesError("SRS 规则项结构无效")
        if feed.strategy == "geoip_cn":
            if set(rule) != {"ip_cidr"} or not isinstance(rule["ip_cidr"], list):
                raise RulesError("CN GeoIP 包含未知字段或复合条件")
            for value in rule["ip_cidr"]:
                if not isinstance(value, str):
                    raise RulesError("CN GeoIP CIDR 格式无效")
                result.append(entry("ip_cidr6" if ":" in value else "ip_cidr", value, feed.id))
        else:
            if set(rule) - {*DOMAIN_KINDS, "domain_regex"}:
                continue
            for kind in DOMAIN_KINDS:
                for value in rule.get(kind, []):
                    # A leading dot denotes subdomains only. The shared IR includes the apex.
                    if not value.startswith("."):
                        result.append(entry(kind, value, feed.id))
    return tuple(result)


def fetch_feeds(feeds: tuple[Feed, ...], cache: Path, binary: str | None) -> tuple[Fetched, ...]:
    active = tuple(feed for feed in feeds if feed.strategy != "reference")
    if any(feed.format == "srs" for feed in active) and not binary:
        raise RulesError("在线 SRS 上游需要 sing-box")
    cache.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=httpx.Timeout(25, connect=8), trust_env=False) as client:
        with ThreadPoolExecutor(max_workers=5) as pool:
            bodies = tuple(pool.map(lambda feed: download(feed, client), active))
    fetched = []
    for feed, data in zip(active, bodies, strict=True):
        if feed.format == "srs":
            if binary is None:
                raise RulesError("在线 SRS 上游需要 sing-box")
            rules = _srs_entries(feed, decode_srs(binary, data, cache))
        else:
            try:
                rules = parse_external(data.decode("utf-8-sig"), feed.format, feed.id, strict=False)
            except UnicodeError:
                raise RulesError(f"{feed.id} 不是有效 UTF-8") from None
        kinds = IP_KINDS if feed.strategy == "geoip_cn" else ("domain", "domain_suffix")
        rules = tuple(rule for rule in rules if rule.kind in kinds)
        if not rules:
            raise RulesError(f"{feed.id} 没有可导入的规则")
        fetched.append(Fetched(feed, data, rules, hashlib.sha256(data).hexdigest()))
    for item in fetched:
        suffix = "srs" if item.feed.format == "srs" else "txt"
        target = cache / f"{item.feed.id}-{item.sha256}.{suffix}"
        with scratch(cache, "cache") as temp:
            source = temp / "download"
            source.write_bytes(item.data)
            source.replace(target)
    return tuple(fetched)
