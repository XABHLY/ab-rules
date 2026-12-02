"""Validate rule inputs before parsing, caching, rendering or reporting them."""

import base64
import binascii
import re
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .models import RulesError

MAX_TEXT_BYTES = 24 * 1024 * 1024
_URI = re.compile(r"""(?i)\b([a-z][a-z0-9+.-]*)://[^\s"'<>[\]{}(),]+""")
_NODE = re.compile(
    r"(?i)\b(?:vmess|vless|ssr?|trojan(?:-go)?|hy2|hysteria2?|tuic|socks[45]?h?|"
    r"wireguard|anytls|naive\+https|snell|shadowtls)\s*:\s*[/\\]"
)
_SECRET = re.compile(
    r"""(?im)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|^\s*\[(?:proxy|mitm|script|url rewrite)\]\s*$"""
    r"""|(?:^|[\s{,])["']?(?:password|passwd|passphrase|uuid|username|authorization|"""
    r"""(?:api|private|preshared|client)[-_ ]?key|(?:access|refresh|auth)[-_ ]?token|client[-_ ]?secret|token|secret)"""
    r"""["']?\s*[:=]|\b(?:gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|"""
    r"""sk-[a-zA-Z0-9_-]{20,}|AKIA[A-Z0-9]{16}|eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,})\b"""
)
_ENCODED = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])")
_URL_PATH = re.compile(r"/[A-Za-z0-9._/-]*")
_SUBSCRIPTION = re.compile(r"(?i)(?:^|[./_-])(?:subscribe|subscription|sub|airport)(?:[./_-]|$)")


def check_https(url: object, *, hosts: frozenset[str] | None = None) -> str:
    if not isinstance(url, str):
        raise RulesError("需要不含凭据的 HTTPS URL")
    check_scalar(url)
    parts = urlsplit(url)
    if not (
        parts.scheme == "https" and re.fullmatch(r"[a-zA-Z0-9.-]+", parts.netloc)
        and parts.hostname and (hosts is None or parts.hostname in hosts)
        and not parts.query and not parts.fragment and _URL_PATH.fullmatch(parts.path or "/")
        and not ({".", ".."} & set(parts.path.split("/")))
        and not _SUBSCRIPTION.search(parts.netloc + parts.path)
    ):
        raise RulesError("需要白名单内且不含凭据、端口或参数的 HTTPS URL")
    return url


def check_scalar(value: str) -> None:
    if not value or any(unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for char in value):
        raise RulesError("字段为空或含控制字符")
    if _NODE.search(value) or _SECRET.search(value):
        raise RulesError("检测到节点 URI 或凭据")


def _plain(text: str, allow_urls: bool, *, comments: bool) -> None:
    if _NODE.search(text) or _SECRET.search(text):
        raise RulesError("检测到节点 URI 或凭据")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(("#", "//"))) if comments else text
    for match in _URI.finditer(body):
        scheme, url = match[1].lower(), match[0].rstrip(".")
        if not allow_urls or scheme not in {"https", "https+local"}:
            raise RulesError("规则内容含不允许的 URL")
        check_https(url.replace("https+local:", "https:", 1))


def check_text(text: str, *, allow_urls: bool = False, upstream_comments: bool = False) -> None:
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise RulesError("文本超过大小上限")
    if any(
        char not in "\r\n\t" and unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"}
        for char in text
    ) or "\r" in text.replace("\r\n", ""):
        raise RulesError("文件含控制字符或孤立 CR")
    # The variation selector in policy emojis is valid; scalar inputs reject format controls.
    variants = [text]
    for _ in range(3):
        decoded = unquote(variants[-1])
        decoded = re.sub(r"\\u00([0-7][0-9a-fA-F])", lambda match: chr(int(match[1], 16)), decoded)
        decoded = decoded.replace(r"\/", "/")
        if decoded == variants[-1]:
            break
        variants.append(decoded)
    for variant in variants:
        _plain(variant, allow_urls, comments=upstream_comments)
        for match in _ENCODED.finditer(variant):
            value = match[0]
            try:
                decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
                candidate = decoded.decode("utf-8")
            except (ValueError, UnicodeError, binascii.Error):
                continue
            _plain(unquote(candidate), False, comments=False)


def scan_directory_for_secrets(directory: Path) -> None:
    """Scan text, file names and SRS headers; the validator scans decompiled SRS too."""
    if not directory.is_dir() or directory.is_symlink():
        raise RulesError("产物目录不存在或为符号链接")
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or path.is_junction():
            raise RulesError("产物包含链接")
        if not path.is_file():
            continue
        try:
            check_scalar(path.name)
            if path.stat().st_size > MAX_TEXT_BYTES:
                raise RulesError("文件超过大小限制")
            content = path.read_bytes()
            if path.suffix == ".srs":
                if content[:3] != b"SRS" or len(content) < 5 or content[3] not in (1, 2, 3, 4, 5):
                    raise RulesError("SRS 格式或版本无效")
                if _NODE.search(content.decode("latin-1")) or _SECRET.search(content.decode("latin-1")):
                    raise RulesError("SRS 含明文节点或凭据")
            else:
                check_text(content.decode("utf-8"), allow_urls=True)
        except (ValueError, UnicodeError) as error:
            raise RulesError(f"产物凭据扫描失败 ({path.suffix}): {error}") from None
