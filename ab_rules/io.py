"""Deterministic artifact I/O and workspace-scoped staging."""

import hashlib
import json
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import RulesError
from .security import MAX_TEXT_BYTES, check_text


@contextmanager
def scratch(parent: Path, name: str) -> Iterator[Path]:
    directory = parent.resolve() / f".ab-rules-{name}-{uuid4().hex}"
    directory.mkdir()
    try:
        yield directory
    finally:
        shutil.rmtree(directory)


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def write_json(path: Path, data: object, *, compact: bool = False) -> None:
    write_text(path, json.dumps(data, ensure_ascii=False, indent=None if compact else 2) + "\n")


def read_json(path: Path) -> Any:
    if path.stat().st_size > MAX_TEXT_BYTES:
        raise RulesError("JSON 超过大小上限")
    raw = path.read_bytes().decode("utf-8")
    check_text(raw, allow_urls=True)
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise RulesError(f"{path.name}: JSON 格式无效") from None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    values = dict(pairs)
    if len(values) != len(pairs):
        raise RulesError("JSON 含重复键")
    return values


def _reject_constant(value: str) -> None:
    raise RulesError("JSON 含非法数值")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
