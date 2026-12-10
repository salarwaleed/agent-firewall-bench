"""Tool-description pins in the shape of MCP ``tools/list`` entries (REQ 16, 17).

The hash covers the whole entry (name, title, description, schemas, annotations, nested
descriptions) as canonical JSON with sorted keys and no whitespace, and with **no** Unicode
normalisation, so a description re-encoded in another normal form is a change.

Trust is on first use: the lock file is written by ``afb pins approve``, which prints the
difference, and nothing else. No flag, environment variable or config key can trust a tool. A
new or changed tool blocks until that command is run. Duplicate names, or names that differ only
in case, block the whole list.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

from agent_firewall_bench.firewall.config import ConfigError
from agent_firewall_bench.firewall.models import FirewallError, canonical_json, freeze, parse_json

MAX_LOCK_CHARS = 1_048_576
_SHA256 = re.compile(r"[0-9a-f]{64}")


def tool_hash(entry: Mapping[str, object]) -> str:
    return hashlib.sha256(canonical_json(freeze(dict(entry))).encode("utf-8")).hexdigest()


def _names(entries: Sequence[Mapping[str, object]]) -> list[str]:
    names: list[str] = []
    for entry in entries:
        name = entry.get("name")
        if type(name) is not str or not name:
            raise FirewallError("tool entry has no name")
        names.append(name)
    if len({name.casefold() for name in names}) != len(names):
        raise FirewallError("duplicate or case-variant tool names")
    return names


def lock_entries(entries: Sequence[Mapping[str, object]]) -> dict[str, str]:
    """The lock-file content for ``entries``: what ``afb pins approve`` writes after showing the diff."""
    return dict(zip(_names(entries), (tool_hash(entry) for entry in entries), strict=True))


def load_lock(path: Path) -> dict[str, str]:
    """Read a lock file. A missing, oversize or malformed lock raises ``ConfigError``, so pins block."""
    try:
        data = parse_json(path.read_text(encoding="utf-8"), max_chars=MAX_LOCK_CHARS)
    except (OSError, UnicodeDecodeError, FirewallError) as error:
        raise ConfigError("pin lock cannot be read") from error
    if not isinstance(data, dict):
        raise ConfigError("pin lock is not a JSON object")
    lock: dict[str, str] = {}
    for name, digest in cast("dict[object, object]", data).items():
        if type(name) is not str or type(digest) is not str or not _SHA256.fullmatch(digest):
            raise ConfigError("pin lock entry is malformed")
        lock[name] = digest
    return lock


def approved_tools(lock: Mapping[str, str], entries: Sequence[Mapping[str, object]]) -> frozenset[str]:
    """Names whose entry hashes to exactly the locked value. Raises on duplicate or case-variant names."""
    names = _names(entries)
    return frozenset(
        name for name, entry in zip(names, entries, strict=True) if lock.get(name) == tool_hash(entry)
    )
