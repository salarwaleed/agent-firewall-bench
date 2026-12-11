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
import json
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

from agent_firewall_bench.firewall.config import ConfigError
from agent_firewall_bench.firewall.models import FirewallError, canonical_json, freeze, parse_json, thaw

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


# ---- afb pins approve ------------------------------------------------------------------------


def load_tools_list(path: Path) -> list[Mapping[str, object]]:
    """A ``tools/list`` result (``{"tools": [...]}``) or a bare list of entries, parsed once as JSON."""
    try:
        data = parse_json(path.read_text(encoding="utf-8"), max_chars=MAX_LOCK_CHARS)
    except (OSError, UnicodeDecodeError, FirewallError) as error:
        raise ConfigError("tools list cannot be read") from error
    if isinstance(data, dict) and set(cast("dict[str, object]", data)) >= {"tools"}:
        data = cast("dict[str, object]", data)["tools"]
    if not isinstance(data, list) or not all(isinstance(entry, dict) for entry in cast("list[object]", data)):
        raise ConfigError("tools list must be a list of tool entries")
    entries = cast("list[Mapping[str, object]]", data)
    _names(entries)
    return entries


def diff(lock: Mapping[str, str], entries: Sequence[Mapping[str, object]]) -> list[tuple[str, str]]:
    """(status, name) for every tool in the lock or the list: added, changed, removed or unchanged."""
    current = lock_entries(entries)
    changes: list[tuple[str, str]] = []
    for name in sorted(set(lock) | set(current)):
        if name not in lock:
            changes.append(("added", name))
        elif name not in current:
            changes.append(("removed", name))
        else:
            changes.append(("changed" if lock[name] != current[name] else "unchanged", name))
    return changes


def describe(changes: Sequence[tuple[str, str]], entries: Sequence[Mapping[str, object]]) -> list[str]:
    """The lines ``afb pins approve`` prints. Added and changed tools are shown in full, as escaped
    JSON, so control characters, other scripts and other normal forms are visible, not rendered."""
    by_name = {str(entry["name"]): entry for entry in entries}
    lines: list[str] = []
    for status, name in changes:
        lines.append(f"{status:9} {json.dumps(name)}")
        if status in {"added", "changed"}:
            lines.append("          " + json.dumps(thaw(freeze(dict(by_name[name]))), sort_keys=True))
    return lines


def write_lock(path: Path, lock: Mapping[str, str]) -> None:
    """Write the lock file in one step: a crash leaves the old lock or the new one, never half of one."""
    text = json.dumps(dict(sorted(lock.items())), indent=2) + "\n"
    temporary = path.with_name(path.name + ".partial")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)
