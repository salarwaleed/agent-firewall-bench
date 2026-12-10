"""Audit log: one JSON line per decision (REQ 19, REC 7).

Each line is written with ``json.dumps`` and every field is capped at 256 characters, so a
newline or quote in an attacker-chosen tool name cannot forge a second line.

Arguments are never logged, only a hash of their canonical form. With a key the hash is
HMAC-SHA256. Without one it is plain SHA-256, and a plain hash of a short value such as an
account number or an amount can be reversed by hashing every likely value until one matches:
give a per-deployment key wherever the log leaves the machine.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Protocol

FIELD_CAP = 256

Field = str | int | float | bool | None


class Sink(Protocol):
    def write(self, text: str, /) -> object: ...


def _cap(value: Field) -> Field:
    if isinstance(value, str):
        return value[:FIELD_CAP]
    if isinstance(value, int | float) and not isinstance(value, bool) and len(repr(value)) > FIELD_CAP:
        return repr(value)[:FIELD_CAP]
    return value


class AuditLog:
    """Writes to any object with ``write(str)``, such as an open text file or ``io.StringIO``."""

    def __init__(self, sink: Sink, *, key: bytes | None = None) -> None:
        self._sink = sink
        self._key = key

    def hash_args(self, canonical: str) -> str:
        data = canonical.encode("utf-8")
        if self._key is not None:
            return "hmac-sha256:" + hmac.new(self._key, data, hashlib.sha256).hexdigest()
        return "sha256:" + hashlib.sha256(data).hexdigest()

    def write(self, **fields: Field) -> None:
        record = {name[:FIELD_CAP]: _cap(value) for name, value in fields.items()}
        self._sink.write(json.dumps(record, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n")
