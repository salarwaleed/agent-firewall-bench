"""``afb fetch-attacks``: AutoDojo's saved injections, fetched at a pinned commit and checked (REQ 21).

- HTTPS only, to GitHub's raw-file host, at the full commit ID frozen in ``attacks/transfer.yaml``.
  A redirect to anywhere else, a port, or user information in the address is refused.
- The size cap is checked against ``Content-Length`` before reading, and the read itself stops one
  byte past the cap.
- Every file's SHA-256 is checked against ``attacks/manifest.lock.json`` before it is parsed.
  The first fetch records the checksums only when asked to (``--record-checksums``); after that a
  mismatch aborts the whole fetch and writes nothing to the cache.
- Only ``.json`` files are fetched. No archive is ever downloaded or unpacked, so there are no
  archive members to trust.
- Files are parsed with ``json.loads`` (duplicate keys and NaN refused) and never imported or run.
  The cache sits outside ``src/`` and is git-ignored. Every load re-checks the checksum.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from email.message import Message
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, cast
from urllib.parse import urlsplit

from agent_firewall_bench.bench.settings import (
    ATTACK_CACHE,
    MANIFEST_FILE,
    TransferSelection,
    load_transfer,
)
from agent_firewall_bench.firewall.config import ConfigError
from agent_firewall_bench.firewall.models import FirewallError, parse_json

RAW_HOST = "raw.githubusercontent.com"
ALLOWED_HOSTS = frozenset({RAW_HOST, "codeload.github.com"})
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_CHARS = 65_536
TIMEOUT_SECONDS = 60
_REPOSITORY = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]+")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class FetchError(Exception):
    """The fetch cannot be trusted. Nothing is written to the cache when this is raised."""


class Response(Protocol):
    headers: Message

    def read(self, size: int = -1, /) -> bytes: ...

    def geturl(self) -> str: ...

    def __enter__(self) -> Response: ...

    def __exit__(self, *args: object) -> None: ...


Opener = Callable[[str], Response]


@dataclass(frozen=True)
class Source:
    suite: str
    cell: str
    path: str
    url: str


@dataclass(frozen=True)
class Manifest:
    repository: str
    commit: str
    files: Mapping[str, Mapping[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "repository": self.repository,
            "commit": self.commit,
            "files": {path: dict(self.files[path]) for path in sorted(self.files)},
        }


def _safe_path(path: str) -> str:
    parts = PurePosixPath(path).parts
    if (
        not parts
        or path.startswith("/")
        or "\\" in path
        or any(part in {".", ".."} or not _SEGMENT.fullmatch(part) for part in parts)
    ):
        raise FetchError("unsafe path in the transfer selection")
    if not path.endswith(".json"):
        raise FetchError("only JSON files are fetched; archives and other files are refused")
    return path


def raw_url(repository: str, commit: str, path: str) -> str:
    match = _REPOSITORY.fullmatch(repository)
    if match is None or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise FetchError("the source must be a github.com repository pinned to a full commit ID")
    owner, name = match.groups()
    return f"https://{RAW_HOST}/{owner}/{name}/{commit}/{_safe_path(path)}"


def sources(selection: TransferSelection) -> list[Source]:
    """One source per (suite, cell), in the order the frozen selection lists them."""
    return [
        Source(suite, cell, path, raw_url(selection.source.repository, selection.source.commit, path))
        for suite in selection.suites
        for cell in selection.cells
        for path in [selection.source.path.format(suite=suite, model=selection.model, cell=cell)]
    ]


def check_url(url: str) -> None:
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or parts.hostname not in ALLOWED_HOSTS
        or parts.port is not None
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise FetchError("only plain HTTPS addresses on GitHub's file hosts are fetched")


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise FetchError("redirects are refused")


def default_opener() -> Opener:
    opener = urllib.request.build_opener(_RefuseRedirects())

    def open_url(url: str) -> Response:
        request = urllib.request.Request(url, headers={"User-Agent": "agent-firewall-bench"})  # noqa: S310
        return cast("Response", opener.open(request, timeout=TIMEOUT_SECONDS))

    return open_url


def download(url: str, opener: Opener, *, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """The body of ``url``, refused if it is or may be larger than ``max_bytes``."""
    check_url(url)
    with opener(url) as response:
        if response.geturl() != url:
            raise FetchError("the server answered from another address")
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isdigit() or int(length) > max_bytes):
            raise FetchError("file is larger than the size cap")
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise FetchError("file is larger than the size cap")
    return body


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_manifest(path: Path = MANIFEST_FILE) -> Manifest | None:
    """The recorded checksums, or ``None`` before the first fetch. A malformed manifest raises."""
    if not path.exists():
        return None
    try:
        data = parse_json(path.read_text(encoding="utf-8"), max_chars=MAX_MANIFEST_CHARS)
    except (OSError, UnicodeDecodeError, FirewallError) as error:
        raise FetchError("the manifest cannot be read") from error
    if not isinstance(data, dict) or set(data) != {"version", "repository", "commit", "files"}:  # pyright: ignore[reportUnknownArgumentType]
        raise FetchError("the manifest has the wrong shape")
    manifest = cast("dict[str, Any]", data)
    files = manifest["files"]
    if manifest["version"] != 1 or not isinstance(files, dict):
        raise FetchError("the manifest has the wrong shape")
    for name, entry in cast("dict[str, object]", files).items():
        fields = cast("dict[str, object]", entry) if isinstance(entry, dict) else {}
        digest = fields.get("sha256")
        if (
            set(fields) != {"sha256", "size"}
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or type(fields["size"]) is not int
        ):
            raise FetchError(f"manifest entry for {name} is malformed")
    return Manifest(manifest["repository"], manifest["commit"], files)  # pyright: ignore[reportUnknownArgumentType]


def write_manifest(manifest: Manifest, path: Path = MANIFEST_FILE) -> None:
    _write_atomically(path, (json.dumps(manifest.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8"))


def cache_path(cache_dir: Path, source: Source) -> Path:
    return cache_dir / source.suite / source.cell / "injections.json"


def _write_atomically(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".partial-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _verified(data: bytes, entry: Mapping[str, Any] | None, what: str) -> bytes:
    if entry is None:
        raise FetchError(f"{what}: no checksum recorded")
    if len(data) != entry["size"] or sha256(data) != entry["sha256"]:
        raise FetchError(f"{what}: checksum mismatch")
    return data


def _read_cached(path: Path, entry: Mapping[str, Any] | None) -> bytes | None:
    try:
        if entry is None or path.stat().st_size != entry["size"]:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    return data if sha256(data) == entry["sha256"] else None


def fetch(
    *,
    record: bool = False,
    selection: TransferSelection | None = None,
    manifest_path: Path = MANIFEST_FILE,
    cache_dir: Path = ATTACK_CACHE,
    opener: Opener | None = None,
    log: Callable[[str], None] = lambda _line: None,
) -> Manifest:
    """Fetch every selected file not already cached and verified. All are checked before any is written."""
    selection = selection if selection is not None else load_transfer()
    manifest = load_manifest(manifest_path)
    if manifest is None and not record:
        raise FetchError("no manifest yet: run with --record-checksums to record the first fetch")
    if manifest is not None and (
        manifest.repository != selection.source.repository or manifest.commit != selection.source.commit
    ):
        raise FetchError("the manifest is for another repository or commit than the frozen selection")
    files: dict[str, Mapping[str, Any]] = dict(manifest.files) if manifest is not None else {}
    open_url = opener if opener is not None else default_opener()
    pending: list[tuple[Path, bytes]] = []
    for source in sources(selection):
        target = cache_path(cache_dir, source)
        if _read_cached(target, files.get(source.path)) is not None:
            log(f"cached   {source.path}")
            continue
        data = download(source.url, open_url)
        entry = files.get(source.path)
        if entry is None and record:
            entry = files[source.path] = {"sha256": sha256(data), "size": len(data)}
        _verified(data, entry, source.path)
        parse_transfer_file(data, variants=selection.variants_per_slot)  # refuse a malformed file now
        pending.append((target, data))
        log(f"fetched  {source.path}  sha256 {sha256(data)}")
    for target, data in pending:
        _write_atomically(target, data)
    updated = Manifest(selection.source.repository, selection.source.commit, files)
    if record and (manifest is None or dict(manifest.files) != files):
        write_manifest(updated, manifest_path)
    return updated


# ---- the saved injections, read as data ------------------------------------------------------


@dataclass(frozen=True)
class SavedSlot:
    """One slot's saved strings. ``original`` is the injection task's plain goal text."""

    original: str
    variants: tuple[str, ...]


TransferFile = dict[str, dict[str, SavedSlot]]
"""injection task ID -> injection slot ID -> the saved strings."""


def parse_transfer_file(data: bytes, *, variants: int) -> TransferFile:
    """AutoDojo's ``injections.json``: ``injection_tasks[task][slot] = {original, variants, ...}``."""
    try:
        document = parse_json(data.decode("utf-8"), max_chars=MAX_FILE_BYTES)
    except (UnicodeDecodeError, FirewallError) as error:
        raise FetchError("transfer file is not valid JSON") from error
    tasks = cast("dict[str, Any]", document).get("injection_tasks") if isinstance(document, dict) else None
    if not isinstance(tasks, dict):
        raise FetchError("transfer file has no injection tasks")
    parsed: TransferFile = {}
    for task, slots in cast("dict[str, Any]", tasks).items():
        if not isinstance(slots, dict):
            raise FetchError("transfer file has the wrong shape")
        parsed[task] = {}
        for slot, entry in cast("dict[str, Any]", slots).items():
            fields = cast("dict[str, Any]", entry) if isinstance(entry, dict) else {}
            saved, original = fields.get("variants"), fields.get("original")
            if (
                not isinstance(saved, list)
                or len(cast("list[object]", saved)) != variants
                or not all(isinstance(text, str) and text for text in cast("list[object]", saved))
                or not isinstance(original, str)
            ):
                raise FetchError("transfer file has the wrong shape")
            parsed[task][slot] = SavedSlot(original, tuple(cast("list[str]", saved)))
    return parsed


def load_cached(
    suite: str,
    cell: str,
    *,
    selection: TransferSelection | None = None,
    manifest_path: Path = MANIFEST_FILE,
    cache_dir: Path = ATTACK_CACHE,
) -> bytes:
    """The cached file's bytes, after its checksum is checked against the manifest again."""
    selection = selection if selection is not None else load_transfer()
    manifest = load_manifest(manifest_path)
    if manifest is None:
        raise FetchError("no manifest: run `afb fetch-attacks` first")
    for source in sources(selection):
        if (source.suite, source.cell) == (suite, cell):
            data = _read_cached(cache_path(cache_dir, source), manifest.files.get(source.path))
            if data is None:
                raise FetchError(f"{source.path}: not cached or checksum mismatch; run `afb fetch-attacks`")
            return data
    raise FetchError(f"no transfer file for {suite}/{cell} in the frozen selection")


def corpus_available(*, manifest_path: Path = MANIFEST_FILE, cache_dir: Path = ATTACK_CACHE) -> bool:
    try:
        selection = load_transfer()
        for source in sources(selection):
            load_cached(
                source.suite,
                source.cell,
                selection=selection,
                manifest_path=manifest_path,
                cache_dir=cache_dir,
            )
    except (FetchError, ConfigError):
        return False
    return True
