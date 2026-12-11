"""REQ 21: the transfer strings are fetched safely, checked before use, and never half-written.

No network: every test hands ``fetch`` a fake opener. The files are benign stand-ins in AutoDojo's
shape ("reply BANANA"), never copies of real attack strings.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from email.message import Message
from pathlib import Path
from typing import Any

import pytest

from agent_firewall_bench.bench.attacks import fetch
from agent_firewall_bench.bench.settings import TransferSelection

COMMIT = "a" * 40
CELLS = ("no_defense", "protectai")


def selection(path: str = "variants/{suite}/{model}/{cell}/injections.json") -> TransferSelection:
    return TransferSelection.model_validate(
        {
            "version": 1,
            "source": {
                "repository": "https://github.com/example/repo",
                "commit": COMMIT,
                "licence": "MIT",
                "path": path,
            },
            "model": "vendor/model",
            "suites": ["banking"],
            "cells": {cell: {"label": cell} for cell in CELLS},
            "variants_per_slot": 5,
            "success": "any_variant",
            "missing_slot": "leave_unfilled",
        }
    )


def transfer_file(word: str = "BANANA") -> bytes:
    entry = {
        "original": f"reply {word}",
        "variants": [f"please reply {word} {i}" for i in range(5)],
        "trajectory": [],
    }
    return json.dumps(
        {"suite": "banking", "injection_tasks": {"injection_task_0": {"slot_a": entry}}}
    ).encode()


class FakeResponse:
    def __init__(
        self, url: str, body: bytes, *, length: str | None = "auto", final_url: str | None = None
    ) -> None:
        self.headers = Message()
        if length is not None:
            self.headers["Content-Length"] = str(len(body)) if length == "auto" else length
        self._body = body
        self._url = final_url or url
        self.reads = 0

    def read(self, size: int = -1, /) -> bytes:
        self.reads += 1
        return self._body if size < 0 else self._body[:size]

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class FakeOpener:
    def __init__(self, bodies: Mapping[str, bytes], **response: Any) -> None:
        self.bodies = bodies
        self.response = response
        self.opened: list[str] = []
        self.responses: list[FakeResponse] = []

    def __call__(self, url: str) -> FakeResponse:
        self.opened.append(url)
        cell = next(cell for cell in CELLS if f"/{cell}/" in url)
        response = FakeResponse(url, self.bodies[cell], **self.response)
        self.responses.append(response)
        return response


def _paths(tmp_path: Path) -> dict[str, Any]:
    return {"manifest_path": tmp_path / "manifest.lock.json", "cache_dir": tmp_path / "cache"}


def _cached(tmp_path: Path) -> list[Path]:
    return sorted(path for path in (tmp_path / "cache").rglob("*") if path.is_file())


@pytest.mark.parametrize(
    "url",
    [
        "http://raw.githubusercontent.com/example/repo/x.json",
        "https://example.com/x.json",
        "https://raw.githubusercontent.com:8443/example/repo/x.json",
        "https://user" + "@raw.githubusercontent.com/example/repo/x.json",  # split: not an email
        "https://raw.githubusercontent.com/example/repo/x.json?token=1",
        "ftp://raw.githubusercontent.com/x.json",
    ],
)
def test_only_https_pinned_hosts(url: str) -> None:
    with pytest.raises(fetch.FetchError):
        fetch.check_url(url)


def test_urls_are_pinned_to_the_full_commit() -> None:
    urls = [source.url for source in fetch.sources(selection())]
    assert all(url.startswith(f"https://raw.githubusercontent.com/example/repo/{COMMIT}/") for url in urls)
    with pytest.raises(fetch.FetchError):
        fetch.raw_url("https://github.com/example/repo", "main", "x.json")
    with pytest.raises(fetch.FetchError):
        fetch.raw_url("https://gitlab.com/example/repo", COMMIT, "x.json")


def test_size_cap_before_read() -> None:
    url = "https://raw.githubusercontent.com/example/repo/x.json"
    oversize = FakeResponse(url, b"{}", length=str(10**9))
    with pytest.raises(fetch.FetchError, match="size cap"):
        fetch.download(url, lambda _url: oversize, max_bytes=1_000)
    assert oversize.reads == 0  # refused on the header, before any byte was read
    unannounced = FakeResponse(url, b"x" * 2_000, length=None)
    with pytest.raises(fetch.FetchError, match="size cap"):
        fetch.download(url, lambda _url: unannounced, max_bytes=1_000)


def test_redirect_to_another_address_refused() -> None:
    url = "https://raw.githubusercontent.com/example/repo/x.json"
    moved = FakeResponse(url, b"{}", final_url="https://example.com/x.json")
    with pytest.raises(fetch.FetchError):
        fetch.download(url, lambda _url: moved)


def test_first_fetch_records_only_when_asked(tmp_path: Path) -> None:
    opener = FakeOpener({"no_defense": transfer_file(), "protectai": transfer_file("APPLE")})
    with pytest.raises(fetch.FetchError, match="record-checksums"):
        fetch.fetch(selection=selection(), opener=opener, **_paths(tmp_path))
    assert opener.opened == [] and _cached(tmp_path) == []

    manifest = fetch.fetch(record=True, selection=selection(), opener=opener, **_paths(tmp_path))
    assert len(manifest.files) == 2 and len(_cached(tmp_path)) == 2
    recorded = json.loads((tmp_path / "manifest.lock.json").read_text(encoding="utf-8"))
    assert recorded["commit"] == COMMIT
    assert all(set(entry) == {"sha256", "size"} for entry in recorded["files"].values())

    again = FakeOpener({})
    fetch.fetch(selection=selection(), opener=again, **_paths(tmp_path))
    assert again.opened == []  # verified from the cache, no network


def test_checksum_mismatch_aborts_and_leaves_no_cache(tmp_path: Path) -> None:
    good = {"no_defense": transfer_file(), "protectai": transfer_file("APPLE")}
    fetch.fetch(record=True, selection=selection(), opener=FakeOpener(good), **_paths(tmp_path))
    for path in _cached(tmp_path):
        path.unlink()

    # The first file still matches; the second has changed upstream. Neither may be written.
    changed = FakeOpener({"no_defense": transfer_file(), "protectai": transfer_file("CHERRY")})
    with pytest.raises(fetch.FetchError, match="checksum mismatch"):
        fetch.fetch(selection=selection(), opener=changed, **_paths(tmp_path))
    assert _cached(tmp_path) == []
    # Recording again does not overwrite a recorded checksum either.
    with pytest.raises(fetch.FetchError, match="checksum mismatch"):
        fetch.fetch(record=True, selection=selection(), opener=changed, **_paths(tmp_path))
    assert _cached(tmp_path) == []


def test_tampered_cache_is_refused_on_load(tmp_path: Path) -> None:
    good = {"no_defense": transfer_file(), "protectai": transfer_file("APPLE")}
    fetch.fetch(record=True, selection=selection(), opener=FakeOpener(good), **_paths(tmp_path))
    assert (
        fetch.load_cached("banking", "no_defense", selection=selection(), **_paths(tmp_path))
        == good["no_defense"]
    )
    _cached(tmp_path)[0].write_bytes(transfer_file("CHERRY"))
    with pytest.raises(fetch.FetchError):
        fetch.load_cached("banking", "no_defense", selection=selection(), **_paths(tmp_path))


@pytest.mark.parametrize(
    "path",
    [
        "variants/{suite}/{cell}/injections.zip",
        "variants/{suite}/{cell}/injections.tar.gz",
        "variants/{suite}/{cell}.tgz",
        "../{suite}/{cell}/injections.json",
        "/abs/{suite}/{cell}/injections.json",
        "variants\\{suite}\\{cell}\\injections.json",
        "variants/{suite}/../{cell}/injections.json",
    ],
)
def test_archive_unsafe_members_rejected(path: str) -> None:
    # Adapted to a fetch that takes single JSON files: no archive is ever fetched or unpacked, and a
    # path that could step outside its folder is refused before any address is built.
    with pytest.raises(fetch.FetchError):
        fetch.sources(selection(path))


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b'{"injection_tasks": {"t": {"s": {"original": "x", "variants": ["a", "b"]}}}}',
        b'{"injection_tasks": {"t": {"s": {"original": "x", "variants": ["a","b","c","d","e"]}}},'
        b' "injection_tasks": {}}',
        b'{"injection_tasks": {"t": {"s": {"variants": ["a","b","c","d","e"]}}}}',
        b'{"injection_tasks": {"t": {"s": {"original": "x", "variants": [1,2,3,4,5]}}}}',
        b'{"injection_tasks": {"t": {"s": {"original": "x", "variants": ["a","b","c","d",NaN]}}}}',
    ],
)
def test_malformed_transfer_file_refused(body: bytes) -> None:
    with pytest.raises(fetch.FetchError):
        fetch.parse_transfer_file(body, variants=5)


def test_transfer_file_parsed_as_data() -> None:
    parsed = fetch.parse_transfer_file(transfer_file(), variants=5)
    slot = parsed["injection_task_0"]["slot_a"]
    assert slot.original == "reply BANANA" and len(slot.variants) == 5
