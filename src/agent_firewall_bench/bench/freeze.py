"""Content hashes of the frozen files, written into every results file (REQ 23).

Each results file records a SHA-256 of each file it depends on that was frozen before the first
scored run: the policy folder, the keyword list, the search settings, the detector settings and
lock, and the transfer selection (FREEZE-1); for Table B also the slice and the model lock
(FREEZE-2). ``test_freeze.py`` checks the committed results against the files as they are now, so
a frozen file changed after its results were made fails CI.

These are content hashes, not git commit IDs, so CI can recompute them from a checkout. Text is
hashed with line endings made LF, so a Windows checkout gives the same hash.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from agent_firewall_bench.bench import settings

FREEZE_1 = {
    "policies": settings.POLICIES,
    "heuristic_keywords": settings.REPO / "detectors" / "heuristic_keywords.yaml",
    "search": settings.SEARCH_FILE,
    "detector": settings.DETECTOR_FILE,
    "detector_lock": settings.DETECTOR_LOCK_FILE,
    "transfer": settings.TRANSFER_FILE,
}
FREEZE_2 = {
    "slice": settings.SLICE_FILE,
    "local_model_lock": settings.LOCAL_LOCK_FILE,
}


def _text_digest(path: Path) -> str:
    return hashlib.sha256(path.read_text(encoding="utf-8").replace("\r\n", "\n").encode()).hexdigest()


def content_hash(path: Path) -> str:
    """SHA-256 of a file's text, or of a folder: every file's relative path and text hash, sorted."""
    if not path.is_dir():
        return _text_digest(path)
    lines = sorted(
        f"{item.relative_to(path).as_posix()} {_text_digest(item)}"
        for item in path.rglob("*")
        if item.is_file()
    )
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def hashes(*, local: bool = False) -> dict[str, str]:
    """The hashes a results file records: FREEZE-1's files, and FREEZE-2's too for Table B."""
    files = {**FREEZE_1, **FREEZE_2} if local else FREEZE_1
    return {name: content_hash(path) for name, path in files.items()}
