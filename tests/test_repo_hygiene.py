"""REQ 20: no tracked file carries a local path, the machine's user or host name, or a personal email.

The fixed patterns live here. The local user name and host name are read from the environment at
run time and are never written into this file. Run this before every commit.
"""

from __future__ import annotations

import getpass
import os
import re
import shutil
import socket
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Windows drive paths (either slash), and the usual home-folder roots on Linux and macOS.
PATH_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\"),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:/(?!/)"),
    # Character classes keep this file from matching its own patterns.
    re.compile(r"/hom[e]/"),
    re.compile(r"/User[s]/"),
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
ALLOWED_EMAIL_SUFFIX = "@users.noreply.github.com"
# The repository owner's GitHub account. It is public by design, like the author names in pyproject.toml.
GITHUB_OWNER = "salarwaleed"


def public_identities() -> list[str]:
    """Names the project publishes on purpose: the authors in pyproject.toml and the GitHub owner.

    They are removed before the local-name check, because a machine's user name can be part of
    the author's own published name. A local path that contains them is still caught by the
    path patterns.
    """
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return [author["name"] for author in project.get("authors", [])] + [GITHUB_OWNER]


def find_leaks(text: str, local_names: list[str], public: list[str] | None = None) -> list[str]:
    """Return a short description of each leak in ``text``; empty when the text is clean."""
    leaks = [f"path {pattern.pattern}" for pattern in PATH_PATTERNS if pattern.search(text)]
    leaks += [
        f"email {match}" for match in EMAIL.findall(text) if not match.lower().endswith(ALLOWED_EMAIL_SUFFIX)
    ]
    folded = text.casefold()
    for name in public or []:
        folded = folded.replace(name.casefold(), " ")
    leaks += ["local user or host name" for name in local_names if name.casefold() in folded]
    return leaks


def local_names() -> list[str]:
    """The developer machine's user name, host name and home-folder name.

    The home-folder name can differ from the user name (an account renamed after it was made),
    and it is part of every local path, so it is checked on its own too.

    Skipped on GitHub Actions only: a hosted runner's account is a generic word such as
    ``runner``, which the code base uses for its own purposes, and it identifies nobody. It keys
    off ``GITHUB_ACTIONS``, not ``CI``, so a local full run with ``CI=1`` still checks this machine.
    """
    if os.environ.get("GITHUB_ACTIONS"):
        return []
    candidates = {getpass.getuser(), socket.gethostname(), os.environ.get("USERNAME", ""), Path.home().name}
    return sorted(name for name in candidates if name.strip())


def tracked_files() -> list[Path]:
    git = shutil.which("git")
    if git is None:
        pytest.fail("git is not installed; the committed-file scan cannot run")
    toplevel = subprocess.run(
        [git, "rev-parse", "--show-toplevel"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if toplevel.returncode != 0 or Path(toplevel.stdout.strip()).resolve() != ROOT:
        if os.environ.get("CI"):
            pytest.fail("not a git checkout of this repository")
        pytest.skip("not a git repository yet; nothing is tracked")
    listed = subprocess.run(
        [git, "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [ROOT / name for name in listed.split("\0") if name]


def test_no_local_paths_names_or_emails() -> None:
    names = local_names()
    public = public_identities()
    leaks = [
        f"{path.relative_to(ROOT).as_posix()}: {leak}"
        for path in tracked_files()
        if path.is_file()
        for leak in find_leaks(path.read_bytes().decode("utf-8", errors="replace"), names, public)
    ]
    assert leaks == []


@pytest.mark.parametrize(
    "text",
    [
        "C:" + "\\Users\\someone\\file.txt",
        "d:" + "\\data",
        "D:" + "/my-folder/x",
        "/ho" + "me/someone/x",
        "/Us" + "ers/someone/x",
        "contact: someone" + "@example.com",
    ],
)
def test_scanner_flags_paths_and_emails(text: str) -> None:
    assert find_leaks(text, []) != []


@pytest.mark.parametrize(
    "text",
    [
        "https://github.com/ethz-spylab/agentdojo",
        "uses: actions/checkout@0123456789abcdef0123456789abcdef01234567",
        "author: 123+someone" + "@users.noreply.github.com",
        "ratio 3:1 and a:b",
    ],
)
def test_scanner_passes_clean_text(text: str) -> None:
    assert find_leaks(text, []) == []


def test_scanner_flags_local_name_case_insensitively() -> None:
    assert find_leaks("built on WORKSTATION-7", ["workstation-7"]) != []


def test_home_folder_name_is_a_local_name(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "Workbench Seven"
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    def fake_home(cls: type[Path]) -> Path:
        return home

    monkeypatch.setattr(Path, "home", classmethod(fake_home))
    assert "Workbench Seven" in local_names()
    assert find_leaks("made on Workbench Seven", local_names()) != []


def test_public_author_name_is_not_a_leak_but_the_bare_user_name_is() -> None:
    public = ["Ada Example", "adaexample"]
    assert find_leaks("Copyright (c) 2026 Ada Example, github.com/adaexample", ["Ada"], public) == []
    assert find_leaks("notes from Ada's machine", ["Ada"], public) != []


def test_local_names_are_checked_under_ci_but_not_on_github_actions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "1")  # the team's local full runs set this
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert local_names() != []
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert local_names() == []
