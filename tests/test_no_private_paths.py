"""No file of this repository names a path into the owner's private notes.

A source distribution carries more than recusal/ (tests/ among it), so a private path in any
file of the tree can be published. This test reads every file of the tree and fails on any
such path, with either separator, so that a new one is found before a release rather than
after it (0.23 sign-off review 2, section 6, item 11; review 3, round 4).

Which files: those git tracks (``git ls-files``) where this is a git checkout; elsewhere (an
sdist, or a copy of a checkout without its .git) every file under the project's root but
what a checkout never tracks (caches, virtual environments, build output). Where neither a
git checkout nor a source tree is found beside the tests, the test is skipped and says why.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Set, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[1]

#: A path into the owner's private notes: the folder name, then a slash, a backslash, or a
#: backslash escaped once (as JSON and a Python string write it), then the notes' prefix.
PRIVATE = re.compile(rb"_internal(?:/|\\{1,2})recusal-")

#: The only files that may still name one. recusal/witness.py and recusal/deliver.py, and
#: the plugin's vendored copies of them, cite the 0.23 design by its private path on their
#: third line; whether those two modules ship waits on the owner's ruling. This list is
#: emptied when the owner rules on those modules: each file here must still name the path
#: (below), so the list cannot outlive the reason for it.
ALLOWED = frozenset(
    {
        "recusal/witness.py",
        "recusal/deliver.py",
        "claude-plugin/vendor/recusal/witness.py",
        "claude-plugin/vendor/recusal/deliver.py",
    }
)

#: What a walk of the tree passes over: folders a checkout never tracks.
_UNTRACKED_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "venv",
    "build",
    "dist",
    "node_modules",
}


def _walk() -> List[str]:
    found = []
    for top, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in _UNTRACKED_DIRS and not d.endswith(".egg-info")]
        for name in files:
            if not name.endswith((".pyc", ".pyo")):
                found.append(Path(top, name).relative_to(ROOT).as_posix())
    return sorted(found)


def _files() -> Tuple[str, List[str]]:
    """How the files were listed, and their paths relative to the root, with ``/``."""
    git = shutil.which("git")
    if git is not None and (ROOT / ".git").exists():
        done = subprocess.run(
            [git, "ls-files", "-z"], cwd=str(ROOT), capture_output=True, timeout=120
        )
        if done.returncode == 0:
            listed = done.stdout.decode("utf-8").split("\0")
            return "git ls-files", sorted(path for path in listed if path)
    if (ROOT / "pyproject.toml").is_file() and (ROOT / "recusal").is_dir():
        return "a walk of the tree", _walk()
    pytest.skip("neither a git checkout nor a source tree beside the tests: no files to read")


def _naming() -> Tuple[str, int, Set[str], List[str]]:
    """How the files were listed, how many were read, the files that name a private path,
    and each such line as ``path:line``."""
    how, paths = _files()
    hits: Set[str] = set()
    lines: List[str] = []
    read = 0
    for path in paths:
        full = ROOT / path
        if not full.is_file():  # tracked, but not in this working tree
            continue
        data = full.read_bytes()
        read += 1
        if PRIVATE.search(data) is None:
            continue
        hits.add(path)
        for number, line in enumerate(data.splitlines(), 1):
            if PRIVATE.search(line):
                lines.append(f"{path}:{number}")
    return how, read, hits, lines


def test_no_file_names_a_private_path_but_the_two_held_modules():
    how, read, hits, lines = _naming()
    assert read > 100, f"{how} found only {read} files to read under {ROOT}"
    named = [line for line in lines if line.split(":", 1)[0] not in ALLOWED]
    assert named == [], f"a private path, found by {how}: {named}"
    # each file allowed still names one, where it is present: the list empties with them
    present = {path for path in ALLOWED if (ROOT / path).is_file()}
    assert present <= hits, f"allowed, but no longer naming a private path: {present - hits}"


def test_the_pattern_finds_either_separator_and_nothing_else():
    """Negative controls. The text is put together here, so this file names no such path."""
    folder, notes = "_internal", "recusal-023-design.md"
    for sep in ("/", "\\", "\\\\"):
        text = f"see `{folder}{sep}{notes}`".encode("ascii")
        assert PRIVATE.search(text) is not None, text
    for text in (
        b"agents/run_internal/tool_execution.py",  # another project's path
        f"{folder}/notes.md".encode("ascii"),
        f"internal/{notes}".encode("ascii"),
        f"{folder}\\\\\\{notes}".encode("ascii"),  # three backslashes: not a path we write
    ):
        assert PRIVATE.search(text) is None, text
