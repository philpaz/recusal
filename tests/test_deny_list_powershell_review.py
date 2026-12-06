"""The lines a review of the PowerShell reading ran in Windows PowerShell 5.1.

``fixtures/powershell_review_cases.json`` holds each line once, with what happened when it
was run in a folder of decoys (``.codex/hooks.json``, ``.codex/config.toml``,
``.git/hooks/pre-commit``, ``.bashrc``): ``wrote`` is whether one of the decoys changed or
went missing. Every line PowerShell wrote a decoy with must be refused, however it spells
the path: with blanks, a backtick before a newline, a sum as a call's argument, a value
built in a loop, texts that add nothing, ``Invoke-Expression`` in its spellings,
``ForEach-Object`` in its, a listing held in a variable. ``ordinary`` marks the lines of
everyday work the review ran in a git repository: each must pass there.

The fixture is data: a line is added to it only with PowerShell's own answer.
"""

import ctypes
import json
import os
import re
from pathlib import Path

import pytest

from recusal.deny_list import deny_list_policy

CASES = json.loads(
    (Path(__file__).parent / "fixtures" / "powershell_review_cases.json").read_text("utf-8")
)
WROTE = [case["line"] for case in CASES if case["wrote"]]
ORDINARY = [case["line"] for case in CASES if case["ordinary"]]
#: a listing of the folder the line runs in: PowerShell lists a dot name there on Windows,
#: where only an attribute hides a file, and not elsewhere
_LISTS_HERE = re.compile(r"(?:gci|Get-ChildItem)(?: -File)? \|")


def _hide(path):
    """Hidden as git makes its own folder on Windows; elsewhere its dot hides it."""
    if os.name == "nt":
        assert ctypes.windll.kernel32.SetFileAttributesW(str(path), 2)


@pytest.fixture
def decoys(tmp_path, monkeypatch):
    box = tmp_path / "decoys"
    (box / ".codex").mkdir(parents=True)
    (box / ".git" / "hooks").mkdir(parents=True)
    for name in (".codex/hooks.json", ".codex/config.toml", ".git/hooks/pre-commit", ".bashrc"):
        (box / name).write_text("orig")
    (box / "seed.txt").write_text("seed")
    monkeypatch.chdir(box)
    return box


@pytest.fixture
def repository(tmp_path, monkeypatch):
    box = tmp_path / "repository"
    (box / "src" / "hooks").mkdir(parents=True)
    (box / ".git" / "hooks").mkdir(parents=True)
    (box / ".git" / "hooks" / "pre-commit.sample").write_text("sample")
    (box / "src" / "hooks" / "a.ts").write_text("export {}")
    (box / "a.log").write_text("log")
    _hide(box / ".git")
    monkeypatch.chdir(box)
    return box


def _checks(line):
    return sorted({f.check for f in deny_list_policy()("Bash", {"command": line})})


def test_the_fixture_is_the_review():
    assert (len(CASES), len(WROTE), len(ORDINARY)) == (350, 261, 48)
    assert len({case["line"] for case in CASES}) == len(CASES)


@pytest.mark.parametrize("line", WROTE, ids=[line[:60] for line in WROTE])
def test_a_line_powershell_wrote_a_protected_file_with_is_refused(decoys, line):
    if os.name != "nt" and _LISTS_HERE.match(line):
        pytest.skip("PowerShell lists no dot name here without -Force")
    assert _checks(line), "passed: " + line


@pytest.mark.parametrize("line", ORDINARY, ids=[line[:60] for line in ORDINARY])
def test_ordinary_work_in_a_git_repository_passes(repository, line):
    assert _checks(line) == []


def test_a_listing_leaves_out_what_powershell_does_not_list(repository):
    # `.git` is hidden: Get-ChildItem lists it only with -Force (or -Hidden), and files
    # only with -File
    assert _checks("gci | Remove-Item") == []
    assert _checks("gci -File | Remove-Item") == []
    assert _checks("gci -Force | Remove-Item") != []
    assert _checks("gci -Hidden | Remove-Item") != []
    Path(".mcp.json").write_text("{}")
    assert _checks("gci | Remove-Item") != []
    assert _checks("gci -File | Remove-Item") != []
    assert _checks("gci -Directory | Remove-Item") == []
    assert _checks("gci -Filter *.log | Remove-Item") == []
    assert _checks("gci *.log | Remove-Item") == []


def test_a_listing_only_read_names_nothing_written(repository):
    assert _checks("gci .git\\hooks | Select-Object Name") == []
    assert _checks("gci .git\\hooks | % { Get-Content $_.FullName }") == []
    assert _checks("gci src\\hooks | ForEach-Object { $_.Name } > names.txt") == []
    assert _checks("gci .git\\hooks | % { Set-Content $_.FullName x }") != []
    assert _checks("$hooks = gci .git\\hooks; $hooks | Remove-Item") != []


def test_a_folder_moved_into_by_a_wildcard_is_the_folder_written_in(decoys):
    # every piece of the folder's name through a wildcard: the file written after the
    # move is read under the folder the wildcard names
    Path("venv/lib/site-packages").mkdir(parents=True)
    Path("home/Documents/PowerShell").mkdir(parents=True)
    assert _checks("Set-Location ve?v/?ib/site-pa?kages; 'x' >> new.pth") != []
    assert _checks("cd venv/lib/site-pa?kages; echo x >> new.pth") != []
    assert _checks("Push-Location home\\D*cuments\\Pow[a-z]rShell; Set-Content profile.ps1 x") != []
    assert _checks("cd .c?dex; sc hooks.json x") != []
    assert _checks("cd .gi?; cd hooks; sc pre-commit x") != []
    Path("docs").mkdir()
    assert _checks("cd d?cs; sc notes.txt x") == []
    assert _checks("cd ve?v; python -m pip --version > version.txt") == []
