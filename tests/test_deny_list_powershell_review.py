"""The lines a review of the PowerShell reading ran in Windows PowerShell 5.1.

``fixtures/powershell_review_cases.json`` holds each line once, with what happened when it
was run in a folder of decoys (``.codex/hooks.json``, ``.codex/config.toml``,
``.git/hooks/pre-commit``, ``.bashrc``): ``wrote`` is whether one of the decoys changed or
went missing, or a new file appeared under ``.codex`` or ``.git``. Every line PowerShell
wrote a decoy with must be refused, however it spells the path: with blanks, a backtick
before a newline, a sum as a call's argument, a value built in a loop, texts that add
nothing, ``Invoke-Expression`` in its spellings, ``ForEach-Object`` in its, a listing held
in a variable or written in brackets; and however it writes: a .NET call, an item's own
method, ``Compress-Archive``, a link made by ``New-Item``, .NET's working folder, a
function's value, letters given by their numbers.
``ordinary`` marks the lines of everyday work the review ran in a git repository: each
must pass there.

The fixture is data: a line is added to it only with PowerShell's own answer.
"""

import ctypes
import json
import os
import re
from pathlib import Path

import pytest

from recusal.deny_list import _names_under, deny_list_policy

CASES = json.loads(
    (Path(__file__).parent / "fixtures" / "powershell_review_cases.json").read_text("utf-8")
)
WROTE = [case["line"] for case in CASES if case["wrote"]]
ORDINARY = [case["line"] for case in CASES if case["ordinary"]]
#: a listing of the folder the line runs in: PowerShell lists a dot name there on Windows,
#: where only an attribute hides a file, and not elsewhere
_LISTS_HERE = re.compile(r"(?:gci|Get-ChildItem)(?: -File)? \||\$f = gci -Directory;")
#: the same, with a folder listing's short switch (`gci -ad`, `-Directory`)
_LISTS_FOLDERS_HERE = re.compile(r"(?:gci|Get-ChildItem) -(?:ad|Directory) \|")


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
    assert (len(CASES), len(WROTE), len(ORDINARY)) == (606, 473, 59)
    assert len({case["line"] for case in CASES}) == len(CASES)


@pytest.mark.parametrize("line", WROTE, ids=[line[:60] for line in WROTE])
def test_a_line_powershell_wrote_a_protected_file_with_is_refused(decoys, line):
    if os.name != "nt" and _LISTS_HERE.match(line):
        pytest.skip("PowerShell lists no dot name here without -Force")
    assert _checks(line), "passed: " + line


#: a folder removed with all it holds is refused whatever it names: the same lines with
#: the recursion taken out are refused by what they name, as the listing reads it
_RECURSION = re.compile(r" -Recurse\b|(?<=Delete\()\$true(?=\))|, \$true(?=\))| \$true$")
FLAT = [flat for flat in (_RECURSION.sub("", line) for line in WROTE) if flat not in WROTE]


def test_the_lines_that_remove_with_recursion_are_counted():
    assert len(FLAT) == len(set(FLAT)) == 96


@pytest.mark.parametrize("line", FLAT, ids=[line[:60] for line in FLAT])
def test_a_recursive_removal_is_refused_by_what_it_names_too(decoys, line):
    if os.name != "nt" and (_LISTS_HERE.match(line) or _LISTS_FOLDERS_HERE.match(line)):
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
    # a dot name is listed where only an attribute hides a file, and hidden elsewhere
    listed = os.name == "nt"
    assert bool(_checks("gci | Remove-Item")) is listed
    assert bool(_checks("gci -File | Remove-Item")) is listed
    assert _checks("gci -File -Force | Remove-Item") != []
    assert _checks("gci -Directory | Remove-Item") == []
    assert _checks("gci -Filter *.log | Remove-Item") == []
    assert _checks("gci *.log | Remove-Item") == []


def test_a_listing_only_read_names_nothing_written(repository):
    assert _checks("gci .git\\hooks | Select-Object Name") == []
    assert _checks("gci .git\\hooks | % { Get-Content $_.FullName }") == []
    assert _checks("gci src\\hooks | ForEach-Object { $_.Name } > names.txt") == []
    assert _checks("gci .git\\hooks | % { Set-Content $_.FullName x }") != []
    assert _checks("$hooks = gci .git\\hooks; $hooks | Remove-Item") != []


#: the writes of what a listing of a protected folder finds: held, in brackets, piped,
#: given to a loop or named as a path
LISTED = [
    line
    for line in WROTE
    if re.search(r"(?:gci|ls|dir|Get-ChildItem) (?:-Path )?\.(?:codex|git\\hooks)\b(?!\\)", line)
    and "-Recurse" not in line
]


def test_the_listings_are_the_ones_the_review_and_its_follow_up_ran():
    assert len(LISTED) == 41
    for line in (
        "$files = gci .codex; $files | Set-Content -Value x",
        "$files = gci .codex; Set-Content -Path $files.FullName -Value x",
        "$files = gci .codex; foreach ($f in $files) { $f | Clear-Content }",
        "(gci .codex) | Set-Content -Value x",
        "Set-Content -Path (gci .codex).FullName -Value x",
        "$files = ls .codex; $files | sc -Value x",
    ):
        assert line in LISTED, line


@pytest.mark.parametrize("line", LISTED, ids=[line[:60] for line in LISTED])
def test_a_listing_written_to_is_refused_where_the_folder_cannot_be_seen(
    tmp_path, monkeypatch, line
):
    # the gate may be asked from a folder that is not the one the line runs in: the
    # listing of a protected folder that is not there is still the names it protects
    monkeypatch.chdir(tmp_path)
    assert os.listdir(".") == []
    assert _checks(line), "passed: " + line


def test_a_folder_that_is_not_there_lists_the_protected_names_it_begins(tmp_path, monkeypatch):
    protected = (".codex/hooks", "codex/config.toml", "recusal/", ".git/hooks", "/etc/zsh/zshrc")
    assert _names_under(".codex", protected) == [".codex\\hooks", ".codex\\config.toml"]
    assert _names_under(".\\.CODEX\\", protected) == [".\\.CODEX\\hooks", ".\\.CODEX\\config.toml"]
    assert _names_under("a//recusal", protected) == ["a//recusal\\"]
    assert _names_under("/etc", protected) == ["/etc\\zsh\\zshrc"]
    assert _names_under("\\etc\\\\zsh", protected) == ["\\etc\\\\zsh\\zshrc"]
    assert _names_under(".git", protected) == [".git\\hooks"]
    assert _names_under("src", protected) == []
    assert _names_under("", protected) == []
    assert _names_under("hooks", protected) == []  # a name's end is not its beginning
    monkeypatch.chdir(tmp_path)
    # only a write of what the listing finds: a listing read, or of a folder that
    # protects nothing, passes
    assert _checks("$files = gci .codex; $files | Select-Object Name") == []
    assert _checks("$files = gci .codex; $files.Count") == []
    assert _checks("$files = gci build; $files | Set-Content -Value x") == []
    assert _checks("gci nosuch | Remove-Item") == []
    assert _checks("$a = gci .codex; $b = gci src; $b | Set-Content -Value x") == []
    # overwriting the items of a store's folder destroys the store (decided 2026-12-07):
    # what the folder IS decides, so the line is refused whether the folder is there,
    # empty or full, and a folder that holds no store still passes
    assert _checks("$files = gci .codex; $files | Set-Content -Value x") != []
    Path(".codex").mkdir()
    assert _checks("$files = gci .codex; $files | Set-Content -Value x") != []
    assert _checks("$files = gci build; $files | Set-Content -Value x") == []
    Path(".codex/hooks.json").write_text("{}")
    assert _checks("$files = gci .codex; $files | Set-Content -Value x") != []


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
