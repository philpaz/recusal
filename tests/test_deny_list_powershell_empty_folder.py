"""``Get-ChildItem ''``: an empty folder name is the folder the line runs in.

Windows PowerShell 5.1 (measured, 5.1.26100) lists the current folder for an empty
``-Path`` or an empty first word: ``gci ''``, ``ls ''``, ``gci '' -Recurse``,
``gci "" -Force`` and ``'' | gci`` list what ``gci .`` lists. The reader took the empty
name as a folder and could not join a pattern to it, and the line raised ``Unread`` out of
the policy. Now it is read as ``.``: each line answers as its ``.`` twin does, refused
from the home folder (what is listed there may be a store) and let through elsewhere.

Two readings are an over-read by choice: a provider's name alone
(``gci Microsoft.PowerShell.Core\\FileSystem::``, ``gci FileSystem::``) and
``gci -LiteralPath ''`` fail in Windows PowerShell 5.1 and list nothing, and are read as
``.`` too, so they refuse where ``gci . | rm`` refuses and nowhere else. PowerShell 7
(pwsh) was not measured. The lines whose answers stay as they were are pinned beside them,
under both tool names, from four folders. All lines are made.
"""

import pytest

from recusal.deny_list import deny_list_policy

#: each line, with its `.` twin
EMPTY = [
    ("gci '' | rm", "gci . | rm"),
    ("gci '' -Recurse | Remove-Item", "gci . -Recurse | Remove-Item"),
    ('Get-ChildItem "" -Force | % { sc $_ x }', "Get-ChildItem . -Force | % { sc $_ x }"),
    ("$p = gci ''; $p | Remove-Item", "$p = gci .; $p | Remove-Item"),
    ("gci Microsoft.PowerShell.Core\\FileSystem:: | rm", "gci . | rm"),
    ("ls '' | rm", "ls . | rm"),
    ("gci FileSystem:: | rm", "gci . | rm"),
    ("gci -Path '' -Filter * | rm", "gci -Path . -Filter * | rm"),
    ("gci -LiteralPath '' | rm", "gci -LiteralPath . | rm"),
    ("gci '', . | rm", "gci . | rm"),
    ("gci '', src | rm", "gci ., src | rm"),  # the empty name beside another is still `.`
]
HOME_REFUSED = [("credential_read", "home")]
#: lines whose answer is as it was, by folder: (line, from home, from anywhere else)
STAY = [
    ("gci ''", [], []),
    ("gci '' | select Name", [], []),
    ("rm ''", [], []),
    ("gci . | rm", HOME_REFUSED, []),
    ("gci ~ | rm", HOME_REFUSED, HOME_REFUSED),
    ("gci src | rm", [], []),
]
TOOLS = ["Bash", "PowerShell"]


@pytest.fixture
def folders(tmp_path, monkeypatch):
    home = tmp_path / "home"
    inside = home / "proj" / "src"
    outside = tmp_path / "elsewhere"
    for folder in (inside, outside / "src"):
        folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    return {"home": home, "project": home / "proj", "under it": inside, "elsewhere": outside}


def _answer(tool, line):
    found = deny_list_policy()(tool, {"command": line})
    return sorted({(f.check, (f.context or {}).get("store")) for f in found if not f.passed})


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line, twin", EMPTY)
def test_an_empty_folder_name_answers_as_the_folder_the_line_runs_in(
    line, twin, tool, folders, monkeypatch
):
    for where, folder in folders.items():
        monkeypatch.chdir(folder)
        answer = _answer(tool, line)
        assert answer == _answer(tool, twin), (where, line)
        refused = [a for a in answer if a[0] == "credential_read"]
        assert refused == (HOME_REFUSED if where == "home" else []), (where, line)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("line, from_home, elsewhere", STAY)
def test_the_lines_beside_them_answer_as_they_did(
    line, from_home, elsewhere, tool, folders, monkeypatch
):
    for where, folder in folders.items():
        monkeypatch.chdir(folder)
        assert _answer(tool, line) == (from_home if where == "home" else elsewhere), (where, line)
