"""The `*` of a PowerShell redirection (`*>$null`, every stream) is no wildcard.

`Remove-Item 'a;b' *>$null` removes `a;b` alone. In a folder that holds a `recusal` folder its `*`
was read as a word that names every file, so the line was refused for that folder.

No line is run: each is text the public policy is asked about, from a made-up project.
"""

import pytest

from recusal import _credentials
from recusal.deny_list import deny_list_policy

POWERSHELL, MCP, BASH = "PowerShell", "mcp__shell__run", "Bash"

REDIRECTS = [
    " *>$null",
    " *> $null",
    " *>>log.txt",
    " *>> log.txt",
    " *>&1",
    "*>$null",
    " 2>$null",
    " 2> $null",
    " 2>>log.txt",
    " 3>&1",
    " 6>> log.txt",
    " 2>&1 *>$null",
]


@pytest.fixture
def refused(tmp_path, monkeypatch):
    """The checks a line is refused for."""
    (tmp_path / "proj" / "recusal").mkdir(parents=True)
    (tmp_path / "proj" / ".claude").mkdir()
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.chdir(tmp_path / "proj")
    policy = deny_list_policy()

    def asked(line, tool):
        return sorted({f.check for f in policy(tool, {"command": line}) if not f.passed})

    return asked


@pytest.mark.parametrize("tool", [POWERSHELL, MCP, BASH])
@pytest.mark.parametrize("redirect", REDIRECTS)
@pytest.mark.parametrize("name", ["'a;b'", '"a|b"', "'a&b' -Force", "d" * 300])
def test_a_redirection_names_no_file(refused, name, redirect, tool):
    if len(name) == 300 and redirect == "*>$null":
        name += " "  # with no blank there, the `*` belongs to the name
    assert refused(f"Remove-Item {name}{redirect}", tool) == []


@pytest.mark.parametrize("redirect", REDIRECTS)
def test_nor_where_powershell_reads_a_short_name(refused, redirect):
    for program in ("rm", "ri", "del", "mv 'c;d'"):
        assert refused(f"{program} 'a;b'{redirect}", POWERSHELL) == [], program


@pytest.mark.parametrize("tool", [POWERSHELL, MCP, BASH])
@pytest.mark.parametrize(
    "line",
    [
        "Remove-Item 'a;b' *",
        "Remove-Item 'a;b' * >$null",
        "Remove-Item 'a;b' * > $null",
        "Remove-Item 'a;b' * *>$null",
        "Remove-Item * *>$null",
        "Remove-Item 'a;b' .claude *>$null",
        "Remove-Item 'a;b' recusal *>$null",
        "Remove-Item 'a;b' rec* *>$null",
        "Remove-Item 'a;b' rec*>$null",
        "Remove-Item 'a;b' *>$null; Remove-Item 'c;d' *",
    ],
)
def test_a_wildcard_and_a_folder_beside_it_are_still_read(refused, line, tool):
    assert "destructive_command" in refused(line, tool)


def test_what_was_refused_with_a_plain_name_still_is(refused):
    for tool in (POWERSHELL, MCP, BASH):
        assert "destructive_command" in refused("Remove-Item ab *>$null", tool), tool


def test_where_bash_may_read_the_line_its_wildcard_is_one(refused):
    """`rm 'a;b' *>log.txt` in bash removes every file there."""
    for tool in (MCP, BASH):
        assert "destructive_command" in refused("rm 'a;b' *>log.txt", tool), tool


@pytest.mark.parametrize(
    "line",
    [
        "Remove-Item 'a;b' *>$null; rm 'c;d' *>log.txt",
        "rm 'c;d' *>log.txt; Remove-Item 'a;b' *>$null",
        "Remove-Item 'a;b' && rm 'c;d' *>log.txt",
        "Remove-Item 'a;b' | rm 'c;d' *>log.txt",
        "Remove-Item 'a;b'\nrm 'c;d' *>log.txt",
        "rm 'c;d' Remove-Item *>log.txt",
        "rm 'c; Remove-Item' *>log.txt",
        "rm 'c; Remove-Item' 'd' *>log.txt",
        'rm "c; Remove-Item" "d" *>log.txt',
        "rm 'c;d' ; mv 'Move-Item x' *>log.txt",
    ],
)
def test_nor_is_it_lost_beside_a_program_of_powershell(refused, line):
    assert "destructive_command" in refused(line, BASH)


@pytest.mark.parametrize(
    "line",
    [
        "cd src; Remove-Item 'a;b' *>$null",
        "Remove-Item 'a;b' *>$null; Move-Item 'c;d' 'e;f' *>$null",
        """pwsh -Command "Remove-Item 'a;b' *>$null\"""",
        "if (Test-Path x) { Remove-Item 'a;b' 2>&1 *>$null }",
    ],
)
def test_the_same_further_on_in_a_line(refused, line):
    assert refused(line, BASH) == []
