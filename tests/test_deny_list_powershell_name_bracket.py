"""`Join-Path` and `Split-Path` with no blank before their bracket are judged as with one.

`$a = Join-Path($HOME) .ssh` only makes a name, as `$a = Join-Path $HOME .ssh` does, and passes.
A command in that bracket runs, and is refused where the command itself is. After a sign that
changes a value a name of a store is refused, with a blank or without, and stays so.

In the lines below `@` stands for the sign and `^` for the command. No line is run: each is text
the public policy is asked about, from a made-up home folder.
"""

import io
import json

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

SIGNS = ["=", "+=", "-=", "*=", "/=", "%=", "??="]
POWERSHELL, MCP, CODEX, BASH = "PowerShell", "mcp__shell__run", "Codex on Windows", "Bash"
ROUTES = (POWERSHELL, MCP, CODEX)
READ, REMOVED = "credential_read", "destructive_command"

#: names of a store: made with `=` they pass, and after any other sign they are refused
STORES = [
    "Join-Path($HOME) .ssh",
    "Join-Path($HOME, '.ssh')",
    "Join-Path($HOME,'.ssh')",
    "Join-Path(\"$HOME\", '.ssh')",
    "Join-Path($env:USERPROFILE, '.ssh')",
    "Join-Path(~) .ssh",
    "Join-Path('~') .ssh",
    "Join-Path($HOME, '.npmrc')",
    "JOIN-PATH($HOME) .ssh",
    "join-path($HOME, '.ssh')",
]
#: names that pass with every sign
NAMES = [
    "Join-Path($HOME)",
    "Join-Path($HOME) proj",
    "Join-Path($HOME, 'proj')",
    "Join-Path($env:USERPROFILE) proj",
    "Join-Path('src', 'app')",
    "Join-Path('src') app",
    'Join-Path("$root/app") x',
    "Join-Path($root, $name)",
    "Join-Path($PSScriptRoot, 'x')",
    "Join-Path(Get-Location) x",
    "Join-Path(Split-Path($PSCommandPath)) x",
    "Join-Path(Join-Path($HOME, 'a')) b",
    "Split-Path($HOME)",
    "Split-Path($HOME) -Leaf",
    "Split-Path($HOME) -Parent",
    "Split-Path($HOME, '.ssh')",
    "Split-Path($PSCommandPath)",
    "Split-Path($PSCommandPath) -Parent",
    "Split-Path('src/app')",
    'Split-Path("$root/app") -Leaf',
    "Split-Path(Split-Path($PSCommandPath))",
    "Split-Path(~/proj)",
    "split-path($HOME) -Leaf",
]
#: one more, refused after `/=` alone: the sign is read as the folder `/`
BUT_FOR_DIVISION = "Join-Path((Get-Location), 'x')"

#: a command in the bracket: a copy of the home folder, and a removal found by its words
COMMANDS = {"Copy-Item ~ D:/o -Recurse": READ, "Remove-Item 'a;b' -Recurse": REMOVED}
INSIDE = [
    "Join-Path(^) x",
    "Join-Path(^)",
    "Join-Path((^)) x",
    "Join-Path($(^)) x",
    "Join-Path((^), 'x')",
    "Join-Path('x', (^))",
    "Join-Path(& { ^ }) x",
    "Join-Path(Join-Path(^)) x",
    "Join-Path(Split-Path(^)) x",
    "Join-Path (Join-Path(^) y) x",
    "JOIN-PATH(^) x",
    "Split-Path(^)",
    "Split-Path(^) -Leaf",
    "Split-Path($(^))",
    "Split-Path((^), 'x')",
    "Split-Path(Split-Path(^))",
    "Split-Path(Join-Path(^) x)",
    "split-path(^)",
]


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("name-bracket")
    (top / "home" / ".codex").mkdir(parents=True)
    (top / "work").mkdir()
    return top / "home", top / "work"


@pytest.fixture
def asked(folders, monkeypatch):
    """The checks a line is refused for, by the route it takes to the gate."""
    home, work = folders
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.setattr(codex, "_WINDOWS", True)
    monkeypatch.chdir(work)
    policy = deny_list_policy()
    codex_policy = deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS)

    def by_codex(line):
        found = []

        def judge(tool, tool_input):
            findings = codex_policy(tool, tool_input)
            found.extend(f.check for f in findings if not f.passed)
            return findings

        event = {
            "session_id": "s",
            "turn_id": "t",
            "transcript_path": None,
            "cwd": str(work),
            "hook_event_name": "PreToolUse",
            "model": "m",
            "permission_mode": "default",
            "tool_name": BASH,
            "tool_input": {"command": line},
            "tool_use_id": "u",
        }
        code = codex.run_codex_hook(
            judge, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=io.StringIO()
        )
        assert code == (2 if found else 0), line
        return set(found)

    def checks(line, route):
        if route == CODEX:
            return by_codex(line)
        return {f.check for f in policy(route, {"command": line}) if not f.passed}

    return checks


def _answers(asked, line, routes=ROUTES):
    return {route: asked(line, route) for route in routes}


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("name", STORES)
def test_a_store_s_name_passes_with_the_plain_sign_alone(asked, name, sign):
    want = set() if sign == "=" else {READ}
    line = f"$a {sign} {name}"
    assert _answers(asked, line, (*ROUTES, BASH)) == {route: want for route in (*ROUTES, BASH)}


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("name", [*NAMES, BUT_FOR_DIVISION])
def test_a_name_of_ordinary_arguments_passes(asked, name, sign):
    want = {READ} if sign == "/=" and name == BUT_FOR_DIVISION else set()
    assert _answers(asked, f"$a {sign} {name}") == {route: want for route in ROUTES}


def test_a_store_made_so_and_then_copied_is_refused(asked):
    for route in ROUTES:
        assert READ in asked("$d = Join-Path($HOME) .ssh; Copy-Item $d D:/o -Recurse", route), route


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("form", INSIDE)
def test_a_command_in_that_bracket_is_judged(asked, form, command, sign):
    check, line = COMMANDS[command], f"$a {sign} {form.replace('^', command)}"
    for route in ROUTES:
        assert check in asked(command, route), route
    missed = [route for route in ROUTES if check not in asked(line, route)]
    assert not missed, line
