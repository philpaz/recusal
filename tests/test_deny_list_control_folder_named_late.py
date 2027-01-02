"""A folder the gate runs from is guarded however late in the command it is named.

`mv a .claude /tmp/x` takes the gate's settings away, and so does the same command with a long
name, or many names, before the folder. Each line here is refused short, and is refused the same
with much written between the command and the folder. Long lines that move or remove other
things pass, and so do long lines that only name the folder.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import io
import json

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

#: how a line reaches the gate
POWERSHELL, MCP, BASH, CODEX = "PowerShell", "mcp__shell__run", "Bash", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, BASH, CODEX)
#: Codex's hook refusing a line itself, for a program that would wait for more input
HOOK = "the hook itself"

#: `<x>` is what stands before the folder
FORMS = [
    "mv <x> .claude /tmp/x",
    "mv <x> ./.claude/ /tmp/x",
    "mv -t /tmp/x <x> .claude",
    "cp -r <x> .claude /tmp/x",
    "rm -rf <x> .claude",
    "rmdir <x> .claude",
    "ln -s <x> .claude",
    "install <x> .claude",
    "git restore <x> .claude",
    "git clean -f <x> .claude",
    "git stash push <x> .claude",
    "Remove-Item <x>,.claude",
    "Remove-Item <x>, .claude",
    "Remove-Item <x>,.claude -Recurse",
    "ri <x>,.claude",
    "del <x> .claude",
    "erase <x> .claude",
    "rd /s /q <x> .claude",
    "Move-Item <x>,.claude D:/x",
    "move <x> .claude",
    "Copy-Item <x>,.claude D:/x -Recurse",
    "Rename-Item -NewName <x> .claude",
    "ren <x> .claude",
    "robocopy <x> .claude /MOVE",
    "xcopy <x> .claude",
    "mklink /J <x> .claude",
    "New-Item -ItemType Junction -Path <x> -Target .claude",
    "Expand-Archive <x> .claude",
    "[IO.Directory]::Move('<x>', '.claude')",
    "Get-Item <x>, .claude | Remove-Item",
    "('.claude', '<x>').Delete()",
]
FOLDERS = [
    ".git",
    ".codex",
    "recusal",
    "site-packages",
    "dist-packages",
    "fish/conf.d",
    ".git/hooks",
    ".claude/hooks",
]
#: what stands before the folder
BEFORE = {
    "a name of 200 letters": "a" * 200,
    "a name of 253 letters": "a" * 253,
    "a name of 260 letters": "a" * 260,
    "a name of 300 letters": "a" * 300,
    "a name of 1900 letters": "a" * 1900,
    "thirty names": " ".join(f"part{n}.txt" for n in range(30)),
    "thirty names and commas": ",".join(f"part{n}.txt" for n in range(30)),
}

LONG = "a" * 300
MANY = " ".join(f"part{n}.txt" for n in range(30))
LIST = ",".join(f"part{n}.txt" for n in range(30))
ORDINARY = [
    f"mv {LONG} /tmp/x",
    f"mv {MANY} /tmp/x",
    f"mv {MANY} .github /tmp/x",
    f"mv {MANY} .gitignore /tmp/x",
    f"mv {MANY} .claude.bak /tmp/x",
    f"cp -r {MANY} src/app dist",
    f"cp {LONG} .gitattributes dist",
    f"ln -s {LONG} latest",
    f"git restore {MANY} .gitignore",
    f"git stash push {MANY}",
    f"Remove-Item {LONG}",
    f"Remove-Item {LIST}",
    f"Remove-Item {LONG},.gitignore",
    f"Remove-Item {LIST},.github/notes.md",
    f"Move-Item {LIST} D:/x",
    f"Copy-Item {LIST},.gitignore D:/x",
    f"ren {LONG} notes.txt",
    f"robocopy {LONG} D:/x /E",
    # the folder is named by another command, which only looks
    f"mv {MANY} /tmp/x; ls .claude",
    f"mv {MANY} /tmp/x && git -C .git status",
    f"cp {LONG} dist | ls .claude",
    f"Remove-Item {LIST}; Get-ChildItem .claude",
    f"ls {MANY} .claude",
    f"cat {MANY} .claude/settings.json",
    f"Get-Item {LIST},.claude",
    f"grep -n main {MANY} .claude/settings.json",
]

#: long lines that are refused for what they do or name, short as well, held as they are
HELD = {
    f"git restore {MANY} .gitignore": dict.fromkeys(ROUTES, {"destructive_command"}),
    f"cat {MANY} .claude/settings.json": dict.fromkeys((POWERSHELL, MCP), {"self_protection"}),
    f"grep -n main {MANY} .claude/settings.json": dict.fromkeys(
        (POWERSHELL, MCP), {"self_protection"}
    ),
}


@pytest.fixture(scope="module")
def folders(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    top = tmp_path_factory.mktemp("named-late")
    (top / "home" / ".codex").mkdir(parents=True)
    (top / "home" / "proj").mkdir()
    return top / "home", top / "home" / "proj"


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
        found = set()

        def judge(tool, tool_input):
            findings = codex_policy(tool, tool_input)
            found.update(f.check for f in findings if not f.passed)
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
        said = io.StringIO()
        code = codex.run_codex_hook(
            judge, stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=said
        )
        if code and not found:
            found.add(HOOK)
        assert code == (2 if found else 0), line
        return found

    def checks(line, route):
        if route == CODEX:
            return by_codex(line)
        return {f.check for f in policy(route, {"command": line}) if not f.passed}

    return checks


def let_by(asked, form, before):
    """The routes that refuse the form with one letter before the folder, and let it pass, or
    refuse it for something else, with `before` there."""
    routes = []
    for route in ROUTES:
        short = asked(form.replace("<x>", "a"), route)
        assert short, f"the short line passes by {route}"
        if not short & asked(form.replace("<x>", before), route):
            routes.append(route)
    return routes


@pytest.mark.parametrize("before", BEFORE)
@pytest.mark.parametrize("form", FORMS)
def test_the_folder_is_guarded_however_late_it_is_named(asked, form, before):
    assert not let_by(asked, form, BEFORE[before])


@pytest.mark.parametrize("folder", FOLDERS)
@pytest.mark.parametrize("form", ["mv <x> .claude /tmp/x", "Remove-Item <x>,.claude"])
def test_each_folder_is_guarded_named_late(asked, form, folder):
    assert not let_by(asked, form.replace(".claude", folder), LONG)


@pytest.mark.parametrize("at", range(len(ORDINARY)))
def test_an_ordinary_long_line_passes(asked, at):
    line = ORDINARY[at]
    held = HELD.get(line, {})
    for route in ROUTES:
        assert asked(line, route) == held.get(route, set()), (route, line)
