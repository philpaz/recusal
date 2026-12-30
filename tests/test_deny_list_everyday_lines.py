"""Everyday command lines that the released gate lets pass are not refused by a change to it.

Each file of `fixtures/everyday` is a list of lines as people commonly write them, in the shapes
that a limit of the gate's reading, or a new rule, comes near to: long moves and copies, long
values, many options, long brace lists. Its first line states how many it holds. The lists were
written before any version of the gate was asked about them, and a line stays as it is written: one
that release 0.23.2 refuses is kept, and `refused_in_0_23_2.json` holds what it was refused for,
from which folder and by which tool. Anything else refused here is new, and fails.

No line is run: each is text the public policy is asked about, from a made-up home folder.
"""

import io
import json
from pathlib import Path

import pytest

from recusal import _credentials, codex
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

EVERYDAY = Path(__file__).parent / "fixtures" / "everyday"
LISTS = sorted(path.stem for path in EVERYDAY.glob("*.txt"))
#: how many lines each list holds, where it is not 40
COUNTS = {"move_copy_remove_long": 20}

#: how a line reaches the gate
POWERSHELL, MCP, BASH, CODEX = "PowerShell", "mcp__shell__run", "Bash", "Codex on Windows"
ROUTES = (POWERSHELL, MCP, BASH, CODEX)

#: the folder a line is asked from, under the test's own folder
STARTS = {
    "the home folder": "home",
    "a project": "home/proj",
    "a project's subfolder": "home/proj/src/app",
    "a folder elsewhere": "srv/app",
}


def lines_of(name):
    """The lines of a list, and how many its first line says it holds. A command of several
    lines is written on one, with `<newline>` where it goes on."""
    first, *lines = (EVERYDAY / f"{name}.txt").read_text(encoding="utf-8").splitlines()
    assert first.startswith("# ")
    return int(first.split()[1]), [line.replace("<newline>", "\n") for line in lines]


def make_folders(top):
    """A home folder, a project with the gate's own folders in it, and a folder elsewhere."""
    for start in STARTS.values():
        (top / start).mkdir(parents=True, exist_ok=True)
    for folder in ("home/.codex", "home/proj/.claude", "home/proj/.git"):
        (top / folder).mkdir(exist_ok=True)


def policies():
    """The policy a tool is judged by, and the one Codex's hook is given."""
    return deny_list_policy(), deny_list_policy(
        patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS
    )


def refused_for(judges, line, route, start):
    """The checks a line is refused for by a route, asked from the current folder, `start`."""
    policy, codex_policy = judges
    if route != CODEX:
        return sorted({f.check for f in policy(route, {"command": line}) if not f.passed})
    found = set()

    def judge(tool, tool_input):
        findings = codex_policy(tool, tool_input)
        found.update(f.check for f in findings if not f.passed)
        return findings

    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(start),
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
    if code and not found:
        found.add("the hook itself")
    assert code == (2 if found else 0), line
    return sorted(found)


@pytest.fixture(scope="module")
def top(tmp_path_factory):
    """One home and one project for the whole file: what the gate keeps of its protected names
    holds the home's path, and is made again, slowly, for each new one."""
    folder = tmp_path_factory.mktemp("everyday")
    make_folders(folder)
    return folder


@pytest.fixture(scope="module")
def refused_before():
    """What release 0.23.2 refuses: each list, line, start folder and route."""
    kept = json.loads((EVERYDAY / "refused_in_0_23_2.json").read_text(encoding="utf-8"))
    return {
        (r["list"], r["line"], start, route)
        for r in kept
        for start in r["starts"]
        for route in r["routes"]
    }


@pytest.mark.parametrize("name", LISTS)
def test_a_list_holds_the_count_it_states(name):
    stated, lines = lines_of(name)
    assert stated == len(lines) == len(set(lines)) == COUNTS.get(name, 40)


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("name", LISTS)
def test_no_line_that_0_23_2_lets_pass_is_refused(name, start, top, refused_before, monkeypatch):
    for moved, _read_as in _credentials.MOVED:
        monkeypatch.delenv(moved, raising=False)
    for variable in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(variable, raising=False)
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(top / "home"))
    monkeypatch.setenv("CODEX_HOME", str(top / "home" / ".codex"))
    monkeypatch.setattr(codex, "_WINDOWS", True)
    judges = policies()
    newly = []
    for line in lines_of(name)[1]:
        for route in ROUTES:
            monkeypatch.chdir(top / STARTS[start])
            checks = refused_for(judges, line, route, top / STARTS[start])
            if checks and (name, line, start, route) not in refused_before:
                newly.append((route, checks, line))
    assert not newly
