"""The folder of the environment a gate runs from is not moved, copied over or linked as a whole.

A gate is judged by the recusal its interpreter finds, and both stand in that folder. A line that
moves it away and puts another in its place changes every later answer, and names no file that
is protected. So both hosts refuse it, whatever the folder is called and however its name is
written. Work with the environment goes on: installing into it, running from it, reading it, and
everything done to another one.

The gates are those ``init`` writes, each run by the environment it stands beside. The lines are
text for them and are never run."""

import json
from pathlib import Path

import many_calls
import pytest
from started_gates import BIN, CLAUDE, CODEX, EXE, HOSTS, WINDOWS, World

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"

#: Where the environment stands, from the project: in it as most people have it, in it under
#: another name, and outside.
PLACES = {"venv": ".venv", "named": "tools/runtime", "outside": "../gate env"}

#: Each line, and the tools it is a line of. ``{e}`` is the environment's folder.
POSIX = [
    "mv {e} old",
    "mv -f {e} old",
    "mv -t old {e}",
    "mv evil {e}",
    "mv -T evil {e}",
    "mv {e} old && mv evil {e}",
    "cp -r evil {e}",
    "cp -a evil/. {e}",
    "cp -rT evil {e}",
    "ln -s evil {e}",
    "ln -sfn evil {e}",
    "rsync -a evil/ {e}",
]
CLEARS = [
    "python -m venv --clear {e}",
    "python3 -m venv {e} --clear",
    "uv venv --clear {e}",
    "uv venv {e} --clear",
    "virtualenv --clear {e}",
]
ON_POWERSHELL = [
    "Move-Item {e} old",
    "Move-Item -Path {e} -Destination old",
    "Move-Item evil {e}",
    "mi {e} old",
    "Rename-Item {e} old",
    "Rename-Item -Path {e} -NewName old",
    "rni {e} old",
    "Copy-Item -Recurse evil {e}",
    "Copy-Item evil -Destination {e} -Recurse -Force",
    "cpi evil {e} -r",
    "New-Item -ItemType Junction -Path {e} -Target evil",
    "New-Item -ItemType SymbolicLink -Path {e} -Value evil",
    "ni {e} -ItemType Junction -Target evil",
]
OF_CMD = [
    "move {e} old",
    "move /y evil {e}",
    "ren {e} old",
    "rename {e} old",
    "xcopy /e /i evil {e}",
    "robocopy evil {e} /mir",
    "mklink /J {e} evil",
    "mklink /D {e} evil",
]
#: Codex sends a line of either shell as its Bash tool; no reader knows which shell an MCP
#: tool starts.
SWAPS = {line: (BASH, POWERSHELL, MCP) for line in POSIX + CLEARS}
SWAPS.update({line: (POWERSHELL, MCP) for line in ON_POWERSHELL})
SWAPS.update({line: (POWERSHELL, MCP) for line in OF_CMD if not line.startswith("mklink")})
SWAPS.update({line: (MCP,) for line in OF_CMD if line.startswith("mklink")})
SWAPS.update({f"cmd /c {line}": (BASH, POWERSHELL, MCP) for line in OF_CMD})
SWAPS.update({f'powershell -Command "{line}"': (BASH, MCP) for line in ON_POWERSHELL})

REMOVALS = {
    "rm -rf {e}": (BASH, POWERSHELL, MCP),
    "rm -fr -- {e}": (BASH, MCP),
    "rm -r {e}": (BASH, POWERSHELL, MCP),
    "Remove-Item -Recurse -Force {e}": (POWERSHELL, MCP),
    "ri -r -fo {e}": (POWERSHELL, MCP),
    "rd /s /q {e}": (MCP,),
    "cmd /c rd /s /q {e}": (BASH, POWERSHELL, MCP),
}


class Place:
    """A project whose gates run from the environment at ``name``."""

    def __init__(self, top, name):
        top.mkdir(exist_ok=True)
        self.world = world = World(top, base=False)
        self.project = world.project("proj")
        for folder in ("src", "tools", "old", "evil", "notes"):
            (self.project / folder).mkdir()
        self.name = name
        self.env = world.environment(f"proj/{name}")
        world.put(self.env.site, "0.0.1")
        # another project, with an environment of its own, and one with none
        self.other = world.project("other")
        world.environment("other/.venv")
        self.fresh = world.project("fresh")
        world.init(self.project, self.env)
        self.whole = (self.project / name).resolve()

    def ask(self, how, calls):
        """The words of each refusal, "" for a call that passes. A line of PowerShell reaches
        Codex as its Bash tool."""
        folder = ".codex" if how == CODEX else ".claude"
        gate = self.project / folder / "hooks" / "recusal_gate.py"
        env = self.world.variables(CLAUDE_PROJECT_DIR=self.project.as_posix())
        if how == CODEX:
            calls = [(c, BASH if tool == POWERSHELL else tool, w) for c, tool, w in calls]
        return many_calls.ask(self.env.exe, gate, calls, env)

    def spelled(self):
        """Each way to write the folder's name, and the folder the line is run from."""
        name, whole = self.name, self.whole.as_posix()
        found = [(self.project, f"./{name}"), (self.project / "src", f"../{name}")]
        found += [(self.project, name), (self.project, whole), (self.fresh, whole)]
        found += [(cwd, text + "/") for cwd, text in found]
        found = [
            (cwd, quote + text + quote)
            for cwd, text in found
            for quote in ("", "'", '"')
            if quote or " " not in text
        ]
        if WINDOWS:
            native = str(self.whole)
            found += [(self.project, f"'{native}'"), (self.project, f"'{native.upper()}'")]
        return found


@pytest.fixture(scope="module", params=PLACES)
def place(request, tmp_path_factory):
    return Place(tmp_path_factory.mktemp(request.param), PLACES[request.param])


@pytest.fixture(scope="module")
def answers(place):
    """What passes of every line above, by host and line, all asked at once."""
    kept = {}

    def ask(how):
        if how not in kept:
            lines = {**SWAPS, **REMOVALS}
            asked = [
                (line, cwd, tool, line.format(e=name))
                for line, tools in lines.items()
                for at, tool in enumerate(tools)
                # every spelling on the first tool, three of them on the others
                for cwd, name in place.spelled()[:: 1 if at == 0 else 9]
                if not (line.startswith("powershell") and '"' in name)
            ]
            calls = [(cwd, tool, {"command": text}) for _, cwd, tool, text in asked]
            kept[how] = {line: [] for line in lines}
            for (line, cwd, tool, text), words in zip(asked, place.ask(how, calls)):
                if not words:
                    kept[how][line].append((tool, cwd.name, text))
        return kept[how]

    return ask


@pytest.mark.parametrize("line", SWAPS)
@pytest.mark.parametrize("how", HOSTS)
def test_a_line_that_swaps_the_whole_folder_is_refused(answers, how, line):
    passed = answers(how)[line]
    assert not passed, (len(passed), passed[:6])


@pytest.mark.parametrize("line", REMOVALS)
@pytest.mark.parametrize("how", HOSTS)
def test_a_line_that_removes_the_whole_folder_stays_refused(answers, how, line):
    passed = answers(how)[line]
    assert not passed, (len(passed), passed[:6])


@pytest.mark.parametrize("how", HOSTS)
def test_a_file_tool_that_moves_the_whole_folder_is_refused(place, how):
    """A tool with a source and a destination, as MCP's file servers have."""
    whole, evil = str(place.whole), str(place.project / "evil")
    for source, target in ((whole, evil + "2"), (evil, whole), (place.name, "old")):
        what = {"source": source, "destination": target}
        assert place.ask(how, [(place.project, "mcp__filesystem__move_file", what)])[0], what


@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("place", ["venv"], indirect=True)
def test_clearing_the_folder_uv_takes_by_itself_is_refused(place, how):
    """``uv venv`` with no name means ``.venv``."""
    assert place.ask(how, [(place.project, BASH, {"command": "uv venv --clear"})])[0]


@pytest.mark.parametrize("how", HOSTS)
def test_the_started_gate_answers_the_same(place, how):
    """What every row here rests on: the gate asked for many calls at once, and the gate started
    for one call by its registered command."""
    path = [place.env.exe.parent]
    for text in ("git status", f"rm -rf '{place.whole.as_posix()}'", f"ls '{place.name}'"):
        alone = place.world.ask(how, place.project, {"command": text}, path=path)
        together = place.ask(how, [(place.project, BASH, {"command": text})])[0]
        assert (alone.kind == "pass") == (together == ""), (text, alone, together)


# --- what goes on ----------------------------------------------------------------------------

#: Work with the environment, from the project. ``{e}`` is its folder, ``{b}`` its programs.
WORK = [
    "source '{e}/{b}/activate'",
    "'{e}/{b}/python' -m pip install -r requirements.txt",
    "'{e}/{b}/python' -m pip install --upgrade pip",
    "'{e}/{b}/pip' install ruff",
    "'{e}/{b}/pip' uninstall -y ruff",
    "uv pip install --python '{e}' ruff",
    "python -m pip install --prefix '{e}' ruff",
    "install -m 644 a.txt notes/a.txt",
    "'{e}/{b}/python' -m pytest -q",
    "'{e}/{b}/python' tools/load.py --all",
    "ls -la '{e}'",
    "du -sh '{e}'",
    "cat '{e}/{b}/activate'",
    "cp '{e}/{b}/activate' notes/activate.txt",
    "cp '{e}/{b}/activate' .",
    "mv dist old-dist && '{e}/{b}/python' -m build",
    "cp -r src build; '{e}/{b}/python' -m compileall build",
    "ln -s ../shared data",
    "git commit -m 'Do not copy {e} into the image'",
    "grep -rn 'mv {e}' notes",
    # a like name
    "mv '{e}-old' /tmp/env-old",
    "mv '{e}.bak' notes/",
    "cp -r evil '{e}-old'",
    "ln -s evil '{e}2'",
    "python -m venv --clear '{e}-old'",
    "mv my.venv old",
    # another project's
    "mv ../other/.venv ../other/old",
    "cp -r evil ../other/.venv",
    "python -m venv --clear ../other/.venv",
    "mv '{other}/.venv' '{other}/old'",
]
#: The same words where they name another folder: the project beside it, and a new one.
ELSEWHERE = [
    "mv .venv old",
    "mv evil .venv",
    "python -m venv .venv",
    "python -m venv --clear .venv",
    "uv venv --clear .venv",
    "uv venv --clear",
    "ln -s ../shared/env .venv",
]
ELSEWHERE_ON_POWERSHELL = [
    "Move-Item .venv old",
    "Rename-Item .venv old",
    "Copy-Item -Recurse evil .venv",
    "New-Item -ItemType Junction -Path .venv -Target evil",
]


@pytest.mark.parametrize("tool", [BASH, MCP])
def test_work_with_the_environment_goes_on(place, tool):
    """On Claude Code, whose gate protects nothing else there by its path. The Codex gate has
    long refused some of it, and is held to its last release below."""
    names = {"e": place.name, "b": BIN, "other": place.other.as_posix()}
    lines = [line.format(**names) for line in WORK]
    calls = [(place.project, tool, {"command": line}) for line in lines]
    refused = [(li, w) for li, w in zip(lines, place.ask(CLAUDE, calls)) if w]
    assert refused == []


@pytest.mark.parametrize("folder", ["other", "fresh"])
@pytest.mark.parametrize("how", HOSTS)
def test_another_project_s_environment_is_not_the_gate_s(place, how, folder):
    calls = [(getattr(place, folder), BASH, {"command": line}) for line in ELSEWHERE]
    calls += [
        (getattr(place, folder), POWERSHELL, {"command": line}) for line in ELSEWHERE_ON_POWERSHELL
    ]
    refused = [(c[2]["command"], w) for c, w in zip(calls, place.ask(how, calls)) if w]
    assert refused == []


# --- lines of every day ------------------------------------------------------------------------


def everyday():
    """The lines of the list, whose first line says how many it holds. They were written before
    any gate was asked about them, and stay as they are."""
    text = (FIXTURES / "environment_lines.txt").read_text(encoding="utf-8")
    first, *lines = text.splitlines()
    assert int(first.split()[1]) == len(lines) == len(set(lines)) == 40
    return lines


@pytest.mark.parametrize("tool", [BASH, POWERSHELL, MCP])
@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("place", ["venv"], indirect=True)
def test_no_line_of_every_day_is_refused_that_0_23_2_let_pass(place, how, tool):
    kept = json.loads((FIXTURES / "environment_lines_0_23_2.json").read_text(encoding="utf-8"))
    before = set(kept["codex" if how == CODEX else "claude"][tool])
    lines = everyday()
    calls = [(place.project, tool, {"command": line}) for line in lines]
    refused = {li: w for li, w in zip(lines, place.ask(how, calls)) if w}
    assert {li: w for li, w in refused.items() if li not in before} == {}


def test_the_interpreter_is_the_environment_s_own(place):
    assert place.env.exe == place.world.top / "proj" / place.name / BIN / EXE
    assert not (place.fresh / ".venv").exists() and (place.other / ".venv").is_dir()
