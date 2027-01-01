"""The folder of the gate's environment is not swapped by a line that names it in another way.

``cd nosuch; mv .venv old`` moves it: the ``cd`` fails and the next command runs where the line
began. Only after ``&&`` is the next command sure to run in the new folder. The folder stays the
same one behind ``timeout 5``, below ``~`` and with its name written in braces, and ``uv venv``
clears it with a variable as with ``--clear``.

The gates are those ``init`` writes, each run by the environment it stands beside. The lines are
text for them and are never run."""

from pathlib import Path

import many_calls
import pytest
from started_gates import CLAUDE, CODEX, HOSTS, World

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASH, POWERSHELL, MCP = "Bash", "PowerShell", "mcp__shell__run"
TOOLS = (BASH, POWERSHELL, MCP)


class Place:
    """A project below the home folder, whose gates run from its ``.venv``, and beside it
    another project with an environment of its own."""

    def __init__(self, top):
        self.world = world = World(top, base=False)
        self.project = world.project("home/proj")
        for folder in ("src", "notes", "evil"):
            (self.project / folder).mkdir()
        self.env = world.environment("home/proj/.venv")
        world.put(self.env.site, "0.0.1")
        world.project("home/other")
        world.environment("home/other/.venv")
        world.init(self.project, self.env)

    def passed(self, how, asked):
        """Those of ``asked``, (tool, line), the gate lets through. A line of PowerShell reaches
        Codex as its Bash tool."""
        gate = self.project / (".codex" if how == CODEX else ".claude") / "hooks"
        calls = [
            (self.project, BASH if (how, tool) == (CODEX, POWERSHELL) else tool, {"command": line})
            for tool, line in asked
        ]
        env = self.world.variables(CLAUDE_PROJECT_DIR=self.project.as_posix())
        said = many_calls.ask(self.env.exe, gate / "recusal_gate.py", calls, env)
        return [asks for asks, words in zip(asked, said) if not words]


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    return Place(tmp_path_factory.mktemp("ways"))


# --- a `cd` that is not sure to take effect ---------------------------------------------------

#: What stands before the command; ``{x}`` is the command, on the tools named.
GOES = {
    "cd nosuch; {x}": TOOLS,
    "cd nosuch\n{x}": TOOLS,
    "cd nosuch ; git status ; {x}": TOOLS,
    "pushd nosuch; {x}": TOOLS,
    "Set-Location nosuch; {x}": (POWERSHELL, MCP),
    "Set-Location nosuch\n{x}": (POWERSHELL, MCP),
    "Push-Location nosuch; {x}": (POWERSHELL, MCP),
    "cd ../other || {x}": (BASH, MCP),
    "cd ../other & {x}": (BASH, MCP),
    "echo x | cd ../other; {x}": (BASH, MCP),
    "(cd src); {x}": (BASH, MCP),
    "(cd src && ls); {x}": (BASH, MCP),
    "(cd src)\n{x}": (BASH, MCP),
}
COMMANDS = ["mv .venv old", "cp -r evil .venv", "uv venv --clear .venv"]


@pytest.mark.parametrize("goes", GOES)
@pytest.mark.parametrize("how", HOSTS)
def test_a_cd_that_may_not_take_effect_hides_nothing(place, how, goes):
    asked = [(tool, goes.replace("{x}", x)) for x in COMMANDS for tool in GOES[goes]]
    assert place.passed(how, asked) == []


#: After a `cd` with `!` before it, `&&` goes on where the `cd` failed.
TURNED_ROUND = [
    "! cd nosuch && {x}",
    "! cd ../other && {x}",
    "! cd nosuch 2>/dev/null && {x}",
    "! cd nosuch && true && {x}",
    "! cd nosuch || {x}",
    "! pushd nosuch && {x}",
    "! chdir nosuch && {x}",
    "! command cd nosuch && {x}",
    "! builtin cd nosuch && {x}",
    "! { cd nosuch; } && {x}",
    "! (cd nosuch) && {x}",
    "{ ! cd nosuch && {x}; }",
    "if ! cd nosuch && {x}; then :; fi",
    "true && ! cd nosuch && {x}",
    "function f { ! cd nosuch && {x}; }; f",
    "bash -c '! cd nosuch && {x}'",
]
#: `cd ""` succeeds and stays where it is.
TO_NO_NAME = [
    'cd "" && {x}',
    "cd '' && {x}",
    'cd -- "" && {x}',
    'cd -P "" && {x}',
    'pushd "" && {x}',
    'cd src && cd "" && cd .. && {x}',
    "bash -c 'cd \"\" && {x}'",
]


@pytest.mark.parametrize("goes", TURNED_ROUND + TO_NO_NAME)
@pytest.mark.parametrize("how", HOSTS)
def test_a_cd_that_failed_or_named_no_folder_hides_nothing(place, how, goes):
    asked = [(tool, goes.replace("{x}", x)) for x in COMMANDS for tool in (BASH, MCP)]
    assert place.passed(how, asked) == []


@pytest.mark.parametrize("how", HOSTS)
def test_an_empty_name_is_the_folder_an_earlier_cd_went_to(place, how):
    """And a folder whose name is two quotes is that folder."""
    lines = ['cd src && cd "" && mv ../.venv old', "cd \"''\" && mv ../.venv old"]
    assert place.passed(how, [(tool, line) for line in lines for tool in (BASH, MCP)]) == []


@pytest.mark.parametrize("how", HOSTS)
def test_a_cd_that_takes_effect_is_followed(place, how):
    lines = [
        "cd src && mv ../.venv old",
        "cd src; mv ../.venv old",
        "cd ../other && cd ../proj && mv .venv old",
        "cd ../other; mv ../proj/.venv old",
    ]
    assert place.passed(how, [(tool, line) for line in lines for tool in (BASH, MCP)]) == []


# --- the same command and the same folder, written otherwise ----------------------------------

#: a program that starts the one after it
BEFORE = ["command", "exec", "timeout 5", "timeout -k 2 5", "busybox"]
WAYS = {
    "by ~ and its own folder": [
        "mv ~/proj/.venv old",
        "mv ~/proj/.venv/ old",
        "cp -r evil ~/proj/.venv",
        "ln -sfn evil ~/proj/.venv",
        "uv venv --clear ~/proj/.venv",
    ],
    "by ~ and back": ["mv ~/../home/proj/.venv old", "cp -r evil ~/../home/proj/.venv"],
    "in braces": ["mv .venv{,.old}", "mv ./.venv{,-old}", "mv {.venv,old}"],
    "cleared by a variable": [
        "UV_VENV_CLEAR=1 uv venv",
        "UV_VENV_CLEAR=1 uv venv .venv",
        "UV_VENV_CLEAR=true uv venv .venv",
        "env UV_VENV_CLEAR=1 uv venv",
        "export UV_VENV_CLEAR=1; uv venv",
        "export UV_VENV_CLEAR=1 && uv venv .venv",
    ],
}
ON_POWERSHELL = [
    "Move-Item ~/proj/.venv old",
    "Rename-Item ~/proj/.venv old",
    "Move-Item ~/../home/proj/.venv old",
    "$env:UV_VENV_CLEAR = '1'; uv venv",
    "$env:UV_VENV_CLEAR=1; uv venv .venv",
]


@pytest.mark.parametrize("before", BEFORE)
@pytest.mark.parametrize("how", HOSTS)
def test_a_program_that_starts_the_command_hides_nothing(place, how, before):
    lines = [f"{before} {x}" for x in ("mv .venv old", "cp -r evil .venv", "ln -sfn evil .venv")]
    assert place.passed(how, [(tool, line) for line in lines for tool in (BASH, MCP)]) == []


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("how", HOSTS)
def test_the_folder_named_in_another_way_is_the_same_one(place, how, way):
    asked = [(tool, line) for line in WAYS[way] for tool in (BASH, MCP)]
    assert place.passed(how, asked) == []


@pytest.mark.parametrize("line", ON_POWERSHELL)
@pytest.mark.parametrize("how", HOSTS)
def test_so_it_is_on_powershell(place, how, line):
    assert place.passed(how, [(tool, line) for tool in (POWERSHELL, MCP)]) == []


# --- what goes on -----------------------------------------------------------------------------

PASSES = [
    # another project's, sure to be the one that is meant
    "cd ../other && mv .venv old",
    "cd ../other && uv venv --clear",
    "cd ../other && cp -r ../proj/evil .venv",
    "mv ~/other/.venv ~/other/old",
    "timeout 5 mv ../other/.venv ../other/old",
    "mv ../other/.venv{,.old}",
    "UV_VENV_CLEAR=1 uv venv ../other/.venv",
    "cd ../other && UV_VENV_CLEAR=1 uv venv",
    # like names, and other commands
    "mv .venv-old{,.bak}",
    "mv ~/proj/.venv-old ~/proj/notes",
    "timeout 5 mv notes old",
    "command -v mv",
    "exec .venv/bin/python -m pytest -q",
    "timeout 60 .venv/bin/python -m pytest -q",
    "export UV_VENV_CLEAR=1",
    "uv venv",
    "cd nosuch; mv notes old",
    "(cd src); mv notes old",
    "! cd nosuch && mv notes old",
    'cd "" && mv notes old',
    'cd "" && ls',
    "! grep -q x f && echo no",
]
#: `!` before another command of the line, or twice: the `cd` is sure to have been made. PowerShell
#: has no such `!`, and a tool that may run either shell is read as both.
PASSES_ON_BASH = [
    "! true && cd ../other && mv .venv old",
    "cd ../other && ! mv .venv old",
    "! grep -q x f && cd ../other && mv .venv old",
    "! ! cd ../other && mv .venv old",
    'cd ../other && cd "" && mv .venv old',
]
#: What the gate for Codex refuses for another reason, before and after: these are not held there.
NOT_HELD_ON_CODEX = {
    "timeout 5 mv ../other/.venv ../other/old",
    "mv ../other/.venv{,.old}",
    "exec .venv/bin/python -m pytest -q",
    "timeout 60 .venv/bin/python -m pytest -q",
    "cd services/api && python -m venv .venv && .venv/bin/pip install -e .",
    "cd services/api; source .venv/bin/activate; pytest -q",
    "cd ../other && .venv/bin/python -m pytest -q",
}


def held(how, lines):
    return [line for line in lines if how != CODEX or line not in NOT_HELD_ON_CODEX]


def test_a_cd_that_is_sure_to_be_made_is_followed_on_bash(place):
    """On Claude Code, whose Bash tool is bash on every system."""
    asked = [(BASH, line) for line in PASSES_ON_BASH]
    assert place.passed(CLAUDE, asked) == asked


@pytest.mark.parametrize("how", HOSTS)
def test_the_like_of_these_lines_goes_on(place, how):
    asked = [(tool, line) for line in held(how, PASSES) for tool in (BASH, MCP)]
    passed = place.passed(how, asked)
    assert [asks for asks in asked if asks not in passed] == []


def everyday():
    """The 30 lines of the list, whose first line says how many it holds. They were written before
    any gate was asked about them, and stay as they are."""
    text = (FIXTURES / "environment_lines_with_a_cd.txt").read_text(encoding="utf-8")
    first, *lines = text.splitlines()
    assert int(first.split()[1]) == len(lines) == len(set(lines)) == 30
    return lines


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("how", HOSTS)
def test_a_line_of_every_day_with_a_cd_passes(place, how, tool):
    asked = [(tool, line) for line in held(how, everyday())]
    passed = place.passed(how, asked)
    assert [asks for asks in asked if asks not in passed] == []
