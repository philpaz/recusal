"""What a repair leaves alone: a gate file it does not recognise with its registration, which it
names and answers with an exit other than 0, the gate file of a project that is new, and, in what
it writes under ``.claude``, every path of this machine."""

import json
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest
from released_gates import HERE, Made, files, gate_file, launcher, registration, repair, write
from started_gates import CLAUDE, CODEX, PASSES, POSIX, REFUSED, ROOT, World

import recusal.__main__ as cli
from recusal.__main__ import GATE_FILENAME

MADE = {
    CLAUDE: Made(CLAUDE, "0_23_2_claude_deny_list"),
    CODEX: Made(CODEX, "0_23_2_codex_deny_list"),
}


def _options(how):
    return ["--host", "codex"] if how == CODEX else []


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("left"), base=False)
    world.put(world.env.site, HERE)
    return world


# --- a gate file it does not know --------------------------------------------------------------------

OWN = {
    CLAUDE: """\
# my own gate, none of recusal's
from recusal.claude_code import run_pretooluse_hook
from recusal.deny_list import deny_list_policy

run_pretooluse_hook(deny_list_policy())
""",
    CODEX: """\
# my own gate, none of recusal's
import sys

from recusal.codex import run_codex_hook
from recusal.deny_list import deny_list_policy

sys.exit(run_codex_hook(deny_list_policy()))
""",
}


class Left(NamedTuple):
    how: str
    project: Path
    before: dict
    ran: subprocess.CompletedProcess


@pytest.fixture(scope="module", params=list(OWN))
def unknown(request, world):
    how = request.param
    project = world.project(f"unknown {how[:6]}".replace(",", ""))
    write(world, project, MADE[how], gate_text=OWN[how])
    before = files(project, how)
    assert world.ask(how, project, REFUSED).kind != "pass", "the set-up"
    return Left(how, project, before, repair(world, project, *_options(how)))


def test_a_gate_file_it_does_not_recognise_is_left_as_it_was(unknown):
    text = gate_file(unknown.project, unknown.how).read_bytes()
    assert text == OWN[unknown.how].encode("utf-8")


def test_the_registration_beside_an_unknown_gate_is_left_as_it_was(unknown):
    """A start without the site module may be one the person's own gate cannot take."""
    name = str(registration(unknown.project, unknown.how).relative_to(unknown.project))
    after = files(unknown.project, unknown.how)
    assert after[name] == unknown.before[name]
    assert set(after) >= set(unknown.before)


def test_a_repair_says_it_left_a_gate_file_alone(unknown):
    ran = unknown.ran
    name = gate_file(unknown.project, unknown.how).name
    assert name in ran.stdout + ran.stderr, (ran.stdout, ran.stderr)
    assert ran.returncode != 0, (ran.stdout, ran.stderr)


@pytest.mark.parametrize("call, passes", [(PASSES, True), (REFUSED, False)], ids=["status", "rm"])
def test_a_project_with_an_unknown_gate_judges_as_before(world, unknown, call, passes):
    answer = world.ask(launcher(unknown.project, unknown.how), unknown.project, call)
    assert answer.loaded == {HERE}, answer.words
    assert (answer.kind == "pass") == passes, answer.words


def test_a_launcher_for_another_shell_is_replaced_and_the_gate_file_beside_it_named(
    world, monkeypatch, capsys
):
    """The gate file is not one a start without the site module can be written into, so the
    project keeps the start that reads it: the repair says both, and ends with 0."""
    monkeypatch.setattr(cli, "_WINDOWS", True)
    project = world.project("another shell")
    write(world, project, Made(POSIX, "0_23_2_claude_deny_list"), gate_text=OWN[CLAUDE])
    assert cli.main(["init", "--dir", str(project), "--repair-launcher"]) == 0
    said = capsys.readouterr().out
    gate = gate_file(project, CLAUDE)
    assert f"left {gate} untouched" in said, said
    assert "stays on the start that reads Python's site module" in said, said
    assert gate.read_bytes() == OWN[CLAUDE].encode("utf-8")
    hooks = json.loads(registration(project, CLAUDE).read_text(encoding="utf-8"))["hooks"]
    commands = [hook["command"] for group in hooks["PreToolUse"] for hook in group["hooks"]]
    assert commands == [cli.LAUNCHER_COMMAND_POWERSHELL]


# --- a gate this checkout writes -----------------------------------------------------------------------


@pytest.fixture(scope="module")
def fresh(world):
    project = world.project("fresh")
    world.init(project, world.env)
    return project


@pytest.mark.parametrize("how", [CLAUDE, CODEX])
def test_a_repair_of_a_new_gate_leaves_its_gate_file(world, fresh, how):
    before = gate_file(fresh, how).read_bytes()
    ran = repair(world, fresh, *_options(how))
    assert ran.returncode == 0, (ran.stdout, ran.stderr)
    assert gate_file(fresh, how).read_bytes() == before


@pytest.mark.parametrize("when", ["written new", "repaired"])
def test_nothing_under_claude_names_a_folder_of_this_machine(world, fresh, when):
    """The folder is committed and shared: another machine reads the same files."""
    project = fresh
    if when == "repaired":
        project = world.project("repaired paths")
        write(world, project, MADE[CLAUDE])
        assert repair(world, project).returncode == 0
    folders = {str(world.top), str(world.env.top), str(world.env.site), str(world.home)}
    folders |= {str(ROOT), sys.prefix, sys.base_prefix, str(Path.home())}
    found = [p for p in (project / ".claude").rglob("*") if p.is_file()]
    assert {p.name for p in found} >= {GATE_FILENAME, "settings.json"}
    for file in found:
        text = file.read_text(encoding="utf-8").replace("\\\\", "\\").replace("\\", "/").lower()
        for folder in folders:
            if len(Path(folder).parts) > 2:  # `/usr` is no path of this machine alone
                assert folder.replace("\\", "/").lower() not in text, (file.name, folder)
