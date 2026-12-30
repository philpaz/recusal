"""``recusal init --repair-launcher`` in a project that a release before 0.23.2 made.

What each release's ``init`` wrote, from the first that had one (0.2.0), falls into the groups
below: the releases of one group wrote the same gate file and the same registration, byte for
byte, and the fixture is the last one's. A repair takes each to the start that is isolated and
without the site module, or leaves all of it alone, names the gate file and ends with an exit
other than 0. After either the project judges as it did: never one that refuses everything."""

import re
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
from released_gates import HERE, Made, files, gate_file, launcher, repair, write
from started_gates import CLAUDE, CODEX, PASSES, POSIX, REFUSED, World

EARLIER = {
    # no launcher for PowerShell yet
    "claude 0.2.0 to 0.4.0": Made(
        POSIX, "0_13_1_claude_deny_list", settings="0_4_0_claude_posix_launcher"
    ),
    "claude 0.5.0 to 0.10.0": Made(
        CLAUDE, "0_13_1_claude_deny_list", settings="0_10_0_claude_both_launchers"
    ),
    "claude 0.10.1 to 0.12.0": Made(
        CLAUDE, "0_13_1_claude_deny_list", settings="0_12_0_claude_both_launchers"
    ),
    "claude 0.12.1 to 0.12.3": Made(
        CLAUDE, "0_13_1_claude_deny_list", settings="0_12_3_claude_both_launchers"
    ),
    "claude 0.12.4 to 0.13.1": Made(
        CLAUDE, "0_13_1_claude_deny_list", settings="0_19_1_claude_both_launchers"
    ),
    # the allowlist's gate file changed once, after 0.13.1, and stands here with the last
    # registration it was written with
    "claude 0.12.4 to 0.13.1 allowlist": Made(
        CLAUDE, "0_13_1_claude_allowlist", settings="0_19_1_claude_both_launchers"
    ),
    "claude 0.14.0 to 0.19.1": Made(
        CLAUDE, "0_21_0_claude_deny_list", settings="0_19_1_claude_both_launchers"
    ),
    "claude 0.19.2": Made(
        CLAUDE, "0_21_0_claude_deny_list", settings="0_19_2_claude_both_launchers"
    ),
    "claude 0.19.3 to 0.21.0": Made(CLAUDE, "0_21_0_claude_deny_list"),
    # the first two with a Codex gate; every release registered it alike
    "codex 0.20.0 to 0.21.0": Made(CODEX, "0_21_0_codex_deny_list"),
    "codex 0.20.0 to 0.21.0 audited": Made(CODEX, "0_21_0_codex_deny_list_audited"),
}


class Seen(NamedTuple):
    made: Made
    project: Path
    wrote: dict
    before: dict
    ran: subprocess.CompletedProcess
    files: dict
    after: dict


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("earlier"), base=False)
    world.put(world.env.site, HERE)
    return world


@pytest.fixture(scope="module", params=list(EARLIER))
def seen(request, world):
    made = EARLIER[request.param]
    project = world.project(request.param)
    write(world, project, made)
    (project / "README.md").write_text("read me\n", encoding="utf-8")
    passing = ("Bash", PASSES)
    if made.gate.endswith("allowlist"):  # it lets no shell command through that it is not given
        passing = ("Read", {"file_path": str(project / "README.md")})

    def answers():
        how = launcher(project, made.how)
        return {
            name: world.ask(how, project, what, tool=tool)
            for name, (tool, what) in (("passing", passing), ("rm", ("Bash", REFUSED)))
        }

    wrote, before = files(project, made.how), answers()
    ran = repair(world, project, *(["--host", "codex"] if made.how == CODEX else []))
    return Seen(made, project, wrote, before, ran, files(project, made.how), answers())


def test_an_earlier_gate_judges_with_this_package(seen):
    """The control: the project before its repair."""
    for name, answer in seen.before.items():
        assert answer.loaded == {HERE}, (name, answer.words)
        assert (answer.kind == "pass") == (name == "passing"), (name, answer.words)


def test_an_earlier_gate_is_repaired_or_left_and_named(seen):
    ran = seen.ran
    if seen.files == seen.wrote:
        assert ran.returncode != 0, (ran.stdout, ran.stderr)
        name = gate_file(seen.project, seen.made.how).name
        assert name in ran.stdout + ran.stderr, (ran.stdout, ran.stderr)
        return
    assert ran.returncode == 0, (ran.stdout, ran.stderr)
    for name, answer in seen.after.items():
        flags = [end["flags"] for end in answer.ends]
        assert flags and flags == [[1, 1]] * len(flags), (name, flags, answer.words)
    text = gate_file(seen.project, seen.made.how).read_text(encoding="utf-8")
    policy = re.findall(r"(?m)^[ ]*policy = .*(?:\n[ ]+.*)*", seen.made.released())[0]
    for line in policy.splitlines():
        assert line.strip() in text, line


def test_an_earlier_project_judges_as_it_did_after_a_repair(seen):
    for name, answer in seen.after.items():
        assert answer.loaded == {HERE}, (name, answer.words)
        assert answer.kind == seen.before[name].kind, (name, answer.words)
