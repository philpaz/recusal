"""A project that ``recusal init`` of 0.23.2 made, with the package of this checkout.

Unrepaired it goes on judging as it did. ``recusal init --repair-launcher`` takes it to the start
that is isolated and without the site module, keeps the person's own policy in the gate file,
and changes nothing the second time. The gates and registrations are the released package's own
output (``released_gates.py``)."""

import json
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest
from released_gates import (
    HERE,
    Made,
    files,
    gate_file,
    record,
    repair,
    write,
)
from started_gates import CLAUDE, CODEX, PASSES, POSIX, REFUSED, WINDOWS, World

#: A person's own policy, in place of the line 0.23.2 wrote.
CLAUDE_LINE = "policy = settings_policy(PROJECT_ROOT)\n"
CLAUDE_MINE = """\
# the team's notes stay as they are; ask before you change this
policy = settings_policy(PROJECT_ROOT, protected_paths=("team-notes/",))
"""
CODEX_LINE = "        protected_paths=DEFAULT_PROTECTED_PATHS + gate_protected_paths(__file__),\n"
CODEX_MINE = """\
        # the team's notes stay as they are; ask before you change this
        protected_paths=DEFAULT_PROTECTED_PATHS
        + gate_protected_paths(__file__)
        + ("team-notes/",),
"""
#: The same with an import and a name of the person's own.
IMPORT_LINE = "from recusal.settings import settings_policy\n"
IMPORT_MINE = IMPORT_LINE + "from recusal.deny_list import DEFAULT_PROTECTED_PATHS  # mine\n"
IMPORT_POLICY = """\
MINE = ("team-notes/",)
policy = settings_policy(PROJECT_ROOT, protected_paths=DEFAULT_PROTECTED_PATHS + MINE)
"""

NOTES = {"command": "echo x > team-notes/a.txt"}
CALLS = {"git status": PASSES, "rm": REFUSED, "notes": NOTES}

MADE = {
    "claude": Made(CLAUDE, "0_23_2_claude_deny_list"),
    "claude, own policy": Made(CLAUDE, "0_23_2_claude_deny_list", ((CLAUDE_LINE, CLAUDE_MINE),)),
    "claude, own import": Made(
        CLAUDE,
        "0_23_2_claude_deny_list",
        ((IMPORT_LINE, IMPORT_MINE), (CLAUDE_LINE, IMPORT_POLICY)),
    ),
    "claude, windows line ends": Made(
        CLAUDE, "0_23_2_claude_deny_list", ((CLAUDE_LINE, CLAUDE_MINE),), windows_ends=True
    ),
    "claude, allowlist": Made(CLAUDE, "0_23_2_claude_allowlist"),
    "codex": Made(CODEX, "0_23_2_codex_deny_list"),
    "codex, own policy": Made(CODEX, "0_23_2_codex_deny_list", ((CODEX_LINE, CODEX_MINE),)),
    "codex, windows line ends": Made(
        CODEX, "0_23_2_codex_deny_list", ((CODEX_LINE, CODEX_MINE),), windows_ends=True
    ),
    "codex, allowlist": Made(CODEX, "0_23_2_codex_allowlist"),
    "codex, audited": Made(CODEX, "0_23_2_codex_deny_list_audited"),
    "codex, every project": Made(CODEX, "0_23_2_codex_deny_list_user", user=True),
}
if WINDOWS:
    MADE["claude, posix launcher"] = Made(POSIX, "0_23_2_claude_deny_list")


def _options(made):
    options = ["--host", "codex"] if made.how == CODEX else []
    if made.how == POSIX and WINDOWS:
        options += ["--launcher", "posix"]
    return options + (["--scope", "user"] if made.user else [])


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    world = World(tmp_path_factory.mktemp("repair"), base=False)
    world.put(world.env.site, HERE)
    return world


class Seen(NamedTuple):
    place: Path
    before: dict
    first: subprocess.CompletedProcess
    after: dict
    second: subprocess.CompletedProcess
    files: dict
    files_twice: dict


@pytest.fixture(scope="module", params=list(MADE))
def seen(request, world):
    """One project of 0.23.2: its answers, a repair, its answers, and a second repair."""
    made = MADE[request.param]
    project = world.project(request.param.replace(",", ""))
    place = world.home if made.user else project
    write(world, place, made)

    def answers():
        return {n: world.ask(made.how, place, what, cwd=project) for n, what in CALLS.items()}

    before = answers()
    first = repair(world, project, *_options(made))
    after_first = files(place, made.how)
    after = answers()
    second = repair(world, project, *_options(made))
    twice = files(place, made.how)
    return made, Seen(place, before, first, after, second, after_first, twice)


def test_an_unrepaired_gate_still_judges(seen):
    made, seen = seen
    for name, answer in seen.before.items():
        assert answer.loaded == {HERE}, (name, answer.words)
    assert seen.before["rm"].kind != "pass"
    if "allowlist" not in made.gate:
        assert seen.before["git status"].kind == "pass", seen.before["git status"].words
        assert (seen.before["notes"].kind != "pass") == bool(made.edits)


def test_a_repair_ends_with_0(seen):
    _, seen = seen
    assert seen.first.returncode == 0, (seen.first.stdout, seen.first.stderr)


def test_a_repaired_gate_starts_isolated_and_without_site(seen):
    _, seen = seen
    for name, answer in seen.after.items():
        assert answer.ends, (name, answer.words)
        assert [end["flags"] for end in answer.ends] == [[1, 1]] * len(answer.ends), name


def test_a_repaired_gate_answers_as_it_did(seen):
    _, seen = seen
    for name, answer in seen.after.items():
        assert answer.loaded == {HERE}, (name, answer.words)
        assert answer.kind == seen.before[name].kind, (name, answer.words)


def test_a_repair_keeps_the_person_s_own_text(seen):
    made, seen = seen
    text = gate_file(seen.place, made.how).read_text(encoding="utf-8")
    kept = [mine for _, mine in made.edits]
    if not made.edits:
        kept = re.findall(r"(?m)^[ ]*policy = .*(?:\n[ ]+.*)*", made.released())[:1]
        assert len(kept) == 1
    for block in kept:
        for line in block.splitlines():
            assert "@" in line or line.strip() in text, line
    if made.edits:
        assert made.edits[-1][1] in text


def test_a_repair_keeps_the_line_ends(seen):
    made, seen = seen
    raw = gate_file(seen.place, made.how).read_bytes()
    every, windows = raw.count(b"\n"), raw.count(b"\r\n")
    assert every and raw.count(b"\r") == windows
    assert windows == (every if made.windows_ends else 0)


def test_a_second_repair_changes_nothing(seen):
    _, seen = seen
    assert seen.second.returncode == 0, (seen.second.stdout, seen.second.stderr)
    assert seen.files_twice == seen.files


def test_a_repair_neither_ends_nor_begins_a_record(seen):
    made, seen = seen
    log = record(seen.place)
    if not made.gate.endswith("audited"):
        assert not log.exists()
        return
    decided = [
        json.loads(line)["action"]["decision"]
        for line in log.read_text(encoding="utf-8").splitlines()
    ]
    assert len(decided) == 2 * len(CALLS)
    assert decided[: len(CALLS)] == decided[len(CALLS) :]
