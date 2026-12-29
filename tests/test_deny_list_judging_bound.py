"""The bound on reading and judging a call (SECURITY.md): 30 seconds
(``_JUDGE_SECONDS``), checked at each counted step of the reading, between other pieces of the
work, and once more as judging ends. A
call whose judging ran past it is refused as it ends (``too_slow_to_judge``), whatever was
found, or, where a look inside the work finds it past, there and for that alone, by the
policy every gate builds and an application embeds (``deny_list_policy``), for every
tool. Before this, a piece of work that ran long between two checks of the bound
(following a line's moves) let a call through after it: in an earlier build,
the Claude Code plugin's gate allowed a line of brackets after 49 seconds. The docs name
this refusal, and the work budget that stops a line's work early and its refusal
(``too_much_work``), as the code makes them.

HOME, USERPROFILE and CODEX_HOME point at a temporary folder."""

import json
import os
import sys

import pytest

from recusal import _credentials, deny_list
from recusal.deny_list import deny_list_policy
from recusal.settings import SETTINGS_NAME, settings_policy

#: a call of each kind, each ending its judging its own way: a shell line allowed, refused,
#: too long to read and read in several copies; a file tool's write and read; an MCP tool's
#: command, path and protected path; a Codex patch; and a tool given nothing
CALLS = {
    "Bash, allowed": ("Bash", {"command": "echo hi"}),
    "Bash, refused": ("Bash", {"command": "cat ~/.aws/credentials"}),
    "Bash, too long to judge": ("Bash", {"command": "echo " + "a" * 5000}),
    "Bash, a loop": ("Bash", {"command": "for f in a b; do echo $f; done"}),
    "a file tool's write": ("Write", {"file_path": "notes.txt", "content": "x"}),
    "a file tool's read": ("Read", {"file_path": "notes.txt"}),
    "an MCP tool's command": ("mcp__sh__run", {"command": "ls"}),
    "an MCP tool's path": ("mcp__fs__read_file", {"path": "notes.txt"}),
    "an MCP tool's protected path": (
        "mcp__fs__write_file",
        {"path": ".claude/settings.json", "content": "{}"},
    ),
    "a patch": (
        "apply_patch",
        {"command": "*** Begin Patch\n*** Add File: notes.md\n+x\n*** End Patch\n"},
    ),
    "a tool given nothing": ("LS", {}),
}


@pytest.fixture
def project(tmp_path, monkeypatch):
    home, root = tmp_path / "home", tmp_path / "project"
    for folder in (home, root / "src"):
        folder.mkdir(parents=True)
    (root / "notes.txt").write_text("x")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(root)
    return root


#: the policy a gate builds (the deny-list with the settings in force) and the one an
#: application embeds
POLICIES = {
    "deny_list_policy": lambda root: deny_list_policy(),
    "settings_policy": lambda root: settings_policy(str(root)),
}


def _checks(policy, call):
    tool, tool_input = CALLS[call]
    return [f.check for f in policy(tool, dict(tool_input)) if not f.passed]


#: the policy's own return path: the function that judges a call and reads the clock as
#: judging ends. Every clock below hangs on it
RETURN_PATH = "judged_whole"


def _return_path():
    """The code of :data:`RETURN_PATH`, the same in every policy made. Where no function of
    the policy has that name, or it reads no clock, each test that hangs on it fails here: it
    would hold nothing."""
    held = [cell.cell_contents for cell in deny_list_policy().__closure__ or ()]
    named = [f.__code__ for f in held if getattr(f, "__name__", None) == RETURN_PATH]
    assert len(named) == 1, f"the policy asks no function named {RETURN_PATH}"
    assert "monotonic" in named[0].co_names, f"{RETURN_PATH} reads no clock"
    return named[0]


def _judged_for(monkeypatch, seconds, after=0):
    """A clock that stands still while a call is judged, and reads ``seconds`` later where
    the policy's own return path (:data:`RETURN_PATH`) reads it, as judging ends: a judging
    that took that long, all of it after the last check of the bound between pieces of the
    work. It reads so from the start of that path, or once the path has read it ``after``
    times. Returns what the path read, so a test knows it was read at all."""
    path, read = _return_path(), []

    def monotonic():
        if sys._getframe(1).f_code is not path:
            return 1000.0
        read.append(seconds if len(read) >= after else 0.0)
        return 1000.0 + read[-1]

    monkeypatch.setattr(deny_list.time, "monotonic", monotonic)
    return read


@pytest.mark.parametrize("seconds", [31.0, 3600.0])
@pytest.mark.parametrize("call", sorted(CALLS))
@pytest.mark.parametrize("make", sorted(POLICIES))
def test_a_call_judged_past_the_bound_is_refused_as_judging_ends(
    project, monkeypatch, make, call, seconds
):
    policy = POLICIES[make](project)
    found = _checks(policy, call)
    read = _judged_for(monkeypatch, seconds)
    assert _checks(policy, call) == found + ["too_slow_to_judge"]
    assert read == [seconds]  # refused at the first check, and judged no further


@pytest.mark.parametrize("seconds", [0.0, 29.0, 30.0])
@pytest.mark.parametrize("call", sorted(CALLS))
@pytest.mark.parametrize("make", sorted(POLICIES))
def test_a_call_judged_inside_the_bound_keeps_its_verdict(
    project, monkeypatch, make, call, seconds
):
    policy = POLICIES[make](project)
    found = _checks(policy, call)
    read = _judged_for(monkeypatch, seconds)
    assert _checks(policy, call) == found
    # read as judging ends, and once more where nothing refused the call
    assert read == [seconds] * (1 if found else 2)


@pytest.mark.parametrize(("seconds", "late"), [(30.0, False), (31.0, True), (3600.0, True)])
@pytest.mark.parametrize("call", sorted(CALLS))
@pytest.mark.parametrize("make", sorted(POLICIES))
def test_a_call_past_the_bound_only_after_its_findings_are_made_is_refused(
    project, monkeypatch, make, call, seconds, late
):
    # a call nothing refused is read once more, written back, after the first check of the
    # bound: the time that takes is judged by a check of its own. One refused is read no
    # further, so it has no such time
    policy = POLICIES[make](project)
    found = _checks(policy, call)
    read = _judged_for(monkeypatch, seconds, after=1)
    assert _checks(policy, call) == (found or ["too_slow_to_judge"] * late)
    assert read == ([0.0] if found else [0.0, seconds])


@pytest.mark.parametrize(("seconds", "refused"), [(29.0, False), (31.0, True)])
def test_a_cleanup_the_settings_allow_is_refused_once_its_judging_ran_past_the_bound(
    project, monkeypatch, seconds, refused
):
    # an exception a settings file grants takes out the one finding it waives, never the
    # refusal for time
    home = project.parent / "home"
    (project / "build").mkdir()
    (home / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}),
        encoding="utf-8",
    )
    policy = settings_policy(str(project))
    assert [f.check for f in policy("Bash", {"command": "rm -rf build"}) if not f.passed] == []
    read = _judged_for(monkeypatch, seconds)
    checks = [f.check for f in policy("Bash", {"command": "rm -rf build"}) if not f.passed]
    assert checks == (["destructive_command", "too_slow_to_judge"] if refused else [])
    assert read == [seconds]  # the removal is found, and waived by the settings after it


#: from a folder outside the home folder: each nested line reads the user's npmrc only where
#: its own move failed, from a folder an earlier move led to, so the reading goes on past
#: it to the next, and each refusal has its note worked out
NESTED = 40
MANY_NOTES = "cd ~/proj; " + "; ".join(f"bash -c 'cd s{n}; cat ../.npmrc'" for n in range(NESTED))


def _noted(monkeypatch, seconds=0.0):
    """The steps each note took, in order, on a clock that moves only while a note is worked
    out, ``seconds`` for each."""
    steps = []
    note = _credentials._stayed_note

    def noted(*args):
        try:
            return note(*args)
        finally:
            steps.append(_credentials._WORK.get()[0])

    monkeypatch.setattr(_credentials, "_stayed_note", noted)
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: 1000.0 + seconds * len(steps))
    return steps


def _stores(line):
    found = deny_list_policy()("Bash", {"command": line})
    return [f.context.get("store") or f.check for f in found if not f.passed]


def test_a_note_is_worked_out_for_each_nested_line_refused_and_is_no_work_of_the_line(
    project, monkeypatch
):
    counted, spent = _credentials.counted_work, []

    class Counted:
        def __enter__(self):
            self.real = counted()
            self.work = self.real.__enter__()
            return self.work

        def __exit__(self, *error):
            spent.append(self.work[0])
            return self.real.__exit__(*error)

    monkeypatch.setattr(_credentials, "counted_work", Counted)
    steps = _noted(monkeypatch)
    assert _stores(MANY_NOTES) == ["npm"]
    # one for each, each counted from nothing
    assert len(steps) == NESTED and steps[0] > 0 and set(steps) == {steps[0]}
    # a budget of the line's own steps and not one more: the notes' are not counted in it
    monkeypatch.setattr(_credentials, "WORK_BUDGET", max(spent))
    assert _stores(MANY_NOTES) == ["npm"]
    monkeypatch.setattr(_credentials, "WORK_BUDGET", max(spent) - 1)
    assert _stores(MANY_NOTES) == ["too_much_work"]


@pytest.mark.parametrize(("seconds", "late"), [(30.0, False), (31.0, True), (400.0, True)])
def test_a_line_of_many_notes_is_ended_by_the_bound(project, monkeypatch, seconds, late):
    # the notes have budgets of their own, and the one clock of the call holds them all:
    # the reading stops at its first step after the note that took it past the bound, no
    # note after that one is worked out, and the call is refused for that alone
    steps = _noted(monkeypatch, seconds / NESTED)
    past = next((n for n in range(1, NESTED + 1) if seconds / NESTED * n > 30.0), None)
    assert _stores(MANY_NOTES) == (["too_slow_to_judge"] if late else ["npm"])
    assert len(steps) == (NESTED if past is None else past)


#: where each document says the 30 seconds are looked at. The changelog's is 0.23.1's entry,
#: which says what that release did
LOOKED_AT = {
    "SECURITY.md": "checked at each counted step of the reading, between other pieces of the "
    "work, and once more as judging ends",
    "CHANGELOG.md": "checked between pieces of the work and once more as judging ends",
}


@pytest.mark.parametrize("doc", ["SECURITY.md", "CHANGELOG.md"])
def test_the_docs_name_the_work_budget_and_both_refusals_the_code_makes(doc):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, doc), encoding="utf-8") as f:
        text = " ".join(f.read().split())
    assert f"{_credentials.WORK_BUDGET:,} steps" in text
    assert "`too_much_work`" in text and "`too_slow_to_judge`" in text
    assert LOOKED_AT[doc] in text
    # the page says it wherever it names the look, and nowhere what an earlier release did
    assert doc != "SECURITY.md" or LOOKED_AT["CHANGELOG.md"] not in text
    # the changelog says where 0.23.2 looks too
    now = "Now they are looked at at each counted step of the reading as well"
    assert doc != "CHANGELOG.md" or now in text
    # and that the time the added reading costs is not known, with no time given
    cost = (
        "What this costs in time against 0.23.1 is not known: a timed comparison of the two "
        "releases was begun and not finished, and no time from it is given here."
    )
    assert doc != "CHANGELOG.md" or cost in text


def test_the_refusal_names_the_bound_under_its_own_check(project, monkeypatch):
    # its own check: an audit log tells a call refused for time from a finding
    _judged_for(monkeypatch, 31.0)
    (refusal,) = [f for f in deny_list_policy()("Bash", {"command": "echo hi"}) if not f.passed]
    assert refusal.check == "too_slow_to_judge"
    assert refusal.severity == "CRITICAL"
    assert "30 seconds" in refusal.message
