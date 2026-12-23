"""Review round twenty-one of the Codex hook: judging every reading of a line is timed with
its reading, and the force-push pattern no longer backtracks cubically; the loop copy
reading takes a loop over nothing, any number of loops one after another, `& done`, a
`; done` inside quotes, long names, computed pieces in a set and `select`; a nest of 16 by
16 is read, not refused."""

import time

import pytest

from recusal import deny_list
from recusal.deny_list import deny_list_policy


def _findings(command):
    return deny_list_policy()("Bash", {"command": command})


def _refused(command):
    return bool(_findings(command))


def _checks(command):
    return [f.check for f in _findings(command)]


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".codex").mkdir()
    (tmp_path / ".codex" / "hooks.json").write_text("{}")
    (tmp_path / "src").mkdir()
    (tmp_path / "README.md").write_text("")
    return tmp_path


@pytest.fixture(params=[False, True], ids=["bash-dots", "powershell-dots"])
def dots(request, monkeypatch):
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", request.param)
    return request.param


# --- 1: time -------------------------------------------------------------------------------


def test_the_force_push_pattern_is_quick_on_a_long_run_of_pushes():
    line = ("git push " * 600)[:4090]
    started = time.monotonic()
    assert not deny_list._GIT_FORCE_FLAG.search(line)
    assert time.monotonic() - started < 0.5


@pytest.mark.parametrize(
    "command",
    [
        "git push origin main --force",
        "git -C . push -f",
        "git push -uf origin main",
        "git push origin main\n--force",
        "git fetch; git push x -f",
    ],
)
def test_the_force_push_pattern_still_reads_every_force(command):
    assert deny_list._GIT_FORCE_FLAG.search(command)


@pytest.mark.parametrize(
    "command",
    ["git push origin main | grep -f x", "git push; rm -f x", "git status -f; push -f"],
)
def test_the_force_push_pattern_stays_in_its_segment(command):
    assert not deny_list._GIT_FORCE_FLAG.search(command)


def test_a_line_past_its_judging_time_is_refused(project, monkeypatch):
    monkeypatch.setattr(deny_list, "_JUDGE_SECONDS", -1.0)
    # each call is past its time as it begins: it is stopped at the first look at the clock,
    # before its judging ends, and refused for that alone. No `too_many_names` is given for
    # the readings of the loop's copies it was stopped before
    assert _checks("for f in a b; do echo $f; done") == ["too_slow_to_judge"]
    assert _checks("echo done") == ["too_slow_to_judge"]


def test_the_round_21_line_is_refused_quickly(project):
    items = " ".join(f"a{i}" for i in range(24))
    command = f"rm -rf ~; for f in {items}; do : $f; done; " + "git push " * 440
    command = command[:4090]
    started = time.monotonic()
    assert "destructive_command" in _checks(command)
    assert time.monotonic() - started < 15


# --- 2: the loop copy reading, by class ------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        # a: a loop over nothing earlier on the line
        "for e in ; do :; done; for f in .c?dex; do cp evil.json $f/hooks.json; done",
        r"(for %e in () do echo x) & for /d %d in (.c?dex) do copy /y evil.json %d\hooks.json",
        # b: more loops one after another than the old depth
        "for a in 1; do :; done; " * 6 + "for f in .c?dex; do cp evil.json $f/hooks.json; done",
        "for a in 1; do for b in 2; do for c in 3; do for d in 4; do for f in .c?dex; do "
        "cp evil.json $f/hooks.json; done; done; done; done; done",
        # c: `& done`
        "for f in .c?dex; do cp evil.json $f/hooks.json & done\nwait",
        # d: a `; done` inside quotes
        "for f in .c?dex; do echo '; done'; cp evil.json $f/hooks.json; done",
        # e: a long name
        "for " + "v" * 80 + " in .c?dex; do cp evil.json $" + "v" * 80 + "/hooks.json; done",
        # f: computed pieces in the set
        "for f in .c${x}odex; do cp evil.json $f/hooks.json; done",
        "for f in $x.c?dex; do cp evil.json $f/hooks.json; done",
        # g: select
        "select f in .c?dex; do cp evil.json $f/hooks.json; break; done <<< 1",
    ],
)
def test_the_loop_reading_holds_by_class(project, dots, command):
    assert _refused(command), command


def test_a_cmd_loop_with_a_bracket_in_a_quoted_item_of_its_set_is_read(project, monkeypatch):
    # cmd reads `"a)b"` as one item; the `)` inside it does not end the set (the line is
    # refused by another check too, so the loop reading itself is held here)
    monkeypatch.setattr(deny_list, "_DOT_NAMES_MATCH", True)
    line = 'for /d %d in ("a)b" .c?dex) do copy /y evil.json %d\\hooks.json'
    assert "copy /y evil.json .c?dex\\hooks.json" in deny_list._loop_words(line)
    assert _refused(line)


def test_a_nest_of_sixteen_by_sixteen_is_read_not_refused(project, dots):
    items = " ".join(str(i) for i in range(16))
    command = f"for a in {items}; do for b in {items}; do echo $a.$b; done; done"
    assert _findings(command) == []


def test_more_loop_steps_than_the_cap_are_refused(project, dots, monkeypatch):
    monkeypatch.setattr(deny_list, "_LOOP_STEPS", 3)
    assert _checks("for a in 1; do :; done; " * 4) == ["too_many_names"]


# --- ordinary lines pass ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "for f in $(ls); do wc -l $f; done",
        "for e in ; do :; done; echo ok",  # the body read once, empty: harmless
        "for f in a b; do echo '; done'; done",
        "select f in a b; do echo $f; break; done",
        "for i in 1 2 3; do sleep 1 & done; wait",
        "git push origin main",
    ],
)
def test_ordinary_work_passes(project, dots, command):
    assert _findings(command) == [], command
