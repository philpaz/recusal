"""The two clocks of a call (SECURITY.md). The 15 seconds of reading from disk
(``_READ_SECONDS``) are the call's time spent reading from disk, summed over every pass that
reads a line's wildcards, short names and links and every listing of a protected folder
(``_Call.disk_seconds``), never the time since the call began; the copies a line's loops
make are made by 15 seconds from the call's start, as before. The 30 seconds of reading and
judging (``_JUDGE_SECONDS``) are also looked at inside the store readers' work: between the
two readers, at each step of the gate's own reader, and before each PowerShell reading. A
call a look finds past them is refused for that alone (``too_slow_to_judge``), and nothing
it read is kept: the same policy asked again gives the answer it gives a call never cut.

No line is run and no store is opened: the gate judges text. HOME, USERPROFILE and
CODEX_HOME point at a temporary folder."""

import pytest

from recusal import _credentials, _credentials_0230, _powershell, deny_list
from recusal.deny_list import deny_list_policy


@pytest.fixture
def project(tmp_path, monkeypatch):
    home, root = tmp_path / "home", tmp_path / "project"
    for folder in (home, root / "src"):
        folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(root)
    return root


def _clock(monkeypatch):
    """One clock for both of the gate's: it moves only where a test moves it."""
    now = [1000.0]
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(deny_list.time, "perf_counter", lambda: now[0])
    return now


def _calls(monkeypatch):
    """Each call the policy judges, as it is made."""
    made = []
    real = deny_list._Call

    class Recorded(real):
        def __init__(self, *args):
            super().__init__(*args)
            made.append(self)

    monkeypatch.setattr(deny_list, "_Call", Recorded)
    return made


def _checks(policy, line):
    return [f.check for f in policy("Bash", {"command": line}) if not f.passed]


#: a line read in several ways, each a pass that reads from disk, with loops whose copies
#: are made
QUOTED = "cat \"a\"'b' x*y; for f in c d; do echo $f; done"


def test_the_disk_budget_is_the_time_spent_reading_from_disk(project, monkeypatch):
    now = _clock(monkeypatch)
    made = _calls(monkeypatch)
    passes = []  # (seconds since the call began, seconds left of reading from disk)
    real = deny_list._long_names

    def read(text, matters, shared):
        passes.append((now[0] - made[0].started, shared["budget"][3] - now[0]))
        now[0] += 2.0  # each pass reads from disk for 2 seconds
        return real(text, matters, shared)

    loose = deny_list._loose_words

    def slow(*args, **kwargs):
        now[0] += 1.0  # and the work between them is no reading from disk
        return loose(*args, **kwargs)

    deadlines = []
    loop_words = deny_list._loop_words

    def copies(cmd, deadline, *args, **kwargs):
        deadlines.append(deadline)
        return loop_words(cmd, deadline, *args, **kwargs)

    monkeypatch.setattr(deny_list, "_long_names", read)
    monkeypatch.setattr(deny_list, "_loose_words", slow)
    monkeypatch.setattr(deny_list, "_loop_words", copies)
    deny_list_policy()("Bash", {"command": QUOTED})
    assert len(made) == 1 and len(passes) >= 3
    # each pass is given what is left of 15 seconds after the passes before it, whatever
    # else the call spent its time on
    assert [left for _, left in passes] == [15.0 - 2.0 * n for n in range(len(passes))]
    assert any(since > 2.0 * n for n, (since, _) in enumerate(passes))
    assert made[0].disk_seconds == 2.0 * len(passes)
    # the copies of the line's loops are made by 15 seconds from the call's start
    assert deadlines and set(deadlines) == {made[0].started + 15.0}


def test_a_pass_from_disk_ends_by_the_call_s_30_seconds(project, monkeypatch):
    now = _clock(monkeypatch)
    made = _calls(monkeypatch)
    left = []
    real = deny_list._long_names

    def read(text, matters, shared):
        left.append(shared["budget"][3] - now[0])
        return real(text, matters, shared)

    judge = deny_list.analyze_command

    def slow(*args, **kwargs):
        now[0] = made[0].started + 29.0  # the line is judged as written for 29 seconds
        return judge(*args, **kwargs)

    monkeypatch.setattr(deny_list, "_long_names", read)
    monkeypatch.setattr(deny_list, "analyze_command", slow)
    deny_list_policy()("Bash", {"command": QUOTED})
    # 15 seconds of reading from disk are left, and 1 of the call's 30
    assert left and set(left) == {1.0} and made[0].disk_seconds == 0.0


def test_a_listing_of_a_protected_folder_is_reading_from_disk(project, monkeypatch):
    now = _clock(monkeypatch)
    made = _calls(monkeypatch)
    passes, listings = [], []
    real = deny_list._long_names

    def read(text, matters, shared):
        passes.append(text)
        now[0] += 2.0
        return real(text, matters, shared)

    folder = deny_list._listing_folder

    def listed(*args):
        listings.append(args)
        now[0] += 3.0  # a listing reads from disk for 3 seconds
        return folder(*args)

    monkeypatch.setattr(deny_list, "_long_names", read)
    monkeypatch.setattr(deny_list, "_listing_folder", listed)
    deny_list_policy()("Bash", {"command": "Get-ChildItem . -Force | Remove-Item -Recurse"})
    assert len(made) == 1 and listings and passes
    assert made[0].disk_seconds == 2.0 * len(passes) + 3.0 * len(listings)


def test_a_call_past_the_bound_after_the_first_reader_is_refused_before_the_second(
    project, monkeypatch
):
    policy = deny_list_policy()
    line = "for f in a b; do cat notes/$f.txt; done"
    fresh = _checks(policy, line)
    now = _clock(monkeypatch)
    asked = []
    floor = _credentials_0230.line_readings

    def readings(*args):
        asked.append(args)
        return floor(*args)

    monkeypatch.setattr(_credentials_0230, "line_readings", readings)
    counted, jump = _credentials.counted_work, [31.0]

    class Counted:
        def __enter__(self):
            self.real = counted()
            return self.real.__enter__()

        def __exit__(self, *error):
            now[0] += jump.pop() if jump else 0.0  # the first reader ends past the bound
            return self.real.__exit__(*error)

    monkeypatch.setattr(_credentials, "counted_work", Counted)
    assert _checks(policy, line) == ["too_slow_to_judge"]
    assert asked == []
    # asked again, the same policy gives the answer of a call never cut
    assert _checks(policy, line) == fresh and asked


#: nested lines, each read by the gate's own reader and its answer kept while the line is
NESTED_LINES = "; ".join(f"bash -c 'cd s{n}; cat ../notes.txt'" for n in range(6))


def test_a_call_past_the_bound_inside_the_gate_s_reader_is_refused_and_keeps_nothing(
    project, monkeypatch
):
    policy = deny_list_policy()
    spent = []
    counted = _credentials.counted_work

    class Counted:
        def __enter__(self):
            self.real = counted()
            self.work = self.real.__enter__()
            return self.work

        def __exit__(self, *error):
            spent.append(self.work[0])
            return self.real.__exit__(*error)

    monkeypatch.setattr(_credentials, "counted_work", Counted)
    now = [0.0]
    nested, jump_at, read = [], [None], []
    real, reading = _credentials._nested_named, _credentials._named

    def nested_named(*args):
        nested.append(args[0])
        if len(nested) == jump_at[0]:
            now[0] += 31.0  # the second nested line is read past the bound
        return real(*args)

    def named(*args):
        read.append(args[0])  # a line read, not given from the answers kept
        return reading(*args)

    monkeypatch.setattr(_credentials, "_nested_named", nested_named)
    monkeypatch.setattr(_credentials, "_named", named)
    for make in ("_loop_words", "_powershell_words"):
        # the copies and PowerShell readings a call makes once (`made_once`), as made
        def making(text, *args, _make=getattr(deny_list, make), **kwargs):
            read.append(text)
            return _make(text, *args, **kwargs)

        monkeypatch.setattr(deny_list, make, making)
    fresh = _checks(policy, NESTED_LINES)
    fresh_nested, fresh_read, fresh_spent = list(nested), list(read), list(spent)
    assert len(fresh_nested) > 2
    now = _clock(monkeypatch)
    asked = []
    floor = _credentials_0230.line_readings

    def readings(*args):
        asked.append(args)
        return floor(*args)

    monkeypatch.setattr(_credentials_0230, "line_readings", readings)
    del nested[:], read[:], spent[:]
    jump_at[0] = 2
    assert _checks(policy, NESTED_LINES) == ["too_slow_to_judge"]
    # stopped at the first step after: no nested line after the second is read
    assert len(nested) == 2 and asked == []
    # asked again, every nested line is read again, as much work as a call never cut
    del nested[:], read[:], spent[:]
    jump_at[0] = None
    assert _checks(policy, NESTED_LINES) == fresh
    assert (nested, read, spent) == (fresh_nested, fresh_read, fresh_spent)


def test_a_call_past_the_bound_in_a_note_stops_there(project, monkeypatch):
    # a note only explains a refusal and never turns one away: a call past its time is
    # stopped in the note as anywhere, never let to work on after it
    line = "cd ~/proj; " + "; ".join(f"bash -c 'cd s{n}; cat ../.npmrc'" for n in range(3))
    assert _checks(deny_list_policy(), line) == ["credential_read"]
    now = _clock(monkeypatch)
    note, raised = _credentials._stayed_note, []

    def noted(*args):
        now[0] += 31.0
        return note(*args)

    worked = _credentials._worked

    def step(steps):
        try:
            worked(steps)
        except _credentials.TooSlowToJudge:
            raised.append(steps)
            raise

    monkeypatch.setattr(_credentials, "_stayed_note", noted)
    monkeypatch.setattr(_credentials, "_worked", step)
    assert _checks(deny_list_policy(), line) == ["too_slow_to_judge"]
    assert len(raised) == 1


#: what the rules of a protected tool and the cleanup consent read a line by, each in a block
#: that refuses a line it cannot judge (analyze_command)
GUARDED = ("_tool_readings", "_tool_switched_off", "_grants_consent")


@pytest.mark.parametrize("site", GUARDED)
def test_a_call_past_the_bound_in_a_guarded_reading_is_refused_for_its_time(
    project, monkeypatch, site
):
    # a line a reading cannot judge is refused as that (`protected_tool`,
    # `plugin_self_protection`, `consent_self_grant`) and judged on: a call past its time is
    # not one, and stops where the look found it
    policy = deny_list_policy()
    line = "git status"
    fresh = _checks(policy, line)
    assert "too_slow_to_judge" not in fresh
    real, looked = getattr(deny_list, site), []

    def past(*args, **kwargs):
        if not looked:
            looked.append(site)
            raise _credentials.TooSlowToJudge  # a look in the reading found the call past
        return real(*args, **kwargs)

    monkeypatch.setattr(deny_list, site, past)
    assert _checks(policy, line) == ["too_slow_to_judge"] and looked == [site]
    # asked again, the answer of a call never cut
    assert _checks(policy, line) == fresh


def test_the_powershell_reading_looks_at_the_call_s_clock_before_each_reading(project, monkeypatch):
    now = _clock(monkeypatch)
    read, named = [], []
    read_line, spelled = _powershell.read_line, _powershell.named

    def reading(*args, **kwargs):
        read.append(args[0])
        now[0] += jump[0]
        return read_line(*args, **kwargs)

    def naming(*args, **kwargs):
        named.append(args[0])
        return spelled(*args, **kwargs)

    monkeypatch.setattr(_powershell, "read_line", reading)
    monkeypatch.setattr(_powershell, "named", naming)
    line = "Get-Content notes.txt"
    jump = [0.0]
    # no look outside a call, however late
    now[0] += 3600.0
    assert deny_list._powershell_words(line) is not None and read and named
    call = deny_list._Call((), lambda *asked: [])
    token = deny_list._CALL.set(call)
    try:
        for start, jumped, seen in ((29.5, 0.0, None), (30.5, 0.0, (0, 0)), (0.0, 31.0, (1, 0))):
            del read[:], named[:]
            now[0], jump[0] = call.started + start, jumped
            if seen is None:
                deny_list._powershell_words(line)  # inside the bound: read whole
                assert read and named
                continue
            with pytest.raises(_credentials.TooSlowToJudge):
                deny_list._powershell_words(line)
            # past it before the first reading, or once a reading has taken it past
            assert (len(read), len(named)) == seen
    finally:
        deny_list._CALL.reset(token)


#: lines asked about with no call being judged: a PowerShell loop, a loop over a nested line,
#: and a store. On each, the PowerShell reading comes to a look at the clock
#: (`_judging_in_time`: 6, 3 and 2 of them as measured) and so does the gate's own reader (each
#: step it counts, `_worked`: 24, 22 and 2). `analyze_command` asks neither, and comes to none
OUTSIDE = (
    "foreach ($f in 'a','b') { Get-Content notes/$f.txt }",
    "for f in a b; do bash -c 'cat ../notes.txt'; done",
    "cat ~/.aws/credentials",
)


def _read_directly(monkeypatch, line):
    """What the gate's own reader finds in ``line``, asked directly with its work counted."""
    looks, worked = [], _credentials._worked

    def step(steps):
        looks.append(steps)  # with the work counted, each step looks at the clock
        worked(steps)

    with monkeypatch.context() as patch, _credentials.counted_work():
        patch.setattr(_credentials, "_worked", step)
        found = _credentials.named_as_written(line, _credentials.places(), "/work/app")
    assert len(looks) > 0  # with none, the answer would say nothing of the clock
    return found


@pytest.mark.parametrize("line", OUTSIDE)
def test_no_look_fires_outside_a_call_however_late_the_clock(project, monkeypatch, line):
    # the bound is a call's: asked with no call being judged, the PowerShell reading and the
    # gate's own reader give what they give with the clock at rest, however late it is
    assert deny_list._CALL.get() is None
    now = _clock(monkeypatch)
    found = [(f.check, f.passed, f.message) for f in deny_list.analyze_command(line)]
    read = deny_list._powershell_words(line)
    named = _read_directly(monkeypatch, line)
    now[0] += 1e9
    # a guard and no proof: `analyze_command` comes to no look today, so this holds whatever
    # the looks do. It is for a look put in the rules later
    assert [(f.check, f.passed, f.message) for f in deny_list.analyze_command(line)] == found
    assert deny_list._powershell_words(line) == read
    assert _read_directly(monkeypatch, line) == named


@pytest.mark.parametrize("stopped", (False, True), ids=("judged to its end", "stopped at a look"))
@pytest.mark.parametrize("line", OUTSIDE)
def test_a_call_s_deadline_does_not_outlive_it(project, monkeypatch, line, stopped):
    # the call and the deadline its lines are read by are put back as it ends, judged to its
    # end or stopped at a look: what is asked after it, in the same thread, is held to neither
    now = _clock(monkeypatch)
    read = deny_list._powershell_words(line)
    named = _read_directly(monkeypatch, line)
    held_to, fired = [], []  # each counted step's deadline, and those of the steps that stopped
    worked = _credentials._worked

    def step(steps):
        if _credentials._WORK.get() is not None:
            held_to.append(_credentials._JUDGED_BY.get())
            if stopped and len(held_to) == 1:
                now[0] += 31.0  # the first step the gate's own reader counts is past the bound
        try:
            worked(steps)
        except _credentials.TooSlowToJudge:
            fired.append(held_to[-1])
            raise

    with monkeypatch.context() as patch:
        patch.setattr(_credentials, "_worked", step)
        checks = [f.check for f in deny_list_policy()("Bash", {"command": line})]
    # the call began at 1000, and its line was read by the deadline that gives it
    assert set(held_to) == {1000.0 + 30.0}
    if stopped:
        # by that step, inside `judged_until`, and by no look before it or after
        assert checks == ["too_slow_to_judge"] and fired == held_to == [1000.0 + 30.0]
    else:
        assert "too_slow_to_judge" not in checks and fired == []
    now[0] += 1e9
    assert deny_list._powershell_words(line) == read
    assert _read_directly(monkeypatch, line) == named
