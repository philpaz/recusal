"""Two calls judged at once on one policy object, as an application that shares a policy
between threads judges them. What a call works out once and asks again, its clock and the
folder it is judged from are held by the call (``deny_list._Call``), so a call is judged as
if it were alone: none empties a table another reads from, moves its clock, or gives it a
path read from another folder.

The order is forced, with no luck in it: a second call is begun, and judged to its end, at a
line of the first. A thread that gets its turn there does the same. No line here is run and
no store is opened."""

import json
import os
import subprocess
import sys
import threading
import weakref

import pytest

from recusal import _credentials, _powershell, deny_list
from recusal.deny_list import deny_list_policy


@pytest.fixture(autouse=True)
def project(tmp_path, monkeypatch):
    """A project below the home folder, where every call is judged from."""
    home = tmp_path / "home"
    root = home / "proj"
    (root / "src").mkdir(parents=True)
    for name in (*(n for n, _ in _credentials.MOVED), "CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.chdir(root)
    return root


def _judged(policy, line, tool="Bash"):
    return [repr(finding) for finding in policy(tool, {"command": line})]


class _Begin:
    """Runs ``what`` once, at the first line of ``deny_list.py`` for which ``where`` (asked
    with the function's name and the line's number) is true, while the block is run. With no
    ``where``, only the lines passed are noted (``lines``, in order, each once)."""

    def __init__(self, what=None, where=None):
        self.what, self.where, self.lines, self.begun = what, where, {}, 0

    def __enter__(self):
        self.before = sys.gettrace()
        sys.settrace(self.called)
        return self

    def __exit__(self, *error):
        sys.settrace(self.before)

    def called(self, frame, event, arg):
        return self.passed if frame.f_code.co_filename == deny_list.__file__ else None

    def passed(self, frame, event, arg):
        if event == "line":
            at = (frame.f_code.co_name, frame.f_lineno)
            self.lines.setdefault(at)
            if self.what is not None and not self.begun and self.where(*at):
                self.begun = 1
                sys.settrace(None)  # the call begun is judged untraced
                try:
                    self.what()
                finally:
                    sys.settrace(self.called)
        return self.passed


#: the functions that read what a call keeps
KEEPS = {
    "__call__",
    "this_call",
    "under_home",
    "reaches",
    "self_reached",
    "folder_reached",
    "listed_names",
    "made_once",
    "keep_made",
    "make_both",
    "long_names",
    "reading_findings",
    "credential_reading",
    "line_stores_named",
    "written_back_findings",
    "stores_written_back",
    "tool_stores_named",
    "patch_store_findings",
    "line_findings",
    "judged",
    "judged_whole",
    "policy",
}
#: the line judged, and the one begun inside it
TWO = {
    "a protected path, joined": ("cd src; cp x ../.claude/settings.json", "cd a; cp b c"),
    "a loop of stores": (
        "for f in a b; do cat ../$f; done; cat ../.aws/credentials",
        "for f in x y; do echo $f; done",
    ),
    "a listing": ("Get-ChildItem . -Recurse | Remove-Item", "gci .. | ri; cd src; rm x"),
    "nothing refused": ("cd src; for f in a b; do cp $f ..; done", "cp ~/.ssh/id_rsa x"),
    "a protected folder, moved": ("cd src; mv . /tmp/o", "mv src/a /tmp/o; cat ../.npmrc"),
    "a line of PowerShell": ("gci ~ | % { gc $_ }; cat x", "cd src; cat ../../.npmrc"),
    "a patch": ("*** Begin Patch\n*** Add File: ../.npmrc\n+x\n*** End Patch\n", "cat ../.npmrc"),
}
#: the tool the first is given to, where that is not `Bash`
GIVEN_TO = {"a line of PowerShell": "PowerShell", "a patch": "apply_patch"}


def _policy_of(which, project):
    """The policy the two are judged by: one that reads a patch, and holds `src` where a
    protected folder is moved."""
    if which != "a protected folder, moved":
        return deny_list_policy(patch_tool=True)
    return deny_list_policy(protected_paths=[deny_list.PROTECTED_FOLDER + str(project / "src")])


@pytest.mark.parametrize("which", sorted(TWO))
def test_a_call_begun_at_any_line_of_another_changes_neither(which, project):
    (one, other), tool = TWO[which], GIVEN_TO.get(which, "Bash")
    policy = _policy_of(which, project)
    alone = {one: _judged(policy, one, tool), other: _judged(policy, other)}
    assert any("Severity.CRITICAL" in f and "passed=False" in f for f in alone[one] + alone[other])
    with _Begin() as passed:
        assert _judged(policy, one, tool) == alone[one]
    lines = [at for at in passed.lines if at[0] in KEEPS]
    names = {name for name, _ in lines}
    assert {"judged", "judged_whole", "policy"} <= names
    assert which == "a patch" or {"made_once", "keep_made", "make_both"} <= names
    # a line that joins its paths asks for what is kept of them
    joins = {"a protected path, joined", "a listing", "nothing refused"}
    assert which not in joins or {"__call__", "reaches"} <= names
    for at in lines:
        inner = []
        with _Begin(lambda: inner.append(_judged(policy, other)), lambda *now: now == at) as begun:
            outer = _judged(policy, one, tool)
        assert begun.begun, at
        assert outer == alone[one], at
        assert inner == [alone[other]], at


def _last_of_judged(policy, line):
    """Where a call's findings are all made and what it worked out is still kept."""
    with _Begin() as passed:
        _judged(policy, line)
    last = max(number for name, number in passed.lines if name == "judged")
    return lambda name, number: (name, number) == ("judged", last)


@pytest.mark.parametrize("seconds", [31.0, 45.0])
def test_a_call_begun_inside_another_does_not_move_its_clock(monkeypatch, seconds):
    # the second begins a second before the first has run out of its time
    now = [1000.0]
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: now[0])
    policy = deny_list_policy()

    def second():
        now[0] = 1029.0
        assert _judged(policy, "make") == []
        now[0] = 1000.0 + seconds

    with _Begin(second, _last_of_judged(policy, "echo hi")):
        first = policy("Bash", {"command": "echo hi"})
    assert [f.check for f in first if not f.passed][-1:] == ["too_slow_to_judge"]


def test_a_call_is_judged_from_the_folder_it_began_in(project, tmp_path):
    # the process moves while the first call is judged: the second asks for the same word
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    policy = deny_list_policy(
        protected_paths=[str(elsewhere / "gate.cfg").lower().replace("\\", "/")]
    )
    line = "rm gate.cfg"
    assert _judged(policy, line) == []
    os.chdir(elsewhere)
    refused = _judged(policy, line)
    assert len(refused) == 1 and "self_protection" in refused[0]
    os.chdir(project)
    inner = []

    def second():
        os.chdir(elsewhere)
        inner.append(_judged(policy, line))
        os.chdir(project)

    with _Begin(second, _last_of_judged(policy, line)):
        assert _judged(policy, line) == []
    assert inner == [refused]


def test_a_relative_name_is_read_from_where_the_call_began_though_the_process_moves(
    project, tmp_path
):
    # the process moves for good, as another thread may move it, just after the call began
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    target = str(elsewhere / "gate.cfg").lower().replace("\\", "/")
    policy = deny_list_policy(protected_paths=[target])
    os.chdir(elsewhere)
    refused = _judged(policy, "rm gate.cfg")
    assert len(refused) == 1 and "self_protection" in refused[0]
    moved = []

    def move():
        moved.append(os.getcwd())
        os.chdir(project)

    with _Begin(move, lambda name, number: name == "judged"):
        assert _judged(policy, "rm gate.cfg") == refused
    assert moved == [str(elsewhere)]


@pytest.mark.parametrize(
    "word",
    [
        "",
        ".",
        "..",
        "x",
        "x/..",
        "./x y",
        "../x",
        "/x",
        "/c/x",
        "C:/x",
        "C:x",
        "Z:/x",
        "//h/s/x",
        "~",
        "nul",
        "con",
        "com1:",
        "src/con",
    ],
)
def test_a_word_is_made_whole_as_the_system_makes_it(word):
    here = os.getcwd()
    for folder in ("", "src", "..", "/tmp", "C:/tmp"):
        whole = os.path.abspath(os.path.join(deny_list._native(folder), deny_list._native(word)))
        assert deny_list._full_path(here, folder, word) == whole
        assert deny_list._full_path("", folder, word) == whole  # a folder that cannot be read


def test_names_are_made_whole_from_the_first_folder_and_the_disk_is_read_where_the_process_is(
    project, tmp_path
):
    # what a wildcard or a listing names is read from disk, where the process stands as it is
    # asked; a name written out is made whole from the folder the call began in
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "gate.cfg").touch()
    first, second = (str(f / "gate.cfg").lower().replace("\\", "/") for f in (project, elsewhere))
    listing = "Get-ChildItem . | Remove-Item"
    for target, line, answers in (
        # each judged from the project, with no move, and with the process moved as judging begins
        (first, "rm gate.cfg", (True, True)),
        (second, "rm gate.cfg", (False, False)),
        ("gate.cfg", listing, (False, True)),
    ):
        policy = deny_list_policy(protected_paths=[target])
        os.chdir(project)
        stays = _judged(policy, line, "PowerShell")
        with _Begin(lambda: os.chdir(elsewhere), lambda name, number: name == "judged") as begun:
            moves = _judged(policy, line, "PowerShell")
        assert begun.begun
        assert (bool(stays), bool(moves)) == answers, (target, line)


class _Stopped(Exception):
    pass


@pytest.mark.parametrize("error", [_Stopped, _credentials.TooMuchWork, KeyboardInterrupt])
def test_what_a_call_keeps_is_dropped_however_it_ends(monkeypatch, error):
    policy = deny_list_policy()
    line = "cd src; cp x ../.claude/settings.json; cat ../../.npmrc"
    alone = _judged(policy, line)
    assert deny_list._CALL.get(None) is None

    def stop(*args):
        assert deny_list._CALL.get().started  # a call is under way
        raise error

    with monkeypatch.context() as broken:
        broken.setattr(deny_list, "_names_protected", stop)
        with pytest.raises(error):
            policy("Bash", {"command": line})
    assert deny_list._CALL.get(None) is None
    assert _judged(policy, line) == alone


def test_nothing_of_a_call_is_kept_after_it(monkeypatch):
    made, kept = deny_list._Call, []

    def noted(*args):
        call = made(*args)
        kept.append(weakref.ref(call))
        return call

    monkeypatch.setattr(deny_list, "_Call", noted)
    policies = [deny_list_policy() for _ in TWO]  # each still there when its state is gone
    for policy, (line, _) in zip(policies, TWO.values()):
        _judged(policy, line)
    # gone as the call ends, not when the collector next runs: nothing it holds holds it
    assert len(kept) == len(TWO) and [call() for call in kept] == [None] * len(TWO)


def _functions(policy):
    """Every function made with ``policy``, by its name."""
    found, left, seen = {}, [policy], set()
    while left:
        function = left.pop()
        if function in seen:
            continue
        seen.add(function)
        if function.__name__ != "<lambda>":
            assert found.setdefault(function.__name__, function) is function
        cells = [cell.cell_contents for cell in function.__closure__ or ()]
        left += [held for held in cells if hasattr(held, "__closure__")]
    return found


def test_a_second_call_is_begun_in_every_function_that_reads_what_a_call_keeps(project):
    # the names above are those the policy has now: a function given another name, or a new
    # one that holds a part of the work, is not left out with nothing said
    functions = _functions(deny_list_policy())
    asks = {
        name
        for name, function in functions.items()
        if "this_call" in function.__code__.co_freevars or "_CALL" in function.__code__.co_names
    }
    assert "__call__" in vars(deny_list._CallMemo) and {"judged", "policy"} <= set(functions)
    assert KEEPS == asks | {"__call__", "judged", "policy"}
    # and the lines judged above pass through each of them
    with _Begin() as passed:
        for which, (line, _) in TWO.items():
            _judged(_policy_of(which, project), line, GIVEN_TO.get(which, "Bash"))
    assert KEEPS <= {name for name, _ in passed.lines}


#: every function of a policy that reads what the call keeps, and what one is asked. Three
#: answer nothing there: what they do is held by
#: ``test_the_helpers_that_answer_nothing_work_on_the_call_under_way_and_no_other``
READS = {
    "under_home": lambda home: (home + "/.codex/x",),
    "listed_names": lambda home: (".", "*", True, True, True),
    "made_once": lambda home: (deny_list._loop_words, "for f in a b; do cat $f; done", 1e12),
    "keep_made": lambda home: ((deny_list._loop_words, "echo a", ()), ("echo a",)),
    "make_both": lambda home: ("gc ('.np' + 'mrc')", 1e12, _credentials.NEEDLES),
    "long_names": lambda home: ("cat s*c/x",),
    "patch_store_findings": lambda home: ("../.aws/credentials", "x", "write"),
    "reading_findings": lambda home: ("cp x .claude/sett''ings.json", (), ()),
    "reaches": lambda home: (".git/hooks/pre-commit", (".git/hooks",)),
    "self_reached": lambda home: (["x"], [], [".git/hooks"]),
    "folder_reached": lambda home: ([["rm", "-r", "src"]], {}, [".."]),
    "credential_reading": lambda home: ("cat ../.aws/credentials", _credentials),
    "line_stores_named": lambda home: ("cat ../.aws/credentials", _credentials),
    "written_back_findings": lambda home: (),
    "stores_written_back": lambda home: ("echo it\\'s; cat ../.npmrc",),
    "tool_stores_named": lambda home: ("Read", {"file_path": "../.npmrc"}, _credentials),
    "line_findings": lambda home: ("cd src; cat ../../.npmrc",),
}


def test_each_helper_asked_with_no_call_under_way_answers_from_a_state_of_its_own(project):
    # none is reached so by the gate: every one is asked by a call, in the call's thread
    policy = deny_list_policy(
        patch_tool=True, protected_paths=[deny_list.PROTECTED_FOLDER + str(project / "src")]
    )
    functions = _functions(policy)
    readers = {n for n, f in functions.items() if "this_call" in f.__code__.co_freevars}
    assert readers == set(READS)
    cells = functions["judged_whole"]
    held = dict(zip(cells.__code__.co_freevars, (c.cell_contents for c in cells.__closure__)))
    for name, asked in READS.items():
        function, args = functions[name], asked(str(project.parent).replace("\\", "/"))
        assert deny_list._CALL.get() is None
        alone = repr(function(*args))
        assert deny_list._CALL.get() is None, name  # made for that use and shared with none
        current = deny_list._CALL.set(deny_list._Call(held["protected"], held["listed_now"]))
        try:
            assert repr(function(*args)) == alone, name
        finally:
            deny_list._CALL.reset(current)


def test_the_helpers_that_answer_nothing_work_on_the_call_under_way_and_no_other(project):
    functions = _functions(deny_list_policy())
    words, stores = deny_list._powershell_words, _credentials.NEEDLES

    def asked(name, call, *args):
        current = deny_list._CALL.set(call)
        try:
            return functions[name](*args)
        finally:
            deny_list._CALL.reset(current)

    def held(call):
        return dict(call.made), call.made_letters, dict(call.lines)

    one, other = (deny_list._Call((), lambda *asked: ()) for _ in range(2))
    nothing = held(other)
    assert nothing == ({}, 0, {})

    # one answer kept, with the letters of what was asked and of what was answered
    key = (deny_list._loop_words, "echo a", ())
    asked("keep_made", one, key, ("echo a",))
    assert held(one) == ({key: ("echo a",)}, 12, {}) and held(other) == nothing

    # two readings of one text kept, each with something in it
    text = "gc ('.np' + 'mrc')"
    asked("make_both", one, text, float("inf"), stores)
    both = {k: got for k, got in one.made.items() if k != key}
    assert list(both) == [(words, text, ()), (words, text, stores)] and all(both.values())
    assert held(other) == nothing

    # the line the call has read, written back: it names a store
    one.lines["echo it\\'s; cat ../.npmrc"] = 0
    (refusal,) = asked("written_back_findings", one)
    assert (refusal.check, refusal.context["store"]) == ("credential_read", "npm")
    assert asked("written_back_findings", other) == []

    # and with no call under way, on neither
    kept = held(one)
    functions["keep_made"]((deny_list._loop_words, "echo b", ()), ("echo b",))
    functions["make_both"]("gc ('.net' + 'rc')", float("inf"), stores)
    assert functions["written_back_findings"]() == []
    assert held(one) == kept and held(other) == nothing


def test_a_call_begun_inside_another_gives_it_its_own_back(monkeypatch):
    policy, kept = deny_list_policy(), []
    names = deny_list._names_protected

    def asked(*args):
        if not kept:
            kept.append(deny_list._CALL.get())
            policy("Bash", {"command": "cd a; cp b c"})
            kept.append(deny_list._CALL.get())
        return names(*args)

    monkeypatch.setattr(deny_list, "_names_protected", asked)
    policy("Bash", {"command": "cd src; cp x ../.claude/settings.json"})
    assert len(kept) == 2 and kept[0] is kept[1]


def test_a_thread_begun_inside_a_call_judges_its_own(monkeypatch):
    # a thread may be begun with the context of a call or with none: it is judged by what
    # its own call keeps either way
    policy = deny_list_policy()
    one, other = "cd src; cp x ../.claude/settings.json", "cp ~/.ssh/id_rsa x"
    alone = {line: _judged(policy, line) for line in (one, other)}
    names, inner = deny_list._names_protected, []

    def asked(*args):
        if not inner:
            inner.append(None)
            call = threading.Thread(target=lambda: inner.append(_judged(policy, other)))
            call.start()
            call.join()
        return names(*args)

    monkeypatch.setattr(deny_list, "_names_protected", asked)
    assert _judged(policy, one) == alone[one]
    assert inner == [None, alone[other]]


#: the Codex gate in a process of its own. Each thread begun, and the thread each call's
#: state is made in, are written down as they happen: a late gate ends its process at once
GATE = """
import sys, threading, time
from recusal import codex, deny_list
from recusal.audit import AuditLog

notes, log, seconds, late = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
codex._GATE_SECONDS = seconds
start, made = threading.Thread.start, deny_list._Call

def note(text):
    with open(notes, "a") as out:
        out.write(text + "\\n")

def begun(thread):
    note("thread")
    start(thread)

def call(*args):
    note("judged " + str(threading.current_thread() is threading.main_thread()))
    state = made(*args)
    time.sleep(late)
    return state

threading.Thread.start, deny_list._Call = begun, call
sys.exit(codex.run_codex_hook(deny_list.deny_list_policy(patch_tool=True), audit=AuditLog(log)))
"""


@pytest.mark.parametrize(
    ("line", "seconds", "late", "answer", "threads"),
    [
        ("make", 60.0, 0.0, 0, 1),
        ("cat ../.npmrc", 60.0, 0.0, 2, 1),
        # too late: the watchdog's thread refuses, and begins one that writes the record
        ("make", 0.3, 30.0, 2, 2),
    ],
)
def test_the_gate_judges_in_the_thread_it_runs_in(tmp_path, line, seconds, late, answer, threads):
    # it begins threads while a call is judged, a watchdog and a writer of the record: what
    # a call keeps is not inherited by a thread, so neither may judge
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": line},
        "session_id": "s",
        "turn_id": "t",
        "tool_use_id": "u",
        "cwd": os.getcwd(),
    }
    notes = tmp_path / "notes"
    root = os.path.dirname(os.path.dirname(deny_list.__file__))
    ran = subprocess.run(
        [sys.executable, "-c", GATE, str(notes), str(tmp_path / "log"), str(seconds), str(late)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": root},
    )
    assert ran.returncode == answer, ran.stderr
    seen = notes.read_text().split("\n")[:-1]
    assert seen.count("thread") == threads
    assert [text for text in seen if text != "thread"] == ["judged True"]


def test_the_index_kept_for_the_process_is_given_as_it_was_made(monkeypatch):
    # kept across calls, for every policy: another call may empty it as soon as it is written
    class Emptied(dict):
        def __setitem__(self, key, value):
            super().__setitem__(key, value)
            self.clear()

    monkeypatch.setattr(_powershell, "_INDEXES", Emptied())
    needles = (".codex/hooks.json", ".claude/settings.json")
    assert _powershell._index(needles).needles == _powershell._Index(needles).needles


#: judged two at a time by two threads: lines of loops whose copies are kept, refused for
#: different things and not at all
AT_ONCE = [
    ("for f in .ssh src; do cat ~/$f/id_rsa; done", "for f in a b; do echo $f; done; make"),
    ("cd src; cat ../../.npmrc", "foreach ($f in 'a', 'b') { Get-Content ~/.aws/credentials }"),
    ("for f in a b; do cp -r ~/$f /tmp/$f; done; cp -r ~ /tmp/o", "cd src; make; cd ..; npm test"),
]


def _refused(findings):
    return any("Severity.CRITICAL" in f and "passed=False" in f for f in findings)


def _at_once(policy, asked, rounds):
    """What each of ``asked``, a line and the tool it is given to, is answered in each of
    ``rounds`` in which a thread for each asks ``policy`` at once."""
    meet, seen = threading.Barrier(len(asked)), {one: [] for one in asked}

    def run(one):
        for _ in range(rounds):
            meet.wait(timeout=60)
            seen[one].append(_judged(policy, *one))

    switch = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        calls = [threading.Thread(target=run, args=(one,)) for one in asked]
        for call in calls:
            call.start()
        for call in calls:
            call.join()
    finally:
        sys.setswitchinterval(switch)
    return seen


@pytest.mark.parametrize(("one", "other"), AT_ONCE)
def test_two_threads_that_share_a_policy_are_judged_as_each_alone(one, other):
    policy, rounds = deny_list_policy(), 25
    alone = {line: _judged(policy, line) for line in (one, other)}
    assert _refused(alone[one] + alone[other])
    seen = _at_once(policy, [(one, "Bash"), (other, "Bash")], rounds)
    for line in (one, other):
        assert seen[line, "Bash"] == [alone[line]] * rounds, line


#: a line and the one shell it is refused in, where `src` is a protected folder: a cluster of
#: `cp` or `mv` names where things go to bash alone (to PowerShell `-Lit` is `-LiteralPath` cut
#: short), and `-f` after a format is PowerShell's alone
BY_SHELL = {
    "mv -Lit src /tmp": "PowerShell",
    "mv -vt /tmp src": "Bash",
    "cp -Lit D:/o ~ -Recurse": "Bash",
    'echo "$(cp -rt D:/o ~)"': "Bash",
    "mv '{0}x' -f ~ D:/o": "Bash",
}


@pytest.mark.parametrize("line", BY_SHELL)
def test_two_threads_with_a_line_of_each_shell_are_judged_as_each_alone(line, project):
    # one line in the two tools at once, on one policy: neither is read as the other's shell
    # reads it, and no answer kept for one is given to the other
    folder = deny_list.PROTECTED_FOLDER + str(project / "src")
    policy, rounds = deny_list_policy(protected_paths=[folder]), 50
    asked = [(line, "Bash"), (line, "PowerShell")]
    alone = {one: _judged(policy, *one) for one in asked}
    assert [tool for _, tool in asked if _refused(alone[line, tool])] == [BY_SHELL[line]]
    seen = _at_once(policy, asked, rounds)
    for one in asked:
        crossed = [n for n, said in enumerate(seen[one]) if said != alone[one]]
        assert len(seen[one]) == rounds and not crossed, (one, crossed)
