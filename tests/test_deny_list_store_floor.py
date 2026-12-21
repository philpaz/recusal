"""The floor under the gate's reader of credential stores (SECURITY.md).

Each call is read by the gate's own reader (``recusal/_credentials.py``), which follows
where each command stands, and, where that one names no store, by 0.23.0's, kept whole and
unchanged in ``recusal/_credentials_0230.py``: a call either refuses is refused, so none
0.23.0 refused for a store passes. Locked here: the frozen file is 0.23.0's, byte for byte,
as it is shipped; the policy reads every kind of call by both; neither reader changes what
the other finds; lines only the floor refuses are refused, from folders the test makes; and
the bounds on the time a call takes hold with both readers run.

No line is run and no store is opened: the gate judges text. HOME, USERPROFILE and
CODEX_HOME point at a temporary folder."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import _credentials, _credentials_0230, deny_list
from recusal.claude_code import decide
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy

READERS = {"the gate's own": _credentials, "0.23.0's": _credentials_0230}
#: how a line reaches the gate: Claude Code's Bash and PowerShell tools, the Codex gate's
#: policy, and a command key of another tool
SHAPES = {
    "bash": lambda line: (deny_list_policy(), "Bash", {"command": line}),
    "powershell": lambda line: (deny_list_policy(), "PowerShell", {"command": line}),
    "codex": lambda line: (
        deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS),
        "Bash",
        {"command": line},
    ),
    "mcp": lambda line: (deny_list_policy(), "mcp__shell__run", {"cmd": line}),
}


@pytest.fixture(params=["bob", "nothing"])
def project(request, tmp_path, monkeypatch):
    """A project below the gate's home folder, in a folder of home folders: it holds a
    folder named ``bob``, as another user's home folder is, or nothing. What a line's
    wildcard names there is known, whatever folder the tests run in."""
    homes = tmp_path / "users"
    root = homes / "me" / "proj"
    root.mkdir(parents=True)
    (homes / "bob").mkdir()
    if request.param == "bob":
        (root / "bob").mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(homes / "me"))
    for name, _read_as in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    for name in ("CDPATH", "OLDPWD", "HOMEDRIVE", "HOMEPATH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CODEX_HOME", str(homes / "me" / ".codex"))
    monkeypatch.chdir(root)
    return root


def _found(shape, line):
    policy, tool, payload = SHAPES[shape](line)
    return [(f.check, (f.context or {}).get("store")) for f in policy(tool, payload)]


def _only(monkeypatch, *readers):
    monkeypatch.setattr(deny_list, "_STORE_READERS", readers)


# --- the frozen file ----------------------------------------------------------------------


#: the sha256 of ``git show v0.23.0:recusal/_credentials.py``
FROZEN = "7dec505ca7f7100e236f3f3b18bba251c97f22c280582b14db41f8be52cad693"


def test_the_floor_is_0_23_0_s_reader_byte_for_byte_as_shipped():
    # the file Python runs, in a checkout, an unpacked sdist or an installed wheel: a line
    # ending changed on the way would change it
    shipped = Path(_credentials_0230.__file__).read_bytes()
    assert b"\r" not in shipped
    assert hashlib.sha256(shipped).hexdigest() == FROZEN


# --- both readers read each call ----------------------------------------------------------


def test_the_policy_reads_by_the_gates_reader_then_by_0_23_0_s():
    assert deny_list._STORE_READERS == (_credentials, _credentials_0230)


#: one call of each kind the policy reads for a store: a shell line, a tool's command given
#: as an argument list, a tool's path, and a patch
CALLS = {
    "a line": ("Bash", {"command": "cat ~/.aws/credentials"}),
    "an argument list": ("mcp__shell__run", {"argv": ["cat", "~/.aws/credentials"]}),
    "a path": ("Read", {"file_path": "~/.aws/credentials"}),
    "a patch": (
        "apply_patch",
        {"command": "*** Begin Patch\n*** Add File: ~/.aws/credentials\n+x\n*** End Patch\n"},
    ),
}


def _nothing_named(monkeypatch, reader):
    monkeypatch.setattr(reader, "named_as_written", lambda *a, **k: (None, False))
    monkeypatch.setattr(reader, "named_path", lambda *a, **k: None)


@pytest.mark.parametrize("call", CALLS)
@pytest.mark.parametrize("quiet", READERS)
def test_a_store_either_reader_names_is_refused(project, monkeypatch, quiet, call):
    policy = deny_list_policy(patch_tool=True)
    before = [(f.check, f.message) for f in policy(*CALLS[call])]
    assert [check for check, _ in before] == ["credential_read"]
    _nothing_named(monkeypatch, READERS[quiet])
    assert [(f.check, f.message) for f in policy(*CALLS[call])] == before
    for reader in READERS.values():
        _nothing_named(monkeypatch, reader)
    assert policy(*CALLS[call]) == []


@pytest.mark.parametrize("broken", READERS)
def test_a_reader_that_fails_refuses_the_call(project, monkeypatch, broken):
    def fails(*args, **kwargs):
        raise RuntimeError("reader bug")

    policy = deny_list_policy()
    assert decide("Bash", {"command": "ls"}, policy)[0] == "defer"
    monkeypatch.setattr(READERS[broken], "named_as_written", fails)
    assert decide("Bash", {"command": "ls"}, policy)[0] == "deny"


def test_the_refusal_is_the_gates_own_readers_where_both_refuse(project):
    # a read in a chain, from a folder the line stands in only if its first move failed: the
    # gate's reader says so in the message, and 0.23.0's has no such note
    (refusal,) = deny_list_policy()("Bash", {"command": "cd ~ && cd nowhere; cat .npmrc"})
    assert refusal.check == "credential_read" and refusal.message.endswith(")")


# --- neither reader changes what the other finds ------------------------------------------


#: lines that fill each kind of answer a reader keeps while it reads: folders judged, the
#: folder listed, aliases, moves back, a line lost, a store spelled many ways
KEPT = [
    "cd src; cd ..; cat .npmrc",
    "for d in */; do cd $d; make; cd ..; done; cat */.npmrc",
    "alias up='cd ..'; alias w='cd ~/.aws'; up; w; cat credentials",
    "cd ~/.ssh; cd -; cat id_rsa; cat ~-/config",
    "; ".join(f"cd d{k}" for k in range(80)) + "; cd ..; cat notes.txt",
    "x=~/.aws; cd $x; cat credentials",
    "cd ~/.azur?; cat accessTokens.json; cd ~/.azure; ls",
    "tar czf x.tgz ~/.v*; unzip a.zip -d ~/.aws",
    "cat ~/../bob/.npmrc",
    "ls; make; git status",
]


def _alone(reader, line):
    for each in READERS.values():
        each.forget()
    return reader.named_as_written(line, reader.places(), os.getcwd())


@pytest.mark.parametrize("first", READERS)
def test_each_reader_finds_the_same_whichever_runs_first(project, first):
    (second,) = [name for name in READERS if name != first]
    alone = {name: [_alone(reader, line)[0] for line in KEPT] for name, reader in READERS.items()}
    # the lines one after another, no answer forgotten between two lines or two readers
    for each in READERS.values():
        each.forget()
    together = {first: [], second: []}
    for line in KEPT:
        for name in (first, second):
            reader = READERS[name]
            found = reader.named_as_written(line, reader.places(), os.getcwd())
            together[name].append(found[0])
    assert together == alone
    assert [found and found.key for found in alone["the gate's own"]].count(None) < len(KEPT) - 3


def test_the_readers_keep_nothing_in_common():
    # no table, list or kept answer of one is the other's
    plain = (str, bytes, int, float, bool, tuple, frozenset, type(None), type(os), type)
    shared = [
        name
        for name, value in vars(_credentials).items()
        if not name.startswith("__")
        and getattr(_credentials_0230, name, None) is value
        and not isinstance(value, plain)
        and getattr(value, "__module__", "").startswith("recusal")
    ]
    assert shared == []
    kept = [name for name, value in vars(_credentials).items() if hasattr(value, "cache_clear")]
    assert len(kept) > 5
    for name in kept:
        assert getattr(_credentials_0230, name, None) is not getattr(_credentials, name), name


def test_the_judgment_forgets_what_both_readers_kept(project):
    deny_list_policy()("Bash", {"command": KEPT[0] + "; " + KEPT[-2]})
    for reader in READERS.values():
        for name, value in vars(reader).items():
            if hasattr(value, "cache_info"):
                assert value.cache_info().currsize == 0, (reader.__name__, name)


# --- lines only the floor refuses ---------------------------------------------------------


#: names worked out where the line stands, then used after a climb: the gate's own reader
#: reads each from the folder its command stands in and names no store
HELD_NAMES = [
    "set -- */; cd ../..; cat $1/.npmrc",
    'set -- */; cd ../..; cp -r "$@" /tmp/o',
    "set -- $(ls); cd ../..; cat $1/.npmrc",
    "mapfile -t a < <(ls); cd ../..; cat ${a[0]}/.npmrc",
    "set -- .npmr?; cd ..; cat $1",
    "read d <<< */; cd ../..; cat $d/.npmrc",
    "echo */; cd ../..; cat $_/.npmrc",
    'gci */ | % { cd ../..; gc "$_/.npmrc" }',
]
#: a loop over the folders here that climbs: its name or its body's moves reach another
#: user's home folder
LOOPS = [
    "for d in */; do cd ..; cat $d/.npmrc; done",
    "for d in */; do cp -r $d /tmp/o; cd ..; done",
    "for d in */; do cd $d; make; cd ..; done; cp -r bob /tmp/o",
    "for d in */; do cd $d; make; cd ..; done; cat */.npmrc",
    "for d in */; do cd $d; make; cd ..; done; cat bob/.npmrc",
    'Get-ChildItem -Directory | ForEach-Object { cd ..; Get-Content "$_/.npmrc" }',
]
#: ordinary work 0.23.0 refuses, and so refused here: each is an over-refusal kept with the
#: floor
OVER_REFUSED = [
    "for d in */; do cd $d; make; cd ..; done",
    "for d in */; do cd $d && make; cd ..; done",
]


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", HELD_NAMES + LOOPS + OVER_REFUSED)
def test_a_line_only_the_floor_refuses_is_refused(project, monkeypatch, shape, line):
    found = _found(shape, line)
    assert [check for check, _store in found] == ["credential_read"], line
    _only(monkeypatch, _credentials_0230)
    assert _found(shape, line) == found
    _only(monkeypatch, _credentials)
    assert _found(shape, line) == []


# --- the bounds on time, with both readers --------------------------------------------------


#: 0.23.0's reader takes long over one chain: each value given is read from every folder
#: the moves before it reach
def _chain(pairs):
    return " && ".join(f"x=d{k} && cd $x" for k in range(pairs)) + " && ls"


def test_a_call_both_readers_judge_past_the_bound_is_refused(project, monkeypatch):
    # a clock that jumps past the bound while 0.23.0's reader reads: the gate's own has read
    # the line by then, and named no store
    clock = {"now": 1000.0}
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: clock["now"])
    read = []
    for name, reader in READERS.items():
        named = reader.named_as_written

        def slow(*args, _name=name, _named=named, **kwargs):
            read.append(_name)
            if _name == "0.23.0's":
                clock["now"] += deny_list._JUDGE_SECONDS + 1
            return _named(*args, **kwargs)

        monkeypatch.setattr(reader, "named_as_written", slow)
    clock["now"] = 1000.0
    (refusal,) = deny_list_policy()("Bash", {"command": "cd src && ls"})
    assert refusal.check == "too_slow_to_judge"
    assert read[0] == "the gate's own" and "0.23.0's" in read


#: lines from the home folder that only the floor refuses, its store's name in the copy of
#: the line a loop makes and nowhere in the line as written
IN_A_LOOPS_COPY = [
    "cd ~/proj && for f in x; do cat .${f/x/npm}rc; done",
    "cd ~/proj && for f in x; do cp -r .${f/x/aws} /tmp/out; done",
]
#: one only the floor refuses, as it is written too
AS_WRITTEN = 'cd ~/..; for f in "$@"; do echo "$f"; done'


def _the_first_reader_takes(monkeypatch, seconds):
    """A clock that stands still but for the gate's own reader, which takes ``seconds`` of
    every call it reads."""
    spent = {"seconds": 0.0}
    own = _credentials.named_as_written

    def reads(*args, **kwargs):
        spent["seconds"] = seconds
        return own(*args, **kwargs)

    monkeypatch.setattr(_credentials, "named_as_written", reads)
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: 1000.0 + spent["seconds"])


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("line", [*IN_A_LOOPS_COPY, AS_WRITTEN])
@pytest.mark.parametrize("seconds", [0.0, 14.0, 16.0, 29.0])
def test_a_line_only_the_floor_refuses_is_refused_when_the_first_reader_used_the_reading_time(
    project, monkeypatch, shape, line, seconds
):
    # past the 15 seconds a call's readings have, a loop's copies are not made: the line is
    # then refused as unread, never passed on what it says as written
    assert deny_list._READ_SECONDS == 15.0
    monkeypatch.chdir(project.parent)
    found = _found(shape, line)
    assert [check for check, _store in found] == ["credential_read"]
    with monkeypatch.context() as only:
        _only(only, _credentials)
        assert _found(shape, line) == []
    _the_first_reader_takes(monkeypatch, seconds)
    unread = [("credential_read", _credentials.TOO_MANY.key)]
    late = seconds > deny_list._READ_SECONDS and line in IN_A_LOOPS_COPY
    assert _found(shape, line) == (unread if late else found)


@pytest.mark.parametrize("shape", SHAPES)
def test_past_the_reading_time_only_a_loop_is_refused_as_unread(project, monkeypatch, shape):
    # the second reader is given the copies the first was: a loop is unread past the time
    # only where they were too long to keep (`_MADE_LETTERS`) and are made again
    loop = "for f in a b; do echo $f; done"
    for seconds, letters, refused in ((14.0, 0, False), (16.0, 0, True), (16.0, None, False)):
        for line, late in (("cat README.md && make", False), (loop, refused)):
            with monkeypatch.context() as clock:
                _the_first_reader_takes(clock, seconds)
                if letters is not None:
                    clock.setattr(deny_list, "_MADE_LETTERS", letters)
                assert bool(_found(shape, line)) is late


def test_a_loop_whose_copies_are_not_all_made_in_the_reading_time_is_refused(project, monkeypatch):
    # the first of the two times a line is refused for: 15 seconds to make the copies of its
    # loops. Here making them takes that long, and nothing else does
    clock = {"now": 1000.0}
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: clock["now"])
    made = deny_list._loop_words
    for seconds, refused in ((14.0, []), (16.0, ["too_many_names"])):

        def slow(*args, _seconds=seconds, **kwargs):
            clock["now"] = 1000.0 + _seconds
            return made(*args, **kwargs)

        clock["now"] = 1000.0
        monkeypatch.setattr(deny_list, "_loop_words", slow)
        found = deny_list_policy()("Bash", {"command": "for f in a b; do echo $f; done"})
        assert [f.check for f in found] == refused, seconds


def test_a_loop_read_whole_is_refused_where_the_call_takes_longer_than_the_bound(
    project, monkeypatch
):
    # the second: 30 seconds for the whole call. Every copy was made in time and read by
    # both readers, the second of them late
    clock = {"now": 1000.0}
    monkeypatch.setattr(deny_list.time, "monotonic", lambda: clock["now"])
    read = _credentials_0230.named_as_written
    for seconds, refused in ((16.0, []), (29.0, []), (31.0, ["too_slow_to_judge"])):
        texts = []

        def slow(text, *args, _seconds=seconds, _texts=texts, **kwargs):
            clock["now"] = 1000.0 + _seconds
            _texts.append(text)
            return read(text, *args, **kwargs)

        clock["now"] = 1000.0
        monkeypatch.setattr(_credentials_0230, "named_as_written", slow)
        found = deny_list_policy()("Bash", {"command": "for f in a b; do echo $f; done"})
        assert [f.check for f in found] == refused, seconds
        assert {"echo a", "echo b"} <= {text.strip(" ;") for text in texts}, texts


#: a child process judges the chain, so a line that took minutes would fail, not hang
JUDGED_IN = r"""
import json, sys, time
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import deny_list_policy
started = time.perf_counter()
found = deny_list_policy()("Bash", {"command": sys.argv[2]})
print(json.dumps([[f.check for f in found], time.perf_counter() - started]))
"""


def test_a_chain_that_takes_0_23_0_s_reader_a_while_is_allowed_inside_the_bound(project):
    # timed loosely: inside the bound the policy keeps, not under half a second
    root = str(Path(__file__).resolve().parent.parent)
    ran = subprocess.run(
        [sys.executable, "-c", JUDGED_IN, root, _chain(80)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert ran.returncode == 0, ran.stderr
    found, took = json.loads(ran.stdout)
    assert found == [] and took < deny_list._JUDGE_SECONDS, (found, took)
