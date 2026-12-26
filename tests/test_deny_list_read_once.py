"""What the deny-list works out once in a call and gives again, held beside the same thing
worked out alone each time.

A reader of a line's stores asks for a line read as PowerShell twice: with no name, and with
the names of its stores written where the line's texts spell them. Both are written from one
reading of the line (:class:`recusal._powershell.Bare`), and a text that several copies of
the line hold is read once (``deny_list._KeptReadings``). Each is right only while it is
what the reading made alone would be: the same texts in the same order, refused at the same
step, and refused for nothing else. So every line here is read both ways, at the whole
budget, at exactly what each reading takes and one step short. No line is run and no store
is opened."""

import itertools
import json
import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from recusal import _credentials, _credentials_0230, _powershell, deny_list
from recusal.deny_list import deny_list_policy

FIXTURES = Path(__file__).parent / "fixtures"
SPELLED = [
    # names spelled out of parts, held in variables, in scripts and in listings
    "$a='.cod'; sc ($a+'ex\\hooks.json') x",
    "cd .ssh id_rsa; cd$x .ssh id_rsa",
    "cd (Foo '.s' 'sh') x; gc id_rsa; Push-Location (Join-Path $x '.git' 'hooks')",
    "iex 'sc (Join-Path .codex ''hooks.json'') x'; gc ~\\.npmrc",
    "powershell -Command \"gc ('.aw'+'s\\credentials')\"; ls",
    "gci .aws -Force | Copy-Item -Destination x; gci ~ | % Name",
    "foreach ($f in 'id_rsa','id_ed25519') { gc ~\\.ssh\\$f }; echo $f",
    "'a','.npmrc' | % { gc ../$_ }",
    'echo "$(grep -c -- "a" ../.npmrc)" "$(cat ../.aws/credentials)"',
    "gci ~ | % Name | " * 40,
    "cd a; " * 120,
    "$a = 'x'; " + "gc ('.np' + 'mrc'); " * 90,
]
#: more names of stores than are written: refused with them, and read with none
PAST = "; ".join(["gc (Foo '.aw' 's\\credentials')"] * 66)
#: a store's name that only the reading with the names holds
APART = "gc (Foo '.aws\\' 'credentials')"
SPELLED += [PAST, APART]
LINES = SPELLED + [
    case["line"]
    for name in ("powershell_review_cases.json", "powershell_forms_cases.json")
    for case in json.loads((FIXTURES / name).read_text("utf-8"))
]
NAMES = {
    "the stores": _credentials.NEEDLES,
    "one name of one part": ("hooks.json",),
    "one part and two": ("hooks.json", ".git/hooks"),
}
INF = float("inf")
WORDS = deny_list._powershell_words
STORES = _credentials.NEEDLES


def _read(text, needles, steps, kept=None, bare=None):
    """``text``'s readings with ``steps`` to take, or what refuses it, and the steps left."""
    seen, named = [], _powershell.named

    def noted(line, names, listed, evaluated, budget, *rest):
        seen.append(budget)
        return named(line, names, listed, evaluated, budget, *rest)

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(_powershell, "named", noted)
        patched.setattr(_powershell, "MAX_STEPS", steps)
        try:
            out = deny_list._powershell_words(text, INF, needles, None, kept, bare)
        except deny_list._TooManyNames as refused:
            out = type(refused)
    return out, seen[-1][0] if seen else None


@pytest.mark.parametrize("label", NAMES)
def test_a_line_read_once_for_both_is_what_each_is_alone(label):
    needles, whole = NAMES[label], _powershell.MAX_STEPS
    both = refused = short = 0
    for line in LINES:
        took = {whole}
        for names in ((), needles):
            left = _read(line, names, whole)[1]
            took |= {whole - left, whole - left - 1} if left is not None else set()
        for steps in sorted(n for n in took if n > 0):
            bare = _powershell.Bare()
            assert _read(line, needles, steps, None, bare) == _read(line, needles, steps), line
            alone = _read(line, (), steps)[0]
            if isinstance(alone, type):
                assert bare.refused or isinstance(_read(line, needles, steps)[0], type), line
                refused += 1
            elif not bare.refused and not isinstance(_read(line, needles, steps)[0], type):
                assert bare.texts == alone, line
                both += 1
                short += steps < whole
            else:
                # not known here, so made alone: only where the steps run short, or where
                # the reading with the names is itself refused
                assert steps < whole or isinstance(_read(line, needles, steps)[0], type), line
    # each of the three is met many times
    assert both > len(LINES) and refused > 100 and short > 100


def test_a_reader_given_other_names_is_as_one_made_for_them():
    # whatever it has looked up, counted and written for the first names, nothing stays
    fields = ("index", "folders", "uses", "folder_uses", "spelled", "written", "scripts")
    left = {field: 0 for field in fields}

    def held(reader):
        return {field: getattr(reader, field) for field in fields}

    for line in SPELLED:
        for first, then in ((STORES, ("hooks.json",)), (("hooks.json",), STORES), (STORES, ())):
            reader, new = (
                _powershell._Names(names, None, None, [_powershell.MAX_STEPS])
                for names in (first, then)
            )
            reader.runs = new.runs = True
            unused = {**held(new), "index": reader.index, "folders": reader.folders}
            try:
                reader.render(reader.script(line, None, 0, None))
            except _powershell.TooMuch:
                pass
            for field in fields:
                left[field] += getattr(reader, field) != unused[field]
            reader.named_by(then)
            assert held(reader) == held(new), line
    # the two indexes are looked in and never changed; each of the others is
    assert not left.pop("index") and not left.pop("folders") and all(left.values()), left


#: a line whose listing is given a folder of no name (:func:`nameless`)
NAMELESS = "gci no-name | rm"
#: a line for each kind of error that writing a line's names can raise, with no name as well
#: as with them, and what the policy makes of it: a folder of no name (an error of the
#: reader's own, which the policy raises), and a cap (more names than are written, a reading
#: too long, too many steps), which refuses the line. The caps are the same in 0.23.1
STOPPED = {
    NAMELESS: None,
    "; ".join(f"gci a{k} | rm" for k in range(33)): {"credential_read"},
    "; ".join(f"gci {'b' * 900}{k} -Force -Recurse | rm" for k in range(4)): {
        "destructive_command",
        "too_many_names",
    },
    "gci a | " + "% { $_ } | " * 340 + "rm": {"too_many_names"},
}


@pytest.fixture
def nameless(monkeypatch):
    """The folder ``no-name`` is listed as one of no name, which the reader cannot join a
    pattern to: it raises an error of its own (``Unread``). In 0.23.1 `gci '' | rm` was such
    a line. An empty name is now read as the folder the line runs in, and no line is known
    that raises (``test_deny_list_answers_never_raise.py``), so the error is made here."""
    listing = _powershell._Names.listing

    def listed(self, cmd):
        listing(self, cmd)
        cmd.sources[:] = [
            (*found[:2], "" if found[2] == "no-name" else found[2], *found[3:])
            for found in cmd.sources
        ]

    monkeypatch.setattr(_powershell._Names, "listing", listed)


def test_only_the_listing_of_no_name_raises_and_the_line_it_stands_for_is_read(
    nameless, monkeypatch
):
    empty = NAMELESS.replace("no-name", "''")
    for needles in ((), STORES):
        with pytest.raises(_powershell.Unread):
            _powershell.named(NAMELESS, needles)
        assert _powershell.named(empty, needles) == f"{empty[:-2]}rm .\\* .\\.* "
    monkeypatch.undo()
    for needles in ((), STORES):
        assert _powershell.named(NAMELESS, needles).startswith(NAMELESS)


def _parsed(line):
    """A reader that has read ``line``, as :func:`recusal._powershell.named` has it, and the
    line it read."""
    reader = _powershell._Names(STORES, None, None, [_powershell.MAX_STEPS])
    reader.runs = _powershell._RUNS.search(line) is not None
    top = reader.script(line, None, 0, None)
    reader.items_named = _powershell._names_items(reader)
    return reader, top


def _written(reader, top):
    """What ``reader`` writes: the line, the scripts in it and the steps, or what stops it."""
    left = reader.budget[0]
    try:
        return reader.render(top), list(reader.scripts), left - reader.budget[0]
    except (_powershell.TooMuch, _powershell.Unread) as stopped:
        return type(stopped), list(reader.scripts), left - reader.budget[0]


def _held(top):
    """Every script, command and block of a line read, with what each holds."""
    held, todo = {}, [top]
    while todo:
        found = todo.pop()
        if isinstance(found, (list, tuple)):
            todo += found
        elif isinstance(found, (_powershell._Script, _powershell._Bag)) and id(found) not in held:
            names = [n for kind in type(found).__mro__[:-1] for n in kind.__slots__]
            held[id(found)] = found, [repr(getattr(found, n)) for n in names]
            todo += [getattr(found, n) for n in names]
    return held


@pytest.mark.parametrize("lines", (LINES[::9], [*SPELLED, *STOPPED]), ids=("some", "spelled"))
def test_a_reading_with_the_names_sees_nothing_of_the_one_before_it(lines, nameless):
    # one line read, written twice: whole, or cut short after any number of steps, the
    # first leaves nothing the second reads
    cut = ran = 0
    for line in lines:
        try:
            reader, top = _parsed(line)
        except _powershell.TooMuch:
            continue
        alone, whole = _written(reader, top), _powershell.MAX_STEPS
        reader, top = _parsed(line)
        reader.named_by(())
        steps = _written(reader, top)[2]
        for room in sorted({0, 1, steps // 3, steps // 2, steps - 1, steps, whole} - {-1}):
            reader, top = _parsed(line)
            left, held, bare = reader.budget[0], _held(top), _powershell.Bare()
            reader.budget[0] = room
            bare.take(reader, top, STORES)
            assert reader.budget[0] == room, line
            cut += bare.refused
            ran += not bare.refused
            reader.budget[0] = left
            walked = dict(reader.walks)
            assert _written(reader, top) == alone, (line, room)
            assert _held(top) == held, line
            # each command's walk is kept as it is when it is the first one taken
            for found, _ in held.values():
                if isinstance(found, _powershell._Bag) and id(found) in walked:
                    reader.walks = {}
                    assert reader.walked(found) == walked[id(found)], line
    assert cut > len(lines) and ran > len(lines) // 2


def test_what_stops_the_first_reading_leaves_the_reader_as_it_was(monkeypatch):
    # an error of any kind is kept for whoever asks; what is no error (the program stopped
    # from outside) goes on, and either way the steps and the names are put back
    render = _powershell._Names.render

    def stopped(self, sc):
        render(self, sc)
        raise error

    for error in (_powershell.Unread(), ValueError(), RecursionError(), KeyboardInterrupt()):
        reader, top = _parsed(APART)
        left, bare = reader.budget[0], _powershell.Bare()
        with monkeypatch.context() as patched:
            patched.setattr(_powershell._Names, "render", stopped)
            if isinstance(error, Exception):
                bare.take(reader, top, STORES)
                assert bare.refused and not bare.texts and not bare.scripts and not bare.steps
            else:
                with pytest.raises(KeyboardInterrupt):
                    bare.take(reader, top, STORES)
        assert reader.budget[0] == left and reader.index is _powershell._index(STORES)


@pytest.mark.parametrize("more", (0, 500))
@pytest.mark.parametrize("line", (APART, "$a = 'x' + 'y'; " + APART))
def test_the_reading_with_no_name_is_known_where_its_own_steps_fit(line, more, monkeypatch):
    # one text and two; the reading with no name takes fewer steps than the one with the
    # names, or is made to take more
    render, whole, written = _powershell._Names.render, _powershell.MAX_STEPS, []

    def dear(self, sc):
        written.append(sc)
        self.step(0 if self.index.needles else more)
        return render(self, sc)

    monkeypatch.setattr(_powershell._Names, "render", dear)
    named, alone = (whole - _read(line, names, whole)[1] for names in (STORES, ()))
    assert len(written) == (2 if line == APART else 4) and (alone > named) == bool(more)
    for steps in range(named, max(named, alone) + 3):
        bare = _powershell.Bare()
        assert not isinstance(_read(line, STORES, steps, None, bare)[0], type)
        assert bare.refused == isinstance(_read(line, (), steps)[0], type) == (steps < alone)


def test_an_error_with_no_name_is_not_one_of_the_reading_with_the_names(monkeypatch):
    render = _powershell._Names.render

    def broken(self, sc):
        if not self.index.needles:
            raise error
        return render(self, sc)

    monkeypatch.setattr(_powershell._Names, "render", broken)
    alone = WORDS(APART, INF, STORES)
    for error in (ZeroDivisionError(), RecursionError(), _powershell.TooMuch()):
        bare = _powershell.Bare()
        assert WORDS(APART, INF, STORES, None, None, bare) == alone and bare.refused


def test_readings_with_no_name_past_their_size_are_not_known(monkeypatch):
    # and those with the names are, where they are within it
    render = _powershell._Names.render

    def long(self, sc):
        return render(self, sc) + ("" if self.index.needles else " " + "x" * letters)

    alone = sum(map(len, WORDS(APART)))
    room = deny_list._POWERSHELL_CHARS - alone - len(APART) - 1
    monkeypatch.setattr(_powershell._Names, "render", long)
    for letters, past in ((room, False), (room + 1, True)):
        bare = _powershell.Bare()
        assert len(WORDS(APART, INF, STORES, None, None, bare)) == 1
        assert bare.refused == isinstance(_read(APART, (), _powershell.MAX_STEPS)[0], type) == past


def test_a_reading_past_the_depth_of_the_stack_says_so(monkeypatch):
    # in either half of it: the line read, and what is written of it
    def deep(*args):
        raise RecursionError

    for owner, name in ((_powershell._Line, "run"), (_powershell._Names, "script")):
        for needles in ((), STORES):
            with monkeypatch.context() as patched, pytest.raises(deny_list._TooDeep):
                patched.setattr(owner, name, deep)
                WORDS(APART, INF, needles)


def test_a_text_read_before_is_given_as_it_was_read_and_takes_its_steps():
    whole, kept, hits = _powershell.MAX_STEPS, deny_list._KeptReadings(), 0
    for _ in range(2):
        for line in LINES:
            left = _read(line, _credentials.NEEDLES, whole)[1]
            took = {whole, whole - left, whole - left - 1} if left is not None else {whole}
            for steps in sorted(n for n in took if n > 0):
                held = len(kept.found)
                alone = _read(line, _credentials.NEEDLES, steps)
                assert _read(line, _credentials.NEEDLES, steps, kept) == alone, (line, steps)
                hits += len(kept.found) == held
    assert hits > len(LINES)
    for text, (found, steps) in kept.found.items():
        budget = [whole]
        assert _powershell.read_line(text, budget) == found and whole - budget[0] == steps, text
    assert any(isinstance(found, _powershell.Loop) for found, _ in kept.found.values())


def test_a_text_read_before_is_read_anew_where_its_steps_are_not_left(monkeypatch):
    kept, read, asked = deny_list._KeptReadings(), _powershell.read_line, []
    WORDS(APART, kept=kept)
    found, steps = kept.found[APART]
    monkeypatch.setattr(_powershell, "read_line", _noting(asked, read))
    for most, anew in ((_powershell.MAX_STEPS, []), (steps, []), (steps - 1, [APART])):
        monkeypatch.setattr(_powershell, "MAX_STEPS", most)
        asked.clear()
        try:
            WORDS(APART, kept=kept)
        except deny_list._TooManyNames:
            assert most <= steps  # the rest of the reading has steps of its own
        assert asked == anew, most
    assert kept.found == {APART: (found, steps)}


def test_a_text_past_the_room_for_them_is_read_and_not_kept(monkeypatch):
    kept, line = deny_list._KeptReadings(), "gc ('.np' + 'mrc')"
    deny_list._powershell_words(line, kept=kept)
    room, held = kept.letters, dict(kept.found)
    assert room == sum(len(text) + len(found.text) for text, (found, _) in held.items()) > 0
    for most, holds in ((room, len(held)), (room - 1, len(held) - 1), (0, 0)):
        monkeypatch.setattr(deny_list, "_READ_LETTERS", most)
        kept = deny_list._KeptReadings()
        assert deny_list._powershell_words(line, kept=kept) == deny_list._powershell_words(line)
        assert (len(kept.found), kept.letters <= most) == (holds, True)


# -- what a policy's call keeps --------------------------------------------------------------
@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project of this test's own, in a home folder of its own, and no clock."""
    home = tmp_path / "home"
    (home / "proj").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    for name, _ in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(home / "proj")
    for name in ("_READ_SECONDS", "_JUDGE_SECONDS"):
        monkeypatch.setattr(deny_list, name, INF)


@pytest.fixture
def call(project):
    """A policy's own helpers, and a call under way."""
    found, left = {}, [deny_list_policy()]
    while left:
        function = left.pop()
        if found.setdefault(function.__name__, function) is function:
            cells = [cell.cell_contents for cell in function.__closure__ or ()]
            left += [
                held
                for held in cells
                if hasattr(held, "__closure__") and held not in found.values()
            ]
    found["state"] = state = deny_list._Call((), lambda *asked: ())
    before = deny_list._CALL.set(state)
    yield found
    deny_list._CALL.reset(before)


def test_both_readings_are_kept_in_the_order_they_are_asked_for(call):
    line = APART
    call["make_both"](line, INF, STORES)
    assert list(call["state"].made) == [(WORDS, line, ()), (WORDS, line, STORES)]
    assert call["made_once"](WORDS, line, INF) == WORDS(line)
    assert call["made_once"](WORDS, line, INF, STORES) == WORDS(line, needles=STORES) != WORDS(line)
    assert STORES == _credentials_0230.NEEDLES  # the second reader is given the same ones


def test_the_readings_with_no_name_are_the_same_whichever_names_are_looked_for(call):
    held = []  # the readings that were held beside each other
    for line in SPELLED:
        for needles in NAMES.values():
            bare = _powershell.Bare()
            try:
                WORDS(line, INF, needles, None, None, bare)
            except deny_list._TooManyNames:
                continue
            if not bare.refused:
                assert bare.texts == WORDS(line), (line, needles)
                held.append(bare.texts)
    # most of them, and in most of those there is something to compare
    assert len(held) > len(SPELLED) * len(NAMES) / 2
    assert sum(map(bool, held)) > len(held) / 2


def test_a_line_is_read_once_for_both_and_no_more_when_there_is_no_room(call, monkeypatch):
    lines, read, named = [f"gc x{k} | gc ('.np' + 'mrc')" for k in range(5)], [], _powershell.named
    monkeypatch.setattr(_powershell, "named", _noting(read, named))

    def asked(line):
        read.clear()
        call["make_both"](line, INF, STORES)
        for needles in ((), STORES):
            call["made_once"](WORDS, line, INF, needles)
        return len(read)

    alone = asked(lines[0])
    assert alone == 2 and len(call["state"].made) == 2  # as written, and worked out
    assert asked(lines[0]) == 0  # as the second reader asks for them: they are kept
    monkeypatch.setattr(deny_list, "_MADE_LETTERS", call["state"].made_letters)
    # the first with no room is made here and again for each; after it, for each only
    assert [asked(line) for line in lines[1:]] == [3 * alone, *[2 * alone] * 3]


def test_the_reading_with_no_name_is_kept_once_for_two_sets_of_names(call):
    line, state = APART, call["state"]
    call["make_both"](line, INF, STORES)
    call["make_both"](line, INF, ("hooks.json",))
    assert len(state.made) == 3
    assert state.made_letters == sum(len(k[1]) + sum(map(len, v)) for k, v in state.made.items())


def test_a_reading_refused_by_its_size_is_refused_again_and_made_once(call, monkeypatch):
    line, asked = PAST, []
    monkeypatch.setattr(deny_list, "_loop_copies", _noting(asked, deny_list._loop_copies))
    call["make_both"](line, INF, STORES)
    assert call["state"].refused == {(WORDS, line, STORES)} and not call["state"].made
    made = len(asked)
    with pytest.raises(deny_list._TooManyNames):
        call["made_once"](WORDS, line, INF, STORES)
    call["make_both"](line, INF, STORES)
    assert len(asked) == made > 0


@pytest.mark.parametrize("line", STOPPED)
@pytest.mark.parametrize("readers", ("both", "the first", "the second"))
def test_an_error_is_kept_by_no_one_and_raised_for_each_asker(
    line, readers, call, nameless, monkeypatch
):
    said, state = STOPPED[line], call["state"]
    kind = _powershell.Unread if said is None else deny_list._TooManyNames
    reader, top = _parsed(line)
    bare = _powershell.Bare()
    bare.take(reader, top, STORES)
    assert bare.refused and not bare.texts  # it is raised where no name is looked for
    both = _credentials, _credentials_0230
    asking = {"both": both, "the first": both[:1], "the second": both[1:]}[readers]
    for store in asking:
        call["make_both"](line, INF, store.NEEDLES)
        assert not state.made and (WORDS, line, ()) not in state.refused
        assert bool(state.refused) == (said is not None)
        for needles in ((), store.NEEDLES):
            with pytest.raises(kind):
                call["made_once"](WORDS, line, INF, needles)
    # and by the policy: an error of the reader's own is raised, and a cap refuses the line
    monkeypatch.setattr(deny_list, "_STORE_READERS", asking)
    for tool in ("Bash", "PowerShell"):
        if said is None:
            with pytest.raises(kind):
                deny_list_policy()(tool, {"command": line})
        else:
            found = deny_list_policy()(tool, {"command": line})
            assert {f.check for f in found if not f.passed} == said


def _items(count):
    """A PowerShell loop over ``count`` items, a copy of the line to each."""
    names = ",".join(f"'a{n}'" for n in range(count))
    return f"foreach ($f in {names}) {{ gc $f }}"


def test_a_reading_refused_by_the_clock_is_not_kept_and_one_by_its_size_is(call):
    # the line written back is given longer than the line as written: what was refused for
    # the time of one is made for the other
    state, late = call["state"], -1.0
    few, many = _items(2), _items(deny_list._POWERSHELL_COPIES + 1)
    call["make_both"](few, late, STORES)
    assert not state.refused and not state.made
    for make, line in ((WORDS, few), (deny_list._loop_words, "for f in a b; do echo $f; done")):
        with pytest.raises(deny_list._TooLate):
            call["made_once"](make, line, late)
        assert call["made_once"](make, line, INF) == make(line)
    call["make_both"](few, INF, STORES)
    assert (WORDS, few, STORES) in state.made and not state.refused
    # too many copies is said whatever the time, and kept
    call["make_both"](many, late, STORES)
    assert state.refused == {(WORDS, many, STORES)}
    with pytest.raises(deny_list._TooManyNames) as refused:
        call["made_once"](WORDS, many, INF, STORES)
    assert refused.type is deny_list._TooManyNames


@pytest.mark.parametrize("where", ("make_both", "Bare.take"))
def test_a_call_past_its_time_is_stopped_where_any_error_is_caught(call, monkeypatch, where):
    # each of the two catches every error, to raise it where the reading is asked for: a call
    # past its time is no such error, and is read no further
    fresh = [f.check for f in deny_list_policy()("Bash", {"command": APART})]
    looked, render = [], _powershell._Names.render

    def past(*args, **kwargs):
        looked.append(where)
        raise _credentials.TooSlowToJudge

    def bare_only(self, sc):
        return render(self, sc) if self.index.needles else past()

    with monkeypatch.context() as late:
        if where == "make_both":
            late.setattr(deny_list, "_powershell_words", past)
        else:
            late.setattr(_powershell._Names, "render", bare_only)
        with pytest.raises(_credentials.TooSlowToJudge):
            call["make_both"](APART, INF, STORES)
        assert looked == [where]
        assert not call["state"].made and not call["state"].refused
        found = deny_list_policy()("Bash", {"command": "gc ('a' + 'b')"})
        assert [f.check for f in found] == ["too_slow_to_judge"]
    # asked again, the answer of a call never cut
    assert [f.check for f in deny_list_policy()("Bash", {"command": APART})] == fresh


def _noting(asked, function):
    def noted(*args, **kwargs):
        asked.append(args[0])
        return function(*args, **kwargs)

    return noted


def _below(frames, function):
    """``function`` asked with ``frames`` more frames on the stack."""
    return function() if frames <= 0 else _below(frames - 1, function)


def test_a_reading_refused_for_the_depth_of_the_stack_is_not_kept(call):
    # the depth is the asker's: 60 brackets need some 430 frames, and there are 1,000
    line, state = "echo " + "$(" * 60 + "gc ~/.npmrc" + ")" * 60, call["state"]
    refusals = []

    def asked():
        call["make_both"](line, INF, STORES)
        try:
            call["made_once"](WORDS, line, INF, STORES)
        except deny_list._TooManyNames as refused:
            refusals.append(type(refused))

    frame, here = sys._getframe(), 0
    while frame is not None:
        frame, here = frame.f_back, here + 1
    _below(sys.getrecursionlimit() - here - 200, asked)
    assert refusals == [deny_list._TooDeep] and not state.refused and not state.made
    asked()
    assert refusals == [deny_list._TooDeep] and len(state.made) == 2


def test_an_error_in_a_reading_is_raised_where_that_reading_is_asked_for(call, monkeypatch):
    line, render = APART, _powershell._Names.render
    alone = {needles: WORDS(line, INF, needles) for needles in ((), STORES)}

    def broken(self, sc):
        if self.index.needles == fails:
            raise ZeroDivisionError
        return render(self, sc)

    monkeypatch.setattr(_powershell._Names, "render", broken)
    for fails, holds in (((), STORES), (STORES, ())):
        call["make_both"](line, INF, STORES)
        assert not call["state"].made and not call["state"].refused
        with pytest.raises(ZeroDivisionError):
            call["made_once"](WORDS, line, INF, fails)
        assert call["made_once"](WORDS, line, INF, holds) == alone[holds]
        call["state"].made.clear()


@pytest.mark.parametrize(
    "line",
    (
        "for f in a b c; do gc ('.np' + 'mrc') $f; gc (Foo '.aws\\' 'credentials'); done",
        # quoted pieces side by side are asked for as written and as joined: two texts
        "for f in a b c; do cat ./'docs'/'aws'/$f; done",
    ),
)
def test_the_same_readings_are_kept_at_every_limit_of_letters_as_when_each_is_made_alone(
    line, project, monkeypatch
):
    # a line's readings are kept until there is no room: what is kept at each limit, and in
    # what order, is what was kept when each reading was made alone
    policy, calls, begun = deny_list_policy(), [], deny_list._Call

    def noted(*args):
        calls.append(begun(*args))
        return calls[-1]

    def kept(limit, alone):
        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(deny_list, "_MADE_LETTERS", limit)
            if alone:
                patched.setattr(_powershell.Bare, "take", _refuses)
            said = repr(policy("Bash", {"command": line}))
        return said, list(calls[-1].made.items())

    monkeypatch.setattr(deny_list, "_Call", noted)
    whole = kept(8_000_000, False)
    room, limits = 0, {0, 8_000_000}
    for (_, text, _), readings in whole[1]:
        room += len(text) + sum(map(len, readings))
        limits |= {room, room - 1}
    # seven: the three copies the loop makes, as one answer, and two readings of each copy: as
    # it stands with no name, and, its quoted pieces joined, with the names of the stores
    made = dict(whole[1])
    ((loop, copies),) = [(key, got) for key, got in made.items() if key[0] is deny_list._loop_words]
    assert len(copies) == 3 and loop[2] == ()
    assert set(made) == {
        loop,
        *((WORDS, copy, ()) for copy in copies),
        *((WORDS, _credentials.joined(copy), STORES) for copy in copies),
    }
    assert len(made) == 7 and len(limits) > 7
    for limit in sorted(limits):
        assert kept(limit, False) == kept(limit, True), limit
    assert kept(room, False) == whole and len(kept(room - 1, False)[1]) == len(whole[1]) - 1


def _refuses(self, reader, top, needles):
    self.refused = True


def test_two_calls_at_once_keep_their_own_readings(project, monkeypatch):
    # the same texts in both, a line refused by its size beside one that is not, and a policy
    # shared by the two threads: each is judged, and keeps, as when it is alone
    one = "for f in a b; do echo \"$(grep -c $f x)\"; gc ('.np' + 'mrc'); done; " + PAST
    other = "for f in a b; do echo \"$(grep -c $f x)\"; gc ('.np' + 'mrc'); done; cat ../.npmrc"
    policy, begun, mine = deny_list_policy(), deny_list._Call, threading.local()

    def noted(*args):
        mine.call = begun(*args)
        return mine.call

    monkeypatch.setattr(deny_list, "_Call", noted)

    def judged(line):
        said = repr(policy("Bash", {"command": line}))
        held = mine.call
        return said, list(held.made.items()), sorted(held.refused), list(held.read.found.items())

    alone = {line: judged(line) for line in (one, other)}
    assert alone[one][2] and not alone[other][2] and alone[one][0] != alone[other][0]
    assert all(len(held[1]) > 3 and len(held[3]) > 3 for held in alone.values())
    meet, seen = threading.Barrier(2), {one: [], other: []}

    def run(line):
        for _ in range(15):
            meet.wait(timeout=60)
            seen[line].append(judged(line))

    switch = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=run, args=(line,)) for line in (one, other)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        sys.setswitchinterval(switch)
    for line in (one, other):
        assert seen[line] == [alone[line]] * 15


# -- the credential reader's small answers ---------------------------------------------------
COMMANDS = [
    ["cp", "-t", "~", "x"],
    ["C:\\bin\\CP.EXE", "a", "~/.npmrc"],
    ["unzip", "-d", "~", "x.zip"],
    ["tar", "-xf", "x", "-C", "~", ".aws/credentials"],
    ["git", "clone", "u", "~/.ssh"],
    ["grep", "-r", "x"],
    ["rg", "x"],
    ["curl", "-O", "https://x/.npmrc"],
    ["curl", "-sSo", "~/.npmrc", "u"],
    ["function", "cd", "{"],
    ["enable", "-n", "cd"],
    ["eval", "x"],
    ["&", "$f", "x"],
    ["$(x)"],
    ["echo", "a", ">", "~/.netrc"],
    # where things go is `~` to bash, `D:/o` to PowerShell, and neither where it may be both
    ["cp", "-Lit", "~", "D:/o"],
    [],
]
WORDS_ASKED = [
    "/srv/me/.npmrc",
    "/home/bob/.npmrc",
    "~/.aws/credentials",
    "$HOME\\.ssh",
    "a/../..",
    "~/..",
    "..\\..\\x",
    "",
    "/etc",
    "~/*",
]
KEPT = {
    "parts_of": (
        "_parts_of",
        [(w, k, r) for w in WORDS_ASKED for k in ([], [("/srv/me", "~")]) for r in (True, False)],
    ),
    "_as_written": (
        "_climbs_back",
        [(w,) for w in [*WORDS_ASKED, "~+/../x", "~bob/../.npmrc", "~bob/.."]],
    ),
    "holds_stores": (
        "_holds_stores",
        [(p,) for p in ([], ["~"], ["~", "*"], ["~", ".."], ["", "home"], ["a", "b"])],
    ),
    "_program": ("_program_of", [(c,) for c in COMMANDS]),
    "action_of": (
        "_action_of",
        [
            (c, n, frozenset({n}) if n % 2 else frozenset(), u)
            for c in COMMANDS
            for n in range(len(c))
            for u in (None, True, False)
        ],
    ),
    "home_kept": ("_home_kept", [(c,) for c in COMMANDS]),
    "_with_implied": ("_implied", [(c, f) for c in COMMANDS for f in (True, False)]),
    "_replaces_a_move": (
        "_replaces_move",
        [(c, g, d) for c in COMMANDS for g in ([], ["cd"]) for d in ([], ["popd"])],
    ),
    "_runs_unread": ("_runs_unread_text", [(c, g) for c in COMMANDS for g in ([], ["ENV"])]),
}


def test_the_small_answers_kept_since_0231_are_nine_and_each_is_in_the_table():
    """Counted from the gate: every answer the credential reader keeps, but for the eight that
    0.23.0's reader keeps and the one 0.23.1 kept beside them."""

    def kept(reader):
        return {name for name, value in vars(reader).items() if hasattr(value, "cache_clear")}

    before = kept(_credentials_0230) | {"_in_a_store"}
    assert len(before) == 9 and before < kept(_credentials)
    since = kept(_credentials) - before
    assert since == {name for name, _asked in KEPT.values()}
    assert len(since) == len(KEPT) == 9


def _as_kept(name, args):
    """What the kept function of ``name`` is asked with, where ``name`` is asked ``args``."""
    if name == "_program":
        return [args[0][0] if args[0] else ""]
    words = [tuple(a) if isinstance(a, list) else a for a in args]
    if name == "home_kept":
        return [*words, _credentials._SHELL.get()]  # the shell the line is for
    # a path is read as this system reads one
    return [*words, os.name == "nt"] if name in ("parts_of", "_as_written") else words


def test_a_reading_asked_directly_is_of_the_home_folder_there_is_now(tmp_path, monkeypatch):
    # asked outside a call nothing is forgotten between two readings, so what is kept of the
    # first must not answer for the second
    for name, _ in _credentials.MOVED:
        monkeypatch.delenv(name, raising=False)
    homes = [tmp_path / "one", tmp_path / "two"]
    lines = [f"cat {home.as_posix()}/.npmrc" for home in homes]
    _credentials.forget()
    for now in (0, 1, 0):
        for name in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(name, str(homes[now]))
        known = _credentials.places()
        found = [_credentials.named_as_written(line, known, "/work/app")[0] for line in lines]
        assert [store is not None for store in found] == [now == 0, now == 1]
        assert _credentials._parts_of.cache_info().currsize > 0
    _credentials.forget()


def test_a_path_kept_as_one_system_reads_it_is_not_given_for_another(monkeypatch):
    _credentials.forget()
    for name, parts in (("nt", ["c:", "x"]), ("posix", ["", "c", "x"]), ("nt", ["c:", "x"])):
        monkeypatch.setattr(_credentials, "os", SimpleNamespace(name=name, path=os.path))
        assert _credentials.parts_of("/c/x") == parts, name
    _credentials.forget()


@pytest.mark.parametrize("name", KEPT)
def test_a_small_answer_kept_for_one_shell_is_never_given_to_a_line_of_another(name):
    # in every order the shells may ask in, each twice, each is answered as when it is alone
    function, asked = getattr(_credentials, name), KEPT[name][1]
    shells = ("bash", "powershell", "")

    def answers(shell):
        with _credentials.lines_for(shell, ""):
            assert _credentials._SHELL.get() == shell
            return [repr(function(*args)) for args in asked]

    alone = {}
    for shell in shells:
        _credentials.forget()
        alone[shell] = answers(shell)
    # where things go is told apart by the shell; no other of these answers is
    assert len(set(map(tuple, alone.values()))) == (3 if name == "home_kept" else 1)
    for order in itertools.permutations(shells):
        _credentials.forget()
        for shell in order * 2:
            assert answers(shell) == alone[shell], (order, shell)
    _credentials.forget()


def test_what_another_call_empties_costs_this_one_time_and_no_answer(project, monkeypatch):
    # a call that ends in another thread empties what this one keeps, at any step of it
    lines = [*LINES[::9], "cd a; cp ~/.npmrc x; tar xf y -C ~", "cat ~bob/../.aws/credentials"]
    policy = deny_list_policy()
    alone = [repr(policy("Bash", {"command": line})) for line in lines]
    assert any("Severity.CRITICAL" in said and "passed=False" in said for said in alone)
    worked, emptied = _credentials._worked, []

    def step(steps):
        emptied.append(steps)
        _credentials.forget()
        worked(steps)

    monkeypatch.setattr(_credentials, "_worked", step)
    assert [repr(policy("Bash", {"command": line})) for line in lines] == alone
    assert len(emptied) > len(lines)


@pytest.mark.parametrize("name", KEPT)
def test_working_a_small_answer_out_counts_no_step(name):
    # so an answer that is kept leaves none out: a line is refused as too much work where it
    # was before, and the call's clock is looked at as often
    kept = getattr(_credentials, KEPT[name][0])
    kept.cache_clear()
    with _credentials.counted_work() as work:
        for args in KEPT[name][1]:
            kept(*_as_kept(name, args))
    assert kept.cache_info().misses > 1 and work[0] == 0
    _credentials.forget()


@pytest.mark.parametrize("name", KEPT)
def test_a_small_answer_kept_is_the_one_worked_out_and_belongs_to_who_asked(name):
    kept, asked = getattr(_credentials, KEPT[name][0]), KEPT[name][1]
    function, answers = getattr(_credentials, name), []
    kept.cache_clear()
    for args in asked:
        worked_out = kept.__wrapped__(*_as_kept(name, args))
        first, again = function(*args), function(*args)
        assert first == again == worked_out, args
        assert type(first) is type(again) is type(worked_out), args
        if isinstance(first, list):
            first.append("changed by who asked")
            assert function(*args) == again, args
        # one asked with tuples where the gate has lists is answered the same
        assert function(*(tuple(a) if isinstance(a, list) else a for a in args)) == again, args
        answers.append(again)
    assert kept.cache_info().hits >= len(asked) and len({repr(a) for a in answers}) > 1
    _credentials.forget()
    assert kept.cache_info().currsize == 0
    assert [function(*args) for args in asked] == answers  # worked out again, the same
    _credentials.forget()
