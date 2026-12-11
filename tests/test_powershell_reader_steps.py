"""The steps the PowerShell reader counts on a line, and where its step cap refuses one.

A command's walk to the texts that reach it is taken once and kept, and the names a set
of texts spells are worked out once (:meth:`recusal._powershell._Names.gathered`,
:meth:`~recusal._powershell._Names.spelled_by`); both count the steps a walk or a search
taken afresh would. The values below were measured on the reader before either was kept
(commit fad0836), so a change that counts steps another way, and so moves the cap, fails
here."""

import pytest

from recusal import _credentials, _powershell

LINES = {
    "a pipe of listings": ("gci ~ | % Name | " * 40, None, 5046),
    "moves": ("cd a; " * 50, None, 1534),
    "a function over a pipe": (
        "function f { gci ~ }; f | % Name | f | % Name",
        "function f { gci ~ } ~\\* ~\\.* ~ ; f  ~\\* ~\\.* ~ | % Name | f  ~\\* ~\\.* ~ | % Name",
        473,
    ),
    "a variable read down a pipe": (
        "$d = '~\\.ssh'; gci $d | % Name | % { gc $_ } | % Length",
        None,
        428,
    ),
    "a block's own variable": ("gci ~ | % { $n = $_.Name; gc $n } | % { $_ }", None, 337),
    "a pipe that comes back": ("$a = gci ~; $a | % { $b = $_ }; $b | % { $a }", None, 266),
    "the same words twice": ("gc a; gc a; gc .ssh; gc .ssh", None, 193),
    # a stage that calls a function of the line is walked whole: the function's block
    # reaches it (here the key `~\.ssh\id_rsa`, named of no other stage)
    "a function called down a pipe": (
        "function f { gci ~\\.ssh }; 'id_rsa' | f",
        "function f { gci ~\\.ssh } ~\\.ssh\\* ~\\.ssh\\.* ~\\.ssh ; 'id_rsa' | f ~\\.ssh\\*"
        " ~\\.ssh\\.* ~\\.ssh ~\\.ssh\\id_rsa ",
        433,
    ),
    # a stage's own texts come before those of the stages piped into it
    "a stage's own texts first": (
        "function f { gci ~\\.ssh }; 'id_rsa' | f | gci .ssh",
        "function f { gci ~\\.ssh } ~\\.ssh\\* ~\\.ssh\\.* ~\\.ssh ; 'id_rsa' | f  ~\\.ssh\\*"
        " ~\\.ssh\\.* ~\\.ssh ~\\.ssh\\id_rsa | gci .ssh .ssh\\id_rsa ",
        520,
    ),
    # and its own listings before theirs
    "a stage's own listings first": (
        "gci ~ | gci .ssh | '.np'",
        "gci ~ | gci .ssh | '.np' .ssh\\* .ssh\\.* .ssh ~\\* ~\\.* ~ ",
        438,
    ),
    # a stage whose walk comes back to it (a variable the pipe is given to is read up the
    # pipe) is walked whole, as it always was
    "a pipe given to a variable it reads": (
        "$a = $a + 'id_rsa' | gci .ssh",
        "$a = $a + 'id_rsa'  .ssh\\id_rsa | gci .ssh .ssh\\id_rsa ",
        207,
    ),
    "a pipe given to a variable it reads, at its end": (
        "$a = gci ~ | % Name | % { $a + '.npmrc' }",
        "$a = gci ~  ~\\.npmrc | % Name  ~\\.npmrc | % { $a + '.npmrc'  ~\\.npmrc } ~\\.npmrc ",
        326,
    ),
    "a stage's own listings first, the other way": (
        "gci .ssh | gci ~ | f",
        "gci .ssh | gci ~ | f ~\\* ~\\.* ~ .ssh\\* .ssh\\.* .ssh ",
        432,
    ),
    # the seventh check: a move into a folder is read for any part of a name on the way,
    # a command whose name has a variable glued to it (`cd$x`) for whole names, though
    # their texts are the same; the names each set of texts spells are kept apart for each
    "a move, then the same texts after a glued name": (
        "cd id_ rsa; cd$x id_ rsa",
        "cd id_ rsa id_rsa ; cd$x id_ rsa",
        549,
    ),
    "a glued name, then a move with the same texts": (
        "cd$x id_ rsa; cd id_ rsa",
        "cd$x id_ rsa; cd id_ rsa id_rsa ",
        549,
    ),
    "a glued name, then a move, a name the move spells": (
        "cd$x id_rsa key.pem .; cd id_rsa key.pem .",
        "cd$x id_rsa key.pem .; cd id_rsa key.pem . id_rsa.key id_rsa.key.pem ",
        823,
    ),
}


def _cost(line):
    budget = [_powershell.MAX_STEPS]
    out = _powershell.named(line, _credentials.NEEDLES, budget=budget)
    return out, _powershell.MAX_STEPS - budget[0]


@pytest.mark.parametrize("label", LINES)
def test_a_line_is_read_in_the_steps_it_always_took(label):
    line, written, steps = LINES[label]
    assert _cost(line) == (written, steps)


@pytest.mark.parametrize(
    "unit, longest, steps, left",
    [("gci ~ | % Name | ", 212, 99518, -1), ("gci ~ | ", 425, 99668, -21)],
)
def test_the_step_cap_refuses_a_pipe_one_stage_past_where_it_always_did(unit, longest, steps, left):
    assert _cost(unit * longest + "x")[1] == steps
    budget = [_powershell.MAX_STEPS]
    with pytest.raises(_powershell.TooMuch):
        _powershell.named(unit * (longest + 1) + "x", _credentials.NEEDLES, budget=budget)
    # where the count stopped: one step past the cap, or past it by a look-up of a text's
    # parts, counted at once
    assert budget[0] == left


@pytest.mark.parametrize(
    "line", ["cd .ssh id_rsa; cd$x .ssh id_rsa", "cd$x .ssh id_rsa; cd .ssh id_rsa"]
)
def test_a_move_and_a_glued_name_with_the_same_texts_meet_the_cap_where_they_always_did(line):
    # read in 586 steps, either way round: refused one step short of it, read at it
    budget = [585]
    with pytest.raises(_powershell.TooMuch):
        _powershell.named(line, _credentials.NEEDLES, budget=budget)
    assert budget[0] == -1
    budget = [586]
    assert _powershell.named(line, _credentials.NEEDLES, budget=budget) is not None
    assert budget[0] == 0


@pytest.mark.parametrize(
    "line",
    [
        '$x = "cd"; & $x cd hooks.json; cd hooks.json',
        '$x = "cd"; cd hooks.json; & $x cd hooks.json',
    ],
)
def test_a_move_and_a_command_named_by_a_variable_meet_the_cap_where_they_always_did(line):
    # the eighth check: for protected names of one part, the parts a move goes through are
    # the names themselves, one index, yet each is looked up, and counted, apart; read in
    # 121 steps either way round
    needles = ("hooks.json",)
    budget = [120]
    with pytest.raises(_powershell.TooMuch):
        _powershell.named(line, needles, budget=budget)
    budget = [121]
    _powershell.named(line, needles, budget=budget)
    assert budget[0] == 0


def test_a_folder_and_a_whole_name_look_up_count_apart_where_the_index_is_one():
    # the smallest form of the eighth check's line: for a name of one part the folder index
    # and the whole-name index are one, yet each look-up of `cd` is counted, once each
    line, needles = "$x cd; cd", ("abc",)
    budget = [22]
    with pytest.raises(_powershell.TooMuch):
        _powershell.named(line, needles, budget=budget)
    assert budget == [-5]
    budget = [27]
    assert _powershell.named(line, needles, budget=budget) is None
    assert budget == [0]


def test_a_walk_kept_is_handed_out_as_a_copy():
    reader = _powershell._Names(_credentials.NEEDLES, None, None, [_powershell.MAX_STEPS])
    bag = _powershell._Bag()
    bag.texts.append("a")
    texts, sources = reader.gathered(bag)
    texts["b"] = None
    sources.append((0, "", "", "", False, False, False))
    assert reader.gathered(bag) == ({"a": None}, [])
