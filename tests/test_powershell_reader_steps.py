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


def test_a_walk_kept_is_handed_out_as_a_copy():
    reader = _powershell._Names(_credentials.NEEDLES, None, None, [_powershell.MAX_STEPS])
    bag = _powershell._Bag()
    bag.texts.append("a")
    texts, sources = reader.gathered(bag)
    texts["b"] = None
    sources.append((0, "", "", "", False, False, False))
    assert reader.gathered(bag) == ({"a": None}, [])
