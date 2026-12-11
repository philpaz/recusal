"""Where a command begins, for the credential rule's key-use reading.

`_credentials._ends_at_command_start` replaced a regular expression that took exponential
time on a line such as `\\n0=` followed by many `"" 0=` (a CodeQL finding). The function
must answer what the expression answered, on every short string and on random longer
ones, and finish in linear time where it did not.

The expression is not kept here: it is the pattern CodeQL flags, wherever it stands. Its
answers are, as a SHA-256 of one character per string ("1" where it matched, "0" where it
did not) in the order the strings are made below. If a fingerprint differs, an answer
changed; to see which string, take `_STARTS` from `recusal/_credentials.py` at 93d40c1 and
compare its answers with the function's, string by string.
"""

import hashlib
import itertools
import random
import time

import pytest

from recusal import _credentials as cr
from recusal.deny_list import deny_list_policy

#: the characters the expression read, and letters of the runner words
ALPHABET = ['"', "'", "=", " ", ";", "\n", "a", "0", "|", "e", "n", "v"]

#: the expression's answers at 93d40c1: 271,453 short strings, 75,333 of them matched
SHORT_ANSWERS = "834a600b97975bf340ce2efb13d46240de0561ced0ff610aa8ebc66912f9adf4"
#: the expression's answers at 93d40c1: 20,000 random lines, 13,092 of them matched
RANDOM_ANSWERS = "7fce17c7b469fcf5e8aa95f606b8001bc62f3888a03149638227896d0cd54a15"


#: the input CodeQL names, repeated
def adversarial(repeats: int) -> str:
    return "\n0=" + '"" 0=' * repeats + "!"


def short_strings() -> list:
    """Every string of up to five characters of ALPHABET, shortest first."""
    return [s for n in range(6) for s in map("".join, itertools.product(ALPHABET, repeat=n))]


def fingerprint(answers) -> str:
    return hashlib.sha256("".join("1" if a else "0" for a in answers).encode()).hexdigest()


def test_every_short_string_is_answered_as_the_expression_answered():
    strings = short_strings()
    answers = [cr._ends_at_command_start(s) for s in strings]
    assert (len(strings), sum(answers)) == (271_453, 75_333)
    assert fingerprint(answers) == SHORT_ANSWERS


def random_lines() -> list:
    """20,000 lines of the pieces the expression read, from a fixed seed."""
    rng = random.Random(7)
    parts = [
        "A=1",
        'B="x y"',
        "C='p q'",
        'D=""',
        "E=",
        'F="',
        "G='",
        "sudo",
        "env",
        "time",
        "nohup",
        "command",
        "exec",
        ";",
        "|",
        "&&",
        "(",
        "{",
        "\n",
        " ",
        "\t",
        "x",
        '"',
        "'",
        "0=",
        '""',
        "envx",
        "sudo\n",
        "é=1",
        "x=a;b",
    ]
    return [
        "".join(rng.choice(parts) + rng.choice([" ", "", "\n"]) for _ in range(rng.randint(1, 10)))
        for _ in range(20_000)
    ]


def test_random_lines_are_answered_as_the_expression_answered():
    lines = random_lines()
    answers = [cr._ends_at_command_start(s) for s in lines]
    assert (len(set(lines)), sum(answers)) == (17_799, 13_092)
    assert fingerprint(answers) == RANDOM_ANSWERS


@pytest.mark.parametrize(
    "text, starts",
    [
        ("", True),
        ("A=1 ", True),
        ('GIT_SSH_COMMAND="x y" sudo ', True),
        ("echo x; env ", True),
        ("echo x ", False),
        ('A="unclosed ', True),  # a bare value may hold a quote
        ("A=1", False),  # a value must be followed by a space
        ("x\n", True),  # `$` before a final newline, after the newline as a start
    ],
)
def test_the_forms_it_reads(text, starts):
    assert cr._ends_at_command_start(text) is starts


def test_the_input_codeql_names_is_answered_in_linear_time():
    # the expression took about 1.5 s at 22 repeats on a laptop, four times longer per two
    # more; the function's time grows with the length only
    assert cr._ends_at_command_start(adversarial(22)) is False
    started = time.perf_counter()
    cr._ends_at_command_start(adversarial(30))
    assert time.perf_counter() - started < 0.1
    started = time.perf_counter()
    cr._ends_at_command_start(adversarial(20_000))  # 100,004 characters
    assert time.perf_counter() - started < 2.0


def test_a_key_use_after_that_input_is_judged_quickly():
    # the rule reads the text before each `ssh`; a line built to make that slow is judged
    # in time (the whole policy, not only the function). The text before `ssh` must end
    # in a word that is no assignment: the expression was slow only when it failed.
    policy = deny_list_policy()
    line = adversarial(30)[:-1] + " foo ssh -i ~/.ssh/id_ed25519 host"
    assert cr._ends_at_command_start(line[: line.index(" ssh ") + 1]) is False
    started = time.perf_counter()
    policy("Bash", {"command": line})
    assert time.perf_counter() - started < 1.0
