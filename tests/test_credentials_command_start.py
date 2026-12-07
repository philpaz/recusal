"""Where a command begins, for the credential rule's key-use reading.

`_credentials._ends_at_command_start` replaced a regular expression that took exponential
time on a line such as `\\n0=` followed by many `"" 0=` (a CodeQL finding). The expression
is kept here as the oracle: the function must answer what it answered, on every short
string and on random longer ones, and finish in linear time where it did not.
"""

import itertools
import random
import re
import time

import pytest

from recusal import _credentials as cr
from recusal.deny_list import deny_list_policy

#: the expression the function replaced, as it stood at 93d40c1
OLD = re.compile(
    r"(?:^|[;&|({\n])\s*(?:\w+=(?:\"[^\"]*\"|'[^']*'|[^\s;&|]*)\s+)*"
    r"(?:(?:sudo|exec|command|nohup|time|env)\s+)*$"
)

#: the characters the expression reads, and letters of the runner words
ALPHABET = ['"', "'", "=", " ", ";", "\n", "a", "0", "|", "e", "n", "v"]


#: the input CodeQL names, repeated
def adversarial(repeats: int) -> str:
    return "\n0=" + '"" 0=' * repeats + "!"


def test_every_short_string_is_answered_as_the_expression_answered():
    differ = [
        s
        for n in range(6)
        for s in map("".join, itertools.product(ALPHABET, repeat=n))
        if bool(OLD.search(s)) != cr._ends_at_command_start(s)
    ]
    assert differ == []


def test_random_lines_are_answered_as_the_expression_answered():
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
    differ = []
    for _ in range(20_000):
        s = "".join(
            rng.choice(parts) + rng.choice([" ", "", "\n"]) for _ in range(rng.randint(1, 10))
        )
        if bool(OLD.search(s)) != cr._ends_at_command_start(s):
            differ.append(s)
    assert differ == []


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
    assert bool(OLD.search(text)) is starts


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
