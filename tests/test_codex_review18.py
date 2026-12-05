"""Round seventeen's readings, timed: a line past the length limit gets none of them, and no
line within it makes a reading's pattern scan without bound (each shape a pattern there
could backtrack on)."""

import time

import pytest

from recusal.deny_list import _MAX_CMD_LEN, deny_list_policy

N = _MAX_CMD_LEN - 6


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("rm " + "-" * 100_000, id="past-the-limit-flags"),
        pytest.param("a" * 100_000 + " | sh", id="past-the-limit-word"),
        pytest.param(".claude/" * 20_000, id="past-the-limit-path"),
        # a `{` past the limit: only the length check keeps brace expansion off it
        pytest.param("a" * 20_000 + "{", id="past-the-limit-brace"),
        pytest.param("a" * (N - 1) + "{", id="brace-at-the-end"),
        pytest.param("a" * (N - 10) + "{a,b}", id="brace-list-at-the-end"),
        pytest.param("{a" * (N // 2), id="open-braces"),
        pytest.param("x{a,b} " * (N // 7), id="brace-words"),
        pytest.param("a{1.." * (N // 5), id="sequences"),
        pytest.param("a$" * (N // 2), id="dollars"),
        pytest.param("a(b|" * (N // 4), id="alternations"),
        pytest.param("a@(" * (N // 3), id="extglobs"),
        pytest.param("a~" * (N // 2), id="tildes"),
        pytest.param("a#" * (N // 2), id="hashes"),
        pytest.param("a`" * (N // 2), id="backticks"),
        pytest.param("a*" * (N // 2), id="stars"),
    ],
)
def test_every_reading_of_a_long_line_is_quick(command):
    policy = deny_list_policy()
    started = time.perf_counter()
    policy("Bash", {"command": command})
    assert time.perf_counter() - started < 1.0
