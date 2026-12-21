"""How deep JSON may nest before the parser refuses it, measured on the interpreter and
the stack the tests run on.

That depth is the interpreter's and no constant holds it. Measured with ``json.loads`` on
nested arrays: Python 3.11.1 reads 990 levels and not 1,000, 3.12.5 reads 2,900 and not
3,000, 3.13.18 reads 9,995, and 3.14.10 and 3.15.0rc3 read as deep as the thread's stack
allows (about 52,150 levels on an 8 MB stack, 104,580 on 16 MB, 419,160 on 64 MB, and
6,400,000 with no refusal on an unlimited one). So a file of 100,000 ``[`` is too deep for
3.13 and is read to its end by 3.14 on a 16 MB stack, and a test that wrote "100,000" for
"too deep" tested nothing there. The tests ask this module instead.
"""

import json
from functools import lru_cache
from typing import Optional

#: The depths tried, in order, for one the parser refuses. Past the last the tests that
#: need such a depth are skipped, and say so.
RUNGS = (100_000, 400_000, 1_600_000, 6_400_000)

SKIP_REASON = (
    f"json.loads refused no depth tried on this interpreter and stack (the deepest was "
    f"{RUNGS[-1]:,} levels)"
)

#: The ways the nesting is written: arrays, objects, and the two in turn.
SHAPES = ("list", "dict", "mixed")


def text(depth: int, shape: str = "list") -> str:
    """A complete JSON value nested ``depth`` levels in ``shape``."""
    if shape == "list":
        return "[" * depth + "]" * depth
    if shape == "dict":
        return '{"a":' * depth + "1" + "}" * depth
    assert shape == "mixed", shape
    pairs, odd = divmod(depth, 2)
    return '[{"a":' * pairs + ("[]" if odd else "1") + "}]" * pairs


def parses(depth: int, shape: str = "list") -> bool:
    """Whether ``json.loads`` reads ``depth`` nested levels from where this is called."""
    try:
        json.loads(text(depth, shape))
    except RecursionError:
        return False
    return True


@lru_cache(maxsize=None)
def refused_rung(shape: str = "list") -> Optional[int]:
    """The first of ``RUNGS`` the parser refuses, or None where it reads them all."""
    for rung in RUNGS:
        if not parses(rung, shape):
            return rung
    return None


def too_deep() -> Optional[int]:
    """A depth of arrays the parser refuses here, with room to spare: twice the first
    rung it refuses, so a caller a few frames shallower (a child process) refuses it too."""
    rung = refused_rung()
    return None if rung is None else 2 * rung


@lru_cache(maxsize=None)
def deepest_parsed(shape: str = "list") -> Optional[int]:
    """The deepest nesting ``json.loads`` reads from here, found by bisection. A caller
    a frame deeper or shallower may find it a level or two off."""
    high = refused_rung(shape)
    if high is None:
        return None
    low = 1
    assert parses(low, shape)
    while high - low > 1:
        middle = (low + high) // 2
        if parses(middle, shape):
            low = middle
        else:
            high = middle
    return low


def nested_list(depth: int) -> list:
    """``depth`` lists, each inside the last, built without recursion."""
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


def take_apart(value: list) -> None:
    """Empty a deeply nested list level by level, so that dropping it does not depend on
    how the interpreter frees a deep value."""
    while value:
        value = value.pop()


@lru_cache(maxsize=None)
def too_deep_to_serialize() -> Optional[int]:
    """The first of ``RUNGS`` at which ``json.dumps`` refuses a nested list, or None."""
    for rung in RUNGS:
        value = nested_list(rung)
        try:
            json.dumps(value)
        except RecursionError:
            return rung
        finally:
            take_apart(value)
    return None
