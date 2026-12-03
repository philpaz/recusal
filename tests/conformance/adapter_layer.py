"""The adapter layer of the reading conformance suite, framework-free.

The kernel layer (``tests/test_reading_conformance.py``) holds ``judge_tool`` to the
table of decorator shapes (:mod:`conformance.shapes`). This layer holds an ADAPTER to
it: each row is driven through one route's real entry point, the framework's own run
path with nothing standing in for it, under a policy that allows every call and records
what it was asked to judge. One file per adapter imports its framework and calls
:func:`check` for each row and route (``tests/test_reading_conformance_google_adk.py``
is the first, ``tests/test_reading_conformance_openai.py`` the second,
``tests/test_reading_conformance_openai_agents.py`` the third,
``tests/test_reading_conformance_pydantic_ai.py`` the fourth); this module imports no
framework, so a framework that is not installed stops no other adapter's rows.

What a route hands the kernel is wiring the adapter owns: the call style, the count of
leading arguments and ``by_name``. The registry of ``tests/test_adapter_conformance.py``
names it for each route, and :func:`check` asks the kernel with the registry's wiring,
never with the adapter's own constant, so an adapter that passes the kernel anything
else gives another verdict or another reason on some row and fails. And the registry is
held to the framework by what runs: a row the kernel reads at that wiring must run
through the real entry point with exactly what the policy saw, which a route that named
the wrong call style or the wrong leading count does not.

For each row:

- refused at the route's wiring (:data:`REFUSED`): the call is refused through the real
  entry with the kernel's reason, word for word, in the adapter's frame; the policy is
  not asked and nothing of the tool runs. A row the table refuses at the route's call
  style is refused here whatever ``by_name`` adds. Where the framework's own run raises
  for the tool before any call reaches the gate (:data:`FRAMEWORK_RAISES`), the policy
  is not asked and nothing runs either; the adapter's file names each such row.
- read, and the table says a call in the route's style runs as judged
  (:data:`RAN_AS_SEEN`): the innermost function runs once, with exactly what the policy
  saw: the same names, less what the shape binds itself (the object of a method), and
  each value equal and of the same type. Driven twice, with every argument of the row
  and with each parameter that has a default left out, so that the default the policy
  judged is the default the function received.
- read, and the table says a call in the route's style raises a ``TypeError``
  (:data:`FAILS`): the policy is asked once, the run raises a ``TypeError`` and nothing
  of the tool runs. A route that called by position would run such a row one place
  off, so this is where a wrong call style shows.
- read, and a stated limit of the table (``row.limit``) that runs otherwise than judged
  (:data:`LIMIT`): the innermost function runs with the values the row names, so a
  limit whose outcome changes fails here and the page and the table stay true.
"""

import inspect
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

from . import shapes

#: How :func:`check` found a row.
REFUSED = "refused"
RAN_AS_SEEN = "ran as seen"
FAILS = "read, and the call raises a TypeError"
LIMIT = "stated limit: read, and runs otherwise"
NOT_A_TOOL = "not a tool for the framework"
FRAMEWORK_RAISES = "refused by the kernel, and the framework's own run raises first"

#: What a shape's innermost function records for a value the shape binds itself.
BOUND = ("<object>", "<ctx>")


class Driven(NamedTuple):
    """One call through a route's real entry point: the text the model read for a
    refusal (None where the call was not refused), what the policy was asked to judge,
    one dict for each time it was asked, and what the run raised (None for nothing)."""

    refused: Optional[str]
    seen: List[Dict[str, Any]]
    raised: Optional[BaseException]


def wiring(adapter: str, route: str) -> Dict[str, Any]:
    """What the registry of ``tests/test_adapter_conformance.py`` says the route hands
    the kernel. ``leading`` is not in the registry (it follows the tool), so the adapter's
    file gives it to :func:`check`."""
    import test_adapter_conformance as registry

    registered = registry.ADAPTERS[adapter]
    return {
        "call_style": registered.call_style[route],
        "by_name": registered.by_name.get(route, False),
    }


def _same(left: Any, right: Any) -> bool:
    return type(left) is type(right) and bool(left == right)


def _ran_as_seen(row: shapes.Shape, seen: Dict[str, Any]) -> None:
    assert len(shapes.RAN) == 1, (row.name, shapes.RAN)
    ran = shapes.RAN[0]
    bound = {name for name, value in ran.items() if type(value) is str and value in BOUND}
    assert set(ran) - bound == set(seen), (row.name, ran, seen)
    for name, value in seen.items():
        assert _same(ran[name], value), (row.name, name, ran[name], value)


def check(
    row: shapes.Shape,
    wired: Dict[str, Any],
    drive: Callable[[Any, Dict[str, Any]], Driven],
    skip: Callable[[Any], Optional[Tuple[str, ...]]],
    frame: Callable[[Any, str], str],
) -> str:
    """Hold one row to one route. ``wired`` is the route's ``call_style``, ``leading``
    and ``by_name``; ``drive(tool, args)`` makes one call through the route's real entry
    point under an allowing, recording policy; ``skip(tool)`` is the names the framework
    injects for that tool, read from the framework's own object, or None where the
    framework makes no tool of it; ``frame(tool, reason)`` is the text the model reads
    for a refusal with that reason. Returns how the row was found."""
    from recusal import invocation

    style = wired["call_style"]
    names = skip(row.build())
    if names is None:
        return NOT_A_TOOL
    found = invocation.judge_tool(row.build(), names, **wired)
    if row.verdict[style] == shapes.R and row.leading == wired["leading"]:
        assert found is not None, (row.name, "the table refuses this row at the call style")
    if found is not None:
        tool = row.build()
        del shapes.RAN[:]
        driven = drive(tool, dict(row.args))
        assert driven.seen == [] and shapes.RAN == [], (row.name, driven.seen, shapes.RAN)
        if driven.raised is not None:
            assert driven.refused is None, (row.name, driven)
            return FRAMEWORK_RAISES
        assert driven.refused == frame(tool, found[1]), (row.name, driven.refused)
        return REFUSED
    parameters = invocation.judged_parameters(row.build(), names, **wired)
    outcome = row.runs.get(style, "as-judged")
    if outcome != "as-judged":
        del shapes.RAN[:]
        driven = drive(row.build(), dict(row.args))
        assert driven.refused is None and len(driven.seen) == 1, (row.name, driven)
        if outcome == "TypeError":
            assert isinstance(driven.raised, TypeError), (row.name, driven.raised)
            assert shapes.RAN == [], (row.name, shapes.RAN)
            return FAILS
        # read and run otherwise than judged: only as a limit the table states
        assert row.limit, (row.name, outcome)
        assert driven.raised is None, (row.name, driven.raised)
        assert shapes.RAN == [outcome], (row.name, shapes.RAN, outcome)
        return LIMIT
    defaulted = {
        name: default for name, default in parameters if default is not inspect.Parameter.empty
    }
    given = dict(row.args)
    without = {name: value for name, value in given.items() if name not in defaulted}
    for args in (given, without) if without != given else (given,):
        del shapes.RAN[:]
        driven = drive(row.build(), dict(args))
        assert driven.raised is None and driven.refused is None, (row.name, driven)
        assert len(driven.seen) == 1, (row.name, driven.seen)
        seen = driven.seen[0]
        # every parameter the kernel gives, and no other: a call that leaves one out is
        # judged at the default the kernel gives for it
        assert set(seen) == {name for name, _ in parameters}, (row.name, seen)
        for name, default in defaulted.items():
            if name not in args:
                assert _same(seen[name], default), (row.name, name, seen[name], default)
        for name, value in args.items():
            assert _same(seen[name], value), (row.name, name, seen[name], value)
        _ran_as_seen(row, seen)
    return RAN_AS_SEEN
