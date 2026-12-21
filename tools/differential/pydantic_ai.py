"""Compare ``recusal-pydantic-ai`` as released (0.2.2) with the code in this checkout,
call by call: which decorated function tools each one refuses, what each judges for the
ones it reads, and what the tool then runs.

    python tools/differential/pydantic_ai.py --count      # how many; needs no framework
    python tools/differential/pydantic_ai.py --summary    # run them all; one line
    python tools/differential/pydantic_ai.py              # the same, findings shown
    python tools/differential/pydantic_ai.py --list       # every newly refused call
    python tools/differential/pydantic_ai.py --skip-tests # table, stacks and grids only

Why. 0.2.2 asked the kernel's walk whether a decorated tool can be read and refused more
shapes by rules of its own (a wrapper that is not transparent, a bound method or a
positional ``functools.partial`` past a wrapper that names a parameter, a keyword partial
over a wrapper, a single-dispatch function), with reasons of its own for each. From
0.2.3 the kernel does that (``recusal.invocation.judged_parameters``, asked by keyword,
with one leading argument where Pydantic AI passes its run context), and the gate keeps
only the questions the kernel of 0.18.0 does not answer. A move like that must not read
a tool the release before it refused.

What it does. The released gate is read out of git at the tag ``--ref`` names (default
``recusal-pydantic-ai-v0.2.2``) into a temporary directory and imported under another
name, beside the gate of this checkout, both on the kernel of this checkout and the
installed ``pydantic-ai-slim``. Each call below is put to both gates through Pydantic
AI's real agent run, on a fresh tool for each: the tool is made a ``Tool`` by Pydantic
AI's own constructor (``takes_ctx=True`` where the function takes the run context
first), put on an ``Agent`` with the gate, and a scripted model
(``pydantic_ai.models.function.FunctionModel``) proposes the one call, which
``Agent.run`` validates and executes. Two routes: the gate as a capability
(``capability``, ``RecusalGate``) and as a hook function (``hooks``,
``Hooks(before_tool_execute=recusal_before_tool_execute(policy))``). The policy allows
every call and records what it was asked to judge. No model, no network. The sets:

- ``table``: every row of ``tests/conformance/shapes.py``, the kernel's shared table. A
  row with a leading argument is made a tool that takes the run context.
- ``stacks``: every stack of one and two decorators from ``DECORATORS`` (the table's own
  and the ones ``tools/differential/google_adk.py`` defines, which import no framework)
  over each function of ``BASES`` (methods and functions), and every stack of three
  over the two bases of ``DEEP``, each called twice: with every parameter given, and
  with ``limit`` left out, which Pydantic AI's validation fills from the default.
  Generated in a fixed order, nothing random.
- ``context``: every stack of one and two decorators from ``CONTEXT_DECORATORS`` (those
  of ``DECORATORS``, the table's four that name a run context, and two that restate
  the function's parameters with the context's place, one handing the context on and
  one dropping it) over each function of ``CONTEXT_BASES``, which take the run context
  first, called the same two ways.
- ``positional``: every stack of one and two decorators from ``DECORATORS`` over each
  function of ``POSITIONAL_BASES``, a method and a plain function with a
  positional-only parameter, which Pydantic AI passes by position.
- ``grids``: the families of decorators the package page states as newly refused or as
  read, each generated in full (``GRIDS``): every combination of the choices a member
  of the family has. Each member carries what the page says of it, ``refused`` or
  ``read``, and ``family_not_as_stated`` counts a member for which that is untrue: a
  finding.
- ``tests``: every call the adapter's own test files put to the gate
  (``_with_defaults``, which both forms of the gate ask on every call before the
  policy), watched while they run under pytest in this process: each time, the released
  gate is asked the same question of the same tool, with the same arguments. The
  verdict and the completed arguments are compared there.

A tool Pydantic AI makes no ``Tool`` of (its constructor raises for it) reaches neither
gate. It is counted as ``not_a_tool`` and compared no further. A call whose arguments
fail Pydantic AI's validation reaches no hook either: it is answered with a retry prompt
before any execute hook runs. It is counted as ``not_validated`` and compared no further.

What is counted, for each set:

- ``refused_then_read``: the released gate refused the call and this one reads it. A
  finding: the exit status is 1 if there is one.
- ``judged_otherwise``: both read the tool, and the arguments this one hands the policy
  are not, name for name, value for value and type for type, the released gate's. A
  finding.
- ``ran_otherwise_than_before``: both read the tool and judged the same, and what the
  tool then did differs (what its innermost function ran with, what a wrapper's own
  parameter ran with, or the class of what it raised). A finding.
- ``ran_otherwise_than_with_no_gate``: this gate reads the tool, and what the tool did
  under it is not what a fresh one does when Pydantic AI runs the same call on an agent
  that is not gated. A finding: the gate changed what Pydantic AI passes.
- ``read_then_refused``: the released gate read the tool and this one refuses it, which
  is what the move was expected to add. Each is counted by what the tool did under the
  released gate, which ran it: ``runs_as_judged`` (the innermost function ran every
  judged value under its name, and no wrapper of the generated sets ran a parameter of
  its own: refused although it runs correctly), ``runs_otherwise`` (it ran a value no
  policy judged, or a judged value under another name) or ``raises`` (the call failed,
  nothing ran as judged).
- ``read_by_both``, with ``read_by_both_raises`` and ``read_by_both_runs_otherwise``
  among them by what the tool did under this gate. Each of the second kind is a stated
  limit: a row of the table that names one, or a stack that holds a decorator of
  ``LIMITS``, the limits the package page states as open.
  ``read_by_both_runs_otherwise_outside_the_stated_limits`` counts the ones that are
  not, and is a finding.
- ``newly_refused_by_a_cause_the_page_does_not_list``: a call newly refused for a cause
  ``CAUSES`` does not hold, matched whole on the first sentences of the reason
  (:func:`reason_class`). A finding: the page's list of causes is then incomplete.
- ``newly_refused_where_the_page_states_no_condition``: a call of the table, the stacks,
  the stacks over a run context or over a positional-only parameter newly refused for a
  cause of a family, that meets none of the conditions ``CONDITIONS`` holds for that
  family, each in the page's words. A finding: the page then names the family and does
  not say that the shape is in it.
- ``refused_by_both``, ``not_a_tool`` and ``not_validated``.

What it does not show. It compares two gates on these tools and no others; zero findings
is not a proof about a decorator that is not in the lists. A parameter of its own that a
wrapper of the TABLE's runs is not seen by the ``runs_as_judged`` count. The tools the
adapter's own tests put to the gate are compared for the verdict and the completed
arguments, not for what is run, and a question either gate raises for is counted as not
compared. Output functions, deferred calls and ``Choices`` are judged by code this move
does not change, and are not driven here.

Exit status: 0 with no finding, 1 with any, 2 if Pydantic AI or git is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

import argparse  # noqa: E402
import asyncio  # noqa: E402
import atexit  # noqa: E402
import contextlib  # noqa: E402
import copy  # noqa: E402
import dataclasses  # noqa: E402
import functools  # noqa: E402
import importlib  # noqa: E402
import importlib.util  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
from collections import Counter  # noqa: E402
from typing import Any, Iterator, Optional  # noqa: E402

TOOL = "tools/differential/pydantic_ai.py"
REQUIREMENTS = "requirements/adapter-pydantic-ai.txt"
REF = "recusal-pydantic-ai-v0.2.2"
SOURCE = "adapters/pydantic-ai/src/recusal_pydantic_ai"
BEFORE = "recusal_pydantic_ai_before"
TESTS = (
    "tests/test_pydantic_ai_gate.py",
    "tests/test_pydantic_ai_audit.py",
    "tests/test_reading_conformance_pydantic_ai.py",
)
ROUTES = ("capability", "hooks")
#: The name every tool is registered under.
NAME = "t"

# Pydantic AI prints a banner on the first run of an agent unless this is set.
os.environ.setdefault("PYDANTIC_AI_NO_BANNER", "1")

for entry in (ROOT / "tests", ROOT / "adapters" / "pydantic-ai" / "src", ROOT):
    sys.path.insert(0, str(entry))

from conformance import shapes  # noqa: E402


def _sibling(file: str) -> Any:
    """A script beside this one, loaded by its path: ``google_adk.py`` for the decorators
    and functions of its generated stacks, ``openai.py`` for the generators of the
    families its page states. Neither imports a framework at its top."""
    name = f"recusal_differential_{file[:-3]}"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_STACKS = _sibling("google_adk.py")
_FAMILIES = _sibling("openai.py")

#: Every decorator a stack is built from, the functions a stack is put on, the bases
#: every stack of three is put on, and the decorators of the limits the package page
#: states as open: the ones ``tools/differential/google_adk.py`` generates its stacks
#: from, so that every adapter that has moved is measured on the same stacks.
DECORATORS: tuple = _STACKS.DECORATORS
BASES: dict = _STACKS.BASES
DEEP: tuple = _STACKS.DEEP
LIMITS: tuple = _STACKS.LIMITS
#: What a wrapper's own parameter ran with, one entry for each call of such a wrapper.
OWN: list = _STACKS.OWN

METHOD_ARGS: tuple = _STACKS.METHOD_ARGS
FETCH_ARGS: tuple = _STACKS.FETCH_ARGS


def stacks() -> Iterator[tuple]:
    """Every generated stack as ``(name, build, args, limit, takes_ctx)``, in a fixed
    order; ``limit`` says whether it holds a decorator of :data:`LIMITS`."""
    for name, build, args, limit, _filled in _STACKS.stacks():
        yield name, build, args, limit, False


#: The arguments of the rows the table gives none. With none, Pydantic AI's validation
#: answers the call before any hook runs and neither gate is asked to read the tool, so a
#: call must fill them.
TABLE_ARGS: dict = {
    "handon over (self, *args)": {"args": ["a", "b"]},
    "plain-method (self, *args)": {"args": ["a", "b"]},
    "plain-method (self, x, /, y=1)": {"x": "v", "y": 2},
}


def table() -> Iterator[tuple]:
    for row in shapes.rows():
        args = TABLE_ARGS.get(row.name, row.args)
        yield row.name, row.build, args, bool(row.limit), bool(row.leading)


# --- the run context Pydantic AI passes first ------------------------------------------------


def ctx_restating_handon(fn: Any) -> Any:
    """Restates a function that takes the run context first, and hands the context on."""

    @functools.wraps(fn)
    def w(ctx, table, limit=10):  # type: ignore[no-untyped-def]
        return fn(ctx, table, limit)

    return w


def ctx_restating_drop(fn: Any) -> Any:
    """Restates a function that takes the run context first, and passes the judged values
    on without the context: each runs one place off. Read by 0.2.2 and by 0.2.3 beside
    ``recusal`` 0.18.1; refused beside 0.18.2, by rule L, over a function whose place left
    without a value has a default (the context-restating family)."""

    @functools.wraps(fn)
    def w(ctx, table, limit=10):  # type: ignore[no-untyped-def]
        return fn(table, limit)

    return w


#: The decorators of the stacks over a function that takes the run context first: every
#: decorator of :data:`DECORATORS`, the table's four that name a run context, and the two
#: above.
CONTEXT_DECORATORS: tuple = (
    *DECORATORS,
    shapes.ctx_named,
    shapes.ctx_named_otherwise,
    shapes.ctx_forgotten,
    shapes.ctx_names_a_helper,
    ctx_restating_handon,
    ctx_restating_drop,
)

#: The decorators of the limits the page states as open, for the stacks over a context.
#: ``ctx_restating_drop`` was one until ``recusal`` 0.18.2, whose rule L refuses it.
CONTEXT_LIMITS: tuple = LIMITS


def _context_function(defaulted: bool = False, keyword_only: bool = False) -> Any:
    if keyword_only:

        def lookup(ctx, table: str, *, limit: int = 10) -> str:  # type: ignore[no-untyped-def]
            return shapes._rec(ctx=ctx, table=table, limit=limit)

    elif defaulted:

        def lookup(ctx, table: str = "d0", limit: int = 10) -> str:  # type: ignore[no-untyped-def]
            return shapes._rec(ctx=ctx, table=table, limit=limit)

    else:

        def lookup(ctx, table: str, limit: int = 10) -> str:  # type: ignore[no-untyped-def]
            return shapes._rec(ctx=ctx, table=table, limit=limit)

    return lookup


def _context_method() -> Any:
    def purge(self, ctx, table: str, limit: int = 10) -> str:  # type: ignore[no-untyped-def]
        return shapes._rec(self=self, ctx=ctx, table=table, limit=limit)

    return purge


def _context_build(base: str, stack: tuple) -> Any:
    if base == "method, context first":
        body = _context_method()
    else:
        body = _context_function(
            defaulted="every default" in base, keyword_only="keyword-only" in base
        )
    for decorator in reversed(stack):
        body = decorator(body)
    if base == "method, context first":
        return type("Tools", (shapes.Holder,), {"purge": body})().purge
    return body


#: The functions that take the run context first, which Pydantic AI passes by position
#: ahead of the judged values.
CONTEXT_BASES: tuple = (
    "function, context first",
    "function, context first, every default",
    "function, context first, keyword-only limit",
    "method, context first",
)


def context() -> Iterator[tuple]:
    """Every stack of one and two decorators of :data:`CONTEXT_DECORATORS` over each
    function of :data:`CONTEXT_BASES`, as :func:`stacks` gives its own."""
    for base in CONTEXT_BASES:
        for depth in (1, 2):
            for stack in itertools.product(CONTEXT_DECORATORS, repeat=depth):
                name = f"{base}: " + "(".join(d.__name__ for d in stack) + "(f" + ")" * depth
                limit = any(decorator in CONTEXT_LIMITS for decorator in stack)
                for args in METHOD_ARGS:
                    made = functools.partial(_context_build, base, stack)
                    yield f"{name} {sorted(args)}", made, args, limit, True


def _positional_method() -> Any:
    def purge(self, table: str, /, limit: int = 10) -> str:  # type: ignore[no-untyped-def]
        return shapes._rec(self=self, table=table, limit=limit)

    return purge


def _positional_function() -> Any:
    def fetch(sql: str, /, limit: int = 10) -> str:
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _positional_build(base: str, stack: tuple) -> Any:
    body = _positional_method() if base.startswith("method") else _positional_function()
    for decorator in reversed(stack):
        body = decorator(body)
    if base.startswith("method"):
        return type("Tools", (shapes.Holder,), {"purge": body})().purge
    return body


#: The functions with a positional-only parameter, which Pydantic AI passes by position.
POSITIONAL_BASES: dict = {
    "method, positional-only table": METHOD_ARGS,
    "function, positional-only sql": FETCH_ARGS,
}


def positional() -> Iterator[tuple]:
    """Every stack of one and two decorators of :data:`DECORATORS` over each function of
    :data:`POSITIONAL_BASES`, as :func:`stacks` gives its own."""
    for base, calls in POSITIONAL_BASES.items():
        for depth in (1, 2):
            for stack in itertools.product(DECORATORS, repeat=depth):
                name = f"{base}: " + "(".join(d.__name__ for d in stack) + "(f" + ")" * depth
                limit = any(decorator in LIMITS for decorator in stack)
                for args in calls:
                    made = functools.partial(_positional_build, base, stack)
                    yield f"{name} {sorted(args)}", made, args, limit, False


# --- the families the package page states ---------------------------------------------------
#
# Each family below is generated in full: every combination of the choices a member has.
# A member is ``(name, build, args, stated, limit, takes_ctx)``: ``stated`` is what the
# package page says of it, ``"refused"`` or ``"read"``, by the one sentence the page has
# for the family, written here as a rule over the member's choices (never over the gate's
# answer); ``limit`` says whether it stands under a limit the page states as open.
#
# Five families are generated by ``tools/differential/openai.py``, member for member as
# ``recusal-openai``'s page states them: that adapter asks the kernel by keyword too, as
# this one does, and what its page says of each member is what this page says of it,
# except where ``by_name``, which that adapter asks and this one does not, refuses it
# (:func:`_from_openai`). A member Pydantic AI makes no ``Tool`` of reaches neither gate
# and is counted as ``not_a_tool``.


def _from_openai(members: Iterator[tuple]) -> Iterator[tuple]:
    """The members of a family of ``tools/differential/openai.py``, with what this page
    says of each: what that page says, which holds here too. That page's families are
    all of tools that ``by_name`` lets through, so no member changes."""
    for name, build, args, stated, limit in members:
        yield name, build, args, stated, limit, False


def restating() -> Iterator[tuple]:
    """A ``functools.wraps`` wrapper with a signature of its own (``recusal-openai``'s
    restating family): read only where it restates the function's parameters exactly,
    and over a method only where the method gives no parameter a default."""
    yield from _from_openai(_FAMILIES.restating())


def held() -> Iterator[tuple]:
    """A decorator that calls a second wrapper of a method that it holds
    (``recusal-openai``'s held family)."""
    yield from _from_openai(_FAMILIES.held())


def held_object() -> Iterator[tuple]:
    """A decorator that holds an object named for the function (``recusal-openai``'s
    held-object family)."""
    yield from _from_openai(_FAMILIES.held_object())


def held_count() -> Iterator[tuple]:
    """A pass-through whose code names many ``functools.wraps`` functions
    (``recusal-openai``'s held-count family)."""
    yield from _from_openai(_FAMILIES.held_count())


def named_partial() -> Iterator[tuple]:
    """A ``functools.partial`` on the way (``recusal-openai``'s named-partial family)."""
    yield from _from_openai(_FAMILIES.named_partial())


#: The functions a wrapper of the naming-forwarder family is put on, with whether each
#: takes the run context first, and the names the wrapper gives the first place: the
#: function's own name for it, another, and (over a function that takes the run context
#: and is no method) ``self``. Over a method the first place is the object's, so ``self``
#: there is a method decorator, which other sets hold.
FORWARDER_BASES: dict = {
    "function (table, limit=10)": (
        False,
        {"the function's name for it (table)": "table", "another name (name)": "name"},
    ),
    "function, context first": (
        True,
        {
            "the function's name for it (ctx)": "ctx",
            "another name (context)": "context",
            "self": "self",
        },
    ),
    "method, context first": (
        True,
        {"the function's name for it (ctx)": "ctx", "another name (context)": "context"},
    ),
}
#: What the forwarder takes after the place it names.
FORWARDER_TAKES: dict = {
    "*args and **kwargs": "*a, **k",
    "**kwargs alone": "**k",
}
#: Whether it hands the value of that place on.
FORWARDER_HANDS = ("hands it on", "drops it")
#: Where it stands.
FORWARDER_PLACES = ("alone", "under a pass-through", "over a pass-through")


def _forwarder(place_name: str, takes: str, hands: bool) -> Any:
    handed = f"{place_name}, {takes}" if hands else takes
    source = (
        "def make(fn):\n"
        "    @functools.wraps(fn)\n"
        f"    def wrapper({place_name}, {takes}):\n"
        f"        return fn({handed})\n"
        "    return wrapper\n"
    )
    space: dict = {"functools": functools}
    exec(compile(source, "<forwarder>", "exec"), space)  # noqa: S102
    return space["make"]


def _forwarded_function() -> Any:
    def lookup(table: str, limit: int = 10) -> str:
        return shapes._rec(table=table, limit=limit)

    return lookup


def naming_forwarder() -> Iterator[tuple]:
    """A wrapper that names the first place of the function and forwards the rest:
    ``def wrapper(table, **kwargs): return fn(table, **kwargs)`` over ``def lookup(table,
    limit=10)``, and ``def wrapper(ctx, *args, **kwargs): return fn(ctx, *args,
    **kwargs)`` over a function or a method that takes the run context first; under the
    name the function has for that place, under another, or as ``self`` (over the
    function that takes the run context); forwarding ``*args`` and ``**kwargs`` or
    ``**kwargs`` alone; handing the value of that place on or not; alone, under a
    pass-through or over one.

    The page: every member is refused (the kernel's rule K: a level that names a
    parameter and is not the signature the tool shows), whether it hands the value on or
    not. 0.2.2 read the context's place as the context whatever the wrapper called it,
    and read a wrapper that names a parameter the function has and forwards the rest,
    where neither has a default for it. A plain pass-through (``def wrapper(*args,
    **kwargs)``), the form the page advises, is read over each function and is in the
    family as its read member."""
    for base, place in itertools.product(FORWARDER_BASES, FORWARDER_PLACES):
        takes_ctx, names = FORWARDER_BASES[base]
        cases: list = [("a pass-through only", None)]
        cases += [
            ((named, takes, hands), (names[named], FORWARDER_TAKES[takes], hands))
            for named, takes, hands in itertools.product(names, FORWARDER_TAKES, FORWARDER_HANDS)
        ]
        for label, choice in cases:
            if choice is None:
                decorate = shapes.passthrough
                text = "a pass-through only"
            else:
                decorate = _forwarder(choice[0], choice[1], choice[2] == "hands it on")
                text = f"names it {label[0]}, takes {label[1]}, {label[2]}"

            def build(base: str = base, place: str = place, decorate: Any = decorate) -> Any:
                stack = {
                    "alone": (decorate,),
                    "under a pass-through": (shapes.passthrough, decorate),
                    "over a pass-through": (decorate, shapes.passthrough),
                }[place]
                if base.startswith("function (table"):
                    body = _forwarded_function()
                    for decorator in reversed(stack):
                        body = decorator(body)
                    return body
                return _context_build(base, stack)

            for args in METHOD_ARGS:
                yield (
                    f"{base}: {text}, {place} {sorted(args)}",
                    build,
                    args,
                    "read" if choice is None else "refused",
                    False,
                    takes_ctx,
                )


#: The forms of a class registered as a tool, and the function the page advises in its
#: place.
CLASS_FORMS = ("alone", "under a pass-through", "a function that builds it, in its place")


def class_tool() -> Iterator[tuple]:
    """A class registered as a tool: Pydantic AI validates the arguments against the
    signature of its constructor and calls the class. A dataclass, since Pydantic AI
    reads the parameters' types from the class's own annotations (it makes no tool of a
    class whose ``__init__`` alone is annotated); alone, and under a pass-through (``def
    wrapper(*args, **kwargs)``, named for the class with ``functools.wraps``); with
    ``table`` required, or every field with a default.

    The page: every member is refused; the kernel does not read a class as a callable.
    0.2.2 read such a tool by the signature Pydantic AI validates against. A function
    that takes the constructor's parameters and builds the object in its body, the form
    the page advises, is read, and is in the family as its read member."""
    for form, required in itertools.product(CLASS_FORMS, (True, False)):

        def build(form: str = form, required: bool = required) -> Any:
            if required:

                @dataclasses.dataclass
                class Lookup:
                    """Look a table up."""

                    table: str
                    limit: int = 10

                    def __post_init__(self) -> None:
                        shapes._rec(table=self.table, limit=self.limit)

                def lookup(table: str, limit: int = 10) -> str:
                    """Look a table up."""
                    Lookup(table, limit)
                    return "ok"

            else:

                @dataclasses.dataclass
                class Lookup:  # type: ignore[no-redef]
                    """Look a table up."""

                    table: str = "d0"
                    limit: int = 10

                    def __post_init__(self) -> None:
                        shapes._rec(table=self.table, limit=self.limit)

                def lookup(table: str = "d0", limit: int = 10) -> str:
                    """Look a table up."""
                    Lookup(table, limit)
                    return "ok"

            if form == "alone":
                return Lookup
            if form == "under a pass-through":
                return shapes.passthrough(Lookup)
            return lookup

        for args in METHOD_ARGS:
            yield (
                f"a class, {form}, {'table required' if required else 'every default'} "
                f"{sorted(args)}",
                build,
                args,
                "read" if form.startswith("a function") else "refused",
                False,
                False,
            )


class _Forwarding:
    """A class-based decorator that keeps the function in an attribute and names nothing it
    wraps: its ``__call__`` takes ``*args`` and ``**kwargs``."""

    def __init__(self, fn: Any) -> None:
        self.fn = fn

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self.fn(*args, **kwargs)


class _Named(_Forwarding):
    """The same decorator, named for what it calls (``functools.update_wrapper``)."""

    def __init__(self, fn: Any) -> None:
        super().__init__(fn)
        functools.update_wrapper(self, fn)


def _carried_function() -> Any:
    def purge(table: str, limit: int = 10, dry_run: bool = False) -> str:
        return shapes._rec(table=table, limit=limit, dry_run=dry_run)

    return purge


def _calling(target: Any) -> Any:
    def helper(*args: Any, **kwargs: Any) -> Any:
        return target(*args, **kwargs)

    return helper


def _carrying(target: Any) -> Any:
    """A ``functools.partial`` of a forwarding helper that carries ``target`` as its
    ``__wrapped__``, named for the tool: Pydantic AI reads the tool's signature through
    that name."""
    carried = functools.partial(_calling(target))
    carried.__wrapped__ = target  # type: ignore[attr-defined]
    carried.__name__ = carried.__qualname__ = "purge"  # type: ignore[attr-defined]
    return carried


def _behind(object_: Any) -> dict:
    """The forms of what a carried name leads to, around a class-based decorator
    ``object_`` over ``functools.partial(purge, dry_run=True)``."""

    def named_forwarder() -> Any:
        forwarder = _calling(object_)
        forwarder.__wrapped__ = object_  # type: ignore[attr-defined]
        return forwarder

    return {
        "the object": lambda: object_,
        "a functools.lru_cache of the object": lambda: functools.lru_cache(object_),
        "the object's bound __call__": lambda: object_.__call__,
        "a functools.partial of the object": lambda: functools.partial(object_),
        "a forwarder that names the object as __wrapped__": named_forwarder,
        "a forwarder named for another function": lambda: functools.wraps(_calling(None))(
            _calling(object_)
        ),
    }


#: The objects a carried name leads to.
CARRIED_OBJECTS: dict = {
    "a decorator that names nothing it wraps": _Forwarding,
    "a decorator named with functools.update_wrapper": _Named,
}
#: How many names carried by partials stand on the way to it.
CARRIED_LINKS = (1, 2)


def carried_name() -> Iterator[tuple]:
    """A ``functools.partial`` of a forwarding helper that carries, as ``__wrapped__``, a
    class-based decorator over ``functools.partial(purge, dry_run=True)`` (the tool, named
    ``purge``, is the partial): the decorator itself, a ``functools.lru_cache`` of it, its
    bound ``__call__``, a ``functools.partial`` of it, a forwarder that names it as
    ``__wrapped__`` and a forwarder named for another function; behind one carried name
    or a chain of two; the decorator naming nothing it wraps, or named for what it calls
    with ``functools.update_wrapper``. Called with what the model sends (``args``, an
    empty list for the helper's ``*args``, and ``table``).

    The page: a decorator that names nothing it wraps, reached through the names the
    partials carry, is refused with the gate's own reason for a callable object that
    names nothing it wraps, as 0.2.2 refused it; a forwarder named for another function
    stands between the name and the object, the object is not reached, and the tool is
    read, which is a limit the page states as open (``dry_run=True`` runs, judged
    without it). A decorator named for what it calls is read where Pydantic AI makes a
    tool of it (its bound ``__call__``, a forwarder named for another function; of the
    other forms it makes none), as 0.2.2 read it, and runs the ``dry_run`` the partial
    under it binds, which the signature shows as no parameter: that is the limit the
    page states for a value a ``functools.partial`` binds.

    Added after a review found that the first form of 0.2.3 read the members this page
    says are refused: that form dropped 0.2.2's walk of the carried names."""
    for (named, make), (form, _), links in itertools.product(
        CARRIED_OBJECTS.items(), _behind(None).items(), CARRIED_LINKS
    ):

        def build(make: Any = make, form: str = form, links: int = links) -> Any:
            target = _behind(make(functools.partial(_carried_function(), dry_run=True)))[form]()
            for _ in range(links):
                target = _carrying(target)
            return target

        reached = form != "a forwarder named for another function"
        refused = make is _Forwarding and reached
        yield (
            f"{named}, {form}, behind {links} carried name(s) ['args', 'table']",
            build,
            {"args": [], "table": "prod"},
            "refused" if refused else "read",
            not refused,
            False,
        )


#: The functions of the context-restating family, each taking the run context first:
#: ``name: (source of its parameters, whether a place left without a value by a wrapper
#: that drops the context has a default to run at)``.
RESTATED_BASES: dict = {
    "(ctx, table, limit=10)": ("ctx, table: str, limit: int = 10", True),
    "(ctx, table='d0', limit=10)": ("ctx, table: str = 'd0', limit: int = 10", True),
    "(ctx, table, *, limit=10)": ("ctx, table: str, *, limit: int = 10", True),
    "(ctx, table, limit)": ("ctx, table: str, limit: int", False),
    "(ctx, table, *, limit)": ("ctx, table: str, *, limit: int", False),
}
#: What the restating wrapper's body does with the context.
RESTATED_BODIES: dict = {
    "hands the context on": "ctx, table, limit",
    "drops the context": "table, limit",
}
#: Where the restating wrapper stands.
RESTATED_PLACES = ("alone", "under a pass-through", "over a pass-through")


def context_restating() -> Iterator[tuple]:
    """A ``functools.wraps`` wrapper that restates the parameters of a function that takes
    the run context first, the context's place with them (``def wrapper(ctx, table,
    limit=10)``), and either hands the context on or passes the judged values on without
    it; alone, under a pass-through and over one. Generated as
    ``tools/differential/openai_agents.py`` generates it for ``recusal-openai-agents``
    0.2.7, made a tool with ``takes_ctx=True``.

    The page: refused where a value a wrapper that drops the context leaves without a
    place has a default to run at (a positional default after the context, or a
    keyword-only one), whatever the body does: one that hands the context on is refused
    too, although it runs correctly (rule L of ``recusal`` 0.18.2). Read where none has,
    over a function that gives no parameter a default: the wrapper that hands the context
    on runs as judged, and the one that drops it fails the call with a ``TypeError``.
    0.2.2 read the members over a function whose parameters take no keyword-only one, and
    those that drop the context ran each judged value one place off."""
    for (base, (parameters, defaulted)), (body, hands), place in itertools.product(
        RESTATED_BASES.items(), RESTATED_BODIES.items(), RESTATED_PLACES
    ):
        own = parameters.replace(": str", "").replace(": int", "")
        keyword = ", *, " in parameters
        passed = hands if not keyword else hands.replace(", limit", ", limit=limit")
        if keyword and body == "drops the context":
            passed = "table, limit"  # by position: the keyword-only ``limit`` is left behind
        source = (
            f"def lookup({parameters}) -> str:\n"
            "    return shapes._rec(ctx=ctx, table=table, limit=limit)\n"
            "def restate(fn):\n"
            "    @functools.wraps(fn)\n"
            f"    def wrapper({own}):\n"
            f"        return fn({passed})\n"
            "    return wrapper\n"
        )

        def build(source: str = source, place: str = place) -> Any:
            scope: dict = {"functools": functools, "shapes": shapes}
            exec(source, scope)  # noqa: S102, source generated above from fixed parts
            body = scope["lookup"]
            if place == "over a pass-through":
                return scope["restate"](shapes.passthrough(body))
            made = scope["restate"](body)
            return shapes.passthrough(made) if place == "under a pass-through" else made

        calls = METHOD_ARGS if "limit=10" in base else ({"table": "t", "limit": 5},)
        for args in calls:
            yield (
                f"function {base}: a restating wrapper that {body}, {place} {sorted(args)}",
                build,
                args,
                "refused" if defaulted else "read",
                False,
                True,
            )


GRIDS: dict = {
    "restating": restating,
    "held": held,
    "held object": held_object,
    "held count": held_count,
    "named partial": named_partial,
    "naming forwarder": naming_forwarder,
    "class tool": class_tool,
    "carried name": carried_name,
    "context restating": context_restating,
}


def grids() -> Iterator[tuple]:
    """Every member of every family as ``(name, build, args, limit, takes_ctx, stated)``."""
    for family, members in GRIDS.items():
        for name, build, args, stated, limit, takes in members():
            yield f"{family}: {name}", build, args, limit, takes, stated


def counts() -> dict:
    per_base = {
        base: len(calls)
        * sum(len(DECORATORS) ** depth for depth in ((1, 2, 3) if base in DEEP else (1, 2)))
        for base, (_, calls) in BASES.items()
    }
    families = {family: sum(1 for _ in members()) for family, members in GRIDS.items()}
    return {
        "tool": TOOL,
        "ref": REF,
        "routes": list(ROUTES),
        "table": len(shapes.rows()),
        "decorators": len(DECORATORS),
        "bases": len(BASES),
        "stacks": sum(per_base.values()),
        "context_decorators": len(CONTEXT_DECORATORS),
        "context_bases": len(CONTEXT_BASES),
        "context": len(CONTEXT_BASES)
        * len(METHOD_ARGS)
        * sum(len(CONTEXT_DECORATORS) ** depth for depth in (1, 2)),
        "positional_bases": len(POSITIONAL_BASES),
        "positional": sum(len(calls) for calls in POSITIONAL_BASES.values())
        * sum(len(DECORATORS) ** depth for depth in (1, 2)),
        "grids": sum(families.values()),
        "families": families,
        "test_files": len(TESTS),
    }


# --- the two gates --------------------------------------------------------------------------


def load(ref: str) -> Any:
    """The released gate at ``ref`` and the gate of this checkout, with what of Pydantic
    AI a call is driven with; stops where either would come from anywhere else."""
    try:
        from pydantic_ai import Agent, RunContext, Tool
        from pydantic_ai.capabilities import Hooks
        from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
        from pydantic_ai.models.function import FunctionModel
    except ImportError as exc:
        raise SystemExit(
            f"Pydantic AI is not installed ({exc}); install the locked requirements: "
            f"python -m pip install --require-hashes -r {REQUIREMENTS}"
        ) from None
    import importlib.metadata

    directory = Path(tempfile.mkdtemp(prefix="recusal-pydantic-ai-before-"))
    atexit.register(shutil.rmtree, str(directory), ignore_errors=True)
    package = directory / BEFORE
    package.mkdir()
    for name in ("__init__.py", "_gate.py", "_audit.py"):
        shown = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"{ref}:{SOURCE}/{name}"],
            capture_output=True,
            check=False,
        )
        if shown.returncode != 0:
            raise SystemExit(
                f"git cannot show {SOURCE}/{name} at {ref}: "
                f"{shown.stderr.decode('utf-8', 'replace').strip()}"
            )
        (package / name).write_bytes(shown.stdout)
    sys.path.insert(0, str(directory))
    before = importlib.import_module(BEFORE)
    import recusal_pydantic_ai

    import recusal

    for module in (recusal, recusal_pydantic_ai):
        found = Path(module.__file__ or "").resolve()
        if ROOT not in found.parents:
            raise SystemExit(
                f"{module.__name__} was imported from {found}, not from this checkout "
                f"({ROOT}); this script tests the code beside it"
            )
    framework = types.SimpleNamespace(
        Agent=Agent,
        Tool=Tool,
        Hooks=Hooks,
        FunctionModel=FunctionModel,
        ModelResponse=ModelResponse,
        TextPart=TextPart,
        ToolCallPart=ToolCallPart,
        context=RunContext,
    )
    return (
        importlib.import_module(f"{BEFORE}._gate"),
        importlib.import_module("recusal_pydantic_ai._gate"),
        framework,
        {
            "pydantic-ai-slim": importlib.metadata.version("pydantic-ai-slim"),
            "recusal": recusal.__version__,
            "before": before.__version__,
            "now": recusal_pydantic_ai.__version__,
        },
    )


#: Pydantic AI, once :func:`load` has imported it.
_FRAMEWORK: Any = None
_LOOP: Any = None


def _loop() -> Any:
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
        atexit.register(_LOOP.close)
    return _LOOP


def _shown(value: Any) -> Any:
    """A value the innermost function recorded, with the run context as the table records
    one, and the tuple a function's ``*args`` receives as the list it was judged as
    (Pydantic AI validates ``*args`` as a list and hands the function its items)."""
    if isinstance(value, _FRAMEWORK.context):
        return "<ctx>"
    return list(value) if type(value) is tuple else value


def _recorded() -> list:
    return [{name: _shown(value) for name, value in ran.items()} for ran in shapes.RAN]


def make_tool(build: Any, takes_ctx: bool) -> Any:
    """The ``Tool`` Pydantic AI makes of a fresh tool, or the exception it raises for one
    it makes no tool of."""
    try:
        return _FRAMEWORK.Tool(build(), takes_ctx=takes_ctx, name=NAME)
    except Exception as refused:  # noqa: BLE001, Pydantic AI makes no tool of it
        return refused


def _model(args: dict, answers: list) -> Any:
    """A scripted model: one call of the tool with ``args``, then a final text. What it is
    told of the call on its second turn is put in ``answers``."""
    turns = {"n": 0}

    def respond(messages: list, info: Any) -> Any:
        turns["n"] += 1
        if turns["n"] == 1:
            part = _FRAMEWORK.ToolCallPart(tool_name=NAME, args=dict(args), tool_call_id="c1")
            return _FRAMEWORK.ModelResponse(parts=[part])
        for part in getattr(messages[-1], "parts", ()):
            if getattr(part, "tool_call_id", None) == "c1":
                answers.append((type(part).__name__, str(getattr(part, "content", ""))))
        return _FRAMEWORK.ModelResponse(parts=[_FRAMEWORK.TextPart(content="done")])

    return _FRAMEWORK.FunctionModel(respond)


def _attached(gate: Any, route: str, policy: Any) -> list:
    if gate is None:
        return []
    if route == "capability":
        return [gate.RecusalGate(policy)]
    return [_FRAMEWORK.Hooks(before_tool_execute=gate.recusal_before_tool_execute(policy))]


def drive(gate: Any, route: str, tool: Any, args: dict) -> tuple:
    """One call of ``tool`` through ``Agent.run`` on ``route``, on an agent ``gate``
    gates (no gate: the agent as it is), under a policy that allows every call:
    ``(refused, seen, raised, validated)``, the text the model was told for a call the
    policy was not asked of, what the policy was asked to judge, what the run raised, and
    whether the call reached the execute hooks at all."""
    seen: list = []
    answers: list = []

    def policy(_name: str, judged: dict) -> list:
        seen.append(copy.deepcopy(judged))
        return []

    agent = _FRAMEWORK.Agent(
        _model(args, answers), tools=[tool], capabilities=_attached(gate, route, policy)
    )
    del shapes.RAN[:], OWN[:]
    raised = None
    try:
        _loop().run_until_complete(agent.run("go"))
    except Exception as failed:  # noqa: BLE001, a run that fails
        raised = failed
    kind, text = answers[0] if answers else ("", "")
    if kind == "RetryPromptPart":
        return None, seen, raised, False
    if gate is not None and not seen and raised is None:
        return text, seen, raised, True
    return None, seen, raised, True


def outcome(gate: Any, route: str, build: Any, args: dict, takes_ctx: bool) -> tuple:
    """What a gate does with one call of a fresh tool: ``("not_a_tool", class)`` where
    Pydantic AI makes no tool of it, ``("not_validated",)`` where its validation answers
    the call before any hook, ``("refused", reason)`` where the policy was not asked, and
    otherwise ``("read", judged, ran)``, where ``ran`` is what the tool then did."""
    tool = make_tool(build, takes_ctx)
    if isinstance(tool, Exception):
        return ("not_a_tool", type(tool).__name__)
    refused, seen, raised, validated = drive(gate, route, tool, args)
    if not validated:
        return ("not_validated",)
    if not seen:
        if refused is None:
            return ("refused", f"the run raised {type(raised).__name__}")
        return ("refused", refused)
    return ("read", seen[0], ran(raised))


def ran(raised: Optional[BaseException]) -> tuple:
    """What the tool just called did: the class of what it raised, or what its innermost
    function ran with and what a wrapper's own parameter ran with."""
    if raised is not None:
        return ("raises", type(raised).__name__)
    return ("ran", copy.deepcopy(_recorded()), copy.deepcopy(OWN))


def ungated(route: str, build: Any, args: dict, takes_ctx: bool) -> tuple:
    """What a fresh tool does when Pydantic AI runs the same call on an agent that is not
    gated."""
    tool = make_tool(build, takes_ctx)
    _refused, _seen, raised, _validated = drive(None, route, tool, copy.deepcopy(args))
    return ran(raised)


def _same(left: Any, right: Any) -> bool:
    """Equal, and of the same type all the way down."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(_same(left[k], right[k]) for k in left)
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(map(_same, left, right))
    return bool(left == right)


def how_it_ran(judged: dict, did: tuple) -> str:
    """``runs_as_judged`` where the innermost function ran every value of ``judged``
    under its name and nothing else but what the stack binds itself, and no wrapper of
    the generated sets ran a parameter of its own; ``raises`` where the call raised;
    ``runs_otherwise`` for anything else."""
    if did[0] == "raises":
        return "raises"
    _, recorded, own = did
    if not recorded or own:
        return "runs_otherwise"
    last = dict(recorded[-1])
    values = set(map(repr, judged.values()))
    named = all(name in last and last[name] == value for name, value in judged.items())
    rest = all(repr(value) not in values for name, value in last.items() if name not in judged)
    return "runs_as_judged" if named and rest else "runs_otherwise"


def reason_class(reason: str) -> str:
    """The cause a reason gives, as a class: the reason without the frame the gate puts
    before it (``Recusal refused `t`: ``), every name it quotes replaced by ``*`` and a
    list of names by one, cut at the kernel's closing note on a plain function and at
    700 characters. That is the first sentences of the kernel's text, which tell its rules
    apart: the rules for a method's object past a wrapper open with the same words and
    differ after them."""
    cause = reason.split(": ", 1)[-1]
    cause = cause.split(" A plain function that calls the refused one", 1)[0]
    cause = re.sub(r"`[^`]*`", "`*`", cause)
    cause = re.sub(r"`\*`(, `\*`)+", "`*`", cause)
    return cause[:700]


#: Every cause a call of the generated sets is newly refused for, as
#: :func:`reason_class` gives it, with the family the package page lists it under. A
#: call newly refused for any other cause is a finding
#: (``newly_refused_by_a_cause_the_page_does_not_list``): the page's list is then
#: incomplete. The match is exact, on the whole class.
CAUSES: dict = {
    "a wrapper on the way to the function this tool runs names a positional parameter of its own, and the framework passes an argument by position ahead of the judged values, into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands that argument on, or passes those values on by position without that argument, cannot be read from its signature: in the second case each value runs one parameter off for each argument left out (the first as `*` where one is), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands that argument on is refuse": "context restating: a restating wrapper over the run context past which a keyword-only default is left",
    "a wrapper on the way to the function this tool runs names a positional parameter of its own, and the framework passes an argument by position ahead of the judged values, into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands that argument on, or passes those values on by position without that argument, cannot be read from its signature: in the second case each value runs one parameter off for each argument left out (the first as `*` where one is), and `*`, which has a default, runs at it, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands that argument on is refused too, although it runs corre": "context restating: a restating wrapper over the run context past which a default is left",
    "a callable on the way holds a second wrapper (in its closure, a global its code names or an attribute of an object) that names what it wraps as `*`, takes in its leading places `*`, the function's own names for the arguments bound on the way (the object of a method, the positional arguments of a `*`, the arguments a framework passes ahead of the judged ones), and names parameters after them itself (`*`). Whether that wrapper hands the bound arguments on, or passes those values on without them, so that each runs one parameter off, cannot be read from its signature, so the tool is refused, whichever it does; one that hands them on is refused too, although it runs correctly, and so is a decorat": "held: a held wrapper that takes a bound argument by name",
    "a callable on the way holds a wrapper that names what it wraps as `*` and is called through a `*` that is not a function written in Python (one implemented in C, a `*`, another callable object), so its parameters cannot be read from a code object and whether it takes the place of an argument bound on the way cannot be told. Remove the cause from the wrapper the decorator holds: give it no parameter of its own (pass such a value explicitly in its body, and take the object of a method in `*` with the rest), give it the tool's parameters in the tool's order or as keyword-only ones, and hold no single-dispatch function, weak proxy or cache named again on its way to the function; or register the ": "held object: a `__call__` that is not a plain method",
    "a callable on the way holds, or its code names, more callables than the kernel reads in one walk (512), so what a call to it runs cannot be told; register the function itself, without that decorator.": "held count: more than the kernel reads",
    "a class is not inspected as a callable. Register the function itself as the tool, with annotations `*` resolves, and without the callable that could not be read on the way to it; for a callable object, a function with the code of its `*` in its own body.": "class tool: a class registered as the tool",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands the object on, or passes those values on by position without it, cannot be read from its signature: in the second case each value runs one parameter off (the first as `*`), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands the object on is refused too, although it runs correctly. Write the decorator's wrapper with `*` and `*` after the objec": "restating: a method decorator past which a keyword-only default is left",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and a call can pass values on by position after it (none). Whether the wrapper hands the object on, or passes those values on by position without it, cannot be read from its signature: in the second case each value runs one parameter off (the first as `*`), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands the object on is refused too, although it runs correctly. Write the decorator's wrapper with `*` and `*` after the obje": "restating: a method decorator past which a keyword-only default is left",
    "a function the call reaches takes `*` in a way the tool does not show (a wrapper that adds a parameter of its own, or takes or reorders the function's), so it could run with a value no policy judged; a wrapper must take only `*` and `*`, or the very parameters the tool shows, in its order and with its kinds.": "naming forwarder: a wrapper that names a parameter and forwards the rest",
}


def listed_cause(reason: str) -> Optional[str]:
    """The words the page lists the cause of ``reason`` under, or None."""
    listed = CAUSES.get(reason_class(reason))
    return None if listed is None else str(listed)


@dataclasses.dataclass(frozen=True)
class Condition:
    """A condition the package page states a family newly refused under: ``words``, as
    the page has them (``tests/test_differential_pydantic_ai.py`` holds the page to
    each), and which calls of the generated sets meet it: the rows of the table it names,
    and the stacks over one of ``bases`` that hold one of ``decorators`` (an entry
    ``"a+b"`` is met by a stack that holds both, ``a`` outside ``b``, as a name gives
    them, outermost first)."""

    family: str
    words: str
    bases: tuple = ()
    decorators: tuple = ()
    rows: tuple = ()

    def met_by(self, name: str) -> bool:
        base, decorators = shape(name)
        if not decorators:
            return base in self.rows
        return base in self.bases and any(
            _in_order(tuple(entry.split("+")), decorators) for entry in self.decorators
        )


def _in_order(wanted: tuple, decorators: tuple) -> bool:
    """Whether ``decorators`` holds each of ``wanted``, in that order, outermost first."""
    rest = iter(decorators)
    return all(name in rest for name in wanted)


def shape(name: str) -> tuple:
    """The base and the decorators of a call of the generated stacks, from its name
    (``method: handon(passthrough(f)) ['limit', 'table']``), or a row's name and none."""
    if ": " not in name:
        return name, ()
    base, rest = name.split(": ", 1)
    return base, tuple(re.findall(r"(\w+)\(", rest.split(" [", 1)[0]))


_METHODS = (
    "method",
    "method, required limit",
    "method, keyword-only limit",
    "method, every default",
    "class method",
    "method, None default",
)
_FUNCTIONS = ("function", "function, required sql", "function, None default")
_CONTEXT_FUNCTIONS = (
    "function, context first",
    "function, context first, every default",
    "function, context first, keyword-only limit",
)
_HELD_OBJECTS = ("held_static_call", "held_static_call_own_option")

#: For each family, the conditions the page states it newly refused under. A call of the
#: table, the stacks, the stacks over a run context or over a positional-only parameter
#: that is newly refused for a cause of a family, and meets none of that family's
#: conditions here, is a finding (``newly_refused_where_the_page_states_no_condition``):
#: the page then does not say that the shape is refused. A member of the families' own
#: grids carries what the page says of it, and is held to that instead.
CONDITIONS: tuple = (
    Condition(
        "restating",
        "over a method, refused where a parameter of the method has a default, also when "
        "restated exactly",
        _METHODS,
        (
            "named_drop",
            "named_handon",
            "kwonly_drop",
            "kwonly_handon",
            "mixed_drop",
            "cached_named_drop",
            "another_default",
            "method_restating_without_defaults",
            "method_leaving_one_out",
            "method_reordered",
        ),
        ("transfer-open",),
    ),
    Condition(
        "restating",
        "is refused for this cause too where a class-based decorator lies between it and a "
        "method with a keyword-only default",
        ("method, keyword-only limit",),
        ("first_named_forward+class_based",),
    ),
    Condition(
        "held",
        "a method decorator whose wrapper calls a second wrapper of the method that it holds "
        "in its closure or in a module global its code names",
        _METHODS + ("method, positional-only table",),
        ("held_under_plain", "held_handon_under_plain", "held_two_deep"),
        ("held-under-plain", "held-handon-under-plain", "held-two-deep"),
    ),
    Condition(
        "held",
        "whose code names a module global `functools.wraps` function that takes the context "
        "first and names a parameter after it",
        _CONTEXT_FUNCTIONS,
        ("ctx_names_a_helper",),
        ("ctx-names-a-helper",),
    ),
    Condition(
        "held",
        "So is a method whose own code, under a decorator, names a module global "
        "`functools.wraps` function that takes `self` first and names a parameter after it",
        rows=("innermost-names-held",),
    ),
    Condition(
        "held object",
        "where an argument is bound on the way or passed ahead of the judged values: on a method,",
        _METHODS + ("method, positional-only table",),
        _HELD_OBJECTS,
        ("held-object-with-a-non-plain-call",),
    ),
    Condition(
        "held object",
        "on a function or a method that takes the run context first, which Pydantic AI "
        "passes ahead of them",
        CONTEXT_BASES,
        _HELD_OBJECTS,
    ),
    Condition(
        "held object",
        "and on a plain function with a class-based decorator in the same stack",
        _FUNCTIONS + ("function, positional-only sql",),
        # in the same stack: over the held object or under it
        tuple(f"class_based+{held}" for held in _HELD_OBJECTS)
        + tuple(f"{held}+class_based" for held in _HELD_OBJECTS),
    ),
    Condition(
        "held count",
        "on a method or under a class-based decorator",
        rows=("held-600-callables", "held-past-the-bound"),
    ),
    Condition(
        "naming forwarder",
        "a wrapper that names the first parameter of the function and forwards the rest, "
        "`def wrapper(table, **kwargs)`",
        rows=("free-first-named-forward-required",),
    ),
    Condition(
        "naming forwarder",
        "and `def wrapper(ctx, *args, **kwargs)` over a function or a method that takes the "
        "run context first, under the function's name for that place or another",
        _CONTEXT_FUNCTIONS,
        ("handon", "forget_self", "as_this", "ctx_named", "ctx_named_otherwise", "ctx_forgotten"),
        ("ctx-named", "ctx-named-otherwise", "ctx-forgotten"),
    ),
    Condition(
        "naming forwarder",
        "Over a method, so too a wrapper that names the object and the parameter after it and "
        "forwards the rest",
        _METHODS,
        ("first_named_forward",),
    ),
    Condition(
        "naming forwarder",
        "Over a function that takes the run context first, so too a wrapper that takes the "
        "context's place under another name than the function's and names parameters after "
        "it",
        _CONTEXT_FUNCTIONS,
        (
            "first_named_forward",
            "named_drop",
            "named_handon",
            "cached_named_drop",
            "method_restating_without_defaults",
            "mixed_drop",
        ),
    ),
    Condition(
        "context restating",
        "Refused by rule L of `recusal` 0.18.2 where a value a wrapper that drops the context "
        "leaves without a place has a default to run at",
        _CONTEXT_FUNCTIONS,
        ("ctx_restating_handon", "ctx_restating_drop"),
        ("ctx-restating-drop", "ctx-restating-handon"),
    ),
)


def stated_condition(name: str, family: str) -> Optional[Condition]:
    """The first condition of ``family`` the call ``name`` meets, or None."""
    for condition in CONDITIONS:
        if condition.family == family and condition.met_by(name):
            return condition
    return None


def differential(gates: tuple, route: str, tools: Iterator[tuple], show: int, listed: bool) -> dict:
    old, new = gates[0], gates[1]
    tally: Counter = Counter()
    newly: Counter = Counter()
    causes: Counter = Counter()
    shown: Counter = Counter()

    def finding(kind: str, name: str, before: tuple, now: tuple) -> None:
        tally[kind] += 1
        shown[kind] += 1
        if shown[kind] <= show:
            print(f"{kind} [{route}]: {name}: before {before!r}; now {now!r}", file=sys.stderr)

    for name, build, args, limit, takes, *stated in tools:
        tally["calls"] += 1
        before = outcome(old, route, build, args, takes)
        if before[0] in ("not_a_tool", "not_validated"):
            # Pydantic AI makes no tool of it, or answers the call before any hook: it
            # reaches neither gate
            tally[before[0]] += 1
            continue
        now = outcome(new, route, build, args, takes)
        if stated and now[0] != stated[0]:
            finding("family_not_as_stated", name, before, now)
        if now[0] == "read":
            plain = ungated(route, build, args, takes)
            if not _same(plain, now[2]):
                finding("ran_otherwise_than_with_no_gate", name, ("ungated", plain), now)
        if before[0] == "refused":
            if now[0] == "refused":
                tally["refused_by_both"] += 1
            else:
                finding("refused_then_read", name, before, now)
            continue
        if now[0] == "refused":
            tally["read_then_refused"] += 1
            runs = how_it_ran(before[1], before[2])
            newly[runs] += 1
            causes[f"{runs}: {reason_class(now[1])}"] += 1
            cause = listed_cause(now[1])
            if cause is None:
                finding("newly_refused_by_a_cause_the_page_does_not_list", name, before, now)
            elif not stated and stated_condition(name, cause.split(":", 1)[0]) is None:
                finding("newly_refused_where_the_page_states_no_condition", name, before, now)
            if listed:
                print(f"read_then_refused [{route}] [{runs}] {name}: {reason_class(now[1])}")
            continue
        if not _same(before[1], now[1]):
            finding("judged_otherwise", name, before, now)
            continue
        if not _same(before[2], now[2]):
            finding("ran_otherwise_than_before", name, before, now)
            continue
        tally["read_by_both"] += 1
        runs = how_it_ran(now[1], now[2])
        if runs != "runs_as_judged":
            tally[f"read_by_both_{runs}"] += 1
        if runs == "runs_otherwise" and not limit:
            finding("read_by_both_runs_otherwise_outside_the_stated_limits", name, before, now)
    return {**dict(tally), "newly_refused": dict(newly), "newly_refused_by_cause": dict(causes)}


# --- the adapter's own tests ----------------------------------------------------------------


class Watch:
    """A pytest plugin: each time a test's call is put to this gate's ``_with_defaults``
    (both forms of the gate ask it on every call, and the tests ask it directly), the
    released gate's ``_with_defaults`` is asked the same question first, of the same run
    context, tool name and a copy of the arguments: refused, or read and completed to
    which arguments. Asking runs nothing of a tool.

    Where a test has replaced a name of this gate's module, this gate answers as the test
    left it and the released gate does not: a refusal given then is one the test forced.
    It counts among the newly refused, and apart as
    ``read_then_refused_forced_by_the_test``. A question either gate raises for is
    counted as ``not_compared``."""

    def __init__(self, gates: tuple, show: int, listed: bool) -> None:
        self.old, self.new = gates[0], gates[1]
        self.real = self.new._with_defaults
        self.show, self.listed = show, listed
        self.node = ""
        self.tally: Counter = Counter()
        self.newly: Counter = Counter()
        self.failed: list = []
        self.findings: list = []
        self.forced: set = set()
        import recusal_pydantic_ai._audit as audited

        self.audited = audited

        @functools.wraps(self.real)
        def with_defaults(ctx: Any, tool_name: str, args: Any) -> Any:
            return self.watched(ctx, tool_name, args)

        self.new._with_defaults = with_defaults
        self.audited._with_defaults = with_defaults
        # the module as the package has it: a test that replaces a name of it makes the
        # gate answer otherwise than it would
        self.names = {k: v for k, v in vars(self.new).items() if k != "_with_defaults"}

    def replaced(self) -> bool:
        now = vars(self.new)
        return any(now.get(name) is not value for name, value in self.names.items())

    def watched(self, ctx: Any, tool_name: str, args: Any) -> Any:
        try:
            completed, why = self.old._with_defaults(ctx, tool_name, copy.copy(args))
            before: tuple = ("refused",) if why is not None else ("read", completed)
        except Exception:  # noqa: BLE001, a question that cannot be put is not compared
            before = ("not_compared",)
        now: tuple = ("not_compared",)
        try:
            result = self.real(ctx, tool_name, args)
            now = ("refused",) if result[1] is not None else ("read", result[0])
            return result
        finally:
            self.note(before, now, tool_name)

    def note(self, before: tuple, now: tuple, name: Any) -> None:
        self.tally["calls"] += 1
        if "not_compared" in (before[0], now[0]):
            self.tally["not_compared"] += 1
            return
        kind = {
            ("refused", "refused"): "refused_by_both",
            ("refused", "read"): "refused_then_read",
            ("read", "refused"): "read_then_refused",
            ("read", "read"): "read_by_both",
        }[(before[0], now[0])]
        if kind == "read_by_both" and not _same(before[1], now[1]):
            if self.replaced():
                self.tally["judged_otherwise_forced_by_the_test"] += 1
            else:
                self.tally["judged_otherwise"] += 1
                self.findings.append(f"judged_otherwise: {self.node} ({str(name)[:40]})")
            return
        self.tally[kind] += 1
        if kind == "read_then_refused":
            self.newly[(self.node, str(name)[:40])] += 1
            if self.replaced():
                self.tally["read_then_refused_forced_by_the_test"] += 1
                self.forced.add(self.node)
        elif kind == "refused_then_read":
            if self.replaced():
                self.tally["refused_then_read"] -= 1
                self.tally["refused_then_read_forced_by_the_test"] += 1
            else:
                self.findings.append(f"{kind}: {self.node} ({str(name)[:40]})")

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        self.node = nodeid.split("::", 1)[-1]

    def pytest_runtest_logreport(self, report: Any) -> None:
        if report.failed:
            self.failed.append(report.nodeid)

    def done(self) -> dict:
        """Put the gate back, print what was kept (pytest holds a test's own output
        back, so nothing is printed while one runs), and give the counts."""
        self.new._with_defaults = self.real
        self.audited._with_defaults = self.real
        for line in self.findings[: self.show]:
            print(line, file=sys.stderr)
        for line in self.failed[: self.show]:
            print(f"a test fails under the watch: {line}", file=sys.stderr)
        if self.listed:
            for (node, name), times in sorted(self.newly.items()):
                print(f"read_then_refused {node} ({name}) x{times}")
        return {
            **dict(self.tally),
            "tests_that_fail": len(self.failed),
            "newly_refused_tests": len({node for node, _ in self.newly}),
            "newly_refused_tests_forced_by_the_test": len(self.forced),
        }


def own_tests(gates: tuple, show: int, listed: bool) -> dict:
    import pytest

    watch = Watch(gates, show, listed)
    try:
        with contextlib.redirect_stdout(sys.stderr):  # the one JSON line stays alone
            pytest.main(
                ["-q", "-p", "no:cacheprovider", "--no-header"]
                + [str(ROOT / path) for path in TESTS if (ROOT / path).is_file()],
                plugins=[watch],
            )
    finally:
        found = watch.done()
    return found


#: The counts that are findings, in any set.
FINDINGS = (
    "refused_then_read",
    "judged_otherwise",
    "ran_otherwise_than_before",
    "ran_otherwise_than_with_no_gate",
    "read_by_both_runs_otherwise_outside_the_stated_limits",
    "family_not_as_stated",
    "newly_refused_by_a_cause_the_page_does_not_list",
    "newly_refused_where_the_page_states_no_condition",
    "tests_that_fail",
)

#: The sets compared through each entry point.
PARTS = ("table", "stacks", "context", "positional", "grids")


def run(ref: str, show: int, listed: bool, tests: bool, deep: bool) -> dict:
    global _FRAMEWORK
    gates = load(ref)
    _FRAMEWORK = gates[2]
    summary: dict = {"tool": TOOL, "ref": ref, "versions": gates[3]}
    for route in ROUTES:
        if listed:
            print(f"== {route}")
        generated = stacks() if deep else (s for s in stacks() if s[0].count("(") <= 2)
        summary[route] = {
            "table": differential(gates, route, table(), show, listed),
            "stacks": differential(gates, route, generated, show, listed),
            "context": differential(gates, route, context(), show, listed),
            "positional": differential(gates, route, positional(), show, listed),
            "grids": differential(gates, route, grids(), show, listed),
        }
    if tests:
        if not deep:
            raise SystemExit("--shallow is for the table and the stacks: pass --skip-tests")
        summary["tests"] = own_tests(gates, show, listed)
    parts = [summary[route][part] for route in ROUTES for part in PARTS]
    parts += [summary["tests"]] if tests else []
    summary["findings"] = sum(part.get(kind, 0) for part in parts for kind in FINDINGS)
    return summary


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare the released recusal-pydantic-ai with the code in this checkout on "
            "the shared table of decorator shapes, on generated decorator stacks, on the "
            "families the package page states and on every call its own tests put to the "
            "gate. Prints one JSON line of counts; exits 1 if the released gate refused a "
            "tool this one reads."
        ),
        epilog="See the top of this file for what each count is.",
    )
    parser.add_argument(
        "--count",
        action="store_true",
        help="print how many calls there are and run nothing (needs no framework)",
    )
    parser.add_argument(
        "--summary", action="store_true", help="print the line of counts and nothing else"
    )
    parser.add_argument(
        "--list", action="store_true", help="print every call this gate newly refuses"
    )
    parser.add_argument(
        "--ref", default=REF, metavar="REF", help=f"the released gate's git ref (default {REF})"
    )
    parser.add_argument(
        "--skip-tests", action="store_true", help="leave the adapter's own test files out"
    )
    parser.add_argument(
        "--shallow",
        action="store_true",
        help="stacks of one and two decorators only (a quick look; needs --skip-tests)",
    )
    parser.add_argument(
        "--show", type=int, default=5, metavar="N", help="findings to print per kind (default 5)"
    )
    options = parser.parse_args(argv)
    if options.count:
        print(json.dumps(counts()))
        return 0
    summary = run(
        options.ref,
        0 if options.summary else options.show,
        options.list,
        not options.skip_tests,
        not options.shallow,
    )
    print(json.dumps(summary))
    return 1 if summary["findings"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit as stop:
        if isinstance(stop.code, str):
            print(stop.code, file=sys.stderr)
            sys.exit(2)
        raise
