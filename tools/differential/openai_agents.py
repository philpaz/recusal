"""Compare ``recusal-openai-agents`` as released (0.2.5) with the code in this checkout,
call by call: which decorated function tools each one refuses, what each judges for the
ones it reads, and what the tool then runs.

    python tools/differential/openai_agents.py --count      # how many; needs no SDK
    python tools/differential/openai_agents.py --summary    # run them all; one line
    python tools/differential/openai_agents.py              # the same, findings shown
    python tools/differential/openai_agents.py --list       # every newly refused call
    python tools/differential/openai_agents.py --skip-tests # table, stacks and grids only

Why. 0.2.5 asked the kernel's walk whether a decorated tool can be judged and refused
two more shapes by rules of its own: a wrapper that names a parameter otherwise than the
tool declares it, and a method or a positional ``functools.partial`` over a wrapper of a
function whose leading parameter is not named ``self`` or ``cls``. From 0.2.6 the kernel
does all of that (``recusal.invocation.judged_parameters``, asked by position, with one
leading argument where the SDK passes its run context). A move like that must not read
a tool the release before it refused. 0.2.7 asks the same question of ``recusal``
0.18.2, whose rule L refuses a wrapper that restates the parameters of a function that
takes the run context first (the context-restating family).

What it does. The released gate is read out of git at the tag ``--ref`` names (default
``recusal-openai-agents-v0.2.5``) into a temporary directory and imported under another
name, beside the gate of this checkout, both on the kernel of this checkout and the
installed ``openai-agents``. Each call below is put to both gates through the SDK's real
entry points, on a fresh tool for each: the tool is made a ``FunctionTool`` by the SDK's
own ``function_tool``, put on an ``Agent``, the agent is gated (``gated_agent``), and a
scripted model (``agents.testing.ScriptedModel``) proposes the one call, through
``Runner.run`` (``run``) and through ``Runner.run_streamed`` (``streamed``). The policy
allows every call and records what it was asked to judge. No model, no network. The
sets:

- ``table``: every row of ``tests/conformance/shapes.py``, the kernel's shared table.
  A row with a leading argument takes the SDK's run context there
  (``RunContextWrapper``).
- ``stacks``: every stack of one and two decorators from ``DECORATORS`` (the table's own
  and the ones ``tools/differential/google_adk.py`` defines, which import no framework)
  over each function of ``BASES`` (methods and functions), and every stack of three
  over the two bases of ``DEEP``, each called twice: with every parameter given, and
  with ``limit`` left out, which the SDK fills from the default. Generated in a fixed
  order, nothing random.
- ``context``: every stack of one and two decorators from ``CONTEXT_DECORATORS`` (those
  of ``DECORATORS``, the table's four that name a run context, and two that restate
  the function's parameters with the context's place, one handing the context on and
  one dropping it) over each function of ``CONTEXT_BASES``, which take the SDK's run
  context first, called the same two ways.
- ``positional``: every stack of one and two decorators from ``DECORATORS`` over each
  function of ``POSITIONAL_BASES``, a method and a plain function with a
  positional-only parameter, which the SDK passes by position.
- ``grids``: the families of decorators the package page states as newly refused or as
  read, each generated in full (``GRIDS``): every combination of the choices a member
  of the family has. Each member carries what the page says of it, ``refused`` or
  ``read``, and ``family_not_as_stated`` counts a member for which that is untrue: a
  finding. The page states a family once, and this is what holds the statement to
  every member of it.
- ``tests``: every tool the adapter's own test files put to the gate (``_tool_refusal``,
  which ``gate_tools`` asks when a tool is gated and the guardrail asks again on every
  call), watched while they run under pytest in this process: each time, the released
  gate is asked the same question of the same tool. The verdict alone is compared
  there.

A tool the SDK makes no ``FunctionTool`` of (``function_tool`` raises for it: a
``functools.partial``, a callable object that carries ``__wrapped__``) reaches neither
gate. It is counted as ``not_a_tool`` and compared no further.

What is counted, for each set:

- ``refused_then_read``: the released gate refused the call and this one reads it. A
  finding: the exit status is 1 if there is one.
- ``judged_otherwise``: both read the tool, and the arguments this one hands the policy
  are not, name for name, value for value and type for type, the released gate's. A
  finding.
- ``ran_otherwise_than_before``: both read the tool and judged the same, and what the
  tool then did differs (what its innermost function ran with, what a wrapper's own
  parameter ran with, or the class of what it raised). A finding.
- ``ran_otherwise_than_with_no_gate``: this gate reads the tool, and what the tool
  did under it is not what a fresh one does when the SDK runs the same call on an
  agent that is not gated. A finding: the gate changed what the SDK passes. (What the
  policy judged is held to what the tool ran by the counts below.)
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
- ``refused_by_both`` and ``not_a_tool``.

What it does not show. It compares two gates on these tools and no others; zero findings
is not a proof about a decorator that is not in the lists. A parameter of its own that
a wrapper of the TABLE's runs is not seen by the ``runs_as_judged`` count (one row has
one, ``held-object-with-a-non-plain-call``, its ``mode``). The tools the adapter's own
tests put to the gate are compared for the verdict alone, not for what is judged or
run, and the ones for which either gate cannot be asked are counted as not compared.

Exit status: 0 with no finding, 1 with any, 2 if the SDK or git is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# ``tools/differential/openai.py`` stands beside this file, and the Agents SDK imports
# the OpenAI SDK: run as a script, this file's own directory leads ``sys.path`` and
# ``import openai`` would find that file. The directory is taken off the path before
# anything is imported by that name.
sys.path[:] = [entry for entry in sys.path if not entry or Path(entry).resolve() != HERE]
if "" in sys.path and Path.cwd().resolve() == HERE:
    sys.path.remove("")

import argparse  # noqa: E402
import asyncio  # noqa: E402
import atexit  # noqa: E402
import contextlib  # noqa: E402
import copy  # noqa: E402
import functools  # noqa: E402
import importlib  # noqa: E402
import importlib.util  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
from collections import Counter  # noqa: E402
from typing import Any, Iterator, Optional  # noqa: E402

TOOL = "tools/differential/openai_agents.py"
REQUIREMENTS = "requirements/adapter-openai-agents.txt"
REF = "recusal-openai-agents-v0.2.5"
SOURCE = "adapters/openai-agents/src/recusal_openai_agents"
BEFORE = "recusal_openai_agents_before"
TESTS = (
    "tests/test_openai_agents_gate.py",
    "tests/test_openai_agents_audit.py",
    "tests/test_reading_conformance_openai_agents.py",
)
ROUTES = ("run", "streamed")
#: The name every tool is registered under.
NAME = "t"

for entry in (ROOT / "tests", ROOT / "adapters" / "openai-agents" / "src", ROOT):
    sys.path.insert(0, str(entry))

from conformance import shapes  # noqa: E402


def _sibling(file: str) -> Any:
    """A script beside this one, loaded by its path: ``google_adk.py`` for the decorators
    and functions of its generated stacks, ``openai.py`` for the generators of the
    families both pages state. Neither imports a framework at its top."""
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
    """Every generated stack as ``(name, build, args, limit)``, in a fixed order;
    ``limit`` says whether it holds a decorator of :data:`LIMITS`."""
    for name, build, args, limit, _filled in _STACKS.stacks():
        yield name, build, args, limit


# --- the run context the SDK passes first ---------------------------------------------------


def _context_type() -> Any:
    """The annotation the SDK reads a run context by (``RunContextWrapper[Any]``). The
    SDK is imported here and not at the top, so that the counts need none."""
    from agents import RunContextWrapper

    return RunContextWrapper[Any]


def taking_the_context(tool: Any, name: str = "ctx") -> Any:
    """``tool``, with the parameter ``name`` of every plain function on its
    ``__wrapped__`` chain annotated as the SDK's run context: the SDK reads a first
    parameter as its context by that annotation and by nothing else. The annotations of
    a ``functools.wraps`` wrapper are the wrapped function's own dictionary up to Python
    3.13, and each function is annotated all the same."""
    context = _context_type()
    link, seen = tool, 0
    while link is not None and seen < 64:
        function = getattr(link, "__func__", link)
        if isinstance(function, types.FunctionType):
            function.__annotations__[name] = context
        link, seen = getattr(function, "__wrapped__", None), seen + 1
    return tool


#: The arguments of the rows the table gives none. The table has them refused by name,
#: and this route, which does not ask by name, reads them, so a call must fill them: with
#: none, the SDK's own validation fails and neither gate is asked to read the tool.
TABLE_ARGS: dict = {"plain-method (self, x, /, y=1)": {"x": "v", "y": 2}}


def table() -> Iterator[tuple]:
    for row in shapes.rows():
        args = TABLE_ARGS.get(row.name, row.args)
        if row.leading:

            def build(row: Any = row) -> Any:
                return taking_the_context(row.build())

            yield row.name, build, args, bool(row.limit)
        else:
            yield row.name, row.build, args, bool(row.limit)


#: The decorators of the stacks over a function that takes the SDK's run context first:
#: every decorator of :data:`DECORATORS`, and the table's four that name a run context.
def ctx_restating_handon(fn: Any) -> Any:
    """Restates a function that takes the run context first, and hands the context on."""

    @functools.wraps(fn)
    def w(ctx, table, limit=10):  # type: ignore[no-untyped-def]
        return fn(ctx, table, limit)

    return w


def ctx_restating_drop(fn: Any) -> Any:
    """Restates a function that takes the run context first, and passes the judged values
    on without the context: each runs one place off. Read by 0.2.5 and 0.2.6, and refused
    since 0.2.7 over a function whose place left without a value has a default (the
    context-restating family)."""

    @functools.wraps(fn)
    def w(ctx, table, limit=10):  # type: ignore[no-untyped-def]
        return fn(table, limit)

    return w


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
    taking_the_context(body)
    for decorator in reversed(stack):
        body = decorator(body)
    if base == "method, context first":
        return type("Tools", (shapes.Holder,), {"purge": body})().purge
    return body


#: The functions that take the SDK's run context first, which the SDK passes by position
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
                    yield f"{name} {sorted(args)}", made, args, limit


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


#: The functions with a positional-only parameter, which the SDK passes by position.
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
                    yield f"{name} {sorted(args)}", made, args, limit


# --- the families the package page states ---------------------------------------------------
#
# Each family below is generated in full: every combination of the choices a member has.
# A member is ``(name, build, args, stated, limit)``: ``stated`` is what the package page
# says of it, ``"refused"`` or ``"read"``, by the one sentence the page has for the
# family, written here as a rule over the member's choices (never over the gate's
# answer); ``limit`` says whether it stands under a limit the page states as open.

#
# Four families are generated by ``tools/differential/openai.py``, member for member
# as ``recusal-openai``'s page states them, and what that page says of each member is
# what this page says of it: the restating wrappers, the held wrappers, the held objects
# and the held counts. A member the SDK makes no ``FunctionTool`` of reaches neither
# gate and is counted as ``not_a_tool``; the page states a family of the tools in it.


def named_partial() -> Iterator[tuple]:
    """A ``functools.partial`` on the way to the function, generated as
    ``tools/differential/openai.py`` generates it: named for the function with
    ``functools.wraps`` or ``functools.update_wrapper`` or not named; alone, under a
    pass-through that names it as what it wraps, over one, and held in the closure of a
    pass-through that does not name it; over plain functions, over a method's function
    (under a decorator that hands the object on) and over a bound method. The SDK makes
    no tool of a partial that is itself what ``function_tool`` is given, so the members
    that reach a gate are the ones under a wrapper or under a method.

    The page: a partial that carries ``__wrapped__`` (named for the function) and that a
    wrapper on the way names as what it wraps, or that stands under a method decorator,
    is read only where it binds nothing and is of a plain function or of a bound method.
    One that binds a value, by position or by keyword, is refused, and so is every one
    of a method's function. A partial that a pass-through holds in its closure and does
    not name is read whatever it binds, which is a limit the page states as open. A
    partial that carries no ``__wrapped__`` is judged by the signature it shows, as
    under 0.2.5: refused where that signature takes ``*args`` or ``**kwargs`` (a helper
    that does), and where a method wrapper hands it the object besides a value it binds
    by position, and otherwise read, a value it binds by position run and not judged:
    also a limit the page states as open."""
    families = _FAMILIES
    for (bound, (make, binds)), (named, name), (place, put), base in itertools.product(
        families.PARTIAL_BINDS.items(),
        families.PARTIAL_NAMED.items(),
        families.PARTIAL_PLACES.items(),
        families.PARTIAL_BASES,
    ):

        def build(make: Any = make, name: Any = name, put: Any = put, base: str = base) -> Any:
            def decorate(f: Any) -> Any:
                return name(make(f), f)

            stacked = put(decorate, families._partial_function(base))
            if base != "method":
                return stacked
            return type("Tools", (shapes.Holder,), {"purge": shapes.handon(stacked)})().purge

        held = place == families.HELD_PARTIAL
        if held:
            if named != "not named":
                continue
            read = True
        elif named != "not named":
            read = binds == "nothing" and base != "method"
        else:
            read = bound not in families._VARIADIC_BINDS and not (
                base == "method" and bound == "partial(f, 't')"
            )
        for args in ({"table": "t", "limit": 5}, {"table": "t"}):
            yield (
                f"{base}: {bound}, {named}, {place} {sorted(args)}",
                build,
                args,
                "read" if read else "refused",
                held or named == "not named",
            )
    yield from families._partials_without_wrapped()


#: The helper a decorator of the context family holds, as ``(its parameters, what it
#: hands on to the function)``; None for one that hands nothing on.
CONTEXT_HELPERS: dict = {
    "helper(ctx, table)": ("ctx, table", "ctx, table"),
    "helper(ctx, table, limit=10)": ("ctx, table, limit=10", "ctx, table, limit"),
    "helper(ctx, *args, **kwargs)": ("ctx, *args, **kwargs", "ctx, *args, **kwargs"),
    "helper(*args, **kwargs)": ("*args, **kwargs", "*args, **kwargs"),
    "helper(context, table, limit=10)": ("context, table, limit=10", "context, table, limit"),
    "helper(table, limit=10)": ("table, limit=10", None),
}
#: How the helper names what it wraps as ``__wrapped__``, or that it does not.
CONTEXT_NAMED = (
    "named for the function with functools.wraps",
    "named for another function with functools.wraps",
    "not named",
)
#: Where the decorator keeps the helper.
CONTEXT_KEPT = ("in a module global its code names", "in its closure")
#: Whether the decorator's own wrapper calls the helper or only names it.
CONTEXT_USED = ("only named", "called")
#: The functions the decorator is put on, each taking the SDK's run context first.
CONTEXT_FAMILY_BASES = ("function, context first", "method, context first")


def _another(ctx: Any, table: Any) -> Any:
    return table


def _holding_a_context_helper(helper: str, named: str, kept: str, used: str, base: str) -> Any:
    takes, hands = CONTEXT_HELPERS[helper]
    receiver = "self, " if base.startswith("method") else ""
    held_as = "HELD" if kept.startswith("in a module") else "helper"
    lines = ["def decorate(fn):"]
    if held_as == "HELD":
        lines.append("    global HELD")
    if named.startswith("named for the function"):
        lines.append("    @functools.wraps(fn)")
    elif named.startswith("named for another"):
        lines.append("    @functools.wraps(another)")
    lines.append(f"    def helper({takes}):")
    if hands:
        lines.append(f"        return fn({'OBJECT[0], ' if receiver else ''}{hands})")
    else:
        lines.append("        return None")
    if held_as == "HELD":
        lines.append("    HELD = helper")
    lines += ["    @functools.wraps(fn)", f"    def outer({receiver}*args, **kwargs):"]
    if used == "only named":
        lines += [f"        _ = {held_as}", f"        return fn({receiver}*args, **kwargs)"]
    else:
        lines += [
            f"        OBJECT[:] = [{'self' if receiver else 'None'}]",
            f"        return {held_as}(*args, **kwargs)",
        ]
    lines.append("    return outer")
    source = "\n".join(lines) + "\n"

    def build() -> Any:
        function = _context_method() if receiver else _context_function()
        taking_the_context(function)
        scope: dict = {"functools": functools, "another": _another, "OBJECT": []}
        exec(source, scope)  # noqa: S102, source generated above from fixed parts
        made = scope["decorate"](function)
        if receiver:
            return type("Tools", (shapes.Holder,), {"purge": made})().purge
        return made

    return build


def held_context() -> Iterator[tuple]:
    """A pass-through decorator, on a function or a method that takes the SDK's run
    context first, that holds a helper: in a module global its code names or in its
    closure, called by the decorator's own wrapper or only named in its body.

    The page: where the helper names nothing as ``__wrapped__`` the tool is read,
    whatever the helper takes. Where it is named with ``functools.wraps``, for the
    function or for another, the tool is read only where the helper takes ``*args,
    **kwargs`` alone, and refused where it names a parameter, whether the decorator
    calls it or only names it. (0.2.5 refused the ones that take the context under
    another name, or leave it out, or take it and hand the rest on in ``*args``; the
    ones newly refused take it under the function's own name for it and name the
    function's parameters after it.)"""
    for helper, named, kept, used, base in itertools.product(
        CONTEXT_HELPERS, CONTEXT_NAMED, CONTEXT_KEPT, CONTEXT_USED, CONTEXT_FAMILY_BASES
    ):
        if used == "called" and CONTEXT_HELPERS[helper][1] is None:
            continue
        read = named == "not named" or helper == "helper(*args, **kwargs)"
        for args in METHOD_ARGS:
            yield (
                f"{base}: holds {helper}, {named}, kept {kept}, {used} {sorted(args)}",
                _holding_a_context_helper(helper, named, kept, used, base),
                args,
                "read" if read else "refused",
                False,
            )


#: The wrapper a decorator of the kept-object family holds, as ``(its parameters, what
#: it hands on to the method's function after the object)``.
KEPT_INNERS: dict = {
    "inner(*args, **kwargs)": ("*args, **kwargs", "*args, **kwargs"),
    "inner(table, limit=10)": ("table, limit=10", "table, limit"),
    "inner(table, limit)": ("table, limit", "table, limit"),
    "inner(limit=10, table='d0')": ("limit=10, table='d0'", "table, limit"),
    "inner(*, table, limit=10)": ("*, table, limit=10", "table, limit"),
    "inner(mode, table, limit=10)": ("mode, table, limit=10", "table, limit"),
}
#: How the held wrapper names the method as ``__wrapped__``, or that it does not.
KEPT_NAMED = ("named with functools.wraps", "not named")
#: Where the decorator keeps the held wrapper.
KEPT_KEPT = ("in its closure", "in a module global its code names")
#: The methods the decorator is put on, as the choices of ``shapes._purge``.
KEPT_BASES: dict = {
    "method (table, limit=10)": {},
    "method (table, limit)": {"required": True},
    "class method (table, limit=10)": {"classmethod_": True},
}


def kept_object() -> Iterator[tuple]:
    """A method decorator whose own wrapper takes the object, ``outer(self, *args,
    **kwargs)``, keeps it, and calls a second wrapper of the method that it holds,
    handing it the judged values alone; the held wrapper passes the object and the
    values on to the method.

    The page: where the held wrapper names nothing as ``__wrapped__`` the tool is read.
    Where it is named with ``functools.wraps`` the tool is read only where the held
    wrapper takes ``*args, **kwargs`` alone or takes every parameter keyword-only, and
    refused where it names a parameter a position can fill: the method's own, in the
    method's order or another, or one of its own. (Keyword-only, the tool is read and
    every call raises a ``TypeError``, since the decorator hands the values on by
    position.)"""
    for (inner, (takes, hands)), named, kept, (base, choices) in itertools.product(
        KEPT_INNERS.items(), KEPT_NAMED, KEPT_KEPT, KEPT_BASES.items()
    ):
        held_as = "HELD" if kept.startswith("in a module") else "inner"
        lines = ["def decorate(fn):"]
        if held_as == "HELD":
            lines.append("    global HELD")
        if named != "not named":
            lines.append("    @functools.wraps(fn)")
        lines += [f"    def inner({takes}):", f"        return fn(OBJECT[0], {hands})"]
        if held_as == "HELD":
            lines.append("    HELD = inner")
        lines += [
            "    @functools.wraps(fn)",
            "    def outer(self, *args, **kwargs):",
            "        OBJECT[:] = [self]",
            f"        return {held_as}(*args, **kwargs)",
            "    return outer",
        ]
        source = "\n".join(lines) + "\n"
        choices = dict(choices)
        classmethod_ = choices.pop("classmethod_", False)

        def build(source: str = source, choices: dict = choices, cm: bool = classmethod_) -> Any:
            scope: dict = {"functools": functools, "OBJECT": []}
            exec(source, scope)  # noqa: S102, source generated above from fixed parts
            body = scope["decorate"](shapes._purge(**choices))
            if cm:
                return type("Tools", (shapes.Holder,), {"purge": classmethod(body)}).purge
            return type("Tools", (shapes.Holder,), {"purge": body})().purge

        read = named == "not named" or inner in (
            "inner(*args, **kwargs)",
            "inner(*, table, limit=10)",
        )
        calls = ({"table": "t", "limit": 5},)
        calls += () if choices.get("required") else ({"table": "t"},)
        for args in calls:
            yield (
                f"{base}: outer(self, *args, **kwargs) keeps the object and calls {inner}, "
                f"{named}, kept {kept} {sorted(args)}",
                build,
                args,
                "read" if read else "refused",
                # a held wrapper that names nothing as ``__wrapped__`` is read whatever it
                # takes: one with a parameter of its own, or the method's in another order
                named == "not named"
                and inner in ("inner(mode, table, limit=10)", "inner(limit=10, table='d0')"),
            )


def held_object() -> Iterator[tuple]:
    """The held objects ``tools/differential/openai.py`` generates, and the same decorator
    alone over a function that takes the SDK's run context first.

    The page: the tool is refused where the held object is named for the function with
    ``functools.update_wrapper``, its ``__call__`` is not a plain method of its class,
    and an argument goes in by position ahead of the judged ones or is bound on the way:
    on a method, on a function that takes the SDK's run context, and on a plain function
    with a class-based decorator in the same stack. Otherwise it is read."""
    yield from _FAMILIES.held_object()
    for call, named, own in itertools.product(_FAMILIES.OBJECT_CALLS, (True, False), (False, True)):

        def build(call: str = call, named: bool = named, own: bool = own) -> Any:
            function = taking_the_context(_context_function())
            return _FAMILIES._holding_an_object(call, named, own)(function)

        for args in METHOD_ARGS:
            yield (
                f"function, context first: holds an object whose __call__ is {call}, "
                f"{'named with functools.update_wrapper' if named else 'not named'}, "
                f"{'with' if own else 'without'} a parameter of its own, alone {sorted(args)}",
                build,
                args,
                "refused" if named and call != "a plain method" else "read",
                own,
            )


def held_count() -> Iterator[tuple]:
    """The held counts ``tools/differential/openai.py`` generates, and the same
    pass-through over a function that takes the SDK's run context first.

    The page: where an argument is bound on the way or goes in by position ahead of the
    judged ones (the decorator is on a method, or on a function that takes the SDK's run
    context), the kernel looks at what the callables on the way hold, stops at about 512
    callables in one walk, and refuses a tool it could not read to the end. Over a plain
    function with nothing bound on the way it does not look, and the tool is read
    whatever the count. (The third base of that script, a decorator under a class-based
    one, is no tool for the SDK.)"""
    yield from _FAMILIES.held_count()
    for count in _FAMILIES.HELD_COUNTS:

        def build(count: int = count) -> Any:
            space: dict = {"functools": functools, "shapes": shapes}
            names = [f"filler_{index}" for index in range(count)]
            lines = ["def target():", "    return None"]
            for name in names:
                lines += ["@functools.wraps(target)", f"def {name}():", "    pass"]
            lines += [
                "def lookup(ctx, table: str, limit: int = 10) -> str:",
                "    return shapes._rec(ctx=ctx, table=table, limit=limit)",
                "@functools.wraps(lookup)",
                "def outer(*a, **k):",
                "    if False:",
                f"        {'; '.join(names)}",
                "    return lookup(*a, **k)",
            ]
            exec(compile("\n".join(lines), "<held-count>", "exec"), space)  # noqa: S102
            return taking_the_context(space["outer"])

        for args in METHOD_ARGS:
            yield (
                f"function, context first: a pass-through whose code names {count} callables "
                f"{sorted(args)}",
                build,
                args,
                "refused" if count > 512 else "read",
                False,
            )


def _cached(fn: Any) -> Any:
    return functools.lru_cache(maxsize=None)(fn)


#: The stacks of the positional-only family, outermost first.
POSITIONAL_STACKS: dict = {
    "no decorator": (),
    "handon": (shapes.handon,),
    "passthrough": (shapes.passthrough,),
    "lru_cache": (_cached,),
    "handon(handon)": (shapes.handon, shapes.handon),
    "passthrough(handon)": (shapes.passthrough, shapes.handon),
    "handon(passthrough)": (shapes.handon, shapes.passthrough),
    "passthrough(passthrough)": (shapes.passthrough, shapes.passthrough),
    "lru_cache(handon)": (_cached, shapes.handon),
    "handon(lru_cache)": (shapes.handon, _cached),
    "passthrough(lru_cache)": (shapes.passthrough, _cached),
}
#: The functions of the family: ``name: (source of the parameters after the object or
#: the context, whether it is a method, a class method, takes the run context)``.
POSITIONAL_FAMILY_BASES: dict = {
    "method (table, /, limit=10)": ("table: str, /, limit: int = 10", "method"),
    "method (table, limit=10, /)": ("table: str, limit: int = 10, /", "method"),
    "class method (table, /, limit=10)": ("table: str, /, limit: int = 10", "class method"),
    "method (table, limit=10)": ("table: str, limit: int = 10", "method"),
    "function (table, /, limit=10)": ("table: str, /, limit: int = 10", "function"),
    "function, context first (table, /, limit=10)": ("table: str, /, limit: int = 10", "context"),
}


def positional_only() -> Iterator[tuple]:
    """A function with a positional-only parameter, as a method, a class method, a plain
    function and a function that takes the SDK's run context, under no decorator, under
    a decorator that takes the object by name and hands everything on (``def
    wrapper(self, *args, **kwargs)``), under a pass-through (``def wrapper(*args,
    **kwargs)``), under ``functools.lru_cache``, and under two of them.

    The page: a method or a class method with a positional-only parameter after the
    object is read under no decorator and under pass-throughs alone, and refused where a
    decorator on the way takes the object by name or a ``functools.lru_cache`` stands on
    the way, although it runs correctly. A method with no positional-only parameter, a
    plain function and a function that takes the run context are read under each."""
    for (base, (parameters, kind)), (stack_name, stack) in itertools.product(
        POSITIONAL_FAMILY_BASES.items(), POSITIONAL_STACKS.items()
    ):
        bound = kind in ("method", "class method")
        if not bound and shapes.handon in stack:
            continue  # a decorator that takes an object, over a function that has none
        first = {"method": "self, ", "class method": "cls, ", "function": "", "context": "ctx, "}
        names = ", ".join(
            f"{name}={name}" for name in (first[kind].strip(", "), "table", "limit") if name
        )
        source = f"def purge({first[kind]}{parameters}) -> str:\n    return shapes._rec({names})\n"

        def build(source: str = source, kind: str = kind, stack: tuple = stack) -> Any:
            scope: dict = {"shapes": shapes}
            exec(source, scope)  # noqa: S102, source generated above from fixed parts
            body = scope["purge"]
            if kind == "context":
                taking_the_context(body)
            for decorator in reversed(stack):
                body = decorator(body)
            if kind == "class method":
                return type("Tools", (shapes.Holder,), {"purge": classmethod(body)}).purge
            if kind == "method":
                return type("Tools", (shapes.Holder,), {"purge": body})().purge
            return body

        refused = (
            bound
            and "/" in parameters
            and any(decorator in (shapes.handon, _cached) for decorator in stack)
        )
        for args in METHOD_ARGS:
            yield (
                f"{base}: {stack_name} {sorted(args)}",
                build,
                args,
                "refused" if refused else "read",
                False,
            )


#: How a function takes the SDK's run context as its first parameter.
CONTEXT_FORMS: dict = {
    "ctx": "ctx, table: str, limit: int = 10",
    "ctx, /": "ctx, /, table: str, limit: int = 10",
    "*ctx": "*ctx, table: str, limit: int = 10",
    "*, ctx": "*, ctx, table: str, limit: int = 10",
}


def context_place() -> Iterator[tuple]:
    """A function whose first parameter is annotated as the SDK's run context, taken as
    an ordinary parameter, positional-only, as ``*ctx`` and keyword-only, alone and under
    a pass-through. The SDK reads each as taking the context and passes it first, by
    position.

    The page: read where a position can fill the context's place (an ordinary or a
    positional-only parameter), and refused where none can (``*ctx``, which ran as
    judged under 0.2.5, and a keyword-only one, for which the SDK's own call raises)."""
    for (form, parameters), under in itertools.product(CONTEXT_FORMS.items(), (False, True)):
        taken = "ctx[0] if ctx else None" if form == "*ctx" else "ctx"
        source = (
            f"def lookup({parameters}) -> str:\n"
            f"    return shapes._rec(ctx={taken}, table=table, limit=limit)\n"
        )

        def build(source: str = source, under: bool = under) -> Any:
            scope: dict = {"shapes": shapes}
            exec(source, scope)  # noqa: S102, source generated above from fixed parts
            body = taking_the_context(scope["lookup"])
            return shapes.passthrough(body) if under else body

        for args in METHOD_ARGS:
            yield (
                f"function ({form}, table, limit=10), "
                f"{'under a pass-through' if under else 'no decorator'} {sorted(args)}",
                build,
                args,
                "refused" if form in ("*ctx", "*, ctx") else "read",
                False,
            )


#: The helper a method decorator of the held-helper family holds, as ``(its parameters,
#: what it hands on to the method)``; None for one that hands nothing on.
METHOD_HELPERS: dict = {
    "helper(self, table)": ("self, table", "self, table"),
    "helper(self, table, limit=10)": ("self, table, limit=10", "self, table, limit"),
    "helper(self, *args, **kwargs)": ("self, *args, **kwargs", "self, *args, **kwargs"),
    "helper(*args, **kwargs)": ("*args, **kwargs", "*args, **kwargs"),
    "helper(this, table, limit=10)": ("this, table, limit=10", "this, table, limit"),
    "helper(table, limit=10)": ("table, limit=10", None),
}
#: How the helper names what it wraps as ``__wrapped__``, or that it does not.
METHOD_HELPER_NAMED = (
    "named for the method with functools.wraps",
    "named for another function with functools.wraps",
    "not named",
)


def _another_method(self: Any, x: Any = 1) -> Any:
    return x


def held_helper() -> Iterator[tuple]:
    """A pass-through method decorator (``def outer(*args, **kwargs)``) that holds a
    helper, in a module global its code names or in its closure, called by the
    decorator's own wrapper or only named in its body.

    The page: where the helper names nothing as ``__wrapped__`` the tool is read,
    whatever the helper takes. Where it is named with ``functools.wraps``, for the method
    or for another function, the tool is read only where the helper takes ``*args,
    **kwargs`` alone, and refused where it names a parameter, whether the decorator
    calls it or only names it."""
    for helper, named, kept, used in itertools.product(
        METHOD_HELPERS, METHOD_HELPER_NAMED, CONTEXT_KEPT, CONTEXT_USED
    ):
        takes, hands = METHOD_HELPERS[helper]
        if used == "called" and hands is None:
            continue
        held_as = "HELD" if kept.startswith("in a module") else "helper"
        lines = ["def decorate(fn):"]
        if held_as == "HELD":
            lines.append("    global HELD")
        if named.startswith("named for the method"):
            lines.append("    @functools.wraps(fn)")
        elif named.startswith("named for another"):
            lines.append("    @functools.wraps(another)")
        lines.append(f"    def helper({takes}):")
        lines.append(f"        return fn({hands})" if hands else "        return None")
        if held_as == "HELD":
            lines.append("    HELD = helper")
        lines += ["    @functools.wraps(fn)", "    def outer(*args, **kwargs):"]
        if used == "only named":
            lines += [f"        _ = {held_as}", "        return fn(*args, **kwargs)"]
        else:
            lines.append(f"        return {held_as}(*args, **kwargs)")
        lines.append("    return outer")
        source = "\n".join(lines) + "\n"

        def build(source: str = source) -> Any:
            scope: dict = {"functools": functools, "another": _another_method}
            exec(source, scope)  # noqa: S102, source generated above from fixed parts
            body = scope["decorate"](shapes._purge())
            return type("Tools", (shapes.Holder,), {"purge": body})().purge

        read = named == "not named" or helper == "helper(*args, **kwargs)"
        for args in METHOD_ARGS:
            yield (
                f"method: holds {helper}, {named}, kept {kept}, {used} {sorted(args)}",
                build,
                args,
                "read" if read else "refused",
                False,
            )


#: The functions of the context-restating family, each taking the SDK's run context
#: first: ``name: (source of its parameters, whether a place left without a value by a
#: wrapper that drops the context has a default to run at)``.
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
    """A ``functools.wraps`` wrapper that restates the parameters of a function that
    takes the SDK's run context first, the context's place with them (``def wrapper(ctx,
    table, limit=10)``), and either hands the context on or passes the judged values on
    without it; alone, under a pass-through and over one.

    The page: refused where a value a wrapper that drops the context leaves without a
    place has a default to run at (a positional default after the context, or a
    keyword-only one), whatever the body does: one that hands the context on is refused
    too, although it runs correctly. Read where none has, over a function that gives no
    parameter a default: the wrapper that hands the context on runs as judged, and the
    one that drops it fails the call with a ``TypeError``."""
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
            body = taking_the_context(scope["lookup"])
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
            )


#: Each family of the page: ``name: generator of (member, build, args, stated, limit)``.
GRIDS: dict = {
    "restating": _FAMILIES.restating,
    "held": _FAMILIES.held,
    "held object": held_object,
    "held count": held_count,
    "named partial": named_partial,
    "held context helper": held_context,
    "kept object": kept_object,
    "held helper": held_helper,
    "positional-only": positional_only,
    "context place": context_place,
    "context restating": context_restating,
}


def grids() -> Iterator[tuple]:
    """Every member of every family as ``(name, build, args, limit, stated)``."""
    for family, members in GRIDS.items():
        for name, build, args, stated, limit in members():
            yield f"{family}: {name}", build, args, limit, stated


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
    """The released gate at ``ref`` and the gate of this checkout, with what of the SDK
    a call is driven with; stops where either would come from anywhere else."""
    try:
        import agents
        from agents import Agent, RunConfig, RunContextWrapper, Runner, function_tool
        from agents.testing import ScriptedModel, assistant_message, function_call
        from agents.tool_context import ToolContext
    except ImportError as exc:
        raise SystemExit(
            f"the OpenAI Agents SDK is not installed ({exc}); install the locked "
            f"requirements: python -m pip install --require-hashes -r {REQUIREMENTS}"
        ) from None
    import importlib.metadata

    directory = Path(tempfile.mkdtemp(prefix="recusal-openai-agents-before-"))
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
    import recusal_openai_agents

    import recusal

    for module in (recusal, recusal_openai_agents):
        found = Path(module.__file__ or "").resolve()
        if ROOT not in found.parents:
            raise SystemExit(
                f"{module.__name__} was imported from {found}, not from this checkout "
                f"({ROOT}); this script tests the code beside it"
            )
    sdk = types.SimpleNamespace(
        Agent=Agent,
        RunConfig=RunConfig,
        Runner=Runner,
        function_tool=function_tool,
        ScriptedModel=ScriptedModel,
        assistant_message=assistant_message,
        function_call=function_call,
        contexts=(RunContextWrapper, ToolContext),
        raises=_sdk_refusals(agents),
    )
    return (
        importlib.import_module(f"{BEFORE}._gate"),
        importlib.import_module("recusal_openai_agents._gate"),
        sdk,
        {
            "openai-agents": importlib.metadata.version("openai-agents"),
            "recusal": recusal.__version__,
            "before": before.__version__,
            "now": recusal_openai_agents.__version__,
        },
    )


def _sdk_refusals(agents: Any) -> tuple:
    """What ``function_tool`` raises for a callable it makes no tool of."""
    from agents.exceptions import UserError

    return (UserError, TypeError, ValueError, NameError, AttributeError)


#: The SDK, once :func:`load` has imported it.
_SDK: Any = None
_LOOP: Any = None


def _loop() -> Any:
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
        atexit.register(_LOOP.close)
    return _LOOP


def _shown(value: Any) -> Any:
    """A value the innermost function recorded, with the SDK's run context as the
    table records one."""
    return "<ctx>" if isinstance(value, _SDK.contexts) else value


def _recorded() -> list:
    return [{name: _shown(value) for name, value in ran.items()} for ran in shapes.RAN]


def function_tool(build: Any, errors: list) -> Any:
    """The ``FunctionTool`` the SDK makes of a fresh tool, or the exception it raises
    for one it makes no tool of. An exception a call of the tool raises is put in
    ``errors`` by the SDK's own failure hook, so that the run goes on to its end."""

    def failed(_ctx: Any, error: Exception) -> str:
        errors.append(error)
        return f"raised {type(error).__name__}"

    try:
        return _SDK.function_tool(build(), name_override=NAME, failure_error_function=failed)
    except _SDK.raises as refused:
        return refused


def _run(agent: Any, route: str) -> None:
    config = _SDK.RunConfig(tracing_disabled=True)

    async def go() -> None:
        if route == "streamed":
            result = _SDK.Runner.run_streamed(agent, "go", run_config=config)
            async for _ in result.stream_events():
                pass
        else:
            await _SDK.Runner.run(agent, "go", run_config=config)

    _loop().run_until_complete(go())


def _answer(model: Any) -> str:
    call = model.last_call
    if call is None or isinstance(call.input, str):
        return ""
    for item in call.input:
        if isinstance(item, dict) and item.get("type") == "function_call_output":
            return str(item.get("output"))
    return ""


def drive(gate: Any, route: str, tool: Any, args: dict, errors: list) -> tuple:
    """One call of the ``FunctionTool`` ``tool`` through ``Runner`` on ``route``, on an
    agent ``gate`` has gated (no gate: the agent as it is), under a policy that allows
    every call: ``(refused, seen, raised)``, the text of a refusal or None, what the
    policy was asked to judge, and what the run or the tool raised."""
    seen: list = []

    def policy(_name: str, judged: dict) -> list:
        seen.append(copy.deepcopy(judged))
        return []

    model = _SDK.ScriptedModel(
        [[_SDK.function_call(NAME, args, call_id="c1")], [_SDK.assistant_message("done")]]
    )
    agent = _SDK.Agent(name="assistant", model=model, tools=[tool])
    if gate is not None:
        try:
            agent = gate.gated_agent(agent, policy)
        except (TypeError, ValueError) as refused:
            return str(refused), seen, None
    del shapes.RAN[:], OWN[:], errors[:]
    try:
        _run(agent, route)
    except Exception as failed:  # noqa: BLE001, a run that fails
        return None, seen, failed
    answer = _answer(model)
    if gate is not None and not seen:
        return answer, seen, errors[0] if errors else None
    return None, seen, errors[0] if errors else None


def outcome(gate: Any, route: str, build: Any, args: dict) -> tuple:
    """What a gate does with one call of a fresh tool: ``("not_a_tool", class)`` where
    the SDK makes no tool of it, ``("refused", reason)`` where the policy was not asked,
    and otherwise ``("read", judged, ran)``, where ``ran`` is what the tool then did
    (:func:`ran`)."""
    errors: list = []
    tool = function_tool(build, errors)
    if isinstance(tool, Exception):
        return ("not_a_tool", type(tool).__name__)
    refused, seen, raised = drive(gate, route, tool, args, errors)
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


def ungated(route: str, build: Any, args: dict) -> tuple:
    """What a fresh tool does when the SDK runs the same call on an agent that is not
    gated."""
    errors: list = []
    tool = function_tool(build, errors)
    _refused, _seen, raised = drive(None, route, tool, copy.deepcopy(args), errors)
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
    before it, every name it quotes replaced by ``*`` and a list of names by one, cut at
    the kernel's closing note on a plain function and at 700 characters. That is the
    first sentences of the kernel's text, which tell its rules apart: the four rules for
    a method's object past a wrapper open with the same words and differ after them."""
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
    "`*` is taken by a wrapper a decorator holds in the place where the tool declares `*`: a call that hands its arguments on by position gives that wrapper the value judged for `*` as `*`, and whether the wrapper puts them back cannot be read; give the held wrapper the tool's parameters in the tool's order, or make them keyword-only. Remove the cause from the wrapper the decorator holds: give it no parameter of its own (pass such a value explicitly in its body, and take the object of a method in `*` with the rest), give it the tool's parameters in the tool's order or as keyword-only ones, and hold no single-dispatch function, weak proxy or cache named again on its way to the function; or registe": "kept "
    "object: "
    "a "
    "held "
    "wrapper "
    "that "
    "names "
    "a "
    "parameter "
    "where "
    "the "
    "decorator "
    "keeps "
    "the "
    "object",
    "`*` is taken by a wrapper and by the function it wraps, which can then run with a value no policy judged. Remove the cause from the wrapper the decorator holds: give it no parameter of its own (pass such a value explicitly in its body, and take the object of a method in `*` with the rest), give it the tool's parameters in the tool's order or as keyword-only ones, and hold no single-dispatch function, weak proxy or cache named again on its way to the function; or register the function itself as the tool, without the decorator.": "held: "
    "a "
    "held "
    "wrapper "
    "that "
    "takes "
    "the "
    "object "
    "by "
    "name",
    "a `*` that binds a value by position was named with `*` or `*`, which makes `*` read past the partial to the function under it: the value the partial binds is not in the signature a framework reads the tool's parameters from; set `*` and `*` on the partial in place of naming it.": "named "
    "partial: "
    "a "
    "partial "
    "that "
    "binds "
    "by "
    "position",
    "a callable on the way holds a second wrapper (in its closure, a global its code names or an attribute of an object) that names what it wraps as `*`, takes in its leading places `*`, the function's own names for the arguments bound on the way (the object of a method, the positional arguments of a `*`, the arguments a framework passes ahead of the judged ones), and names parameters after them itself (`*`). Whether that wrapper hands the bound arguments on, or passes those values on without them, so that each runs one parameter off, cannot be read from its signature, so the tool is refused, whichever it does; one that hands them on is refused too, although it runs correctly, and so is a decorat": "held: "
    "a "
    "held "
    "wrapper "
    "that "
    "takes "
    "a "
    "bound "
    "argument "
    "by "
    "name",
    "a callable on the way holds a wrapper that names what it wraps as `*` and is called through a `*` that is not a function written in Python (one implemented in C, a `*`, another callable object), so its parameters cannot be read from a code object and whether it takes the place of an argument bound on the way cannot be told. Remove the cause from the wrapper the decorator holds: give it no parameter of its own (pass such a value explicitly in its body, and take the object of a method in `*` with the rest), give it the tool's parameters in the tool's order or as keyword-only ones, and hold no single-dispatch function, weak proxy or cache named again on its way to the function; or register the ": "held "
    "object: "
    "a "
    "`__call__` "
    "that "
    "is "
    "not "
    "a "
    "plain "
    "method",
    "a callable on the way holds, or its code names, more callables than the kernel reads in one walk (512), so what a call to it runs cannot be told; register the function itself, without that decorator.": "held "
    "count: "
    "more "
    "than "
    "the "
    "kernel "
    "reads",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands the object on, or passes those values on by position without it, cannot be read from its signature: in the second case each value runs one parameter off (the first as `*`), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands the object on is refused too, although it runs correctly. Write the decorator's wrapper with `*` and `*` after the objec": "restating: "
    "a "
    "method "
    "decorator "
    "past "
    "which "
    "a "
    "keyword-only "
    "default "
    "is "
    "left",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands the object on, or passes those values on by position without it, cannot be read from its signature: in the second case each value runs one parameter off (the first as `*`), and `*`, which has a default, runs at it, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands the object on is refused too, although it runs correctly. Write the decorator's wrapper with `*` and `*` after the object and hand them on with it (`": "restating: "
    "a "
    "method "
    "decorator "
    "that "
    "names "
    "a "
    "positional "
    "parameter",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and a call can pass values on by position after it (none). Whether the wrapper hands the object on, or passes those values on by position without it, cannot be read from its signature: in the second case each value runs one parameter off (the first as `*`), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands the object on is refused too, although it runs correctly. Write the decorator's wrapper with `*` and `*` after the obje": "restating: "
    "a "
    "method "
    "decorator "
    "past "
    "which "
    "a "
    "keyword-only "
    "default "
    "is "
    "left",
    "a decorator on the method this tool runs names a positional parameter of its own, past which the method's object goes by position into the place of `*`, and the method's function takes `*` by position after it as well, so whether the object reaches `*` or the function runs on another value there depends on the wrapper's body, which cannot be read. Write the decorator's wrapper with `*` and `*` after the object and hand them on with it (`*`), or register the method without that decorator.": "positional-only: "
    "a "
    "positional-only "
    "parameter "
    "after "
    "the "
    "object",
    "a wrapper around the function this tool runs gives `*` a default that is not the function's own, so the wrapper has a value to fall back on that nothing reads. The tool is refused whatever the wrapper's body does; one that does hand each value on in the function's place for it is refused too, although it runs correctly. Give the wrapper the function's own parameters, with the function's kinds, order and defaults, or only `*` and `*`.": "restating: "
    "a "
    "default "
    "that "
    "is "
    "not "
    "the "
    "function's "
    "own",
    "the tool shows fewer positional parameters than the arguments a framework passes ahead of the judged ones.": "context "
    "place: "
    "a "
    "context "
    "no "
    "position "
    "can "
    "fill",
    "a wrapper on the way to the function this tool runs names a positional parameter of its own, and the framework passes an argument by position ahead of the judged values, into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands that argument on, or passes those values on by position without that argument, cannot be read from its signature: in the second case each value runs one parameter off for each argument left out (the first as `*` where one is), and `*`, a keyword-only parameter with a default, runs at its default, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands that argument on is refuse": "context restating: a restating wrapper over the run context past which a "
    "keyword-only default is left",
    "a wrapper on the way to the function this tool runs names a positional parameter of its own, and the framework passes an argument by position ahead of the judged values, into the place of `*`, and a call can pass values on by position after it (`*`). Whether the wrapper hands that argument on, or passes those values on by position without that argument, cannot be read from its signature: in the second case each value runs one parameter off for each argument left out (the first as `*` where one is), and `*`, which has a default, runs at it, a value no policy judged. So the tool is refused, whichever the wrapper does; a wrapper that hands that argument on is refused too, although it runs corre": "context restating: a restating wrapper over the run context past which a "
    "default is left",
}


def listed_cause(reason: str) -> Optional[str]:
    """The words the page lists the cause of ``reason`` under, or None."""
    listed = CAUSES.get(reason_class(reason))
    return None if listed is None else str(listed)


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

    for name, build, args, limit, *stated in tools:
        tally["calls"] += 1
        before = outcome(old, route, build, args)
        if before[0] == "not_a_tool":
            # the SDK makes no tool of it: it reaches neither gate, and the page states
            # a family of the tools in it
            tally["not_a_tool"] += 1
            continue
        now = outcome(new, route, build, args)
        if stated and now[0] != stated[0]:
            finding("family_not_as_stated", name, before, now)
        if now[0] == "read":
            plain = ungated(route, build, args)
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
            if listed_cause(now[1]) is None:
                finding("newly_refused_by_a_cause_the_page_does_not_list", name, before, now)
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
    """A pytest plugin: each time a test's tool is put to this gate's ``_tool_refusal``
    (``gate_tools`` asks it when a tool is gated, and the guardrail asks it again on
    every call), the released gate's ``_tool_refusal`` is asked about the same tool
    first: refused, or read. Asking runs nothing of a tool: both read what the SDK built
    for it and what the callables on the way to its function show.

    Only the verdict is compared here; what each gate judges and what the tool runs is
    compared by the other sets. Where a test has replaced a name of this gate's module
    (what it asks the kernel with, one of its own questions), this gate answers as the
    test left it and the released gate does not: a refusal given then is one the test
    forced, of a tool the gate would read. It counts among the newly refused, and apart
    as ``read_then_refused_forced_by_the_test``. A question either gate raises for is
    counted as ``not_compared``."""

    def __init__(self, gates: tuple, show: int, listed: bool) -> None:
        self.old, self.new = gates[0], gates[1]
        self.real = self.new._tool_refusal
        self.show, self.listed = show, listed
        self.node = ""
        self.tally: Counter = Counter()
        self.newly: Counter = Counter()
        self.failed: list = []
        self.findings: list = []
        self.forced: set = set()

        @functools.wraps(self.real)
        def tool_refusal(tool: Any) -> Any:
            return self.watched(tool)

        self.new._tool_refusal = tool_refusal
        # the module as the package has it: a test that replaces a name of it makes
        # the gate answer otherwise than it would
        self.names = dict(vars(self.new))

    def replaced(self) -> bool:
        now = vars(self.new)
        return any(now.get(name) is not value for name, value in self.names.items())

    def watched(self, tool: Any) -> Any:
        try:
            before = "refused" if self.old._tool_refusal(tool) is not None else "read"
        except Exception:  # noqa: BLE001, a question that cannot be put is not compared
            before = "not_compared"
        now = "not_compared"
        try:
            why = self.real(tool)
            now = "refused" if why is not None else "read"
            return why
        finally:
            self.note(before, now, getattr(tool, "name", "?"))

    def note(self, before: str, now: str, name: Any) -> None:
        self.tally["calls"] += 1
        if "not_compared" in (before, now):
            self.tally["not_compared"] += 1
            return
        kind = {
            ("refused", "refused"): "refused_by_both",
            ("refused", "read"): "refused_then_read",
            ("read", "refused"): "read_then_refused",
            ("read", "read"): "read_by_both",
        }[(before, now)]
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
        self.new._tool_refusal = self.real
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
    "tests_that_fail",
)

#: The sets compared through each entry point.
PARTS = ("table", "stacks", "context", "positional", "grids")


def run(ref: str, show: int, listed: bool, tests: bool, deep: bool) -> dict:
    global _SDK
    gates = load(ref)
    _SDK = gates[2]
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
            "Compare the released recusal-openai-agents with the code in this checkout on "
            "the shared table of decorator shapes, on generated decorator stacks, on the "
            "families the package page states and on every tool its own tests put to the "
            "gate. Prints one JSON line of counts; exits 1 if the released gate refused a "
            "tool this one reads."
        ),
        epilog="See the top of this file for what each count is.",
    )
    parser.add_argument(
        "--count",
        action="store_true",
        help="print how many calls there are and run nothing (needs no SDK)",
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
