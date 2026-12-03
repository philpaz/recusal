"""Compare ``recusal-google-adk`` as released (0.2.2) with the code in this checkout, tool
by tool: which decorated tools each one refuses, and what each prepares for the ones it
reads.

    python tools/differential/google_adk.py --count      # how many; needs no SDK
    python tools/differential/google_adk.py --summary    # run them all; one line
    python tools/differential/google_adk.py              # the same, findings shown
    python tools/differential/google_adk.py --list       # every newly refused tool
    python tools/differential/google_adk.py --skip-tests # table and stacks only

Why. 0.2.2 decided with rules of its own whether a decorated tool can be judged (a method
decorator that may drop the object, a held wrapper, a wrapper that takes a parameter
under another kind) and completed the defaults itself. From 0.2.3 the kernel does both
(``recusal.invocation.judged_parameters``, asked by keyword, with ``by_name``). A move
like that must not read a tool the release before it refused.

What it does. The released gate is read out of git at the tag ``--ref`` names (default
``recusal-google-adk-v0.2.2``) into a temporary directory and imported under another
name, beside the gate of this checkout, both on the kernel of this checkout and the
installed ``google-adk``. Each tool below is wrapped in a real
``google.adk.tools.FunctionTool`` and handed to the ``_prepared`` of each gate with the
same arguments; no policy runs, no model, no network. Three sets of tools:

- ``table``: every row of ``tests/conformance/shapes.py``, the kernel's shared table.
- ``stacks``: every stack of one and two decorators from ``DECORATORS`` (the table's own
  and the ones defined here) over each function of ``BASES`` (methods and functions),
  and every stack of three over the two bases of ``DEEP``, each called twice: with every parameter given, and
  with ``limit`` left out, which the gate completes from the default. Generated in a
  fixed order, nothing random.
- ``context``: the family of decorators that name the context the ADK fills
  (``tool_context``) in their own signature, in full: as a keyword-only parameter or as
  the first one, with a default of ``None`` or with none, handing the context on or
  not (``CONTEXT_DECORATORS``), alone, under a pass-through and over one, over a
  function that does not take the context and over ones that take it as an ordinary or
  a keyword-only parameter, required or with a default (``CONTEXT_BASES``). The page
  says of this family that one form is read and every other refused, and
  ``context_family_not_as_stated`` counts a tool for which that is untrue: a finding.
- ``tests``: every call the adapter's own test files make to the gate, at the ADK's
  default setting for its argument validation (the variables that set it are taken
  out of the environment while the tests run). They are run
  under pytest in this process (``tests/test_google_adk_gate.py``,
  ``tests/test_google_adk_audit.py``, ``tests/test_reading_conformance_google_adk.py``)
  with the gate's ``_prepared`` watched: for each call a test makes, the released gate
  is asked first, on a copy of the arguments.

The table, the stacks and the context family are compared twice: with the ADK's own
argument validation (``FUNCTION_TOOL_ARG_VALIDATION``) off, its default, under ``validation_off``, and with
it on, under ``validation_on``. A ``None`` written into a call is something that
validation refuses for a parameter not declared ``Optional``, and both gates refuse the
call then. The tests that need the other setting set it themselves.

What is counted, for each set:

- ``refused_then_read``: the released gate refused the tool and this one reads it. A
  finding: the exit status is 1 if there is one.
- ``prepared_otherwise``: both read the tool, and the arguments this one judges are not
  the released gate's, or the ones it writes for the ADK to call the tool with differ
  by more than a judged ``None`` written in. A finding too.
- ``written_is_not_judged``: this gate reads the tool and the arguments it writes for
  the ADK's call are not, name for name and value for value, the ones the policy
  judges. A finding. (0.2.2 left a ``None`` default out of the call where every
  callable the walk read declared it.)
- ``read_by_both_none_written``, among ``read_by_both``: the tools for which that is
  the only difference. Each is called under both gates' arguments, and
  ``none_written_<before>_then_<now>`` counts the ones whose outcome changed;
  ``none_written_runs_worse`` (it ran as judged and now does not, or it raised and now
  runs a value no policy judged) is a finding.
- ``read_then_refused``: the released gate read the tool and this one refuses it, which
  is what the move was expected to add. For ``table`` and ``stacks`` each is then called
  once, ungated, by keyword with the arguments the released gate wrote (the ADK calls
  ``target(**kwargs)``), and counted by what ran: ``runs_as_judged`` (the innermost
  function ran every judged value under its name, and no wrapper of this file ran a
  parameter of its own: refused although it runs correctly), ``runs_otherwise`` (it ran
  a value no policy judged) or ``raises`` (the call fails, nothing runs). A parameter
  of its own that a wrapper of the TABLE's runs is not seen by this count: one row has
  one (``held-object-with-a-non-plain-call``, its ``mode``), and is counted as running
  as judged. For ``tests`` the tests themselves say what each runs; here they are
  listed by test.
- ``read_by_both``, ``refused_by_both``, and ``not_a_tool`` for what the ADK's own
  ``FunctionTool`` cannot be built from.

What it does not show. It compares two gates on these tools and no others; zero findings
is not a proof about a decorator that is not in the lists. No wrapper here tells a
parameter that was left out from one that is ``None`` (``if "limit" in kwargs``): such a
body runs otherwise under this gate, which writes every judged default, than under
0.2.2, and is held by a test of its own and stated on the page as a wrapper's body,
which no gate reads. No function here validates
its own arguments, and no tool here is built with a confirmation callable (a
``pydantic.validate_call`` function that declares ``str = None`` raises for the ``None``
this gate writes, and so does the ADK's call of a ``require_confirmation`` callable
that does not take the parameter, where 0.2.2 left the ``None`` out and each ran; the
adapter's tests hold both, and the package page states them). A tool both gates read is
not shown to run as judged by this script: ``read_by_both_raises`` counts the ones whose
call fails, so that nothing runs, and ``read_by_both_runs_otherwise`` the ones that run
a value no policy judged, under this gate's arguments. Each of the second kind is a
stated limit: a row of the table that names one, or a stack that holds a decorator of
``LIMITS``, the limits the package page states as open.
``read_by_both_runs_otherwise_outside_the_stated_limits`` counts the ones that are not,
and is a finding.

Exit status: 0 with no finding, 1 with any, 2 if the SDK or git is missing.
"""

from __future__ import annotations

import argparse
import atexit
import contextlib
import copy
import functools
import importlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

ROOT = Path(__file__).resolve().parents[2]
TOOL = "tools/differential/google_adk.py"
REQUIREMENTS = "requirements/adapter-google-adk.txt"
REF = "recusal-google-adk-v0.2.2"
SOURCE = "adapters/google-adk/src/recusal_google_adk"
BEFORE = "recusal_google_adk_before"
TESTS = (
    "tests/test_google_adk_gate.py",
    "tests/test_google_adk_audit.py",
    "tests/test_reading_conformance_google_adk.py",
)

for entry in (ROOT / "tests", ROOT / "adapters" / "google-adk" / "src", ROOT):
    sys.path.insert(0, str(entry))

from conformance import shapes  # noqa: E402

# --- the decorators of the generated stacks -----------------------------------------------


#: What a wrapper's own parameter ran with, one entry for each call of such a wrapper: a
#: value no policy judged, whatever the innermost function then ran with.
OWN: list = []


def own_option(fn: Any) -> Any:
    """A wrapper with a parameter of its own, which runs at a default nobody judged."""

    @functools.wraps(fn)
    def w(*a, dry_run=False, **k):
        OWN.append(dry_run)
        return fn(*a, **k)

    return w


def another_default(fn: Any) -> Any:
    """Restates a method's parameters with a default that is not the function's."""

    @functools.wraps(fn)
    def w(self, table, limit=99):
        return fn(self, table, limit)

    return w


def as_this(fn: Any) -> Any:
    """Takes the object under another name than the method has for it, and hands it on."""

    @functools.wraps(fn)
    def w(this, *a, **k):
        return fn(this, *a, **k)

    return w


def keywords_only(fn: Any) -> Any:
    @functools.wraps(fn)
    def w(**k):
        return fn(**k)

    return w


def restating(fn: Any) -> Any:
    """Restates a free function's parameters and hands them on in their places."""

    @functools.wraps(fn)
    def w(sql="", limit=10):
        return fn(sql, limit)

    return w


def restating_without_defaults(fn: Any) -> Any:
    """Restates a free function's parameters with no default of its own: a call that
    leaves one out fails at the wrapper unless the gate writes the judged default in."""

    @functools.wraps(fn)
    def w(sql, limit):
        return fn(sql, limit)

    return w


def method_restating_without_defaults(fn: Any) -> Any:
    """The same over a method, the object handed on."""

    @functools.wraps(fn)
    def w(self, table, limit):
        return fn(self, table, limit)

    return w


def leaving_one_out(fn: Any) -> Any:
    """A fixed signature that leaves a parameter of the function out and hands the rest
    on: the parameter it leaves out runs at the function's own default."""

    @functools.wraps(fn)
    def w(sql=""):
        return fn(sql)

    return w


def method_leaving_one_out(fn: Any) -> Any:
    """The same over a method, the object handed on."""

    @functools.wraps(fn)
    def w(self, table):
        return fn(self, table)

    return w


def reordered(fn: Any) -> Any:
    """Restates a free function's parameters in another order, with the function's own
    defaults, and hands each on by keyword."""

    @functools.wraps(fn)
    def w(limit=10, sql=""):
        return fn(sql=sql, limit=limit)

    return w


def method_reordered(fn: Any) -> Any:
    """The same over a method, the object handed on."""

    @functools.wraps(fn)
    def w(self, limit=10, table="d0"):
        return fn(self, table=table, limit=limit)

    return w


def _helper(fn: Any, *a: Any, **k: Any) -> Any:
    return fn(*a, **k)


def partial_helper(fn: Any) -> Any:
    """The partial-helper idiom: ``functools.wraps(f)(functools.partial(helper, f))``."""
    return functools.wraps(fn)(functools.partial(_helper, fn))


class _Plain:
    """A class-based decorator built with ``functools.update_wrapper``, with no
    ``__get__``."""

    def __init__(self, fn: Any) -> None:
        functools.update_wrapper(self, fn)
        self.fn = fn

    def __call__(self, *a: Any, **k: Any) -> Any:
        return self.fn(*a, **k)


def class_based(fn: Any) -> Any:
    return _Plain(fn)


def cached(fn: Any) -> Any:
    return functools.lru_cache(maxsize=None)(fn)


def held_own_option(fn: Any) -> Any:
    """A decorator that holds a second wrapper with a parameter of its own."""
    inner = own_option(fn)

    @functools.wraps(fn)
    def outer(*a, **k):
        return inner(*a, **k)

    return outer


def _held_object(fn: Any, forward: Any) -> Any:
    """A decorator that holds a class-based wrapper named for the function whose
    ``__call__`` is a ``staticmethod``, so that its parameters cannot be read from a
    code object."""
    caller = type("Caller", (), {"__call__": staticmethod(forward)})
    held = functools.update_wrapper(caller(), fn)

    @functools.wraps(fn)
    def outer(*a, **k):
        return held(*a, **k)

    return outer


def held_static_call(fn: Any) -> Any:
    """Such a held wrapper that hands every argument on."""

    def forward(*a, **k):
        return fn(*a, **k)

    return _held_object(fn, forward)


def held_static_call_own_option(fn: Any) -> Any:
    """Such a held wrapper with a parameter of its own (the table's row
    ``held-object-with-a-non-plain-call``, with that parameter recorded)."""

    def forward(*a, mode="unsafe", **k):
        OWN.append(mode)
        return fn(*a, **k)

    return _held_object(fn, forward)


#: Every decorator a stack is built from: the shared table's, then the ones above.
DECORATORS: tuple = (
    shapes.handon,
    shapes.passthrough,
    shapes.named_drop,
    shapes.named_handon,
    shapes.kwonly_drop,
    shapes.kwonly_handon,
    shapes.mixed_drop,
    shapes.cached_named_drop,
    shapes.held_under_plain,
    shapes.held_under_self,
    shapes.held_handon_under_plain,
    shapes.held_two_deep,
    shapes.held_without_wraps,
    shapes.forget_self,
    shapes.forget_in_args,
    shapes.unrelated_helper_named,
    shapes.star_kwonly_drop,
    shapes.first_named_forward,
    shapes.default_first_drop,
    own_option,
    another_default,
    as_this,
    keywords_only,
    restating,
    partial_helper,
    class_based,
    cached,
    held_own_option,
    held_static_call,
    held_static_call_own_option,
    restating_without_defaults,
    method_restating_without_defaults,
    leaving_one_out,
    method_leaving_one_out,
    reordered,
    method_reordered,
)

#: The arguments of the calls to a method base and to a function base: every parameter
#: given, and ``limit`` left out, which the gate completes from the default.
#: The decorators of the limits the package page states as open: a stack both gates read
#: that runs a value no policy judged holds one of them.
LIMITS: tuple = (
    shapes.held_without_wraps,
    shapes.forget_self,
    shapes.forget_in_args,
    held_static_call_own_option,
)

METHOD_ARGS = ({"table": "t", "limit": 5}, {"table": "t"})
FETCH_ARGS = ({"sql": "s", "limit": 5}, {"sql": "s"})


def _purge_none() -> Any:
    def purge(self, table: str, limit: int = None) -> str:  # type: ignore[assignment]
        return shapes._rec(self=self, table=table, limit=limit)

    return purge


def _fetch_none() -> Any:
    def fetch(sql: str = "", limit: int = None) -> str:  # type: ignore[assignment]
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _method(classmethod_: bool = False, none: bool = False, **purge: Any) -> Callable[[tuple], Any]:
    def build(stack: tuple) -> Any:
        body = _purge_none() if none else shapes._purge(**purge)
        for decorator in reversed(stack):
            body = decorator(body)
        if classmethod_:
            return type("Tools", (shapes.Holder,), {"purge": classmethod(body)}).purge
        return type("Tools", (shapes.Holder,), {"purge": body})().purge

    return build


def _free(defaulted: bool, none: bool = False) -> Callable[[tuple], Any]:
    def build(stack: tuple) -> Any:
        body = _fetch_none() if none else shapes._fetch(defaulted)
        for decorator in reversed(stack):
            body = decorator(body)
        return body

    return build


#: The functions a stack is put on: ``name: (build, the arguments of each call)``. The
#: last two have a ``None`` default, which the gate judges as ``None`` and writes into
#: the call.
BASES: dict = {
    "method": (_method(), METHOD_ARGS),
    "method, required limit": (_method(required=True), METHOD_ARGS),
    "method, keyword-only limit": (_method(kwonly_tail=True), METHOD_ARGS),
    "method, every default": (_method(defaulted=True), METHOD_ARGS),
    "class method": (_method(classmethod_=True), METHOD_ARGS),
    "function": (_free(True), FETCH_ARGS),
    "function, required sql": (_free(False), FETCH_ARGS),
    "method, None default": (_method(none=True), METHOD_ARGS),
    "function, None default": (_free(True, none=True), FETCH_ARGS),
}

#: The bases every stack of three decorators is put on.
DEEP = ("method", "function")


def stacks() -> Iterator[tuple]:
    """Every generated stack as ``(name, build, args, limit, filled)``, in a fixed
    order; ``limit`` says whether it holds a decorator of :data:`LIMITS`, and ``filled``
    is what the ADK fills for it besides the judged arguments."""
    for base, (build, calls) in BASES.items():
        depths = (1, 2, 3) if base in DEEP else (1, 2)
        for depth in depths:
            for stack in itertools.product(DECORATORS, repeat=depth):
                name = f"{base}: " + "(".join(d.__name__ for d in stack) + "(f" + ")" * depth
                limit = any(decorator in LIMITS for decorator in stack)
                for args in calls:
                    made = functools.partial(build, stack)
                    yield f"{name} {sorted(args)}", made, args, limit, {}


# --- the family of decorators that name the context the ADK fills --------------------------

#: What the ADK fills for a function that takes its context: passed by keyword, as the
#: ADK passes it, where a tool is called here with no gate.
FILLED = {"tool_context": shapes.CTX}


def _context_decorator(forwards: bool, keyword_only: bool, defaulted: bool) -> Any:
    """A decorator whose wrapper names ``tool_context`` in its own signature, as a
    keyword-only parameter or as its first one, with a default of ``None`` or with
    none, and hands it on to the function or does not; the rest goes on as it came."""

    def decorate(fn: Any) -> Any:
        if keyword_only and defaulted:

            @functools.wraps(fn)
            def w(*a, tool_context=None, **k):
                return fn(*a, tool_context=tool_context, **k) if forwards else fn(*a, **k)

        elif keyword_only:

            @functools.wraps(fn)
            def w(*a, tool_context, **k):  # type: ignore[misc]
                return fn(*a, tool_context=tool_context, **k) if forwards else fn(*a, **k)

        elif defaulted:

            @functools.wraps(fn)
            def w(tool_context=None, **k):  # type: ignore[misc]
                return fn(tool_context=tool_context, **k) if forwards else fn(**k)

        else:

            @functools.wraps(fn)
            def w(tool_context, **k):  # type: ignore[misc]
                return fn(tool_context=tool_context, **k) if forwards else fn(**k)

        return w

    return decorate


#: Every decorator of the family: ``name: (decorate, keyword_only, defaulted)``.
CONTEXT_DECORATORS: dict = {
    f"{'forwards' if forwards else 'keeps'} "
    f"{'keyword-only' if keyword_only else 'first'} "
    f"{'=None' if defaulted else 'required'}": (
        _context_decorator(forwards, keyword_only, defaulted),
        keyword_only,
        defaulted,
    )
    for forwards in (True, False)
    for keyword_only in (True, False)
    for defaulted in (True, False)
}


def _context_base(takes: bool, keyword_only: bool = False, defaulted: bool = False) -> Any:
    """A function that does not take the ADK's context, or takes it under the name the
    ADK fills (``tool_context``): as an ordinary parameter or a keyword-only one,
    required or with a default of ``None``."""
    if not takes:

        def fetch(sql: str = "", limit: int = 10) -> str:
            return shapes._rec(sql=sql, limit=limit)

    elif keyword_only and defaulted:

        def fetch(sql: str = "", limit: int = 10, *, tool_context=None) -> str:  # type: ignore[misc]
            return shapes._rec(sql=sql, limit=limit, tool_context=tool_context)

    elif keyword_only:

        def fetch(sql: str = "", limit: int = 10, *, tool_context) -> str:  # type: ignore[misc]
            return shapes._rec(sql=sql, limit=limit, tool_context=tool_context)

    elif defaulted:

        def fetch(sql: str = "", limit: int = 10, tool_context=None) -> str:  # type: ignore[misc]
            return shapes._rec(sql=sql, limit=limit, tool_context=tool_context)

    else:

        def fetch(sql: str, tool_context, limit: int = 10) -> str:  # type: ignore[misc]
            return shapes._rec(sql=sql, limit=limit, tool_context=tool_context)

    return fetch


#: The functions of the family: ``name: (takes, keyword_only, defaulted)``.
CONTEXT_BASES: dict = {
    "no context": (False, False, False),
    "context": (True, False, False),
    "context =None": (True, False, True),
    "keyword-only context": (True, True, False),
    "keyword-only context =None": (True, True, True),
}

#: Where a decorator of the family stands: alone, under a pass-through, and over one.
CONTEXT_PLACES = ("{}(f)", "passthrough({}(f))", "{}(passthrough(f))")


def _context_build(decorate: Any, place: str, base: tuple) -> Any:
    body = _context_base(*base)
    if place.startswith("passthrough"):
        return shapes.passthrough(decorate(body))
    if place.endswith("(passthrough(f))"):
        return decorate(shapes.passthrough(body))
    return decorate(body)


def context() -> Iterator[tuple]:
    """The family of decorators that name the context the ADK fills, in full: every
    decorator of :data:`CONTEXT_DECORATORS` at every place of :data:`CONTEXT_PLACES`
    over every function of :data:`CONTEXT_BASES`, each called with every parameter
    given and with ``limit`` left out. Yields as :func:`stacks` does, and a sixth
    value: whether the package page says such a tool is read, which it says of one form
    alone (the decorator takes the context as a keyword-only parameter with no default,
    and so does the function)."""
    for base, (takes, base_keyword_only, base_defaulted) in CONTEXT_BASES.items():
        for decorator, (decorate, keyword_only, defaulted) in CONTEXT_DECORATORS.items():
            exact = takes and keyword_only and base_keyword_only
            exact = exact and not defaulted and not base_defaulted
            for place in CONTEXT_PLACES:
                for args in FETCH_ARGS:
                    name = f"{base}: {place.format(decorator)} {sorted(args)}"
                    build = functools.partial(
                        _context_build, decorate, place, (takes, base_keyword_only, base_defaulted)
                    )
                    yield name, build, args, False, FILLED if takes else {}, exact


def table() -> Iterator[tuple]:
    for row in shapes.rows():
        yield row.name, row.build, row.args, bool(row.limit), {}


def counts() -> dict:
    per_base = {
        base: len(calls)
        * sum(len(DECORATORS) ** depth for depth in ((1, 2, 3) if base in DEEP else (1, 2)))
        for base, (_, calls) in BASES.items()
    }
    return {
        "tool": TOOL,
        "ref": REF,
        "table": len(shapes.rows()),
        "decorators": len(DECORATORS),
        "bases": len(BASES),
        "stacks": sum(per_base.values()),
        "context": len(CONTEXT_DECORATORS)
        * len(CONTEXT_PLACES)
        * len(CONTEXT_BASES)
        * len(FETCH_ARGS),
        "context_decorators": len(CONTEXT_DECORATORS),
        "context_bases": len(CONTEXT_BASES),
        "test_files": len(TESTS),
    }


# --- the two gates --------------------------------------------------------------------------


def load(ref: str) -> Any:
    """The released gate at ``ref`` and the gate of this checkout, with the ADK's
    ``FunctionTool``; stops where either would come from anywhere else."""
    try:
        import google.adk
        from google.adk.tools import FunctionTool
    except ImportError as exc:
        raise SystemExit(
            f"google-adk is not installed ({exc}); install the locked requirements: "
            f"python -m pip install --require-hashes -r {REQUIREMENTS}"
        ) from None
    directory = Path(tempfile.mkdtemp(prefix="recusal-google-adk-before-"))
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
    import recusal_google_adk

    import recusal

    for module in (recusal, recusal_google_adk):
        where = Path(module.__file__ or "").resolve()
        if ROOT not in where.parents:
            raise SystemExit(
                f"{module.__name__} was imported from {where}, not from this checkout "
                f"({ROOT}); this script tests the code beside it"
            )
    return (
        importlib.import_module(f"{BEFORE}._gate"),
        importlib.import_module("recusal_google_adk._gate"),
        FunctionTool,
        {
            "google-adk": google.adk.__version__,
            "recusal": recusal.__version__,
            "before": before.__version__,
            "now": recusal_google_adk.__version__,
        },
    )


def outcome(prepared: Any, tool: Any, args: Any) -> tuple:
    """What a gate's ``_prepared`` does with ``tool`` and a copy of ``args``:
    ``("read", judged, written)`` or ``("refused", reason)``. A preparation that raises
    is a refusal, as the gate makes it one."""
    written = copy.deepcopy(args)
    try:
        judged, why = prepared(tool, written)
    except Exception as raised:  # noqa: BLE001, the gate refuses what it cannot prepare
        return ("refused", f"the invocation cannot be prepared ({type(raised).__name__})")
    if judged is None:
        return ("refused", str(why))
    return ("read", judged, written)


def compare(before: tuple, now: tuple) -> str:
    """How the two outcomes of one tool differ. Where both gates read it, the arguments
    judged must be the same; the arguments written for the ADK's call are the same, or
    this gate's are the released gate's with every judged ``None`` written in besides
    (``read_by_both_none_written``): 0.2.2 left a ``None`` default for Python to fill
    where every callable the call reaches declared it, and this gate writes every judged
    value."""
    if before[0] == "refused":
        return "refused_by_both" if now[0] == "refused" else "refused_then_read"
    if now[0] == "refused":
        return "read_then_refused"
    if before[1] != now[1]:
        return "prepared_otherwise"
    if before[2] == now[2]:
        return "read_by_both"
    more = {name: value for name, value in now[2].items() if name not in before[2]}
    same = all(now[2].get(name, before) == value for name, value in before[2].items())
    if same and len(now[2]) == len(before[2]) + len(more) and set(more.values()) == {None}:
        return "read_by_both_none_written"
    return "prepared_otherwise"


def ran_with(build: Any, judged: dict, written: dict, filled: dict) -> str:
    """What a fresh tool runs, called ungated by keyword with ``written`` and what the
    ADK fills (``filled``), as the ADK calls it: ``runs_as_judged`` where the innermost function ran every value of
    ``judged`` under its name and nothing else but what the stack binds itself, and no
    wrapper of this file ran a parameter of its own (``OWN``); ``raises`` where the call
    raised; ``runs_otherwise`` for anything else."""
    tool = build()
    del shapes.RAN[:], OWN[:]
    try:
        tool(**written, **filled)
    except Exception:  # noqa: BLE001, a call that fails runs nothing as judged
        return "raises"
    if not shapes.RAN or OWN:
        return "runs_otherwise"
    ran = dict(shapes.RAN[-1])
    values = set(map(repr, judged.values()))
    named = all(name in ran and ran[name] == value for name, value in judged.items())
    rest = all(repr(value) not in values for name, value in ran.items() if name not in judged)
    return "runs_as_judged" if named and rest else "runs_otherwise"


def reason_class(reason: str) -> str:
    """The opening of a reason, with every name it quotes replaced by ``*``, up to its
    first comma, colon or full stop, or 110 characters: enough to group the newly
    refused by cause without quoting a whole reason or a parameter's name."""
    opening = re.sub(r"`[^`]*`", "`*`", reason)
    for mark in (", ", ": ", ". "):
        opening = opening.split(mark, 1)[0]
    return opening[:110]


#: What a call does, from the best to the worst: a change from one to a later one, for a
#: tool both gates read, is a finding.
ORDER = ("runs_as_judged", "raises", "runs_otherwise")


def differential(gates: tuple, tools: Iterator[tuple], show: int, listed: bool) -> dict:
    old, new, function_tool, _ = gates
    tally: Counter = Counter()
    newly: Counter = Counter()
    causes: Counter = Counter()
    shown: Counter = Counter()

    def finding(kind: str, name: str, before: tuple, now: tuple) -> None:
        tally[kind] += 1
        shown[kind] += 1
        if shown[kind] <= show:
            print(f"{kind}: {name}: before {before!r}; now {now!r}", file=sys.stderr)

    for name, build, args, limit, filled, *stated in tools:
        tally["tools"] += 1
        try:
            subject = build()
            wrapped = (function_tool(subject), function_tool(subject))
        except Exception:  # noqa: BLE001, the ADK cannot make a tool of it
            tally["not_a_tool"] += 1
            continue
        before = outcome(old._prepared, wrapped[0], args)
        now = outcome(new._prepared, wrapped[1], args)
        if now[0] == "read" and now[1] != now[2]:
            finding("written_is_not_judged", name, before, now)
        if stated and (now[0] == "read") is not stated[0]:
            # the family of decorators that name the ADK's context beside *args or
            # **kwargs: the page says which one form is read, and that every other is
            # refused
            finding("context_family_not_as_stated", name, before, now)
        kind = compare(before, now)
        if kind in ("refused_then_read", "prepared_otherwise"):
            finding(kind, name, before, now)
            continue
        tally["read_by_both" if kind == "read_by_both_none_written" else kind] += 1
        if kind == "read_then_refused":
            runs = ran_with(build, before[1], before[2], filled)
            newly[runs] += 1
            causes[f"{runs}: {reason_class(now[1])}"] += 1
            if listed:
                print(f"read_then_refused [{runs}] {name}: {reason_class(now[1])}")
        elif kind in ("read_by_both", "read_by_both_none_written"):
            runs = ran_with(build, now[1], now[2], filled)
            if kind == "read_by_both_none_written":
                tally[kind] += 1
                ran = ran_with(build, before[1], before[2], filled)
                if ran != runs:
                    tally[f"none_written_{ran}_then_{runs}"] += 1
                    if listed:
                        print(f"none_written_{ran}_then_{runs} {name}")
                if ORDER.index(runs) > ORDER.index(ran):
                    finding("none_written_runs_worse", name, before, now)
            if runs != "runs_as_judged":
                tally[f"read_by_both_{runs}"] += 1
            if runs == "runs_otherwise" and not limit:
                finding("read_by_both_runs_otherwise_outside_the_stated_limits", name, before, now)
    return {**dict(tally), "newly_refused": dict(newly), "newly_refused_by_cause": dict(causes)}


# --- the adapter's own tests ----------------------------------------------------------------


class Watch:
    """A pytest plugin: every call a test makes to the gate's ``_prepared`` is first put
    to the released gate, on a copy of the arguments, and the two outcomes are kept."""

    def __init__(self, gates: tuple, show: int, listed: bool) -> None:
        self.old, self.new = gates[0], gates[1]
        self.real = self.new._prepared
        self.show, self.listed = show, listed
        self.node = ""
        self.tally: Counter = Counter()
        self.newly: Counter = Counter()
        self.failed: list = []
        self.findings: list = []

        @functools.wraps(self.real)
        def prepared(tool: Any, args: Any) -> Any:
            return self.watched(tool, args)

        self.new._prepared = prepared

    def watched(self, tool: Any, args: Any) -> Any:
        try:
            before = outcome(self.old._prepared, tool, args)
        except Exception:  # noqa: BLE001, arguments that cannot be copied are not compared
            self.tally["not_compared"] += 1
            return self.real(tool, args)
        try:
            judged, why = self.real(tool, args)
        except Exception as raised:
            now: tuple = ("refused", f"the invocation cannot be prepared ({type(raised).__name__})")
            self.note(before, now, tool)
            raise
        now = ("refused", str(why)) if judged is None else ("read", judged, copy.deepcopy(args))
        self.note(before, now, tool)
        return judged, why

    def note(self, before: tuple, now: tuple, tool: Any) -> None:
        kind = compare(before, now)
        self.tally["calls"] += 1
        self.tally[kind] += 1
        name = getattr(tool, "name", type(tool).__name__)
        if kind == "read_by_both_none_written":
            self.tally["read_by_both"] += 1
        if now[0] == "read" and now[1] != now[2]:
            self.tally["written_is_not_judged"] += 1
            self.findings.append(f"written_is_not_judged: {self.node} ({name}): {now!r}")
        if kind == "read_then_refused":
            self.newly[(self.node, name, reason_class(now[1]))] += 1
        elif kind in ("refused_then_read", "prepared_otherwise"):
            self.findings.append(f"{kind}: {self.node} ({name}): before {before!r}; now {now!r}")

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        self.node = nodeid.split("::", 1)[-1]

    def pytest_runtest_logreport(self, report: Any) -> None:
        if report.failed:
            self.failed.append(report.nodeid)

    def done(self) -> dict:
        """Put the gate back, print what was kept (pytest holds a test's own output
        back, so nothing is printed while one runs), and give the counts."""
        self.new._prepared = self.real
        for line in self.findings[: self.show]:
            print(line, file=sys.stderr)
        for line in self.failed[: self.show]:
            print(f"a test fails under the watch: {line}", file=sys.stderr)
        if self.listed:
            for (node, name, cause), times in sorted(self.newly.items()):
                print(f"read_then_refused {node} ({name}) x{times}: {cause}")
        return {
            **dict(self.tally),
            "tests_that_fail": len(self.failed),
            "newly_refused_tests": len({node for node, _, _ in self.newly}),
        }


def own_tests(gates: tuple, show: int, listed: bool) -> dict:
    import pytest

    watch = Watch(gates, show, listed)
    from google.adk.features import FeatureName
    from google.adk.features._feature_registry import temporary_feature_override

    # the tests' calls are compared at the ADK's default setting, as the tests are
    # written for it, whatever the environment of this run says: the variables that set
    # it are taken out, and the setting is held off for the run
    kept = {name: os.environ.pop(name) for name in VALIDATION_VARIABLES if name in os.environ}
    try:
        with temporary_feature_override(FeatureName.FUNCTION_TOOL_ARG_VALIDATION, False):
            with contextlib.redirect_stdout(sys.stderr):  # the one JSON line stays alone
                pytest.main(
                    ["-q", "-p", "no:cacheprovider", "--no-header"]
                    + [str(ROOT / path) for path in TESTS if (ROOT / path).is_file()],
                    plugins=[watch],
                )
    finally:
        os.environ.update(kept)
        found = watch.done()
    return found


#: The environment variables that set the ADK's argument validation for a process.
VALIDATION_VARIABLES = (
    "ADK_ENABLE_FUNCTION_TOOL_ARG_VALIDATION",
    "ADK_DISABLE_FUNCTION_TOOL_ARG_VALIDATION",
)

#: The counts that are findings, in any set.
FINDINGS = (
    "refused_then_read",
    "prepared_otherwise",
    "written_is_not_judged",
    "none_written_runs_worse",
    "read_by_both_runs_otherwise_outside_the_stated_limits",
    "context_family_not_as_stated",
    "tests_that_fail",
)

#: The ADK's own argument validation (``FUNCTION_TOOL_ARG_VALIDATION``, off by default):
#: the table and the stacks are compared with it off and with it on, since a ``None``
#: written into a call is something that validation can refuse.
VALIDATION = {"validation_off": False, "validation_on": True}

#: The sets compared under each setting.
PARTS = ("table", "stacks", "context")


def run(ref: str, show: int, listed: bool, tests: bool, deep: bool) -> dict:
    gates = load(ref)
    from google.adk.features import FeatureName
    from google.adk.features._feature_registry import temporary_feature_override

    flag = FeatureName.FUNCTION_TOOL_ARG_VALIDATION
    summary: dict = {"tool": TOOL, "ref": ref, "versions": gates[3]}
    for mode, enabled in VALIDATION.items():
        # set for this comparison alone, and taken off again after it: an override left
        # behind would stand above the environment for everything that follows
        with temporary_feature_override(flag, enabled):
            if listed:
                print(f"== {mode}")
            generated = stacks() if deep else (s for s in stacks() if s[0].count("(") <= 2)
            summary[mode] = {
                "table": differential(gates, table(), show, listed),
                "stacks": differential(gates, generated, show, listed),
                "context": differential(gates, context(), show, listed),
            }
    if tests:
        if not deep:
            raise SystemExit("--shallow is for the table and the stacks: pass --skip-tests")
        summary["tests"] = own_tests(gates, show, listed)
    parts = [summary[mode][part] for mode in VALIDATION for part in PARTS]
    parts += [summary["tests"]] if tests else []
    summary["findings"] = sum(part.get(kind, 0) for part in parts for kind in FINDINGS)
    return summary


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare the released recusal-google-adk with the code in this checkout on "
            "the shared table of decorator shapes, on generated decorator stacks and on "
            "every call its own tests make to the gate. Prints one JSON line of counts; "
            "exits 1 if the released gate refused a tool this one reads."
        ),
        epilog="See the top of this file for what each count is.",
    )
    parser.add_argument(
        "--count",
        action="store_true",
        help="print how many tools there are and run nothing (needs no SDK)",
    )
    parser.add_argument(
        "--summary", action="store_true", help="print the line of counts and nothing else"
    )
    parser.add_argument(
        "--list", action="store_true", help="print every tool this gate newly refuses"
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
