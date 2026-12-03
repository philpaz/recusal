"""Compare ``recusal-openai`` as released (0.2.3) with the code in this checkout, call by
call: which decorated tools each one refuses, what each judges for the ones it reads,
and what the tool then runs.

    python tools/differential/openai.py --count      # how many; needs no SDK
    python tools/differential/openai.py --summary    # run them all; one line
    python tools/differential/openai.py              # the same, findings shown
    python tools/differential/openai.py --list       # every newly refused call
    python tools/differential/openai.py --skip-tests # table, stacks and grids only

Why. 0.2.3 asked the kernel's walk whether a decorated tool can be judged, refused one
more shape by a rule of its own (a method's object past a wrapper that names a
positional parameter), and completed the defaults itself. From 0.2.4 the kernel does all
of it (``recusal.invocation.judged_parameters``, asked by keyword, with ``by_name``). A
move like that must not read a tool the release before it refused.

What it does. The released gate is read out of git at the tag ``--ref`` names (default
``recusal-openai-v0.2.3``) into a temporary directory and imported under another name,
beside the gate of this checkout, both on the kernel of this checkout and the installed
``openai``. Each call below is put to both gates through their real entry points, on a
fresh tool for each, with a policy that allows every call and records what it was asked
to judge: ``gate_function_calls`` over a ``Response`` the SDK validated (``responses``)
and ``gate_tool_calls`` over a ``ChatCompletion`` the SDK validated (``chat``). No
model, no network. This gate calls an allowed tool itself, so each comparison also has
what the tool ran. The sets:

- ``table``: every row of ``tests/conformance/shapes.py``, the kernel's shared table.
- ``stacks``: every stack of one and two decorators from ``DECORATORS`` (the table's own
  and the ones ``tools/differential/google_adk.py`` defines, which import no framework)
  over each function of ``BASES`` (methods and functions), and every stack of three
  over the two bases of ``DEEP``, each called twice: with every parameter given, and
  with ``limit`` left out, which the gate completes from the default. Generated in a
  fixed order, nothing random.
- ``grids``: the families of decorators the package page states as newly refused or as
  read, each generated in full (``GRIDS``): every combination of the choices a member
  of the family has. Each member carries what the page says of it, ``refused`` or
  ``read``, and ``family_not_as_stated`` counts a member for which that is untrue: a
  finding. The page states a family once, and this is what holds the statement to
  every member of it.
- ``tests``: every call the adapter's own test files make to the gate (``_judge``),
  watched while they run under pytest in this process: before each call a test makes,
  the released gate is asked for its verdict on the same tool and arguments (refused
  before the policy, or read), with a policy that stops the call as soon as it is
  asked, so that no tool runs for the question; this gate's verdict is read off the
  test's own call (``Watch``). The verdict alone is compared there.

The OpenAI SDK has no setting that changes how arguments reach a tool on this path: a
function call reaches the loop as data, its arguments one JSON text
(``ResponseFunctionToolCall.arguments: str``, ``Function.arguments: str``), and the gate
decodes and calls. So there is nothing of the SDK's to measure both ways. What there is
two of is the gate's own entry points, and the table, the stacks and the grids are
compared through both.

What is counted, for each set:

- ``refused_then_read``: the released gate refused the call and this one reads it. A
  finding: the exit status is 1 if there is one.
- ``judged_otherwise``: both read the tool, and the arguments this one hands the policy
  are not, name for name, value for value and type for type, the released gate's. A
  finding.
- ``ran_otherwise_than_before``: both read the tool and judged the same, and what the
  tool then did differs (what its innermost function ran with, what a wrapper's own
  parameter ran with, or the class of what it raised). A finding.
- ``called_otherwise_than_judged``: this gate reads the tool, and what the tool did
  under it is not what a fresh one does when called with no gate, by keyword, with
  exactly the arguments the policy judged. A finding: the gate passed something else
  than it judged, or left a judged value out.
- ``read_then_refused``: the released gate read the tool and this one refuses it, which
  is what the move was expected to add. Each is counted by what the tool did under the
  released gate, which ran it: ``runs_as_judged`` (the innermost function ran every
  judged value under its name, and no wrapper of the generated sets ran a parameter of
  its own: refused although it runs correctly), ``runs_otherwise`` (it ran a value no
  policy judged) or ``raises`` (the call failed, nothing ran as judged).
- ``read_by_both``, with ``read_by_both_raises`` and ``read_by_both_runs_otherwise``
  among them by what the tool did under this gate. Each of the second kind is a stated
  limit: a row of the table that names one, or a stack that holds a decorator of
  ``LIMITS``, the limits the package page states as open.
  ``read_by_both_runs_otherwise_outside_the_stated_limits`` counts the ones that are
  not, and is a finding.
- ``refused_by_both``.

What it does not show. It compares two gates on these tools and no others; zero findings
is not a proof about a decorator that is not in the lists. A parameter of its own that
a wrapper of the TABLE's runs is not seen by the ``runs_as_judged`` count (one row has
one, ``held-object-with-a-non-plain-call``, its ``mode``). No function here validates
its own arguments and no wrapper here tells a parameter that was left out from one that
was passed; both gates pass every judged default, so neither differs between them.
The calls of the adapter's own tests are compared for the verdict alone, not for what
is judged or run, and 1,206 of the 2,550 are not compared: 1,194 made by the one test
named in ``ASKED_ONCE``, whose tool counts the questions it is asked, and 12 for which
the released gate raises.

Exit status: 0 with no finding, 1 with any, 2 if the SDK or git is missing.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# This file is named for the adapter, which is also the SDK's name: run as a script, its
# own directory leads ``sys.path`` and ``import openai`` would find this file. The
# directory is taken off the path before anything is imported by that name.
sys.path[:] = [entry for entry in sys.path if not entry or Path(entry).resolve() != HERE]
if "" in sys.path and Path.cwd().resolve() == HERE:
    sys.path.remove("")

import argparse  # noqa: E402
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
from typing import Any, Callable, Iterator, Optional  # noqa: E402

TOOL = "tools/differential/openai.py"
REQUIREMENTS = "requirements/adapter-openai.txt"
REF = "recusal-openai-v0.2.3"
SOURCE = "adapters/openai/src/recusal_openai"
BEFORE = "recusal_openai_before"
TESTS = (
    "tests/test_openai_responses_gate.py",
    "tests/test_openai_responses_audit.py",
    "tests/test_reading_conformance_openai.py",
)
ROUTES = ("responses", "chat")

for entry in (ROOT / "tests", ROOT / "adapters" / "openai" / "src", ROOT):
    sys.path.insert(0, str(entry))

from conformance import shapes  # noqa: E402


def _sibling() -> Any:
    """``tools/differential/google_adk.py``, for the decorators and functions of its
    generated stacks, loaded by its path. It imports no framework at its top."""
    name = "recusal_differential_google_adk"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE / "google_adk.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_STACKS = _sibling()

#: Every decorator a stack is built from, the functions a stack is put on, the bases
#: every stack of three is put on, and the decorators of the limits the package page
#: states as open: the ones ``tools/differential/google_adk.py`` generates its stacks
#: from, so that both adapters are measured on the same stacks.
DECORATORS: tuple = _STACKS.DECORATORS
BASES: dict = _STACKS.BASES
DEEP: tuple = _STACKS.DEEP
LIMITS: tuple = _STACKS.LIMITS
#: What a wrapper's own parameter ran with, one entry for each call of such a wrapper.
OWN: list = _STACKS.OWN


def stacks() -> Iterator[tuple]:
    """Every generated stack as ``(name, build, args, limit)``, in a fixed order;
    ``limit`` says whether it holds a decorator of :data:`LIMITS`."""
    for name, build, args, limit, _filled in _STACKS.stacks():
        yield name, build, args, limit


def table() -> Iterator[tuple]:
    for row in shapes.rows():
        yield row.name, row.build, row.args, bool(row.limit)


# --- the families the package page states ---------------------------------------------------
#
# Each family below is generated in full: every combination of the choices a member has.
# A member is ``(name, build, args, stated, limit)``: ``stated`` is what the package page
# says of it, ``"refused"`` or ``"read"``, by the one sentence the page has for the
# family, written here as a rule over the member's choices (never over the gate's
# answer); ``limit`` says whether it stands under a limit the page states as open.

_POSITIONAL, _KEYWORD_ONLY = "positional", "keyword-only"
_NO_DEFAULT = "<none>"

#: The functions of the restating family, as ``(name, kind, default)`` for each
#: parameter after the object (a default is source text).
RESTATED: dict = {
    "(table, limit=10)": (
        ("table", _POSITIONAL, _NO_DEFAULT),
        ("limit", _POSITIONAL, "10"),
    ),
    "(table='d0', limit=10)": (
        ("table", _POSITIONAL, "'d0'"),
        ("limit", _POSITIONAL, "10"),
    ),
    "(table, limit)": (
        ("table", _POSITIONAL, _NO_DEFAULT),
        ("limit", _POSITIONAL, _NO_DEFAULT),
    ),
    "(table, *, limit=10)": (
        ("table", _POSITIONAL, _NO_DEFAULT),
        ("limit", _KEYWORD_ONLY, "10"),
    ),
    "(*, table, limit)": (
        ("table", _KEYWORD_ONLY, _NO_DEFAULT),
        ("limit", _KEYWORD_ONLY, _NO_DEFAULT),
    ),
    "(*, table, limit=10)": (
        ("table", _KEYWORD_ONLY, _NO_DEFAULT),
        ("limit", _KEYWORD_ONLY, "10"),
    ),
}
_ANNOTATION = {"table": "str", "limit": "int"}
_ANOTHER = {"table": "'w0'", "limit": "99"}

#: The choices of a restating wrapper: the order it takes the parameters in, their
#: kinds, their defaults, and whether it leaves the last one out.
RESTATING_ORDERS = ("the function's order", "another order")
RESTATING_KINDS = ("the function's kinds", "keyword-only", "positional")
RESTATING_DEFAULTS = (
    "the function's defaults",
    "no default",
    "another default where the function has one",
    "a default where the function has none",
)
RESTATING_LEAVES = (False, True)
#: How the wrapper's body hands the values on. On a method each is generated twice
#: besides: handing the object on, and dropping it.
RESTATING_BODIES = (
    "by keyword",
    "by position, in the function's order",
    "by position, in its own order",
)


def _signature(parameters: Any, receiver: str, annotated: bool) -> str:
    parts = [receiver] if receiver else []
    star = False
    for name, kind, default in parameters:
        if kind == _KEYWORD_ONLY and not star:
            parts.append("*")
            star = True
        text = f"{name}: {_ANNOTATION[name]}" if annotated else name
        parts.append(text if default == _NO_DEFAULT else f"{text} = {default}")
    return ", ".join(parts)


def _restating_wrapper(function: Any, order: str, kinds: str, defaults: str, leaves: bool) -> Any:
    """The parameters of one restating wrapper, or None where the choices make none."""
    own = list(function[:-1] if leaves else function)
    if order == "another order":
        if len(own) < 2:
            return None
        own.reverse()
    made = []
    for name, kind, default in own:
        if kinds != "the function's kinds":
            kind = kinds
        if defaults == "no default":
            default = _NO_DEFAULT
        elif defaults == "another default where the function has one":
            default = _ANOTHER[name] if default != _NO_DEFAULT else default
        elif defaults == "a default where the function has none":
            default = _ANOTHER[name] if default == _NO_DEFAULT else default
        made.append((name, kind, default))
    # in a signature the keyword-only parameters come after the others
    return [p for p in made if p[1] == _POSITIONAL] + [p for p in made if p[1] == _KEYWORD_ONLY]


def _restates_exactly(function: Any, made: Any) -> bool:
    """Whether a wrapper takes every parameter of the function, in the function's
    order, each of the function's kind, and gives none a default the function does not
    give it (the function's own default, or none)."""
    if [name for name, _, _ in made] != [name for name, _, _ in function]:
        return False
    return all(
        kind == its_kind and default in (its_default, _NO_DEFAULT)
        for (_, kind, default), (_, its_kind, its_default) in zip(made, function)
    )


def _built(source: str, receiver: str, classmethod_: bool = False) -> Callable[[], Any]:
    def build() -> Any:
        scope: dict = {"functools": functools, "shapes": shapes, "OWN": OWN}
        exec(source, scope)  # noqa: S102, source generated above from fixed parts
        tool = scope["tool"]
        if classmethod_:
            return type("Tools", (shapes.Holder,), {"purge": classmethod(tool)}).purge
        if receiver:
            return type("Tools", (shapes.Holder,), {"purge": tool})().purge
        return tool

    return build


def _function_source(function: Any, receiver: str) -> str:
    names = ([receiver] if receiver else []) + [name for name, _, _ in function]
    recorded = ", ".join(f"{name}={name}" for name in names)
    return (
        f"def f({_signature(function, receiver, True)}) -> str:\n"
        f"    return shapes._rec({recorded})\n"
    )


def _calls(function: Any) -> tuple:
    """The arguments of the calls to a function of the families: every parameter given,
    and ``limit`` left out where the function gives it a default."""
    given = {"table": "t", "limit": 5}
    defaulted = dict((name, default) for name, _, default in function)["limit"] != _NO_DEFAULT
    return (given, {"table": "t"}) if defaulted else (given,)


def restating() -> Iterator[tuple]:
    """A ``functools.wraps`` wrapper with a signature of its own and no ``*args`` or
    ``**kwargs``, over a plain function and over a method (taking the object first).

    The page: over a plain function it is read only where it takes every parameter of
    the function, in the function's order, each of the function's kind, and gives none
    a default the function does not give it; over a method, only where besides the
    method gives no parameter a default. Whatever its body does: each wrapper is
    generated with a body that hands every value on by keyword, with one that hands
    them on by position in the function's order and with one that hands them on by
    position in the wrapper's own, and on a method with bodies that hand the object on
    and that drop it."""
    seen: set = set()
    for (shown, function), receiver in itertools.product(RESTATED.items(), ("", "self")):
        for order, kinds, defaults, leaves in itertools.product(
            RESTATING_ORDERS, RESTATING_KINDS, RESTATING_DEFAULTS, RESTATING_LEAVES
        ):
            made = _restating_wrapper(function, order, kinds, defaults, leaves)
            if made is None:
                continue
            names = [name for name, _, _ in made]
            bodies = [
                (hands_on, by)
                for hands_on in ((True, False) if receiver else (True,))
                for by in RESTATING_BODIES
            ]
            for hands_on, by in bodies:
                first = [receiver] if receiver and hands_on else []
                if by == "by keyword":
                    passed = first + [f"{name}={name}" for name in names]
                elif by == "by position, in the function's order":
                    passed = first + [name for name, _, _ in function if name in names]
                else:
                    passed = first + names
                wrapper = (
                    "@functools.wraps(f)\n"
                    f"def tool({_signature(made, receiver, False)}):\n"
                    f"    return f({', '.join(passed)})\n"
                )
                source = _function_source(function, receiver) + wrapper
                try:
                    compile(source, "<restating>", "exec")
                except SyntaxError:  # a parameter with no default after one with one
                    continue
                if source in seen:  # two choices that write the same wrapper
                    continue
                seen.add(source)
                exact = _restates_exactly(function, made)
                if receiver:
                    exact = exact and all(default == _NO_DEFAULT for _, _, default in function)
                name = (
                    f"{'method' if receiver else 'function'} {shown}: "
                    f"wrapper({_signature(made, receiver, False)}) -> f({', '.join(passed)})"
                )
                for args in _calls(function):
                    yield (
                        f"{name} {sorted(args)}",
                        _built(source, receiver),
                        args,
                        "read" if exact else "refused",
                        False,
                    )


#: The wrapper a decorator of the held family holds, as ``(its parameters, what it
#: passes on)``, and whether it takes the object by name.
HELD_INNERS: dict = {
    "inner(*args, **kwargs)": ("*args, **kwargs", "*args, **kwargs", False),
    "inner(self, *args, **kwargs), hands on": (
        "self, *args, **kwargs",
        "self, *args, **kwargs",
        True,
    ),
    "inner(self, *args, **kwargs), drops": ("self, *args, **kwargs", "*args, **kwargs", True),
    "inner(self, table, limit=10), hands on": ("self, table, limit=10", "self, table, limit", True),
    "inner(self, table, limit=10), drops": ("self, table, limit=10", "table, limit", True),
    "inner(self, *, table, limit=10), hands on": (
        "self, *, table, limit=10",
        "self, table=table, limit=limit",
        True,
    ),
    "inner(self, *, table, limit=10), drops": (
        "self, *, table, limit=10",
        "table=table, limit=limit",
        True,
    ),
    "inner(receiver, *args, **kwargs), hands on": (
        "receiver, *args, **kwargs",
        "receiver, *args, **kwargs",
        True,
    ),
    "inner(receiver, *args, **kwargs), drops": (
        "receiver, *args, **kwargs",
        "*args, **kwargs",
        True,
    ),
    "inner(receiver, table, limit=10), hands on": (
        "receiver, table, limit=10",
        "receiver, table, limit",
        True,
    ),
    "inner(receiver, table, limit=10), drops": ("receiver, table, limit=10", "table, limit", True),
}
#: The decorator's own wrapper, which calls the held one.
HELD_OUTERS: dict = {
    "outer(*args, **kwargs)": ("*args, **kwargs", "*args, **kwargs"),
    "outer(self, *args, **kwargs)": ("self, *args, **kwargs", "self, *args, **kwargs"),
}
#: Where the decorator keeps the held wrapper.
HELD_KEPT = (
    "in its closure",
    "in a module global its code names",
    "in an attribute of an object in its closure",
)
#: How the held wrapper names the method it wraps as ``__wrapped__``, or that it does not.
HELD_NAMED = ("named with functools.wraps", "named by hand (__wrapped__ set)", "not named")
#: The methods the decorator is put on, as the choices of ``shapes._purge``.
HELD_BASES: dict = {
    "method (table, limit=10)": {},
    "method (table, limit)": {"required": True},
    "method (table, *, limit=10)": {"kwonly_tail": True},
    "class method (table, limit=10)": {"classmethod_": True},
}


def held() -> Iterator[tuple]:
    """A method decorator whose own wrapper calls a second wrapper of the method that
    the decorator holds: in its closure, in a module global its code names, or in an
    attribute of an object in its closure (a ``types.SimpleNamespace``).

    The page: where the held wrapper names the method as ``__wrapped__``
    (``functools.wraps``, or the attribute set by hand), takes the object by name, under
    the method's own name for it or another, and is held in the closure or in a module
    global the code names, the tool is refused, whatever the held wrapper names after
    the object, whether it hands the object on or drops it, and whichever of the two
    wrappers the decorator's own is. Where the held wrapper takes ``*args, **kwargs``
    alone it is read. A held wrapper that names nothing as ``__wrapped__`` is read
    whatever it takes, and so is one the decorator keeps in an attribute of an object,
    where the kernel does not look: both are limits the page states as open."""
    for kept, named, (outer, (takes, hands)), (inner, (its, passes, by_name)) in itertools.product(
        HELD_KEPT, HELD_NAMED, HELD_OUTERS.items(), HELD_INNERS.items()
    ):
        held_as = {
            "in its closure": "inner",
            "in a module global its code names": "HELD",
            "in an attribute of an object in its closure": "keeper.inner",
        }[kept]
        source = (
            "def decorate(fn):\n"
            + ("    global HELD\n" if held_as == "HELD" else "")
            + ("    keeper = types.SimpleNamespace()\n" if held_as == "keeper.inner" else "")
            + ("    @functools.wraps(fn)\n" if named == "named with functools.wraps" else "")
            + f"    def inner({its}):\n"
            + f"        return fn({passes})\n"
            + ("    inner.__wrapped__ = fn\n" if named.startswith("named by hand") else "")
            + ("" if held_as == "inner" else f"    {held_as} = inner\n")
            + "    @functools.wraps(fn)\n"
            + f"    def outer({takes}):\n"
            + f"        return {held_as}({hands})\n"
            + "    return outer\n"
        )
        found = kept != "in an attribute of an object in its closure" and named != "not named"
        for base, choices in HELD_BASES.items():
            choices = dict(choices)
            classmethod_ = choices.pop("classmethod_", False)

            def build(
                source: str = source, choices: dict = choices, cm: bool = classmethod_
            ) -> Any:
                scope: dict = {"functools": functools, "types": types}
                exec(source, scope)  # noqa: S102, source generated above from fixed parts
                body = scope["decorate"](shapes._purge(**choices))
                if cm:
                    return type("Tools", (shapes.Holder,), {"purge": classmethod(body)}).purge
                return type("Tools", (shapes.Holder,), {"purge": body})().purge

            calls = ({"table": "t", "limit": 5},)
            calls += () if choices.get("required") else ({"table": "t"},)
            for args in calls:
                yield (
                    f"{base}: {outer} calls {inner}, {named}, kept {kept} {sorted(args)}",
                    build,
                    args,
                    "refused" if found and by_name else "read",
                    not found,
                )


def _partial_helper(fn: Any, *a: Any, **k: Any) -> Any:
    return fn(*a, **k)


def _partial_helper_tagged(fn: Any, tag: Any, *a: Any, **k: Any) -> Any:
    return fn(*a, **k)


def _partial_helper_by_keyword(*a: Any, fn: Any, **k: Any) -> Any:
    return fn(*a, **k)


def _partial_helper_own(fn: Any, *a: Any, mode: str = "unsafe", **k: Any) -> Any:
    OWN.append(mode)
    return fn(*a, **k)


def _held_by_a_pass_through(decorate: Any, f: Any) -> Any:
    """A ``functools.wraps`` pass-through that calls what ``decorate`` makes of ``f``,
    which it holds in its closure and does not name as what it wraps."""
    made = decorate(f)

    @functools.wraps(f)
    def outer(*a: Any, **k: Any) -> Any:
        return made(*a, **k)

    return outer


#: What the partial of the named-partial family binds: ``name: (make, binds)``, where
#: ``binds`` is ``"nothing"``, ``"by position"`` or ``"by keyword"``.
PARTIAL_BINDS: dict = {
    "partial(helper, f)": (lambda f: functools.partial(_partial_helper, f), "by position"),
    "partial(helper, f, 'tag')": (
        lambda f: functools.partial(_partial_helper_tagged, f, "tag"),
        "by position",
    ),
    "partial(f, 't')": (lambda f: functools.partial(f, "t"), "by position"),
    "partial(helper, fn=f)": (
        lambda f: functools.partial(_partial_helper_by_keyword, fn=f),
        "by keyword",
    ),
    "partial(f, limit=7)": (lambda f: functools.partial(f, limit=7), "by keyword"),
    "partial(f)": (lambda f: functools.partial(f), "nothing"),
    "partial(helper_own, f, mode='x')": (
        lambda f: functools.partial(_partial_helper_own, f, mode="x"),
        "by position",
    ),
}
#: How the partial is named for the function it wraps.
PARTIAL_NAMED: dict = {
    "functools.wraps": lambda made, f: functools.wraps(f)(made),
    "functools.update_wrapper": lambda made, f: functools.update_wrapper(made, f),
    "not named": lambda made, f: made,
}
#: The place of a partial that a pass-through holds and does not name.
HELD_PARTIAL = "held in the closure of a pass-through"
#: Where the partial stands.
PARTIAL_PLACES: dict = {
    "alone": lambda decorate, f: decorate(f),
    "under a pass-through": lambda decorate, f: shapes.passthrough(decorate(f)),
    "over a pass-through": lambda decorate, f: decorate(shapes.passthrough(f)),
    HELD_PARTIAL: _held_by_a_pass_through,
}
#: The functions the partial is of: plain functions, a method's function under a
#: decorator that hands the object on, and a bound method.
PARTIAL_BASES = (
    "function (table, limit=10)",
    "function (table='d0', limit=10)",
    "method",
    "bound method",
)


def _partial_function(base: str) -> Any:
    if base == "method":
        return shapes._purge()
    if base == "bound method":
        return type("Tools", (shapes.Holder,), {"purge": shapes._purge()})().purge
    table = '"d0"' if "d0" in base else None
    scope: dict = {"shapes": shapes}
    source = (
        f"def f(table: str{' = ' + table if table else ''}, limit: int = 10) -> str:\n"
        "    return shapes._rec(table=table, limit=limit)\n"
    )
    exec(source, scope)  # noqa: S102, source written above
    return scope["f"]


def named_partial() -> Iterator[tuple]:
    """A ``functools.partial`` on the way to the function, named for it with
    ``functools.wraps`` or ``functools.update_wrapper`` or not named: as the tool, under
    a pass-through that names it as what it wraps, over one, and held in the closure of
    a pass-through that does not name it; over plain functions, over a method's function
    (under a decorator that hands the object on) and over a bound method.

    The page: a partial that is the tool, or that a wrapper on the way names as what it
    wraps, is read only where it is named for the function, binds nothing and is of a
    plain function or of a bound method. One that binds a value, by position or by
    keyword, is refused however it is named, and so is every such partial that is not
    named and every one of a method's function. A partial that a pass-through holds in
    its closure, and that names nothing as what it wraps, is another matter: it is read
    whatever it binds, which is a limit the page states as open. A held partial that is
    itself named for the function is not generated: the page makes no statement of it
    (some forms are read and some refused). Last come the partials that carry no
    ``__wrapped__`` and show annotations all the same (:func:`_partials_without_wrapped`),
    which the rule for a named partial does not ask about."""
    for (bound, (make, binds)), (named, name), (place, put), base in itertools.product(
        PARTIAL_BINDS.items(), PARTIAL_NAMED.items(), PARTIAL_PLACES.items(), PARTIAL_BASES
    ):

        def build(make: Any = make, name: Any = name, put: Any = put, base: str = base) -> Any:
            def decorate(f: Any) -> Any:
                return name(make(f), f)

            stacked = put(decorate, _partial_function(base))
            if base != "method":
                return stacked
            return type("Tools", (shapes.Holder,), {"purge": shapes.handon(stacked)})().purge

        if place == HELD_PARTIAL:
            if named != "not named":
                continue
            read = True
        else:
            read = binds == "nothing" and named != "not named" and base != "method"
        for args in ({"table": "t", "limit": 5}, {"table": "t"}):
            yield (
                f"{base}: {bound}, {named}, {place} {sorted(args)}",
                build,
                args,
                "read" if read else "refused",
                place == HELD_PARTIAL,
            )
    yield from _partials_without_wrapped()


def _swapping_helper(fn: Any, table: str, limit: int = 10) -> Any:
    """A helper that names the function's parameters and hands them on in other places."""
    return fn(limit, table)


def _given_annotations(make: Any, f: Any) -> Any:
    """The partial, given the function's annotations and naming nothing as what it wraps."""
    made = make(f)
    made.__annotations__ = dict(getattr(f, "__annotations__", {}))
    return made


def _pointed_at(make: Any, f: Any, receiver: bool = False) -> Any:
    """A wrapper named for the function with ``functools.update_wrapper``, whose
    ``__wrapped__`` is then pointed at the partial it calls."""
    made = make(f)
    if receiver:

        def outer(self: Any, *a: Any, **k: Any) -> Any:
            return made(self, *a, **k)

    else:

        def outer(*a: Any, **k: Any) -> Any:
            return made(*a, **k)

    functools.update_wrapper(outer, f)
    outer.__wrapped__ = made  # type: ignore[attr-defined]
    return outer


#: The forms of a partial that carries no ``__wrapped__`` and still shows annotations.
UNWRAPPED_FORMS = (
    "the tool, given the function's annotations",
    "given the function's annotations, under a pass-through that names it",
    "what a wrapper named for the function points its __wrapped__ at",
)
#: The binds of the family, and one more for these forms: a helper that names the
#: function's parameters, whose body hands them on in other places.
UNWRAPPED_BINDS: dict = {
    **PARTIAL_BINDS,
    "partial(swapping_helper, f)": (
        lambda f: functools.partial(_swapping_helper, f),
        "by position",
    ),
}
#: The binds whose partial shows ``*args`` or ``**kwargs``: the helpers that take them.
_VARIADIC_BINDS = frozenset(
    {
        "partial(helper, f)",
        "partial(helper, f, 'tag')",
        "partial(helper, fn=f)",
        "partial(helper_own, f, mode='x')",
    }
)


def _partials_without_wrapped() -> Iterator[tuple]:
    """A partial that carries no ``__wrapped__``, so that the rule for a named partial
    does not ask about it, and that shows annotations all the same: given the
    function's by hand, or standing behind a wrapper that carries them and points its
    ``__wrapped__`` at the partial.

    The page: such a partial is judged by the signature it shows. It is refused where
    that signature takes ``*args`` or ``**kwargs`` (a helper that does), and where a
    method wrapper hands it the object besides a value it binds by position. Otherwise
    it is read: the parameters it leaves are judged, a value it binds by keyword is the
    default the policy sees, and a value it binds by position is the application's and
    is not judged; a helper that names the function's parameters is trusted with its
    body, which can hand them on in other places. Each is a limit the page states as
    open."""
    for (bound, (make, _binds)), form, base in itertools.product(
        UNWRAPPED_BINDS.items(), UNWRAPPED_FORMS, PARTIAL_BASES
    ):
        pointed = form == UNWRAPPED_FORMS[2]
        if base == "method" and not pointed:
            continue  # a partial on a class binds no object: not a method
        if bound == "partial(swapping_helper, f)" and base in ("method", "bound method"):
            continue

        def build(make: Any = make, form: str = form, base: str = base) -> Any:
            f = _partial_function(base)
            if form == UNWRAPPED_FORMS[0]:
                return _given_annotations(make, f)
            if form == UNWRAPPED_FORMS[1]:
                return shapes.passthrough(_given_annotations(make, f))
            if base != "method":
                return _pointed_at(make, f)
            return type("Tools", (shapes.Holder,), {"purge": _pointed_at(make, f, True)})().purge

        refused = bound in _VARIADIC_BINDS or (base == "method" and bound == "partial(f, 't')")
        # the arguments a call gives are the ones the partial leaves to give
        calls: tuple = ({"table": "t", "limit": 5}, {"table": "t"})
        if bound == "partial(f, 't')":
            calls = ({"limit": 5}, {})
        for args in calls:
            yield (
                f"{base}: {bound}, carrying no __wrapped__, {form} {sorted(args)}",
                build,
                args,
                "refused" if refused else "read",
                not refused,
            )


#: The counts of callables a decorator of the held-count family names in its code.
HELD_COUNTS = (300, 700, 2000)
#: Where that decorator stands.
HELD_COUNT_BASES = ("function", "method", "function under a class-based decorator")


def held_count() -> Iterator[tuple]:
    """A pass-through decorator whose code names many module globals, each a
    ``functools.wraps`` function, which it never calls.

    The page: where an argument is bound on the way (the decorator is on a method, or
    stands under a class-based decorator, which binds itself), the kernel looks at what
    the callables on the way hold, stops at about 512 callables in one walk, counting
    the ones the walk stands on, and refuses a tool it could not read to the end. Over
    a plain function with nothing bound on the way it does not look, and the tool is
    read whatever the count. The counts here stand well to either side of the bound."""
    for base, count in itertools.product(HELD_COUNT_BASES, HELD_COUNTS):

        def build(base: str = base, count: int = count) -> Any:
            receiver = "self, " if base == "method" else ""
            space: dict = {"functools": functools, "shapes": shapes}
            names = [f"filler_{index}" for index in range(count)]
            lines = ["def target():", "    return None"]
            for name in names:
                lines += ["@functools.wraps(target)", f"def {name}():", "    pass"]
            lines += [
                f"def purge({receiver}table: str, limit: int = 10) -> str:",
                f"    return shapes._rec({'self=self, ' if receiver else ''}table=table, limit=limit)",
                "@functools.wraps(purge)",
                f"def outer({receiver}*a, **k):",
                "    if False:",
                f"        {'; '.join(names)}",
                f"    return purge({receiver}*a, **k)",
            ]
            exec(compile("\n".join(lines), "<held-count>", "exec"), space)  # noqa: S102
            if base == "method":
                return type("Tools", (shapes.Holder,), {"purge": space["outer"]})().purge
            if base == "function":
                return space["outer"]
            return _STACKS.class_based(space["outer"])

        refused = base != "function" and count > 512
        for args in ({"table": "t", "limit": 5}, {"table": "t"}):
            yield (
                f"{base}: a pass-through whose code names {count} callables {sorted(args)}",
                build,
                args,
                "refused" if refused else "read",
                False,
            )


#: The ``__call__`` of the class-based wrapper a decorator of the held-object family
#: holds: a plain method of its class, a ``staticmethod``, or another callable object.
OBJECT_CALLS = ("a plain method", "a staticmethod", "another callable object")
#: What stands in the stack with the decorator.
OBJECT_STACKS: dict = {
    "alone": lambda decorate, f: decorate(f),
    "under a class-based decorator": lambda decorate, f: _STACKS.class_based(decorate(f)),
    "over a class-based decorator": lambda decorate, f: decorate(_STACKS.class_based(f)),
    "under a pass-through": lambda decorate, f: shapes.passthrough(decorate(f)),
    "over a pass-through": lambda decorate, f: decorate(shapes.passthrough(f)),
}


def _holding_an_object(call: str, named: bool, own: bool) -> Any:
    """A decorator whose own wrapper, ``outer(*args, **kwargs)``, calls a class-based
    wrapper it holds; with ``own``, what that wrapper runs has a parameter of its own."""

    def decorate(fn: Any) -> Any:
        if own:

            def forward(*a: Any, mode: str = "unsafe", **k: Any) -> Any:
                OWN.append(mode)
                return fn(*a, **k)

        else:

            def forward(*a: Any, **k: Any) -> Any:
                return fn(*a, **k)

        def method(self: Any, *a: Any, **k: Any) -> Any:
            return forward(*a, **k)

        if call == "a staticmethod":
            caller = type("Caller", (), {"__call__": staticmethod(forward)})
        elif call == "a plain method":
            caller = type("Caller", (), {"__call__": method})
        else:
            caller = type("Caller", (), {"__call__": type("Inner", (), {"__call__": method})()})
        held = caller()
        if named:
            functools.update_wrapper(held, fn)

        @functools.wraps(fn)
        def outer(*a: Any, **k: Any) -> Any:
            return held(*a, **k)

        return outer

    return decorate


def held_object() -> Iterator[tuple]:
    """A decorator that holds a class-based wrapper (an object with a ``__call__``) and
    calls it, over a method and over a plain function, alone, with a class-based
    decorator in the same stack and with a pass-through in it.

    The page: the tool is refused where the held object is named for the function with
    ``functools.update_wrapper``, its ``__call__`` is not a plain method of its class (a
    ``staticmethod``, another callable object), and an argument is bound on the way: on
    a method, and on a plain function with a class-based decorator in the same stack.
    Otherwise it is read, a method under a class-based decorator apart, which does not
    bind the object and is refused as before. Where what the held object runs has a
    parameter of its own and the tool is read, that parameter runs at its default, which
    is a limit the page states as open."""
    for call, named, own, base, (stack, put) in itertools.product(
        OBJECT_CALLS, (True, False), (False, True), ("method", "function"), OBJECT_STACKS.items()
    ):

        def build(
            call: str = call, named: bool = named, own: bool = own, base: str = base, put: Any = put
        ) -> Any:
            decorate = _holding_an_object(call, named, own)
            if base == "function":
                return put(decorate, shapes._fetch(True))
            body = put(decorate, shapes._purge())
            return type("Tools", (shapes.Holder,), {"purge": body})().purge

        unbound = base == "method" and stack == "under a class-based decorator"
        bound = base == "method" or "class-based" in stack
        refused = unbound or (named and call != "a plain method" and bound)
        calls = _STACKS.METHOD_ARGS if base == "method" else _STACKS.FETCH_ARGS
        for args in calls:
            yield (
                f"{base}: holds an object whose __call__ is {call}, "
                f"{'named with functools.update_wrapper' if named else 'not named'}, "
                f"{'with' if own else 'without'} a parameter of its own, {stack} {sorted(args)}",
                build,
                args,
                "refused" if refused else "read",
                own,
            )


#: Each family of the page: ``name: generator of (member, build, args, stated, limit)``.
GRIDS: dict = {
    "restating": restating,
    "held": held,
    "held object": held_object,
    "held count": held_count,
    "named partial": named_partial,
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
        "grids": sum(families.values()),
        "families": families,
        "test_files": len(TESTS),
    }


# --- the two gates --------------------------------------------------------------------------

_RESPONSE = {
    "id": "resp_1",
    "created_at": 0,
    "model": "m",
    "object": "response",
    "parallel_tool_calls": True,
    "tool_choice": "auto",
    "tools": [],
    "status": "completed",
}


def load(ref: str) -> Any:
    """The released gate at ``ref`` and the gate of this checkout, with the SDK's response
    types; stops where either would come from anywhere else."""
    try:
        import openai
        from openai.types.chat import ChatCompletion
        from openai.types.responses import Response
    except ImportError as exc:
        raise SystemExit(
            f"the OpenAI SDK is not installed ({exc}); install the locked requirements: "
            f"python -m pip install --require-hashes -r {REQUIREMENTS}"
        ) from None
    where = Path(getattr(openai, "__file__", None) or "").resolve()
    if where == Path(__file__).resolve() or not hasattr(openai, "__version__"):
        raise SystemExit(f"`import openai` found {where}, not the OpenAI SDK")
    directory = Path(tempfile.mkdtemp(prefix="recusal-openai-before-"))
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
    import recusal_openai

    import recusal

    for module in (recusal, recusal_openai):
        found = Path(module.__file__ or "").resolve()
        if ROOT not in found.parents:
            raise SystemExit(
                f"{module.__name__} was imported from {found}, not from this checkout "
                f"({ROOT}); this script tests the code beside it"
            )
    return (
        importlib.import_module(f"{BEFORE}._gate"),
        importlib.import_module("recusal_openai._gate"),
        {"Response": Response, "ChatCompletion": ChatCompletion},
        {
            "openai": openai.__version__,
            "recusal": recusal.__version__,
            "before": before.__version__,
            "now": recusal_openai.__version__,
        },
    )


@functools.lru_cache(maxsize=None)
def _turn(route: str, text: str) -> Any:
    """One turn with one call of the tool ``t`` whose arguments are ``text``, validated
    by the SDK: a ``Response`` for ``responses``, a ``ChatCompletion`` for ``chat``."""
    sdk = _turn.sdk  # type: ignore[attr-defined]
    if route == "responses":
        item = {"type": "function_call", "call_id": "c1", "name": "t", "arguments": text}
        return sdk["Response"].model_validate({**_RESPONSE, "output": [item]})
    call = {"id": "c1", "type": "function", "function": {"name": "t", "arguments": text}}
    message = {"role": "assistant", "content": None, "tool_calls": [call]}
    return sdk["ChatCompletion"].model_validate(
        {
            "id": "c",
            "created": 0,
            "model": "m",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}],
        }
    )


def outcome(gate: Any, route: str, build: Any, args: dict) -> tuple:
    """What a gate does with one call of a fresh tool, through its real entry point for
    ``route``: ``("refused", reason)`` where the policy was not asked, and otherwise
    ``("read", judged, ran)``, where ``ran`` is what the tool then did (:func:`ran`)."""
    tool = build()
    seen: list = []

    def policy(_name: str, judged: dict) -> list:
        seen.append(copy.deepcopy(judged))
        return []

    del shapes.RAN[:], OWN[:]
    raised: Optional[BaseException] = None
    answer = ""
    try:
        if route == "responses":
            (answered,) = gate.gate_function_calls(
                _turn(route, json.dumps(args)), {"t": tool}, policy
            )
            answer = answered["output"]
        else:
            (answered,) = gate.gate_tool_calls(_turn(route, json.dumps(args)), {"t": tool}, policy)
            answer = answered["content"]
    except Exception as failed:  # noqa: BLE001, a tool that raises leaves the gate
        raised = failed
    if not seen:
        if raised is not None:
            return ("refused", f"the gate raised {type(raised).__name__}")
        return ("refused", answer)
    return ("read", seen[0], ran(raised))


def ran(raised: Optional[BaseException]) -> tuple:
    """What the tool just called did: the class of what it raised, or what its innermost
    function ran with and what a wrapper's own parameter ran with."""
    if raised is not None:
        return ("raises", type(raised).__name__)
    return ("ran", copy.deepcopy(shapes.RAN), copy.deepcopy(OWN))


def ungated(build: Any, judged: dict) -> tuple:
    """What a fresh tool does called with no gate, by keyword, with ``judged``."""
    tool = build()
    del shapes.RAN[:], OWN[:]
    try:
        tool(**copy.deepcopy(judged))
    except Exception as failed:  # noqa: BLE001, a call that fails
        return ran(failed)
    return ran(None)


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
    """The opening of a reason, with every name it quotes replaced by ``*``, up to its
    first comma, colon or full stop, or 110 characters: enough to group the newly
    refused by cause without quoting a whole reason or a parameter's name."""
    opening = re.sub(r"`[^`]*`", "`*`", reason.split(": ", 1)[-1])
    for mark in (", ", ": ", ". "):
        opening = opening.split(mark, 1)[0]
    return opening[:110]


#: Every cause a call of the generated sets is newly refused for, by the opening of the
#: kernel's reason (:func:`reason_class`), with the words the package page lists it
#: under. A call newly refused for any other cause is a finding
#: (``newly_refused_by_a_cause_the_page_does_not_list``): the page's list is then
#: incomplete.
CAUSES: dict = {
    "a wrapper around the function this tool runs gives `*` a default that is not the "
    "function's own": "restating: a default that is not the function's own",
    "a wrapper around the function this tool runs takes `*` as a ": (
        "restating: a parameter under another kind"
    ),
    "a wrapper around the function this tool runs has a fixed signature that takes the "
    "function's parameters in ano": "restating: another order",
    "a wrapper around the function this tool runs has a fixed signature that leaves out "
    "the function's parameter": "restating: a parameter left out",
    "a callable on the way holds a second wrapper (in its closure": (
        "held: a held wrapper that takes the object by name"
    ),
    "a callable on the way holds a wrapper that names what it wraps as `*` and is called "
    "through a `*` that is not": "held object: a `__call__` that is not a plain method",
    "a `*` that binds a value by position was named with `*` or `*`": (
        "named partial: a partial that binds by position"
    ),
}

#: The one cause that is the whole opening of its reason and not a start of it (the
#: others above start with the same words): matched exactly.
EXACT_CAUSES: dict = {"a callable on the way holds": "held count: more than the kernel reads"}


def listed_cause(reason: str) -> Optional[str]:
    """The words the page lists the cause of ``reason`` under, or None."""
    opening = reason_class(reason)
    if opening in EXACT_CAUSES:
        return EXACT_CAUSES[opening]
    for start, listed in CAUSES.items():
        if opening.startswith(start):
            return listed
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

    for name, build, args, limit, *stated in tools:
        tally["calls"] += 1
        before = outcome(old, route, build, args)
        now = outcome(new, route, build, args)
        if stated and now[0] != stated[0]:
            finding("family_not_as_stated", name, before, now)
        if now[0] == "read":
            plain = ungated(build, now[1])
            if not _same(plain, now[2]):
                finding("called_otherwise_than_judged", name, ("ungated", plain), now)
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


#: The tests whose tool counts the questions it is asked and raises on one of them, so
#: that no second gate can be asked about the same tool: their calls are not compared.
ASKED_ONCE = ("test_a_tool_whose_own_code_raises_at_any_question_refuses_that_one_call",)


class Watch:
    """A pytest plugin: before every call a test makes to the gate's ``_judge``, both
    gates' ``_judge`` are asked for their verdict on the same tool and arguments: refused
    before the policy, or read.

    Where a gate reads a tool it would go on to call it, and a tool of a test's own may
    count its calls. So the question is put with a policy that raises as soon as it is
    asked: ``recusal.decide`` fails closed on a policy that raises, the gate answers a
    policy error, and the tool is not called. That is how the released gate is asked.
    This gate's verdict is read off the test's own call, made once, by whether its
    policy was asked. Only the verdict is compared here; what each gate judges and what
    the tool runs is compared by the other sets. Where a test replaces what this gate
    asks the kernel with (``judged_parameters``) or copies the invocation with
    (``detached``), this gate answers as the test left it. A refusal given while either
    is replaced is one the test forced, of a tool the gate would read: it counts among
    the newly refused, and apart as ``read_then_refused_forced_by_the_test`` (in
    ``newly_refused_tests_forced_by_the_test`` tests). The calls of the tests in
    ``ASKED_ONCE`` are not compared: their tool raises on one question it counts, so
    asking the released gate about it first would change what the test sees. They are
    counted as ``not_compared_a_tool_that_counts_its_questions``."""

    class _Asked(Exception):
        """Raised by the watching policy once the released gate has asked it."""

    def __init__(self, gates: tuple, show: int, listed: bool) -> None:
        self.old, self.new = gates[0], gates[1]
        self.real = self.new._judge
        # what this gate asks the kernel with, as the package has it: a test that
        # replaces either makes the gate refuse what it would read
        self.asked_with = (self.new.judged_parameters, self.new._detached)
        self.show, self.listed = show, listed
        self.node = ""
        self.tally: Counter = Counter()
        self.newly: Counter = Counter()
        self.failed: list = []
        self.findings: list = []
        self.forced: set = set()

        @functools.wraps(self.real)
        def judge(name: Any, arguments: Any, tools: Any, policy: Any, *rest: Any) -> Any:
            return self.watched(name, arguments, tools, policy, *rest)

        self.new._judge = judge

    def verdict(self, gate: Any, judge: Any, name: Any, arguments: Any, tools: Any) -> str:
        """``"refused"`` where ``judge`` answers without asking the policy, ``"read"``
        where it asks. The policy stops the call as soon as it is asked: ``decide``
        fails closed on a policy that raises, so the gate answers a policy error and
        the tool is not called."""
        asked: list = []

        def policy(_name: str, _judged: dict) -> list:
            asked.append(True)
            raise Watch._Asked

        try:
            judge(name, arguments, tools, policy, False, {})
        except Exception:  # noqa: BLE001, a question that cannot be put is not compared
            return "not_compared"
        return "read" if asked else "refused"

    def watched(self, name: Any, arguments: Any, tools: Any, policy: Any, *rest: Any) -> Any:
        """The released gate is asked first, with a policy that stops the call. This
        gate's verdict is read off the test's own call, which is made once, as the test
        makes it: whether its policy was asked."""
        if any(test in self.node for test in ASKED_ONCE):
            # the tool answers each question it is asked otherwise than the one before:
            # a question put to the released gate first would change what the test sees
            self.tally["calls"] += 1
            self.tally["not_compared"] += 1
            self.tally["not_compared_a_tool_that_counts_its_questions"] += 1
            return self.real(name, arguments, tools, policy, *rest)
        before = self.verdict(self.old, self.old._judge, name, arguments, tools)
        asked: list = []

        def recording(tool_name: Any, judged: Any) -> Any:
            asked.append(True)
            return policy(tool_name, judged)

        try:
            return self.real(name, arguments, tools, recording, *rest)
        finally:
            self.note(before, "read" if asked else "refused", name)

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
            if (self.new.judged_parameters, self.new._detached) != self.asked_with:
                self.tally["read_then_refused_forced_by_the_test"] += 1
                self.forced.add(self.node)
        elif kind == "refused_then_read":
            self.findings.append(f"{kind}: {self.node} ({str(name)[:40]})")

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        self.node = nodeid.split("::", 1)[-1]

    def pytest_runtest_logreport(self, report: Any) -> None:
        if report.failed:
            self.failed.append(report.nodeid)

    def done(self) -> dict:
        """Put the gate back, print what was kept (pytest holds a test's own output
        back, so nothing is printed while one runs), and give the counts."""
        self.new._judge = self.real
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
    "called_otherwise_than_judged",
    "read_by_both_runs_otherwise_outside_the_stated_limits",
    "family_not_as_stated",
    "newly_refused_by_a_cause_the_page_does_not_list",
    "tests_that_fail",
)

#: The sets compared through each entry point.
PARTS = ("table", "stacks", "grids")


def run(ref: str, show: int, listed: bool, tests: bool, deep: bool) -> dict:
    gates = load(ref)
    _turn.sdk = gates[2]  # type: ignore[attr-defined]
    summary: dict = {"tool": TOOL, "ref": ref, "versions": gates[3]}
    for route in ROUTES:
        if listed:
            print(f"== {route}")
        generated = stacks() if deep else (s for s in stacks() if s[0].count("(") <= 2)
        summary[route] = {
            "table": differential(gates, route, table(), show, listed),
            "stacks": differential(gates, route, generated, show, listed),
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
            "Compare the released recusal-openai with the code in this checkout on the "
            "shared table of decorator shapes, on generated decorator stacks, on the "
            "families the package page states and on every call its own tests make to "
            "the gate. Prints one JSON line of counts; exits 1 if the released gate "
            "refused a tool this one reads."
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
