"""The adapter layer of the reading conformance suite for ``recusal-pydantic-ai``.

Each row of the shared table of decorator shapes (``tests/conformance/shapes.py``) is
driven through Pydantic AI's real run on both routes of this gate: the row's tool is made
a ``Tool`` by Pydantic AI's own constructor (``takes_ctx=True`` for a row with a leading
argument), put on an ``Agent`` with the gate, and a scripted model
(``pydantic_ai.models.function.FunctionModel``) proposes one call to it, which
``Agent.run`` validates and executes. The routes are the gate as a capability
(``capability``, ``RecusalGate``) and as a hook function (``hooks``,
``Hooks(before_tool_execute=recusal_before_tool_execute(policy))``). Nothing stands in
for the gate or for Pydantic AI. ``tests/conformance/adapter_layer.py`` says what is
held for each row; ``FOUND`` below pins how each row is found here.

Besides the table, this file holds what only this route can show:

- how Pydantic AI calls a function tool, which is the wiring the gate hands the kernel:
  by keyword, its run context first and by position where the tool takes one, a
  positional-only parameter by position, and the parameters before ``*args`` by
  position;
- that ``by_name`` is not asked on this route, and what asking it would refuse: the
  parameter types and kinds this gate reads and judges as Pydantic AI validates them;
- that beside a kernel older than 0.18.2 the package does not import;
- a secret bound on the way to the tool (``functools.partial``, a wrapper's default, a
  closure, an object's attribute; ``tests/conformance/bindings.py``): no refusal reason,
  no text the model reads and no audit entry holds it.

This file imports Pydantic AI and runs in the Pydantic AI lanes (``ci.yml``,
``compat.yml``); without it it is skipped as a whole.
"""

import asyncio
import functools
import importlib
import importlib.util
import inspect
import sys
from pathlib import Path
from typing import Annotated, Any, Literal, Union

import pytest
from conformance import adapter_layer, bindings, shapes

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="Pydantic AI requires Python 3.11+"
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "pydantic_ai_gate.py"
ROUTES = ("capability", "hooks")
ROWS = shapes.rows()
#: The name every tool of this file is registered under.
NAME = "t"

#: A row the table refuses only where the kernel is asked by name, read on this route
#: (:data:`NOT_BY_NAME_ROWS`).
NOT_BY_NAME = "read on this route, which does not ask by name"

#: How each row of the table is found on both routes of this gate
#: (``adapter_layer.check``): refused with the kernel's reason, run with exactly what the
#: policy saw, a stated limit of the table with the outcome it names by keyword, read
#: and raising a ``TypeError`` where the table says a call by keyword does, or a
#: callable Pydantic AI makes no ``Tool`` of (a ``functools.partial``, which has no
#: ``__name__``), or a row the table refuses only by name. A row added to the table fails here until
#: it is named.
FOUND: dict = {
    "plain-method": adapter_layer.RAN_AS_SEEN,
    "handon": adapter_layer.RAN_AS_SEEN,
    "passthrough": adapter_layer.RAN_AS_SEEN,
    "handon(handon)": adapter_layer.RAN_AS_SEEN,
    "passthrough(handon)": adapter_layer.RAN_AS_SEEN,
    "handon(passthrough)": adapter_layer.RAN_AS_SEEN,
    "handon(lru_cache)": adapter_layer.RAN_AS_SEEN,
    "named-drop": adapter_layer.REFUSED,
    "named-handon": adapter_layer.REFUSED,
    "kwonly-drop": adapter_layer.REFUSED,
    "kwonly-handon": adapter_layer.REFUSED,
    "mixed-drop": adapter_layer.REFUSED,
    "named-drop-required": adapter_layer.REFUSED,
    "named-drop-kwonly-tail": adapter_layer.REFUSED,
    "cached-named-drop": adapter_layer.REFUSED,
    "classmethod-named-drop": adapter_layer.REFUSED,
    "stacked-ordinary-over-named-handon": adapter_layer.REFUSED,
    "transfer-open": adapter_layer.REFUSED,
    "first-named-forward (method)": adapter_layer.REFUSED,
    "default-first-drop": adapter_layer.REFUSED,
    "handon over (self, *args)": adapter_layer.REFUSED,
    "star-kwonly-drop": adapter_layer.REFUSED,
    "free-kind-mismatch-correct": adapter_layer.REFUSED,
    "free-kind-order-swap": adapter_layer.REFUSED,
    "free-first-named-forward": adapter_layer.REFUSED,
    "free-first-named-forward-required": adapter_layer.REFUSED,
    "free-restating": adapter_layer.RAN_AS_SEEN,
    "partial-over-restating-wrapper": adapter_layer.NOT_A_TOOL,
    "partial-over-positional-only-and-kwargs": adapter_layer.NOT_A_TOOL,
    "partial-binding-what-its-function-does-not-take": adapter_layer.NOT_A_TOOL,
    "partial-plain": adapter_layer.NOT_A_TOOL,
    "held-under-plain": adapter_layer.REFUSED,
    "held-under-self": adapter_layer.REFUSED,
    "held-handon-under-plain": adapter_layer.REFUSED,
    "held-two-deep": adapter_layer.REFUSED,
    "unrelated-helper-named": adapter_layer.REFUSED,
    "innermost-names-held": adapter_layer.REFUSED,
    "held-600-callables": adapter_layer.REFUSED,
    "held-object-with-a-non-plain-call": adapter_layer.REFUSED,
    "held-past-the-bound": adapter_layer.REFUSED,
    "plain-method (self, *args)": NOT_BY_NAME,
    "plain-method (self, x, /, y=1)": NOT_BY_NAME,
    "ctx-plain": adapter_layer.RAN_AS_SEEN,
    "ctx-passthrough": adapter_layer.RAN_AS_SEEN,
    "ctx-named": adapter_layer.REFUSED,
    "ctx-named-otherwise": adapter_layer.REFUSED,
    "ctx-forgotten": adapter_layer.REFUSED,
    "ctx-names-a-helper": adapter_layer.REFUSED,
    "forget-self": adapter_layer.FAILS,
    "forget-in-args": adapter_layer.FAILS,
    "free-restating-swap": adapter_layer.LIMIT,
    "held-without-wraps": adapter_layer.LIMIT,
    "receiver-otherwise-handed-on": adapter_layer.RAN_AS_SEEN,
    "receiver-otherwise-dropped": adapter_layer.FAILS,
    "renamed-receiver-drop": adapter_layer.REFUSED,
    "ctx-restating-drop": adapter_layer.REFUSED,
    "ctx-restating-handon": adapter_layer.REFUSED,
    "ctx-restating-drop-required": adapter_layer.FAILS,
}

#: How many rows are found each way.
COUNTS = {
    adapter_layer.RAN_AS_SEEN: 11,
    adapter_layer.REFUSED: 35,
    adapter_layer.NOT_A_TOOL: 4,
    NOT_BY_NAME: 2,
    adapter_layer.FAILS: 4,
    adapter_layer.LIMIT: 2,
}


@pytest.fixture(scope="module")
def example():
    pytest.importorskip("pydantic_ai", reason="pydantic-ai-slim is not installed")
    spec = importlib.util.spec_from_file_location("recusal_reading_conformance_pai", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    gate = importlib.import_module("recusal_pydantic_ai._gate")
    assert "adapters" in Path(gate.__file__).parts, gate.__file__
    return module


def _gate():
    return importlib.import_module("recusal_pydantic_ai._gate")


def _wired(route, leading=0):
    """What the registry says this route hands the kernel, and the count of leading
    arguments, which follows the tool: one where Pydantic AI passes its run context."""
    return {**adapter_layer.wiring("pydantic_ai", route), "leading": leading}


def _tool(function, takes_ctx=False):
    """The ``Tool`` Pydantic AI makes of ``function``, or None where it makes none."""
    from pydantic_ai import Tool

    try:
        return Tool(function, takes_ctx=takes_ctx, name=NAME)
    except Exception:  # noqa: BLE001, Pydantic AI makes no tool of it
        return None


def _skip_for(leading):
    def skip(tool):
        """The names the framework fills itself, read for the kernel: none by name. The
        run context goes by position ahead of the judged values, which is the count of
        leading arguments and no name. None where Pydantic AI makes no tool of it."""
        return None if _tool(tool, bool(leading)) is None else ()

    return skip


def _frame(tool, reason):
    return f"Recusal refused `{NAME}`: {reason}"


def _model(calls):
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    turns = {"n": 0}

    def respond(messages, info):
        turns["n"] += 1
        if turns["n"] == 1:
            parts = [
                ToolCallPart(tool_name=NAME, args=dict(args), tool_call_id=i) for i, args in calls
            ]
            return ModelResponse(parts=parts)
        return ModelResponse(parts=[TextPart(content="done")])

    return FunctionModel(respond)


def _attached(route, policy, log=None):
    import recusal_pydantic_ai as package
    from pydantic_ai.capabilities import Hooks

    if route == "capability":
        if log is not None:
            return [package.RecusalAuditedGate(policy, log=log)]
        return [package.RecusalGate(policy)]
    if log is not None:
        return [Hooks(before_tool_execute=package.recusal_audited_before_tool_execute(policy, log))]
    return [Hooks(before_tool_execute=package.recusal_before_tool_execute(policy))]


def _run(agent):
    return asyncio.run(agent.run("go"))


def _drive(example, route, leading=0, log=None):
    """One call of a tool through Pydantic AI's run for ``route``, under a policy that
    allows every call; ``log`` gives the audited form of the gate."""
    from pydantic_ai import Agent, RunContext

    def run(tool, args):
        seen: list = []

        def policy(name, judged):
            seen.append(dict(judged))
            return []

        made = _tool(tool, bool(leading))
        assert made is not None, "Pydantic AI makes no tool of this callable"
        agent = Agent(
            _model([("c1", args)]), tools=[made], capabilities=_attached(route, policy, log)
        )
        del shapes.RAN[:]
        try:
            result = _run(agent)
        except Exception as raised:  # noqa: BLE001, the run's own outcome
            return adapter_layer.Driven(None, seen, raised)
        # the run context is recorded as the table records one
        for ran in shapes.RAN:
            for name, value in list(ran.items()):
                if isinstance(value, RunContext):
                    ran[name] = "<ctx>"
        outcome, content = example.responses_of(result)["c1"]
        refused = str(content) if outcome == "failed" else None
        return adapter_layer.Driven(refused, seen, None)

    return run


#: Read on this route, which does not ask the kernel by name: the rows the table refuses
#: only where the kernel is asked by name (a variadic or a positional-only parameter of
#: the tool's own), with the arguments a call gives them and what the policy then sees.
#: Pydantic AI validates ``*args`` as a list and hands the function its items one by one,
#: and passes a positional-only parameter by position; 0.2.2 read each of them too.
NOT_BY_NAME_ROWS: dict = {
    "plain-method (self, *args)": ({"args": ["a", "b"]}, {"args": ("a", "b")}),
    "plain-method (self, x, /, y=1)": ({"x": "v"}, {"x": "v", "y": 1}),
}


#: The arguments of a row the table gives none, which a call must fill: with none,
#: Pydantic AI's validation answers the call with a retry prompt before any hook runs,
#: and the gate is not asked.
ARGS: dict = {"handon over (self, *args)": {"args": ["a", "b"]}}


def _check(example, row, route):
    """Hold one row to one route (``adapter_layer.check``), with what this route adds: a
    row the table refuses only by name is held to what runs (:data:`NOT_BY_NAME_ROWS`),
    and a row the table gives no arguments is called with :data:`ARGS`."""
    import dataclasses

    from recusal import invocation

    if row.name in ARGS:
        assert row.args == {}, row.name
        row = dataclasses.replace(row, args=ARGS[row.name])

    drive = _drive(example, route, row.leading)
    if row.name in NOT_BY_NAME_ROWS:
        args, ran = NOT_BY_NAME_ROWS[row.name]
        assert invocation.judge_tool(row.build(), (), **_wired(route, row.leading)) is None
        by_name = {**_wired(route, row.leading), "by_name": True}
        assert invocation.judge_tool(row.build(), (), **by_name) is not None, row.name
        del shapes.RAN[:]
        driven = drive(row.build(), dict(args))
        assert driven.raised is None and driven.refused is None, (row.name, driven)
        judged = {**{name: list(value) for name, value in ran.items() if type(value) is tuple}}
        assert driven.seen == [{**ran, **judged}], (row.name, driven.seen)
        assert shapes.RAN == [ran], (row.name, shapes.RAN)
        return NOT_BY_NAME
    return adapter_layer.check(
        row, _wired(route, row.leading), drive, _skip_for(row.leading), _frame
    )


def test_every_row_of_the_table_is_named():
    assert sorted(FOUND) == sorted(row.name for row in ROWS)
    counts = {how: list(FOUND.values()).count(how) for how in set(FOUND.values())}
    assert counts == COUNTS, counts


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("row", ROWS, ids=lambda row: row.name)
def test_each_row_through_the_real_entry_point(example, row, route):
    found = _check(example, row, route)
    assert found == FOUND.get(row.name), (row.name, found)


# --- the wiring: how Pydantic AI calls a function tool ---------------------------------------


@pytest.mark.parametrize("route", ROUTES)
def test_the_gate_hands_the_kernel_the_registrys_wiring(example, route):
    from recusal import invocation

    gate = _gate()
    assert gate._CALL == adapter_layer.wiring("pydantic_ai", route)
    assert gate._CALL == {"call_style": invocation.KEYWORD, "by_name": False}


def _recording(function, calls):
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        calls.append((args, dict(kwargs)))
        return "ok"

    return wrapper


def _lookup(table: str, limit: int = 5, *, mode: str = "fast") -> str:
    """Look a table up."""
    return table


def _with_context(ctx, table: str, limit: int = 5, *, mode: str = "fast") -> str:
    """Look a table up."""
    return table


def _positional_only(table: str, /, limit: int = 5, *, mode: str = "fast") -> str:
    """Look a table up."""
    return table


def _spread(table: str, limit: int = 5, *labels: str, mode: str = "fast") -> str:
    """Look a table up."""
    return table


def _method(self, table: str, limit: int = 5, *, mode: str = "fast") -> str:
    """Look a table up."""
    return table


def _method_with_context(self, ctx, table: str, limit: int = 5, *, mode: str = "fast") -> str:
    """Look a table up."""
    return table


#: ``shape: (function, takes_ctx, on a method, the arguments the model sends, what goes
#: by position after what leads, what goes by keyword)``.
CALLED: dict = {
    "function": (
        _lookup,
        False,
        False,
        {"table": "t", "limit": 7},
        [],
        {"table": "t", "limit": 7, "mode": "fast"},
    ),
    "method": (
        _method,
        False,
        True,
        {"table": "t", "limit": 7},
        [],
        {"table": "t", "limit": 7, "mode": "fast"},
    ),
    "context": (
        _with_context,
        True,
        False,
        {"table": "t", "limit": 7},
        [],
        {"table": "t", "limit": 7, "mode": "fast"},
    ),
    "context on a method": (
        _method_with_context,
        True,
        True,
        {"table": "t", "limit": 7},
        [],
        {"table": "t", "limit": 7, "mode": "fast"},
    ),
    "positional-only": (
        _positional_only,
        False,
        False,
        {"table": "t", "limit": 7},
        ["t"],
        {"limit": 7, "mode": "fast"},
    ),
    "*args": (
        _spread,
        False,
        False,
        {"table": "t", "limit": 7, "labels": ["a", "b"]},
        ["t", 7, "a", "b"],
        {"mode": "fast"},
    ),
}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("shape", sorted(CALLED))
def test_pydantic_ai_calls_a_tool_by_keyword_with_its_run_context_first(example, route, shape):
    """Through the real run: a wrapper that takes whatever it is handed records how
    Pydantic AI called it (``FunctionSchema.call`` and ``_call_args`` in
    ``pydantic_ai/_function_schema.py``). Every value goes by keyword, a default the model
    left out among them, except a positional-only parameter and, where the function
    takes ``*args``, every parameter before it, which go by position, with the items of
    ``*args`` after them; and where the tool takes the run context, Pydantic AI passes
    that first, by position, ahead of the judged values. That is the kernel's
    ``KEYWORD``, and the count of leading arguments is one for such a tool and none for
    any other."""
    from pydantic_ai import RunContext

    function, takes_ctx, on_a_method, args, by_position, by_keyword = CALLED[shape]
    calls: list = []
    owner = None
    tool = _recording(function, calls)
    if on_a_method:
        owner = type("Tools", (), {"lookup": tool})()
        tool = owner.lookup
    driven = _drive(example, route, 1 if takes_ctx else 0)(tool, args)
    assert driven.raised is None and driven.refused is None, driven
    ((positional, keyword),) = calls
    leading = [owner] if owner is not None else []
    if takes_ctx:
        assert isinstance(positional[len(leading)], RunContext)
        leading.append(positional[len(leading)])
    assert list(positional) == [*leading, *by_position]
    assert keyword == by_keyword
    judged = {**args, "mode": "fast"}
    if shape == "*args":
        judged = {**args, "mode": "fast"}
    assert driven.seen == [judged]


def test_the_count_of_leading_arguments_follows_the_tool(example, monkeypatch):
    """What the gate asks the kernel with, read off the question itself: by keyword, not
    by name, no name left out, and one leading argument exactly where Pydantic AI's own
    schema for the tool says the function takes the run context (``takes_ctx``)."""
    from recusal import invocation

    gate = _gate()
    asked: list = []

    def recording(func, skip=(), **wiring):
        asked.append((skip, wiring))
        return invocation.judged_parameters(func, skip, **wiring)

    monkeypatch.setattr(gate, "judged_parameters", recording)

    def plain(table: str, limit: int = 5) -> str:
        """Look a table up."""
        return table

    def with_context(ctx, table: str, limit: int = 5) -> str:
        """Look a table up."""
        return table

    for route in ROUTES:
        for function, takes_ctx in ((plain, False), (with_context, True)):
            driven = _drive(example, route, 1 if takes_ctx else 0)(function, {"table": "t"})
            assert driven.raised is None and driven.refused is None, driven
    by_keyword = {"call_style": invocation.KEYWORD, "by_name": False}
    assert asked == [((), {**by_keyword, "leading": 0}), ((), {**by_keyword, "leading": 1})] * 2


# --- why the kernel is not asked by name on this route ---------------------------------------


def _literal(mode: Literal["fast", "slow"]) -> str:
    """Look a table up."""
    return shapes._rec(mode=mode)


def _anything(value: Any) -> str:
    """Look a table up."""
    return shapes._rec(value=value)


def _unannotated(value) -> str:
    """Look a table up."""
    return shapes._rec(value=value)


def _a_union(value: Union[int, str]) -> str:
    """Look a table up."""
    return shapes._rec(value=value)


def _described(table: Annotated[str, "the table to look up"]) -> str:
    """Look a table up."""
    return shapes._rec(table=table)


def _positional_only_table(table: str, /, limit: int = 5) -> str:
    """Look a table up."""
    return shapes._rec(table=table, limit=limit)


def _labels(table: str, *labels: str) -> str:
    """Tag a table."""
    return shapes._rec(table=table, labels=list(labels))


def _options(table: str, **options: int) -> str:
    """Tag a table."""
    return shapes._rec(table=table, options=options)


def _a_list_factory():
    from pydantic import Field

    def tagged(table: str, tags: list[str] = Field(default_factory=list)) -> str:
        """Look a table up."""
        return shapes._rec(table=table, tags=tags)

    return tagged


#: Tools this gate reads and judges, as 0.2.2 did, which the kernel refuses where it is
#: asked by name: ``name: (build, the arguments of a call, what the policy then sees,
#: the words of the kernel's refusal by name)``.
BY_NAME: dict = {
    "a Literal": (
        lambda: _literal,
        {"mode": "slow"},
        {"mode": "slow"},
        "`mode` is not annotated with a supported data type",
    ),
    "Any": (
        lambda: _anything,
        {"value": [1, "a"]},
        {"value": [1, "a"]},
        "`value` is not annotated with a supported data type",
    ),
    "no annotation": (
        lambda: _unannotated,
        {"value": 3},
        {"value": 3},
        "`value` is not annotated with a supported data type",
    ),
    "a union": (
        lambda: _a_union,
        {"value": "a"},
        {"value": "a"},
        "`value` is not annotated with a supported data type",
    ),
    "an Annotated description": (
        lambda: _described,
        {"table": "t"},
        {"table": "t"},
        "`table` is not annotated with a supported data type",
    ),
    "a positional-only parameter": (
        lambda: _positional_only_table,
        {"table": "t"},
        {"table": "t", "limit": 5},
        "`table` is positional-only and cannot be judged by name",
    ),
    "*args": (
        lambda: _labels,
        {"table": "t", "labels": ["a", "b"]},
        {"table": "t", "labels": ["a", "b"]},
        "`labels` is variadic; every argument the tool receives must be judged by name",
    ),
    "**kwargs": (
        lambda: _options,
        {"table": "t", "limit": 3},
        {"table": "t", "limit": 3},
        "`options` is variadic; every argument the tool receives must be judged by name",
    ),
    "Field(default_factory=list)": (
        _a_list_factory,
        {"table": "t"},
        {"table": "t", "tags": []},
        "`tags` has a default outside the JSON domain",
    ),
}

#: What the function itself records for a call of each, where that is not what the policy
#: saw: ``**options`` holds the keys of the arguments the function does not name.
RAN: dict = {"**kwargs": {"table": "t", "options": {"limit": 3}}}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", sorted(BY_NAME))
def test_what_asking_by_name_would_refuse_is_read_and_judged_as_pydantic_ai_validates_it(
    example, name, route
):
    """``by_name`` asks four questions of a parameter together: variadic,
    positional-only, an annotation outside the kernel's supported data types, a default
    outside the JSON domain. This gate asks none of them as such, and has no need to:
    Pydantic AI validates the arguments against the schema it built from the function
    before the hook runs, the policy judges the validated values, a value that is not
    data is refused when it is detached for the policy, and Pydantic AI passes a
    positional-only parameter, and the items of ``*args``, by position. Each tool here is
    refused by the kernel where it is asked by name, and is read by this gate, as by
    0.2.2, whose page lists each as gated: the policy sees every parameter the function
    receives, a default the model left out included, and the function runs with exactly
    that. So the registry names ``by_name`` False for this route."""
    from recusal import invocation

    build, args, judged, words = BY_NAME[name]
    asked = invocation.judge_tool(build(), (), call_style=invocation.KEYWORD, by_name=True)
    assert asked is not None and str(asked[0]) == words, (name, asked)
    assert type(asked[0]) is invocation.UnjudgedParameter
    assert invocation.judge_tool(build(), (), **_wired(route)) is None
    del shapes.RAN[:]
    driven = _drive(example, route)(build(), args)
    assert driven.raised is None and driven.refused is None, driven
    assert driven.seen == [judged] and shapes.RAN == [RAN.get(name, judged)]


def test_beside_an_older_kernel_the_package_does_not_import(example):
    """0.18.2 is the first kernel with all of the reading this gate asks for (rule L, for
    a wrapper restating a run context's place, is new in it). Beside an older
    one the package fails at import, and the error names the floor: the version is asked
    before anything is imported from ``recusal.invocation``."""
    import os
    import subprocess

    code = (
        "import recusal\n"
        "recusal.__version__ = '0.18.1'\n"
        "try:\n"
        "    import recusal_pydantic_ai\n"
        "except ImportError as refused:\n"
        "    print(refused)\n"
        "else:\n"
        "    print('imported')\n"
    )
    paths = [str(ROOT), str(ROOT / "adapters" / "pydantic-ai" / "src")]
    environment = dict(os.environ, PYTHONPATH=os.pathsep.join(paths))
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == _gate()._TOO_OLD
    assert "recusal>=0.19.0" in result.stdout


# --- the questions the gate asks after the kernel has read a tool ---------------------------


@pytest.mark.parametrize("route", ROUTES)
def test_a_name_a_callable_on_the_way_fills_otherwise_is_refused_by_the_gates_own_rule(
    example, route
):
    """The kernel reads ``def lookup(ctx, table, **more)``, and the model's ``ctx`` is
    validated into ``**more``: Python would refuse the call as a second value for the run
    context, and 0.2.2 refused it before the policy, as an answer the model reads. That
    question is not the kernel's in 0.18.0 (it gives the parameters a judged call fills,
    not the ones a callable fills otherwise), so the gate keeps 0.2.2's rule
    (``_filled_otherwise``), unedited. Another key is still judged and runs."""

    def lookup(ctx, table: str, **more: int) -> str:
        """Look a table up."""
        return shapes._rec(table=table, more=more)

    assert _gate().judged_parameters(lookup, (), leading=1, **_gate()._CALL)
    del shapes.RAN[:]
    driven = _drive(example, route, 1)(lookup, {"table": "t", "ctx": 1})
    assert driven.seen == [] and shapes.RAN == [] and driven.raised is None, driven
    assert driven.refused is not None and "the arguments name `ctx`" in driven.refused
    driven = _drive(example, route, 1)(lookup, {"table": "t", "other": 1})
    assert driven.seen == [{"table": "t", "other": 1}] and driven.refused is None
    assert shapes.RAN == [{"table": "t", "more": {"other": 1}}]


def _restating(hands, defaulted):
    if defaulted:

        def lookup(ctx, table: str, limit: int = 10) -> str:
            """Look a table up."""
            return shapes._rec(ctx=ctx, table=table, limit=limit)

        def make(fn):
            @functools.wraps(fn)
            def wrapper(ctx, table, limit=10):
                return fn(ctx, table, limit) if hands else fn(table, limit)

            return wrapper

    else:

        def lookup(ctx, table: str, limit: int) -> str:
            """Look a table up."""
            return shapes._rec(ctx=ctx, table=table, limit=limit)

        def make(fn):
            @functools.wraps(fn)
            def wrapper(ctx, table, limit):
                return fn(ctx, table, limit) if hands else fn(table, limit)

            return wrapper

    return make(lookup)


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("hands", [True, False], ids=["hands the context on", "drops it"])
def test_a_restating_wrapper_over_the_run_context_is_refused_where_a_default_is_left(
    example, route, hands
):
    """The context-restating family, newly refused with ``recusal`` 0.18.2 (rule L).
    ``def wrapper(ctx, table, limit=10)`` over ``def lookup(ctx, table, limit=10)``: 0.2.2
    read it, and where the body passed the judged values on without the context each ran
    one place off (judged ``{"table": "t", "limit": 5}``, ran the context's place as
    ``"t"``, ``table`` as 5 and ``limit`` at its default). Refused now with the kernel's
    reason, whatever the body does: one that hands the context on is refused too,
    although it runs correctly. Over a function that gives no parameter a default it is
    read: the wrapper that hands the context on runs as judged, and the one that drops
    it fails the call with a ``TypeError``."""
    from recusal import invocation

    drive = _drive(example, route, 1)
    tool = _restating(hands, defaulted=True)
    found = invocation.judge_tool(tool, (), **_wired(route, 1))
    assert found is not None and type(found[0]) is invocation.ObjectDropped, found
    del shapes.RAN[:]
    driven = drive(tool, {"table": "t", "limit": 5})
    assert driven.seen == [] and shapes.RAN == [] and driven.raised is None, driven
    assert driven.refused == _frame(tool, found[1]), driven.refused
    tool = _restating(hands, defaulted=False)
    assert invocation.judge_tool(tool, (), **_wired(route, 1)) is None
    del shapes.RAN[:]
    driven = drive(tool, {"table": "t", "limit": 5})
    assert driven.refused is None and driven.seen == [{"table": "t", "limit": 5}], driven
    if hands:
        assert shapes.RAN == [{"ctx": "<ctx>", "table": "t", "limit": 5}], shapes.RAN
    else:
        assert isinstance(driven.raised, TypeError) and shapes.RAN == [], driven


# --- what rule L does not see --------------------------------------------------------------


def _context_lookup(ctx, table: str, limit: int = 10) -> str:
    """Look a table up."""
    return shapes._rec(ctx=ctx, table=table, limit=limit)


def _drops_in_its_body(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args[1:], **kwargs)

    return wrapper


def _holds_one_that_drops(fn):
    def inner(ctx, table, limit=10):  # names nothing as __wrapped__
        return fn(table, limit)

    @functools.wraps(fn)
    def outer(*args, **kwargs):
        return inner(*args, **kwargs)

    return outer


@pytest.mark.parametrize("route", ROUTES)
def test_open_a_run_context_dropped_where_rule_l_does_not_look(example, route):
    """Stated as open on the page. Rule L of ``recusal`` 0.18.2 reads the signatures on the
    way, so a wrapper that drops the run context in its body, behind a signature of
    ``*args`` and ``**kwargs``, is read: Pydantic AI hands the judged values in by keyword,
    and the call fails with a ``TypeError`` (the function is left without its context),
    and nothing of the tool runs. A held wrapper that names nothing as ``__wrapped__``
    and passes the judged values on without the context is read as well, and runs each
    one place off (``table`` judged ``"t"`` runs as the context's place, the judged
    ``limit`` as ``table``), as under 0.2.2. A held wrapper named with
    ``functools.wraps`` that does so is refused (rule H)."""
    from recusal import invocation

    drive = _drive(example, route, 1)
    tool = _drops_in_its_body(_context_lookup)
    assert invocation.judge_tool(tool, (), **_wired(route, 1)) is None
    del shapes.RAN[:]
    driven = drive(tool, {"table": "t", "limit": 5})
    assert driven.seen == [{"table": "t", "limit": 5}] and shapes.RAN == []
    assert isinstance(driven.raised, TypeError), driven

    held = _holds_one_that_drops(_context_lookup)
    assert invocation.judge_tool(held, (), **_wired(route, 1)) is None
    del shapes.RAN[:]
    driven = drive(held, {"table": "t", "limit": 5})
    assert driven.refused is None and driven.seen == [{"table": "t", "limit": 5}], driven
    # the context's place got the judged table, and `table` the judged limit
    assert shapes.RAN == [{"ctx": "t", "table": 5, "limit": 10}], shapes.RAN


# --- a secret bound on the way to the tool --------------------------------------------------

SECRET = bindings.SECRET
BINDINGS = bindings.BINDINGS

READ, KERNEL, OWN, NOT_A_TOOL = "read", "refused by the kernel", "refused by the gate", "no tool"

#: How each binding is found on this route.
BOUND: dict = {
    "a closure cell of a wrapper": READ,
    "a default of the tool's own outside the JSON domain": OWN,
    "a held wrapper's own default": KERNEL,
    "a method wrapper that may drop an object which holds it": KERNEL,
    "a partial named for the function, binding it for a helper": NOT_A_TOOL,
    "a partial that binds it by keyword": NOT_A_TOOL,
    "a partial that binds it by position": NOT_A_TOOL,
    "a partial that binds it under a name its function does not take": NOT_A_TOOL,
    "a partial under a method decorator": NOT_A_TOOL,
    "a partialmethod that binds it": NOT_A_TOOL,
    "a wrapper's own default": KERNEL,
    "an attribute of a class-based decorator": READ,
    "the object of a method, in an attribute and in its repr": READ,
}
#: How many bindings are found each way. Pydantic AI makes no tool of a
#: ``functools.partial`` (it has no ``__name__``) or of the ``functools.partialmethod``.
#: The one the gate refuses by a reason of its own: the default outside the JSON domain,
#: which cannot be detached for the policy.
BOUND_COUNTS = {READ: 3, KERNEL: 3, OWN: 1, NOT_A_TOOL: 6}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", sorted(BINDINGS))
def test_a_secret_bound_on_the_way_reaches_no_reason_message_or_audit_entry(
    example, tmp_path, name, route
):
    """The synthetic secret is bound on the way to the tool and is never an argument of
    the call. Driven through the real run with the audited gate and a policy that allows
    every call: the kernel's refusal, its reason, the text the model reads and every byte
    of the audit log are free of it, and of a callable's representation (which repeats
    what it binds and an address of the process). Where the gate reads the tool, the
    policy's view is free of it too, and the tool runs."""
    from recusal import invocation
    from recusal.audit import AuditLog

    build, args, _ = BINDINGS[name]
    how = BOUND[name]
    if _tool(build()) is None:
        assert how == NOT_A_TOOL, name
        return
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path=str(path))
    found = invocation.judge_tool(build(), (), **_wired(route))
    texts = []
    if found is not None:
        refused, reason = found
        texts += [reason, str(refused), *map(str, refused.args)]
    del shapes.RAN[:]
    driven = _drive(example, route, log=log)(build(), args)
    assert driven.raised is None, (name, driven.raised)
    texts += [driven.refused or "", repr(driven.seen), path.read_text(encoding="utf-8")]
    for words in texts:
        assert SECRET not in words, (name, words)
        assert " at 0x" not in words and "<function" not in words, (name, words)
    assert path.read_text(encoding="utf-8").count("\n") == 1  # one entry for the one call
    if how == READ:
        assert found is None and driven.refused is None, driven
        assert len(driven.seen) == 1 and len(shapes.RAN) == 1
        return
    # the audited gate's refusal is the entry's own text, which ends with the reason
    assert driven.refused is not None and driven.refused.startswith(f"Recusal refused `{NAME}`")
    assert driven.seen == [] and shapes.RAN == []
    if how == KERNEL:
        assert found is not None and driven.refused.endswith(f": {found[1]}"), driven.refused
    else:
        assert how == OWN and (found is None or not driven.refused.endswith(found[1]))


def test_the_bindings_cover_what_is_refused_what_is_read_and_what_is_no_tool():
    assert sorted(BOUND) == sorted(BINDINGS) and len(BINDINGS) == 13
    assert {how: list(BOUND.values()).count(how) for how in set(BOUND.values())} == BOUND_COUNTS


def test_negative_control_the_secret_is_within_reach_of_a_careless_reason():
    """What a reason that quoted the callable, or passed on Python's own error for it,
    would hold: the representation of a partial and of a bound method repeats the
    secret, and so do the words ``inspect.signature`` raises for a partial that binds
    what its function does not take."""
    assert SECRET in repr(BINDINGS["a partial that binds it by position"][0]())
    assert SECRET in repr(bindings._Vault().purge)
    unread = BINDINGS["a partial that binds it under a name its function does not take"][0]()
    with pytest.raises(ValueError) as raised:
        inspect.signature(unread)
    assert SECRET in str(raised.value)


def test_this_file_runs_in_the_pydantic_ai_lanes_and_in_no_other():
    """Each framework's rows run in that framework's own pinned lane: the two Pydantic AI
    jobs of ``ci.yml`` and the two Pydantic AI rows of the weekly ``compat.yml``."""
    here = "tests/test_reading_conformance_pydantic_ai.py"
    for workflow in ("ci.yml", "compat.yml"):
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if here in line]
        assert len(lines) == 2, (workflow, lines)
        for line in lines:
            assert "tests/test_pydantic_ai_gate.py" in line, line
            assert "google_adk" not in line and "test_openai_agents_gate" not in line, line
