"""The adapter layer of the reading conformance suite for ``recusal-google-adk``.

Each row of the shared table of decorator shapes (``tests/conformance/shapes.py``) is
driven through the ADK's real entry point on both routes of the gate, the before-tool
callback (``gated_agent``) and the runner plugin (``RecusalPlugin``): a real
``FunctionTool`` on a real ``LlmAgent``, run by ``InMemoryRunner`` with a scripted
model, so the call goes through the ADK's own function-call handling, its callbacks and
``FunctionTool.run_async``. ``tests/conformance/adapter_layer.py`` says what is held for
each row; ``FOUND`` below pins how each row is found here.

Besides the table, this file holds what only this route can show:

- how the ADK calls a tool (every argument by keyword, the tool context among them
  under the parameter's name), which is the wiring the gate hands the kernel, and the
  one case where the ADK passes the context by position (a positional-only context
  parameter), which the gate refuses;
- a parameter the ADK injects (``tool_context``, or one of another name the ADK finds
  by its annotation) beside an omitted default: the policy sees the judged parameters
  and the default the function receives, never the context, and the function receives
  those values and the ADK's context;
- a secret bound on the way to the tool (``functools.partial``, a wrapper's default, a
  closure, an object's attribute): no refusal reason, no text the model reads and no
  audit entry holds it.

This file imports the ADK and no other framework, and runs in the Google ADK lanes
(``ci.yml``, ``compat.yml``); without the ADK it is skipped as a whole.
"""

import asyncio
import functools
import importlib.util
import sys
from pathlib import Path

import pytest
from conformance import adapter_layer, shapes

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="the Google ADK requires Python 3.11+"
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "google_adk_gate.py"
ROUTES = ("callback", "plugin")
ROWS = shapes.rows()


@pytest.fixture(autouse=True)
def _the_adks_default_argument_validation(monkeypatch):
    """These tests are written for the ADK's default setting of its own argument
    validation (off), and the ones that need it on set it themselves: the variables
    that set it for a process are taken out of the environment for each test."""
    monkeypatch.delenv("ADK_ENABLE_FUNCTION_TOOL_ARG_VALIDATION", raising=False)
    monkeypatch.delenv("ADK_DISABLE_FUNCTION_TOOL_ARG_VALIDATION", raising=False)


#: How each row of the table is found on both routes of this gate
#: (``adapter_layer.check``): refused with the kernel's reason, run with exactly what the
#: policy saw, or a stated limit of the table with the outcome it names by keyword. A
#: row added to the table fails here until it is named.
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
    "partial-over-restating-wrapper": adapter_layer.REFUSED,
    "partial-over-positional-only-and-kwargs": adapter_layer.REFUSED,
    "partial-binding-what-its-function-does-not-take": adapter_layer.FRAMEWORK_RAISES,
    "partial-plain": adapter_layer.REFUSED,
    "held-under-plain": adapter_layer.REFUSED,
    "held-under-self": adapter_layer.REFUSED,
    "held-handon-under-plain": adapter_layer.REFUSED,
    "held-two-deep": adapter_layer.REFUSED,
    "unrelated-helper-named": adapter_layer.REFUSED,
    "innermost-names-held": adapter_layer.REFUSED,
    "held-600-callables": adapter_layer.REFUSED,
    "held-object-with-a-non-plain-call": adapter_layer.REFUSED,
    "held-past-the-bound": adapter_layer.REFUSED,
    "plain-method (self, *args)": adapter_layer.REFUSED,
    "plain-method (self, x, /, y=1)": adapter_layer.REFUSED,
    "ctx-plain": adapter_layer.REFUSED,
    "ctx-passthrough": adapter_layer.REFUSED,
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
}


@pytest.fixture(scope="module")
def example():
    pytest.importorskip("google.adk", reason="google-adk is not installed")
    spec = importlib.util.spec_from_file_location("recusal_reading_conformance_adk", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    gate = importlib.import_module("recusal_google_adk._gate")
    assert "adapters" in Path(gate.__file__).parts, gate.__file__
    return module


def _wired(route):
    """What the registry says this route hands the kernel. For every tool the gate
    judges, the ADK passes nothing by position ahead of the judged values, so
    ``leading`` is 0: the one tool for which it does, one that takes the ADK's context
    as a positional-only parameter, the gate refuses
    (``test_a_positional_only_context_is_refused``)."""
    return {**adapter_layer.wiring("google_adk", route), "leading": 0}


def _skip(example):
    def names(tool):
        try:
            return tuple(example.FunctionTool(tool)._ignore_params)
        except Exception:  # noqa: BLE001, the ADK makes no tool of this callable
            return None

    return names


def _frame(example):
    return lambda tool, reason: f"Recusal refused `{example.FunctionTool(tool).name}`: {reason}"


def _drive(example, route, gate=None):
    """One call to ``tool`` through a real agent run with the gate on ``route`` and a
    policy that allows every call. ``gate(agent, policy)`` gives ``(agent, plugins)`` for
    another form of the gate (the audited ones)."""

    def run(tool, args):
        seen: list = []

        def policy(name, judged):
            seen.append(dict(judged))
            return []

        function_tool = example.FunctionTool(tool)
        calls = [(function_tool.name, dict(args), "c1")]
        try:
            if gate is None:
                responses, _ = example.run_calls(
                    calls, policy=policy, tools=[function_tool], via_plugin=route == "plugin"
                )
            else:
                agent, plugins = gate(example.scripted_agent(calls, tools=[function_tool]), policy)
                responses = asyncio.run(example.run_agent(agent, plugins=plugins))
        except Exception as raised:  # noqa: BLE001, the run's own outcome
            return adapter_layer.Driven(None, seen, raised)
        response = responses.get("c1")
        refused = response["error"] if isinstance(response, dict) and "error" in response else None
        return adapter_layer.Driven(refused, seen, None)

    return run


def test_every_row_of_the_table_is_named():
    assert sorted(FOUND) == sorted(row.name for row in ROWS)
    counts = {how: list(FOUND.values()).count(how) for how in set(FOUND.values())}
    assert counts == {
        adapter_layer.REFUSED: 40,
        adapter_layer.RAN_AS_SEEN: 9,
        adapter_layer.FAILS: 3,
        adapter_layer.LIMIT: 2,
        adapter_layer.FRAMEWORK_RAISES: 1,
    }, counts
    # the one row the ADK's own run raises for: ``inspect.signature`` cannot read a
    # partial that binds what its function does not take, and the ADK asks it while it
    # declares the tool to the model, before any call exists for a callback to see
    assert [name for name, how in FOUND.items() if how == adapter_layer.FRAMEWORK_RAISES] == [
        "partial-binding-what-its-function-does-not-take"
    ]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("row", ROWS, ids=lambda row: row.name)
def test_each_row_through_the_real_entry_point(example, row, route):
    found = adapter_layer.check(
        row, _wired(route), _drive(example, route), _skip(example), _frame(example)
    )
    assert found == FOUND.get(row.name), (row.name, found)


# --- the wiring: how the ADK calls a tool ---------------------------------------------------


@pytest.mark.parametrize("route", ROUTES)
def test_the_gate_hands_the_kernel_the_registrys_wiring(example, route):
    from recusal import invocation

    gate = importlib.import_module("recusal_google_adk._gate")
    assert gate._CALL == _wired(route)
    assert gate._CALL == {"call_style": invocation.KEYWORD, "leading": 0, "by_name": True}


@pytest.mark.parametrize("bound", [False, True], ids=["function", "method"])
def test_the_adk_calls_a_tool_by_keyword_with_its_context_among_them(example, bound):
    """Ungated, through a real agent run: a wrapper that takes whatever it is handed
    records how the ADK called it. Nothing goes by position but the object of a method;
    every value the model sent goes by keyword, and so does the tool context, under the
    name of the parameter the ADK found for it. So the call style is by keyword, no
    argument leads the judged ones, and the context is a name to leave out. (A context
    parameter that is positional-only is the exception, in the test below.)"""
    from google.adk.tools import ToolContext

    calls: list = []

    def lookup(table: str, tool_context: ToolContext, limit: int = 5) -> str:
        """Look a table up."""
        return table

    def method(self, table: str, tool_context: ToolContext, limit: int = 5) -> str:
        """Look a table up."""
        return table

    def recording(function):
        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            calls.append((args, dict(kwargs)))
            return "ok"

        return wrapper

    if bound:
        owner = type("Tools", (), {"lookup": recording(method)})()
        tool = owner.lookup
    else:
        owner, tool = None, recording(lookup)
    function_tool = example.FunctionTool(tool)
    assert function_tool._ignore_params == ["tool_context", "input_stream"]
    responses, _ = example.run_calls(
        [(function_tool.name, {"table": "t", "limit": 7}, "c1")],
        gated=False,
        tools=[function_tool],
    )
    assert responses["c1"] == {"result": "ok"}
    ((args, kwargs),) = calls
    assert args == ((owner,) if bound else ())
    assert sorted(kwargs) == ["limit", "table", "tool_context"]
    assert (kwargs["table"], kwargs["limit"]) == ("t", 7)
    assert isinstance(kwargs["tool_context"], ToolContext)


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", ["tool_context", "ctx"])
@pytest.mark.parametrize("stack", ["plain", "decorated", "method"])
def test_the_policy_sees_what_the_function_receives_beside_an_injected_context(
    example, route, name, stack
):
    """A parameter the ADK injects, under its usual name or under another the ADK finds
    by its annotation, between the judged ones, and two defaults the call leaves out. The
    policy sees every judged parameter, the omitted ones at the defaults the kernel
    gives, and never the context; the function receives exactly those values, of the
    same types, and the ADK's own context besides."""
    from google.adk.tools import ToolContext

    received: list = []
    if name == "tool_context":

        def lookup(
            table: str, tool_context: ToolContext, limit: int = 5, mode: str = "fast"
        ) -> str:
            """Look a table up."""
            received.append({"table": table, "ctx": tool_context, "limit": limit, "mode": mode})
            return "ok"

        def on_object(
            self, table: str, tool_context: ToolContext, limit: int = 5, mode: str = "fast"
        ) -> str:
            """Look a table up."""
            received.append({"table": table, "ctx": tool_context, "limit": limit, "mode": mode})
            return "ok"

    else:

        def lookup(table: str, ctx: ToolContext, limit: int = 5, mode: str = "fast") -> str:  # type: ignore[misc]
            """Look a table up."""
            received.append({"table": table, "ctx": ctx, "limit": limit, "mode": mode})
            return "ok"

        def on_object(
            self, table: str, ctx: ToolContext, limit: int = 5, mode: str = "fast"
        ) -> str:  # type: ignore[misc]
            """Look a table up."""
            received.append({"table": table, "ctx": ctx, "limit": limit, "mode": mode})
            return "ok"

    if stack == "plain":
        tool = lookup
    elif stack == "decorated":
        tool = shapes.passthrough(shapes.passthrough(lookup))
    else:
        tool = type("Tools", (), {"lookup": shapes.handon(on_object)})().lookup
    assert example.FunctionTool(tool)._ignore_params == [name, "input_stream"]
    drive = _drive(example, route)
    for args, judged in (
        ({"table": "t"}, {"table": "t", "limit": 5, "mode": "fast"}),
        ({"table": "t", "limit": 7}, {"table": "t", "limit": 7, "mode": "fast"}),
        ({"table": "t", "mode": "slow", "limit": 0}, {"table": "t", "limit": 0, "mode": "slow"}),
    ):
        del received[:]
        driven = drive(tool, args)
        assert driven.raised is None and driven.refused is None, driven
        assert driven.seen == [judged]
        (ran,) = received
        context = ran.pop("ctx")
        assert isinstance(context, ToolContext)
        assert ran == judged and name not in driven.seen[0]
        assert [type(ran[key]) for key in sorted(ran)] == [
            type(judged[key]) for key in sorted(judged)
        ]
    # the context is not the model's to set: a call that names it is refused, unjudged
    del received[:]
    driven = drive(tool, {"table": "t", name: "mine"})
    assert driven.seen == [] and received == []
    assert driven.refused is not None and "which the ADK fills itself" in driven.refused


def _positional_only_context():
    from google.adk.tools import ToolContext

    def lookup(tool_context: ToolContext, /, table: str, limit: int = 5) -> str:
        """Look a table up."""
        return shapes._rec(ctx="<ctx>", table=table, limit=limit)

    return lookup


def test_the_adk_passes_a_positional_only_context_by_position(example):
    """Found by the review of 4805c82. For a function with a positional-only parameter
    the ADK calls a wrapper of its own that turns the keywords for such parameters back
    into positions (``_make_keyword_compatible``, which ``FunctionTool`` applies in
    ``_get_compatible_func``). So a context the tool takes as ``tool_context, /`` goes by
    position, ahead of the judged values: ungated, through a real agent run, the tool is
    called with one positional argument, the ADK's context."""
    from google.adk.tools import ToolContext

    calls: list = []
    lookup = _positional_only_context()

    @functools.wraps(lookup)
    def recording(*args, **kwargs):
        calls.append((args, dict(kwargs)))
        return "ok"

    function_tool = example.FunctionTool(recording)
    assert function_tool._ignore_params == ["tool_context", "input_stream"]
    assert function_tool._get_compatible_func() is not function_tool.func
    plain = example.FunctionTool(_fetch())
    assert plain._get_compatible_func() is plain.func
    responses, _ = example.run_calls(
        [(function_tool.name, {"table": "t", "limit": 7}, "c1")],
        gated=False,
        tools=[function_tool],
    )
    assert responses["c1"] == {"result": "ok"}
    ((args, kwargs),) = calls
    assert len(args) == 1 and isinstance(args[0], ToolContext)
    assert kwargs == {"table": "t", "limit": 7}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stack", ["plain", "decorated"])
def test_a_positional_only_context_is_refused(example, route, stack):
    """The gate tells the kernel that nothing goes by position ahead of the judged
    values, which is untrue of a tool whose context is positional-only (the test above),
    and the kernel, asked so, reads such a tool. So the gate refuses it itself, as
    wiring: the ADK calls the function through a wrapper of its own only where the
    function has a positional-only parameter, and the kernel has refused one among the
    judged parameters, so it is one the ADK fills. Refused before the policy is asked,
    with what to write; written so (no ``/``), the tool is judged and runs as seen.
    0.2.2 gated the positional-only form and it ran as judged, so this is refused
    although it runs correctly; the page lists it."""
    from google.adk.tools import ToolContext

    from recusal import invocation

    gate = importlib.import_module("recusal_google_adk._gate")
    tool = _positional_only_context()
    if stack == "decorated":
        tool = shapes.passthrough(tool)
    names = _skip(example)(tool)
    assert invocation.judge_tool(tool, names, **_wired(route)) is None
    del shapes.RAN[:]
    driven = _drive(example, route)(tool, {"table": "t"})
    assert driven.raised is None and driven.seen == [] and shapes.RAN == []
    reason = gate._FILLED_BY_POSITION.format("`tool_context`, `input_stream`")
    assert driven.refused == f"Recusal refused `lookup`: {reason}"
    assert "no `/` after it" in reason

    def remedied(tool_context: ToolContext, table: str, limit: int = 5) -> str:
        """Look a table up."""
        return shapes._rec(ctx="<ctx>", table=table, limit=limit)

    del shapes.RAN[:]
    driven = _drive(example, route)(remedied, {"table": "t"})
    assert driven.raised is None and driven.refused is None
    assert driven.seen == [{"table": "t", "limit": 5}]
    assert shapes.RAN == [{"ctx": "<ctx>", "table": "t", "limit": 5}]


# --- a secret bound on the way to the tool --------------------------------------------------

SECRET = shapes.SECRET


class _Vault:
    """An object that holds the secret as an attribute and shows it in its ``repr``."""

    def __init__(self) -> None:
        self.token = SECRET

    def __repr__(self) -> str:
        return f"<Vault {SECRET}>"

    def purge(self, table: str, limit: int = 10) -> str:
        """Purge a table."""
        return shapes._rec(self="<object>", table=table, limit=limit)


class _Carrying:
    """A class-based decorator that keeps the secret beside the function it wraps."""

    def __init__(self, fn):
        functools.update_wrapper(self, fn)
        self.fn, self.token = fn, SECRET

    def __call__(self, *args, **kwargs):
        return self.fn(*args, **kwargs)


class _Text(str):
    """A default outside the JSON domain (a subclass of ``str``) that is the secret."""


def _fetch():
    def fetch(sql: str, limit: int = 10) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _keyed():
    def fetch(token: str, sql: str, limit: int = 10) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql, limit=limit)

    return fetch


def _helper(fn, token, *args, **kwargs):
    return fn(*args, **kwargs)


def _own_default(fn):
    @functools.wraps(fn)
    def wrapper(*args, token=SECRET, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def _in_a_closure(fn):
    token = SECRET

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        _ = token
        return fn(*args, **kwargs)

    return wrapper


def _held(fn):
    inner = _own_default(fn)

    @functools.wraps(fn)
    def outer(*args, **kwargs):
        return inner(*args, **kwargs)

    return outer


def _declared_default():
    def fetch(sql: str, token: str = _Text(SECRET)) -> str:
        """Record SQL text without connecting to a database."""
        return shapes._rec(sql=sql)

    return fetch


def _partialmethod():
    class Tools:
        def run(self, token: str, sql: str, limit: int = 10) -> str:
            return shapes._rec(sql=sql, limit=limit)

        fetch = functools.partialmethod(_Carrying(run), SECRET)

    return Tools().fetch


#: A tool with the synthetic secret bound on the way to it, by each way a value can be
#: bound: ``name: (build, the arguments of the call, whether the gate reads it)``.
BINDINGS: dict = {
    "a partial that binds it by position": (
        lambda: functools.partial(_keyed(), SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial that binds it by keyword": (
        lambda: functools.partial(_keyed(), token=SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial that binds it under a name its function does not take": (
        lambda: functools.partial(_fetch(), token=SECRET),
        {"sql": "s"},
        False,
    ),
    "a partial named for the function, binding it for a helper": (
        lambda: (lambda f: functools.wraps(f)(functools.partial(_helper, f, SECRET)))(_fetch()),
        {"sql": "s"},
        False,
    ),
    "a partial under a method decorator": (
        lambda: (
            type(
                "Tools",
                (shapes.Holder,),
                {"fetch": shapes.handon(functools.partial(_keyed(), SECRET))},
            )().fetch
        ),
        {"sql": "s"},
        False,
    ),
    "a partialmethod that binds it": (_partialmethod, {"sql": "s"}, False),
    "a wrapper's own default": (lambda: _own_default(_fetch()), {"sql": "s"}, False),
    "a held wrapper's own default": (lambda: _held(_fetch()), {"sql": "s"}, False),
    "a default of the tool's own outside the JSON domain": (
        _declared_default,
        {"sql": "s"},
        False,
    ),
    "a method wrapper that may drop an object which holds it": (
        lambda: type("Tools", (_Vault,), {"purge": shapes.named_drop(_Vault.purge)})().purge,
        {"table": "t"},
        False,
    ),
    "a closure cell of a wrapper": (lambda: _in_a_closure(_fetch()), {"sql": "s"}, True),
    "an attribute of a class-based decorator": (lambda: _Carrying(_fetch()), {"sql": "s"}, True),
    "the object of a method, in an attribute and in its repr": (
        lambda: _Vault().purge,
        {"table": "t"},
        True,
    ),
}


def _audited(route, log):
    adapter = importlib.import_module("recusal_google_adk")

    def gate(agent, policy):
        if route == "plugin":
            return agent, [adapter.audited_plugin(policy, log)]
        return adapter.audited_agent(agent, policy, log), None

    return gate


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", sorted(BINDINGS))
def test_a_secret_bound_on_the_way_reaches_no_reason_message_or_audit_entry(
    example, tmp_path, name, route
):
    """The synthetic secret is bound on the way to the tool and is never an argument of
    the call. Driven through the real entry point with the audited gate and a policy
    that allows every call: the kernel's refusal, its reason, the text the model reads
    and every byte of the audit log are free of it, and of a callable's representation
    (which repeats what it binds and an address of the process). Where the gate reads
    the tool, the policy's view is free of it too, and the tool runs."""
    from recusal import invocation
    from recusal.audit import AuditLog

    build, args, read = BINDINGS[name]
    path = tmp_path / "audit.jsonl"
    names = _skip(example)(build())
    assert names is not None
    found = invocation.judge_tool(build(), names, **_wired(route))
    assert (found is None) is read, (name, found)
    texts = []
    if found is not None:
        refused, reason = found
        texts += [reason, str(refused), *map(str, refused.args)]
    del shapes.RAN[:]
    driven = _drive(example, route, _audited(route, AuditLog(path=str(path))))(build(), args)
    texts += [driven.refused or "", repr(driven.seen)]
    texts.append(path.read_text(encoding="utf-8") if path.exists() else "")
    for words in texts:
        assert SECRET not in words, (name, words)
        assert " at 0x" not in words and "<function" not in words, (name, words)
    if read:
        assert driven.raised is None and driven.refused is None, driven
        assert len(driven.seen) == 1 and len(shapes.RAN) == 1
        assert path.read_text(encoding="utf-8").count("\n") == 1  # one entry, an allow
    elif driven.raised is None:
        # the audited gate's refusal is the entry's own text: the kernel's reason, whole
        assert driven.refused is not None and driven.refused.startswith("Recusal refused `")
        assert driven.refused.endswith(found[1])
        assert driven.seen == [] and shapes.RAN == []
        assert path.read_text(encoding="utf-8").count("\n") == 1  # one entry, the refusal
    else:
        # the ADK's own run raised before any call reached the gate: nothing was judged,
        # recorded or run, and no text went to the model. What the ADK raised to the
        # application is Python's own error, which is not the gate's to word
        assert name == "a partial that binds it under a name its function does not take"
        assert driven.seen == [] and shapes.RAN == [] and not path.exists()


def test_the_bindings_cover_both_what_is_refused_and_what_is_read():
    assert len(BINDINGS) == 13
    assert sum(1 for _, _, read in BINDINGS.values() if read) == 3


def test_negative_control_the_secret_is_within_reach_of_a_careless_reason():
    """What a reason that quoted the callable, or passed on Python's own error for it,
    would hold: the representation of a partial and of a bound method repeats the
    secret, and so do the words ``inspect.signature`` raises for a partial that binds
    what its function does not take."""
    import inspect

    assert SECRET in repr(BINDINGS["a partial that binds it by position"][0]())
    assert SECRET in repr(_Vault().purge)
    unread = BINDINGS["a partial that binds it under a name its function does not take"][0]()
    with pytest.raises(ValueError) as raised:
        inspect.signature(unread)
    assert SECRET in str(raised.value)


def test_this_file_runs_in_the_google_adk_lanes_and_in_no_other():
    """Each framework's rows run in that framework's own pinned lane: the two Google ADK
    jobs of ``ci.yml`` and the two Google ADK rows of the weekly ``compat.yml``."""
    here = "tests/test_reading_conformance_google_adk.py"
    for workflow in ("ci.yml", "compat.yml"):
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if here in line]
        assert len(lines) == 2, (workflow, lines)
        for line in lines:
            assert "tests/test_google_adk_gate.py" in line, line
