"""The adapter layer of the reading conformance suite for ``recusal-openai``.

Each row of the shared table of decorator shapes (``tests/conformance/shapes.py``) is
driven through the gate's real entry point on both of its routes: ``gate_function_calls``
over a ``Response`` the SDK validated (``responses``) and ``gate_tool_calls`` over a
``ChatCompletion`` the SDK validated (``chat``), each holding one function call whose
arguments are the JSON text a model would send. Nothing stands in for the gate or for the
SDK's types. ``tests/conformance/adapter_layer.py`` says what is held for each row;
``FOUND`` below pins how each row is found here.

Besides the table, this file holds what only this route can show:

- how a tool is called on this path, which is the wiring the gate hands the kernel: the
  SDK hands the loop a function call as data, its arguments one JSON text, and the gate
  itself calls the tool, every value by keyword and nothing by position;
- that the policy sees exactly what the function receives, a default the call leaves
  out included: the same names, each value equal and of the same type, a ``None``
  default too, and a default object the very one the function declares;
- a secret bound on the way to the tool (``functools.partial``, a wrapper's default, a
  closure, an object's attribute; ``tests/conformance/bindings.py``): no refusal reason,
  no text the model reads and no audit entry holds it.

This file imports the OpenAI SDK and no other framework, and runs in the OpenAI API
lanes (``ci.yml``, ``compat.yml``); without the SDK it is skipped as a whole.
"""

import functools
import importlib
import importlib.util
import inspect
import json
import sys
from pathlib import Path
from typing import Optional

import pytest
from conformance import adapter_layer, bindings, shapes

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 10), reason="the OpenAI SDK requires Python 3.10+"
)

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "openai_responses_gate.py"
ROUTES = ("responses", "chat")
ROWS = shapes.rows()
#: The name every tool of this file is registered under.
NAME = "t"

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
    "partial-binding-what-its-function-does-not-take": adapter_layer.REFUSED,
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
    "ctx-restating-drop": adapter_layer.REFUSED,
    "ctx-restating-handon": adapter_layer.REFUSED,
    "ctx-restating-drop-required": adapter_layer.REFUSED,
    "forget-self": adapter_layer.FAILS,
    "forget-in-args": adapter_layer.FAILS,
    "free-restating-swap": adapter_layer.LIMIT,
    "held-without-wraps": adapter_layer.LIMIT,
    "receiver-otherwise-handed-on": adapter_layer.RAN_AS_SEEN,
    "receiver-otherwise-dropped": adapter_layer.FAILS,
    "renamed-receiver-drop": adapter_layer.REFUSED,
}

#: How many rows are found each way. No row is one the SDK raises for first: the SDK
#: runs nothing on this path, so every row the kernel refuses is refused by the gate.
COUNTS = {
    adapter_layer.REFUSED: 44,
    adapter_layer.RAN_AS_SEEN: 9,
    adapter_layer.FAILS: 3,
    adapter_layer.LIMIT: 2,
}


@pytest.fixture(scope="module")
def example():
    pytest.importorskip("openai", reason="the OpenAI SDK is not installed")
    spec = importlib.util.spec_from_file_location("recusal_reading_conformance_openai", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    gate = importlib.import_module("recusal_openai._gate")
    assert "adapters" in Path(gate.__file__).parts, gate.__file__
    return module


def _wired(route):
    """What the registry says this route hands the kernel. The gate calls the tool
    itself and passes nothing by position, so ``leading`` is 0 for every tool."""
    return {**adapter_layer.wiring("openai_responses", route), "leading": 0}


def _skip(tool):
    """The names the framework fills itself: none. Nothing but the gate calls a tool on
    this path, and the gate passes the judged values alone."""
    return ()


def _frame(tool, reason):
    return f"Recusal refused `{NAME}`: {reason}"


def _drive(example, route, gate=None):
    """One call of ``tool`` through the gate's entry point for ``route``, under a policy
    that allows every call. ``gate(turn, tools, policy)`` gives the answers of another
    form of the gate (the audited ones)."""

    def run(tool, args):
        seen: list = []

        def policy(name, judged):
            seen.append(dict(judged))
            return []

        text = json.dumps(args)
        tools = {NAME: tool}
        try:
            if route == "responses":
                turn = example.response_with([example.function_call(NAME, text, "c1")])
                answers = (gate or example.gate_function_calls)(turn, tools, policy)
                (answer,) = [a["output"] for a in answers if a["call_id"] == "c1"]
            else:
                turn = example.completion_with([example.tool_call(NAME, text, "c1")])
                answers = (gate or example.gate_tool_calls)(turn, tools, policy)
                (answer,) = [a["content"] for a in answers if a["tool_call_id"] == "c1"]
        except Exception as raised:  # noqa: BLE001, the run's own outcome
            return adapter_layer.Driven(None, seen, raised)
        refused: Optional[str] = answer if answer.startswith("Recusal ") else None
        return adapter_layer.Driven(refused, seen, None)

    return run


def test_every_row_of_the_table_is_named():
    assert sorted(FOUND) == sorted(row.name for row in ROWS)
    counts = {how: list(FOUND.values()).count(how) for how in set(FOUND.values())}
    assert counts == COUNTS, counts


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("row", ROWS, ids=lambda row: row.name)
def test_each_row_through_the_real_entry_point(example, row, route):
    found = adapter_layer.check(row, _wired(route), _drive(example, route), _skip, _frame)
    assert found == FOUND.get(row.name), (row.name, found)


# --- the wiring: how a tool is called on this path -------------------------------------------


@pytest.mark.parametrize("route", ROUTES)
def test_the_gate_hands_the_kernel_the_registrys_wiring(example, route):
    from recusal import invocation

    gate = importlib.import_module("recusal_openai._gate")
    assert gate._CALL == _wired(route)
    assert gate._CALL == {"call_style": invocation.KEYWORD, "leading": 0, "by_name": True}


def test_the_sdk_hands_the_loop_a_function_call_as_data(example):
    """What the wiring rests on, read from the SDK's own types: on both API shapes the
    arguments of a function call are one text, which the SDK does not decode on this
    path, and nothing in the item is callable. So the only call of a tool is the gate's
    own, and how the gate calls is the whole of the call style."""
    from openai.types.chat.chat_completion_message_function_tool_call import Function
    from openai.types.responses import ResponseFunctionToolCall

    assert ResponseFunctionToolCall.model_fields["arguments"].annotation is str
    assert Function.model_fields["arguments"].annotation is str
    text = json.dumps({"table": "t", "limit": 7})
    response = example.response_with([example.function_call(NAME, text, "c1")])
    (item,) = response.output
    assert type(item) is ResponseFunctionToolCall and item.arguments == text
    completion = example.completion_with([example.tool_call(NAME, text, "c1")])
    (call,) = completion.choices[0].message.tool_calls
    assert type(call.function) is Function and call.function.arguments == text


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("bound", [False, True], ids=["function", "method"])
def test_the_gate_calls_a_tool_by_keyword_and_passes_nothing_by_position(example, route, bound):
    """Through the real entry point: a wrapper that takes whatever it is handed records
    how the gate called it. Nothing goes by position but the object of a method, which
    the method binds itself; every judged value goes by keyword, a default the model
    left out among them. So the call style is by keyword, no argument leads the judged
    ones, and there is no name to leave out."""
    calls: list = []

    def lookup(table: str, limit: int = 5, mode: str = "fast") -> str:
        """Look a table up."""
        return table

    def method(self, table: str, limit: int = 5, mode: str = "fast") -> str:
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
    driven = _drive(example, route)(tool, {"table": "t", "limit": 7})
    assert driven.raised is None and driven.refused is None, driven
    ((args, kwargs),) = calls
    assert args == ((owner,) if bound else ())
    assert kwargs == {"table": "t", "limit": 7, "mode": "fast"}
    assert driven.seen == [kwargs]


# --- the policy sees what the function receives ----------------------------------------------

_DEFAULT_LIST = ["a", "b"]


def _received_tool(stack, received):
    def lookup(
        table: str,
        limit: int = 5,
        mode: Optional[str] = None,
        ratio: float = 1.0,
        flag: bool = False,
        tags: list[str] = _DEFAULT_LIST,
    ) -> str:
        """Look a table up."""
        received.append(
            {
                "table": table,
                "limit": limit,
                "mode": mode,
                "ratio": ratio,
                "flag": flag,
                "tags": tags,
            }
        )
        return "ok"

    def on_object(
        self,
        table: str,
        limit: int = 5,
        mode: Optional[str] = None,
        ratio: float = 1.0,
        flag: bool = False,
        tags: list[str] = _DEFAULT_LIST,
    ) -> str:
        """Look a table up."""
        return lookup(table, limit, mode, ratio, flag, tags)

    if stack == "plain":
        return lookup
    if stack == "decorated":
        return shapes.passthrough(shapes.passthrough(lookup))
    return type("Tools", (), {"lookup": shapes.handon(on_object)})().lookup


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("stack", ["plain", "decorated", "method"])
def test_the_policy_sees_what_the_function_receives_omitted_defaults_included(
    example, route, stack
):
    """Defaults of every supported kind, a ``None`` among them, which the call leaves
    out or sets. The policy sees every parameter of the tool, the omitted ones at the
    defaults the kernel gives, and the function receives exactly those values under
    those names: equal, and of the same type (``1.0`` stays a float, ``False`` a bool).
    Every default is passed into the call, as 0.2.3 passed it, and none is left for a
    callable on the way to fill."""
    received: list = []
    tool = _received_tool(stack, received)
    defaults = {"limit": 5, "mode": None, "ratio": 1.0, "flag": False, "tags": ["a", "b"]}
    drive = _drive(example, route)
    for args in (
        {"table": "t"},
        {"table": "t", "limit": 7},
        {"table": "t", "mode": "slow", "limit": 0, "flag": True},
        {"table": "t", "mode": None, "ratio": 2.5, "tags": []},
    ):
        judged = {"table": "t", **defaults, **args}
        del received[:]
        driven = drive(tool, args)
        assert driven.raised is None and driven.refused is None, driven
        assert driven.seen == [judged]
        (ran,) = received
        assert ran == judged and list(driven.seen[0]) == list(judged)
        for key, value in judged.items():
            assert type(ran[key]) is type(value) is type(driven.seen[0][key]), key


@pytest.mark.parametrize("route", ROUTES)
def test_a_default_reaches_the_function_as_the_object_it_declares(example, route):
    """A default the call leaves out is passed as the very object the function declares,
    as Python itself would pass it and as 0.2.3 passed it, and the policy judges a
    detached copy: a policy that writes to what it is handed changes neither the
    default nor what the function receives."""
    received: list = []
    tool = _received_tool("plain", received)
    seen: list = []

    def policy(name, judged):
        seen.append(judged)
        judged["tags"].append("written by the policy")
        return []

    text = json.dumps({"table": "t"})
    if route == "responses":
        turn = example.response_with([example.function_call(NAME, text, "c1")])
        example.gate_function_calls(turn, {NAME: tool}, policy)
    else:
        turn = example.completion_with([example.tool_call(NAME, text, "c1")])
        example.gate_tool_calls(turn, {NAME: tool}, policy)
    (ran,) = received
    assert ran["tags"] is _DEFAULT_LIST and _DEFAULT_LIST == ["a", "b"]
    assert seen[0]["tags"] == ["a", "b", "written by the policy"]
    assert inspect.signature(tool).parameters["tags"].default is _DEFAULT_LIST


@pytest.mark.parametrize("route", ROUTES)
def test_a_function_that_validates_what_it_is_passed_is_passed_its_default(example, route):
    """What passing every judged default costs, as it did under 0.2.3, which passed them
    too: a function behind ``pydantic.validate_call`` does not validate a default it is
    left to fill, and does validate one it is passed. So ``region: str = None``, which
    runs when the parameter is left out with no gate, is passed ``None`` by the gate:
    the call is judged and allowed, and then raises a ``ValidationError``, so nothing
    of the function runs. Declared ``Optional[str]`` it runs as judged. The gate cannot
    see such a decorator's validation, so it cannot refuse the call first."""
    pydantic = pytest.importorskip("pydantic")
    ran: list = []

    @pydantic.validate_call
    def strict(sql: str, region: str = None) -> str:  # type: ignore[assignment]
        """Look a region up."""
        ran.append((sql, region))
        return "ok"

    @pydantic.validate_call
    def optional(sql: str, region: Optional[str] = None) -> str:
        """Look a region up."""
        ran.append((sql, region))
        return "ok"

    assert strict(sql="s") == "ok" and ran == [("s", None)]  # with no gate, left out
    del ran[:]
    driven = _drive(example, route)(strict, {"sql": "s"})
    assert driven.seen == [{"sql": "s", "region": None}] and ran == []
    assert type(driven.raised).__name__ == "ValidationError"
    driven = _drive(example, route)(optional, {"sql": "s"})
    assert driven.raised is None and driven.refused is None
    assert driven.seen == [{"sql": "s", "region": None}] and ran == [("s", None)]


@pytest.mark.parametrize("route", ROUTES)
def test_a_call_that_does_not_fill_the_tool_is_refused_naming_no_key_of_the_models(example, route):
    """The arguments are held to the parameters the kernel gives. A required one left
    out is named, by the tool's own name for it; an argument the tool does not take is
    counted and never quoted, since its key is the model's text. Nothing is judged and
    nothing runs."""
    received: list = []
    tool = _received_tool("decorated", received)
    drive = _drive(example, route)
    driven = drive(tool, {"limit": 7})
    assert driven.seen == [] and received == []
    assert driven.refused == (
        "Recusal refused `t`: arguments do not bind to the tool (missing required `table`)"
    )
    driven = drive(tool, {"table": "t", "sk-KEY-OF-THE-MODELS": 1, "another": 2})
    assert driven.seen == [] and received == []
    assert driven.refused == (
        "Recusal refused `t`: arguments do not bind to the tool "
        "(2 arguments the tool does not take)"
    )
    driven = drive(tool, {"x": 1})
    assert driven.refused == (
        "Recusal refused `t`: arguments do not bind to the tool "
        "(missing required `table`; 1 argument the tool does not take)"
    )


# --- a tool whose own code raises while the gate reads it -----------------------------------


class _Answering:
    """A callable object that answers for every attribute it does not have with code of
    its own, which raises with the application's words."""

    def __init__(self, raised):
        self.raised = raised

    def __call__(self, sql: str) -> str:
        return shapes._rec(sql=sql)

    def __getattr__(self, name):
        raise self.raised(f"no {name}: {bindings.SECRET}")


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("raised", [RuntimeError, ValueError, KeyError])
def test_a_tool_whose_own_code_raises_while_it_is_read_refuses_that_one_call(
    example, tmp_path, route, raised
):
    """Found by the review of f618089. The gate asks how a tool is declared (async, a
    generator function) before it asks the kernel, and Python's own check asks the tool
    for an attribute, which a callable object can answer with code of its own
    (``__getattr__``). Where that code raised anything but ``AttributeError``, the
    exception left the gate and took the whole turn with it, in 0.2.3 too. Now that one
    call is refused, before the policy is asked, with a reason that holds no word of
    what was raised and not its class; the call beside it in the same turn is judged
    and runs; and the audit entry holds none of it either."""
    from recusal.audit import AuditLog

    adapter = importlib.import_module("recusal_openai")
    gate = importlib.import_module("recusal_openai._gate")
    path = tmp_path / "audit.jsonl"
    seen: list = []

    def policy(name, judged):
        seen.append((name, dict(judged)))
        return []

    def plain(sql: str) -> str:
        """Record SQL text."""
        return shapes._rec(sql=sql)

    tools = {"answering": _Answering(raised), "plain": plain}
    calls = [("answering", {"sql": "a"}, "c1"), ("plain", {"sql": "b"}, "c2")]
    del shapes.RAN[:]
    for audited in (False, True):
        del seen[:], shapes.RAN[:]
        if route == "responses":
            turn = example.response_with([example.function_call(*call) for call in calls])
            if audited:
                answers = adapter.audited_function_calls(
                    turn, tools, policy, AuditLog(path=str(path))
                )
            else:
                answers = example.gate_function_calls(turn, tools, policy)
            texts = {a["call_id"]: a["output"] for a in answers}
        else:
            turn = example.completion_with([example.tool_call(*call) for call in calls])
            if audited:
                answers = adapter.audited_tool_calls(turn, tools, policy, AuditLog(path=str(path)))
            else:
                answers = example.gate_tool_calls(turn, tools, policy)
            texts = {a["tool_call_id"]: a["content"] for a in answers}
        assert texts["c1"].startswith("Recusal refused `answering`")
        assert texts["c1"].endswith(gate._UNREAD_DECLARATION)
        assert texts["c2"] == "ok"
        assert seen == [("plain", {"sql": "b"})] and shapes.RAN == [{"sql": "b"}]
        for words in (*texts.values(), path.read_text(encoding="utf-8") if audited else ""):
            assert bindings.SECRET not in words and raised.__name__ not in words, words
    assert path.read_text(encoding="utf-8").count("\n") == 2  # the refusal and the allow


# --- a secret bound on the way to the tool --------------------------------------------------

SECRET = bindings.SECRET
BINDINGS = bindings.BINDINGS

#: The bindings this gate reads: the ones in which the secret is never a parameter of
#: any callable a call reaches.
READ = {
    "a closure cell of a wrapper",
    "an attribute of a class-based decorator",
    "the object of a method, in an attribute and in its repr",
}


def _audited(route, log):
    adapter = importlib.import_module("recusal_openai")

    def gate(turn, tools, policy):
        if route == "responses":
            return adapter.audited_function_calls(turn, tools, policy, log)
        return adapter.audited_tool_calls(turn, tools, policy, log)

    return gate


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("name", sorted(BINDINGS))
def test_a_secret_bound_on_the_way_reaches_no_reason_message_or_audit_entry(
    example, tmp_path, name, route
):
    """The synthetic secret is bound on the way to the tool and is never an argument of
    the call. Driven through the real entry point with the audited loop and a policy
    that allows every call: the kernel's refusal, its reason, the text the model reads
    and every byte of the audit log are free of it, and of a callable's representation
    (which repeats what it binds and an address of the process). Where the gate reads
    the tool, the policy's view is free of it too, and the tool runs."""
    from recusal import invocation
    from recusal.audit import AuditLog

    build, args, _ = BINDINGS[name]
    read = name in READ
    path = tmp_path / "audit.jsonl"
    found = invocation.judge_tool(build(), (), **_wired(route))
    assert (found is None) is read, (name, found)
    texts = []
    if found is not None:
        refused, reason = found
        texts += [reason, str(refused), *map(str, refused.args)]
    del shapes.RAN[:]
    driven = _drive(example, route, _audited(route, AuditLog(path=str(path))))(build(), args)
    assert driven.raised is None, (name, driven.raised)
    texts += [driven.refused or "", repr(driven.seen), path.read_text(encoding="utf-8")]
    for words in texts:
        assert SECRET not in words, (name, words)
        assert " at 0x" not in words and "<function" not in words, (name, words)
    assert path.read_text(encoding="utf-8").count("\n") == 1  # one entry for the one call
    if read:
        assert driven.refused is None, driven
        assert len(driven.seen) == 1 and len(shapes.RAN) == 1
    else:
        # the audited loop's refusal is the entry's own text: the kernel's reason, whole
        assert driven.refused is not None and driven.refused.startswith("Recusal refused `")
        assert driven.refused.endswith(found[1])
        assert driven.seen == [] and shapes.RAN == []


def test_the_bindings_cover_both_what_is_refused_and_what_is_read():
    assert len(BINDINGS) == 13
    assert READ < set(BINDINGS) and len(READ) == 3
    # the same three the table itself says a gate that calls by keyword reads
    assert READ == {name for name, (_, _, read) in BINDINGS.items() if read}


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


def test_this_file_runs_in_the_openai_api_lanes_and_in_no_other():
    """Each framework's rows run in that framework's own pinned lane: the two OpenAI API
    jobs of ``ci.yml`` and the two OpenAI API rows of the weekly ``compat.yml``, which
    install the OpenAI SDK and no other framework."""
    here = "tests/test_reading_conformance_openai.py"
    for workflow in ("ci.yml", "compat.yml"):
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        lines = [line for line in text.splitlines() if here in line]
        assert len(lines) == 2, (workflow, lines)
        for line in lines:
            assert "tests/test_openai_responses_gate.py" in line, line
            assert "agents" not in line and "google_adk" not in line, line
