"""The shared table of decorator shapes, driven through LlamaIndex's real entry points.

``tests/conformance/adapter_layer.py`` says what is held for each row. The routes are the
two a gated tool is called by: ``call`` (``call_tool``, the helper behind
``predict_and_call``) and ``acall`` (``BaseWorkflowAgent._call_tool``, which FunctionAgent
and ReActAgent inherit).
"""

import asyncio
import inspect
import sys
from pathlib import Path

import pytest

pytest.importorskip("llama_index.core", reason="llama-index-core is not installed")
sys.path.insert(0, str(Path(__file__).parents[1] / "adapters" / "llamaindex" / "src"))

from conformance import adapter_layer, bindings, shapes  # noqa: E402
from llama_index.core import SummaryIndex  # noqa: E402
from llama_index.core.agent.workflow.base_agent import BaseWorkflowAgent  # noqa: E402
from llama_index.core.tools import FunctionTool  # noqa: E402
from llama_index.core.tools.calling import call_tool  # noqa: E402
from llama_index.core.tools.ondemand_loader_tool import OnDemandLoaderTool  # noqa: E402
from llama_index.core.workflow.context import Context  # noqa: E402
from pydantic import validate_call  # noqa: E402
from recusal_llamaindex import _gate, gated_tool, is_gated  # noqa: E402

from recusal import Finding, invocation  # noqa: E402

ROWS = shapes.rows()
ROUTES = ("call", "acall")
WIRED = {"call_style": invocation.KEYWORD, "leading": 0, "by_name": True}


#: How the rows of the table are found, the same on both routes. The one LlamaIndex makes
#: no tool of is a partial that binds what its function does not take.
COUNTS = {
    adapter_layer.REFUSED: 43,
    adapter_layer.RAN_AS_SEEN: 9,
    adapter_layer.FAILS: 3,
    adapter_layer.LIMIT: 2,
    adapter_layer.NOT_A_TOOL: 1,
}


def _tool(function):
    return FunctionTool.from_defaults(fn=function, name="tool")


def _skip(function):
    try:
        tool = _tool(function)
    except Exception:  # noqa: BLE001, LlamaIndex makes no tool of this callable
        return None
    return (tool.ctx_param_name,) if tool.requires_context else ()


def _drive(route, policy_findings=()):
    def run(function, args):
        seen = []

        def policy(name, judged):
            seen.append(dict(judged))
            return list(policy_findings)

        gated = gated_tool(_tool(function), policy)
        if route == "call":
            output = call_tool(gated, args)
        else:
            output = asyncio.run(BaseWorkflowAgent._call_tool(None, None, gated, args))
        # both entry points turn what a tool raises into an output that carries it
        raised = output.exception
        refused = output.content if output.is_error and raised is None else None
        return adapter_layer.Driven(refused, seen, raised)

    return run


def _frame(function, reason):
    return f"Recusal refused `tool`: {reason}"


def test_the_gate_hands_the_kernel_this_wiring():
    assert _gate._CALL == WIRED


@pytest.mark.parametrize("route", ROUTES)
def test_each_row_through_the_real_entry_point(route):
    counts: dict = {}
    for row in ROWS:
        found = adapter_layer.check(row, WIRED, _drive(route), _skip, _frame)
        counts[found] = counts.get(found, 0) + 1
    assert counts == COUNTS, counts


def test_a_gated_tool_hands_out_no_function_that_runs_unjudged():
    gated = gated_tool(_tool(lambda: None), lambda name, judged: [])
    for read in (
        lambda: gated.fn,
        lambda: gated.async_fn,
        lambda: gated._fn,
        lambda: gated._async_fn,
        lambda: OnDemandLoaderTool.from_tool(gated, index_cls=SummaryIndex, name="load"),
        gated.to_langchain_tool,
        gated.to_langchain_structured_tool,
    ):
        with pytest.raises(TypeError, match="does not hand out its function"):
            read()
    assert not hasattr(gated, "fn") and dict(inspect.getmembers(gated))["requires_context"] is False


def test_a_tool_with_a_function_for_each_form_runs_and_judges_each():
    ran, seen = [], []

    def sync(path: str, mode: str = "sync") -> str:
        ran.append(mode)
        return "ok"

    async def asynchronous(path: str, mode: str = "async") -> str:
        ran.append(mode)
        return "ok"

    def policy(name, judged):
        seen.append(judged["mode"])
        return []

    gated = gated_tool(FunctionTool.from_defaults(fn=sync, async_fn=asynchronous), policy)
    gated.call(path="/a")
    asyncio.run(gated.acall(path="/a"))
    assert ran == seen == ["sync", "async"]


@pytest.mark.parametrize("written", [{"user": "admin"}, {"x": float("nan")}, "admin", None])
def test_a_context_written_as_data_is_refused(written):
    ran = []

    def write(table: str, ctx: Context) -> str:
        ran.append(ctx)
        return "ok"

    gated = gated_tool(_tool(write), lambda name, judged: [])
    output = call_tool(gated, {"table": "orders", "ctx": written})
    assert output.is_error and "host's Context" in output.content
    assert "ctx" not in output.raw_input["kwargs"]
    assert ran == []


def test_the_policy_judges_the_value_a_validating_decorator_runs():
    ran, seen = [], []

    @validate_call
    def remove(path: str, force: bool = False) -> str:
        ran.append(force)
        return "ok"

    gated = gated_tool(_tool(remove), lambda name, judged: seen.append(judged["force"]) or [])
    gated.call(path="/a", force="on")
    assert seen == ran == [True]
    output = gated.call(path="/a", force="a secret")
    assert output.content == "Recusal refused `tool`: `force` does not validate against its type"
    assert seen == ran == [True]


def test_a_none_default_its_own_type_would_not_accept_is_judged_as_none():
    ran, seen = [], []

    def fetch(path: str, region: str = None) -> str:  # type: ignore[assignment]
        ran.append(region)
        return "ok"

    gated_tool(_tool(fetch), lambda name, judged: seen.append(judged["region"]) or []).call(
        path="a"
    )
    assert seen == ran == [None]


def test_a_value_changed_by_the_caller_after_judgment_does_not_reach_the_function():
    ran, held = [], ["a"]

    def write(tables: list[str]) -> str:
        ran.append(list(tables))
        return "ok"

    def policy(name, judged):
        held.append("changed after the copy was taken")
        judged["tables"].append("changed by the policy")
        return []

    gated_tool(_tool(write), policy).call(tables=held)
    assert ran == [["a"]]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("bound", sorted(bindings.BINDINGS))
def test_no_bound_value_is_in_a_refusal_or_in_what_the_policy_sees(bound, route):
    build, args, read = bindings.BINDINGS[bound]
    if _skip(build()) is None:
        # LlamaIndex makes no tool of this one, so there is nothing to gate
        assert bound == "a partial that binds it under a name its function does not take"
        return
    driven = _drive(route)(build(), dict(args))
    assert bindings.SECRET not in f"{driven.refused} {driven.seen}"
    assert (driven.refused is None) == read, driven


def _run(gated, route, **args):
    return gated.call(**args) if route == "call" else asyncio.run(gated.acall(**args))


@pytest.mark.parametrize("route", ROUTES)
def test_each_route_runs_the_judged_values_and_not_the_ones_it_was_called_with(route):
    ran = []

    def scale(value: int, mode: str = "soft") -> str:
        ran.append((value, mode))
        return "ok"

    _run(gated_tool(_tool(scale), lambda name, judged: []), route, value="5")
    assert ran == [(5, "soft")]


@pytest.mark.parametrize("route", ROUTES)
def test_a_policy_that_raises_runs_nothing_and_its_text_is_not_shown(route):
    ran = []

    def write(table: str) -> str:
        ran.append(table)
        return "ok"

    def policy(name, judged):
        raise RuntimeError("a secret")

    output = _run(gated_tool(_tool(write), policy), route, table="orders")
    assert output.is_error and "a secret" not in output.content
    assert ran == []


def test_a_failure_in_decide_or_in_preparation_runs_nothing(monkeypatch):
    ran = []

    def write(table: str) -> str:
        ran.append(table)
        return "ok"

    def fails(*args, **kwargs):
        raise RuntimeError("a secret")

    for name in ("decide", "_converted"):
        with monkeypatch.context() as patched:
            patched.setattr(_gate, name, fails)
            output = gated_tool(_tool(write), lambda name, judged: []).call(table="orders")
        assert output.is_error and "a secret" not in output.content
    assert ran == []


def test_an_unknown_parameter_is_refused():
    gated = gated_tool(_tool(lambda: None), lambda name, judged: [])
    assert "unknown parameter(s) ['force']" in gated.call(force=True).content


def test_only_a_stock_tool_is_gated_and_its_own_attributes_are_left_behind():
    class Own(FunctionTool):
        pass

    def write(table: str) -> str:
        return "ok"

    with pytest.raises(TypeError, match="stock"):
        gated_tool(Own.from_defaults(fn=write), lambda name, judged: [])
    source = FunctionTool.from_defaults(fn=write, partial_params={"table": "a"})
    source.call = lambda **kwargs: "unjudged"
    seen = []
    gated = gated_tool(source, lambda name, judged: seen.append(judged["table"]) or [])
    source.partial_params["table"] = "b"
    assert gated.call().content == "ok" and seen == ["a"]
    assert not is_gated([]) and is_gated([gated]) and not is_gated([gated, source])


def test_a_refusal_does_not_repeat_the_partial_parameters():
    def write(table: str, token: str) -> str:
        return "ok"

    source = FunctionTool.from_defaults(fn=write, partial_params={"token": "a secret"})
    denied = [Finding.fail("no", severity="CRITICAL", message="blocked")]
    output = gated_tool(source, lambda name, judged: denied)(table="orders")
    assert output.is_error and "a secret" not in str(output.raw_input)


@pytest.mark.parametrize("route", ROUTES)
def test_a_positional_argument_and_a_none_its_type_does_not_take_are_refused(route):
    ran = []

    def write(table: str = "orders") -> str:
        ran.append(table)
        return "ok"

    gated = gated_tool(_tool(write), lambda name, judged: [])
    by_position = gated.call("users") if route == "call" else asyncio.run(gated.acall("users"))
    assert "positional arguments are unsupported" in by_position.content
    assert "`table` does not validate" in _run(gated, route, table=None).content
    assert ran == []
