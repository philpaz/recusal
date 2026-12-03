"""The shared table of decorator shapes, driven through LlamaIndex's real entry points.

``tests/conformance/adapter_layer.py`` says what is held for each row. The routes are the
two a gated tool is called by: ``call`` (``call_tool``, the helper behind
``predict_and_call``) and ``acall`` (``BaseWorkflowAgent._call_tool``, which FunctionAgent
and ReActAgent inherit).
"""

import asyncio
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE / "src"), str(HERE.parents[2] / "tests")]

from conformance import adapter_layer, bindings, shapes  # noqa: E402
from llama_index.core.agent.workflow.base_agent import BaseWorkflowAgent  # noqa: E402
from llama_index.core.tools import FunctionTool  # noqa: E402
from llama_index.core.tools.calling import call_tool  # noqa: E402
from llama_index.core.workflow.context import Context  # noqa: E402
from pydantic import validate_call  # noqa: E402
from recusal_llamaindex import _gate, gated_tool  # noqa: E402

from recusal import invocation  # noqa: E402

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
        gated.to_langchain_tool,
        gated.to_langchain_structured_tool,
    ):
        with pytest.raises(TypeError, match="does not hand out its function"):
            read()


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


def test_a_context_written_as_data_is_refused():
    ran = []

    def write(table: str, ctx: Context) -> str:
        ran.append(ctx)
        return "ok"

    gated = gated_tool(_tool(write), lambda name, judged: [])
    output = call_tool(gated, {"table": "orders", "ctx": {"user": "admin"}})
    assert output.is_error and "host's Context" in output.content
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
        pytest.skip("LlamaIndex makes no tool of it")
    driven = _drive(route)(build(), dict(args))
    assert bindings.SECRET not in f"{driven.refused} {driven.seen}"
    assert (driven.refused is None) == read, driven
