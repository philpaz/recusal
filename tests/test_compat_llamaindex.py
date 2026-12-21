"""What a gated LlamaIndex tool depends on, pinned so a new release cannot change it quietly.

`tests/test_llamaindex_gate.py` proves the gate's behavior. This file pins the LlamaIndex
surface it depends on, with plain, ungated tools: a function receives Python's defaults, the
tool's partial parameters and the host's Context as the gate prepares them; a tool's callback
runs only after its function, so it could not enforce a policy; the workflow agents call a
tool through ``acall``; and a stock tool keeps exactly the attributes the gate copies.

It runs in the pinned CI jobs and weekly against the newest release in
`.github/workflows/compat.yml`. A failure there means a LlamaIndex release changed what the
gate stands on; STABILITY.md says what happens next.
"""

import asyncio
import sys
from pathlib import Path

import pytest

pytest.importorskip("llama_index.core", reason="llama-index-core is not installed")
sys.path.insert(0, str(Path(__file__).parents[1] / "adapters" / "llamaindex" / "src"))

from llama_index.core.agent.workflow import FunctionAgent, ReActAgent  # noqa: E402
from llama_index.core.agent.workflow.base_agent import BaseWorkflowAgent  # noqa: E402
from llama_index.core.tools import FunctionTool  # noqa: E402
from llama_index.core.workflow.context import Context  # noqa: E402
from recusal_llamaindex import _gate  # noqa: E402


@pytest.fixture(params=["call", "acall"])
def probe(request):
    """``(run, ran, after)``: an ungated tool by one route, what its function received, and
    how many executions its callback found done."""
    ran, after = [], []

    def write(table: str, mode: str = "hard", tenant: str = "default", ctx: Context = None) -> str:  # type: ignore[assignment]
        ran.append({"table": table, "mode": mode, "tenant": tenant, "ctx": ctx})
        return "written"

    async def write_async(
        table: str,
        mode: str = "hard",
        tenant: str = "default",
        ctx: Context = None,  # type: ignore[assignment]
    ) -> str:
        return write(table, mode, tenant, ctx)

    def callback(result):
        after.append(len(ran))

    partial = {"tenant": "partial"}
    if request.param == "call":
        tool = FunctionTool.from_defaults(fn=write, partial_params=partial, callback=callback)
        return tool.call, ran, after
    tool = FunctionTool.from_defaults(
        async_fn=write_async, partial_params=partial, callback=callback
    )
    return (lambda **kwargs: asyncio.run(tool.acall(**kwargs))), ran, after


def test_a_function_receives_defaults_partial_parameters_and_the_context(probe):
    run, ran, _ = probe
    marker = object()
    output = run(table="orders", ctx=marker)
    assert ran == [{"table": "orders", "mode": "hard", "tenant": "partial", "ctx": marker}]
    # the tool's own record of its input has neither the default nor the Context, so a gate
    # that judged it would not judge the call
    assert output.raw_input == {"args": (), "kwargs": {"table": "orders", "tenant": "partial"}}


def test_a_calls_own_value_replaces_a_partial_parameter(probe):
    run, ran, _ = probe
    run(table="orders", tenant="per-call", ctx=object())
    assert ran[0]["tenant"] == "per-call"


def test_a_callback_runs_only_after_the_function(probe):
    run, ran, after = probe
    run(table="orders", ctx=object())
    assert after == [1] and len(ran) == 1


def test_both_workflow_agents_call_a_tool_through_the_shared_route():
    assert FunctionAgent._call_tool is BaseWorkflowAgent._call_tool
    assert ReActAgent._call_tool is BaseWorkflowAgent._call_tool


def test_a_stock_tool_keeps_what_the_gate_copies_and_nothing_else():
    def write(table: str) -> str:
        return table

    tool = FunctionTool.from_defaults(fn=write)
    assert set(vars(tool)) == {*_gate._KEPT, "partial_params", "_field_defaults"}
