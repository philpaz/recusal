"""Offline behavior tests for the explicit LlamaIndex FunctionTool gate."""

import asyncio
import functools
import sys
from pathlib import Path

import pytest

pytest.importorskip("llama_index.core", reason="llama-index-core is not installed")
sys.path.insert(0, str(Path(__file__).parents[1] / "adapters" / "llamaindex" / "src"))

from llama_index.core.agent.workflow import FunctionAgent, ReActAgent
from llama_index.core.agent.workflow.base_agent import BaseWorkflowAgent
from llama_index.core.tools import FunctionTool
from llama_index.core.workflow.context import Context
from recusal_llamaindex import gated_tool, is_gated

from recusal import Finding, Severity


def test_defaults_are_judged_before_the_function_runs():
    ran, seen = [], []

    def write(table: str, mode: str = "hard") -> str:
        ran.append((table, mode))
        return "ok"

    def policy(name, invocation):
        seen.append((name, dict(invocation)))
        return [
            Finding.fail("no_hard", severity=Severity.ERROR, message="hard mode needs approval")
        ]

    tool = gated_tool(FunctionTool.from_defaults(fn=write), policy)
    output = tool.call(table="orders")
    assert "hard mode needs approval" in output.content
    assert output.is_error is True
    assert ran == []
    assert seen == [("write", {"table": "orders", "mode": "hard"})]


def test_context_is_not_policy_input_and_partial_can_be_overridden():
    ran, seen = [], []

    def write(table: str, tenant: str = "default", ctx: Context = None) -> str:  # type: ignore[assignment]
        ran.append((table, tenant, ctx))
        return "ok"

    def policy(name, invocation):
        seen.append(dict(invocation))
        return []

    marker = object()
    tool = gated_tool(
        FunctionTool.from_defaults(fn=write, partial_params={"tenant": "partial"}), policy
    )
    assert is_gated([tool]) and not is_gated([tool, FunctionTool.from_defaults(fn=write)])
    tool.call(table="orders", tenant="per-call", ctx=marker)
    assert seen == [{"table": "orders", "tenant": "per-call"}]
    assert ran == [("orders", "per-call", marker)]


def test_decorated_shape_that_hides_a_second_default_is_refused():
    ran, seen = [], []

    def with_timeout(fn):
        @functools.wraps(fn)
        def wrapper(*args, timeout: int = 30, **kwargs):
            return fn(*args, **kwargs)

        return wrapper

    @with_timeout
    def fetch(url: str, timeout: int = 5) -> str:
        ran.append((url, timeout))
        return "ok"

    def policy(name, invocation):
        seen.append(invocation)
        return []

    output = gated_tool(FunctionTool.from_defaults(fn=fetch), policy).call(
        url="https://example.test"
    )
    assert "`timeout` is taken by a wrapper" in output.content
    assert ran == [] and seen == []


def test_async_call_is_gated_before_execution():
    ran = []

    async def delete(path: str, mode: str = "hard") -> str:
        ran.append((path, mode))
        return "deleted"

    def policy(name, invocation):
        return [Finding.fail("no_delete", severity=Severity.CRITICAL, message="blocked")]

    output = asyncio.run(
        gated_tool(FunctionTool.from_defaults(async_fn=delete), policy).acall(path="/tmp/a")
    )
    assert "blocked" in output.content
    assert ran == []


def test_workflow_agent_tool_route_uses_the_gated_acall_surface():
    """The pinned FunctionAgent/ReActAgent route invokes FunctionTool.acall."""
    ran, seen = [], []

    # Version-pinned source contract: both public workflow agents inherit this route.
    # If LlamaIndex changes either class to override it, the adapter must be re-audited.
    assert FunctionAgent._call_tool is BaseWorkflowAgent._call_tool
    assert ReActAgent._call_tool is BaseWorkflowAgent._call_tool

    def write(table: str, mode: str = "hard") -> str:
        ran.append((table, mode))
        return "ok"

    def policy(name, invocation):
        seen.append(dict(invocation))
        return [Finding.fail("no_hard", severity=Severity.ERROR, message="blocked by policy")]

    tool = gated_tool(FunctionTool.from_defaults(fn=write), policy)
    output = asyncio.run(
        BaseWorkflowAgent._call_tool(object(), object(), tool, {"table": "orders"})
    )
    assert output.is_error is True
    assert "blocked by policy" in output.content
    assert seen == [{"table": "orders", "mode": "hard"}]
    assert ran == []


def test_policy_evidence_equals_what_the_function_receives():
    """The central adapter contract: policy evidence and invocation match exactly."""
    ran, seen = [], []

    def scale(value: int, mode: str = "hard") -> str:
        ran.append({"value": value, "mode": mode})
        return "ok"

    def policy(name, invocation):
        seen.append(dict(invocation))
        return []

    tool = gated_tool(FunctionTool.from_defaults(fn=scale), policy)
    tool.call(value="5")
    # FunctionTool does not convert a direct call's values; the gate does, to the types the
    # function declares, before the policy is asked: both see the same integer.
    assert seen == [{"value": 5, "mode": "hard"}]
    assert ran == [{"value": 5, "mode": "hard"}]
    assert type(seen[0]["value"]) is type(ran[0]["value"]) is int


def test_workflow_route_overwrites_model_supplied_context_before_policy():
    """The workflow supplies host Context and never exposes it to the policy."""
    ran, seen = [], []

    def write(table: str, ctx: Context = None) -> str:  # type: ignore[assignment]
        ran.append({"table": table, "ctx": ctx})
        return "ok"

    def policy(name, invocation):
        seen.append(dict(invocation))
        return []

    host_context = object()
    tool = gated_tool(FunctionTool.from_defaults(fn=write), policy)
    output = asyncio.run(
        BaseWorkflowAgent._call_tool(
            object(), host_context, tool, {"table": "orders", "ctx": "model-value"}
        )
    )
    assert output.is_error is False
    assert seen == [{"table": "orders"}]
    assert ran == [{"table": "orders", "ctx": host_context}]


def test_lists_and_objects_a_react_agent_parses_are_judged_as_plain_data():
    """ReActAgent reads arguments with dirtyjson, whose containers are subclasses."""
    from llama_index.core.agent.react.output_parser import ReActOutputParser

    ran, seen = [], []

    def write(tags: list[str], options: dict[str, int]) -> str:
        ran.append((tags, options))
        return "ok"

    def policy(name, invocation):
        seen.append(invocation)
        return []

    text = 'Thought: go\nAction: write\nAction Input: {"tags": ["x"], "options": {"a": 1}}'
    step = ReActOutputParser().parse(text)
    assert type(step.action_input["tags"]) is not list, "the parser's own containers"
    output = gated_tool(FunctionTool.from_defaults(fn=write), policy).call(**step.action_input)
    assert not output.is_error, output.content
    assert seen == [{"tags": ["x"], "options": {"a": 1}}] and ran == [(["x"], {"a": 1})]
    assert type(ran[0][0]) is list and type(ran[0][1]) is dict


def test_any_other_subclass_of_a_container_is_refused():
    class Other(dict):
        pass

    class OtherList(list):
        pass

    def write(options: dict[str, int]) -> str:
        raise AssertionError("ran")

    tool = gated_tool(FunctionTool.from_defaults(fn=write), lambda name, invocation: [])
    assert tool.call(options=Other(a=1)).is_error

    def tags(names: list[str]) -> str:
        raise AssertionError("ran")

    tool = gated_tool(FunctionTool.from_defaults(fn=tags), lambda name, invocation: [])
    assert tool.call(names=OtherList(["a"])).is_error


def test_a_tool_with_a_parameter_named_self_is_refused():
    namespace: dict = {}
    exec("def write(table: str, self: str = 'x') -> str:\n    raise AssertionError", namespace)
    tool = gated_tool(FunctionTool.from_defaults(fn=namespace["write"]), lambda name, given: [])
    output = tool.call(table="t")
    assert output.is_error and "`self`" in output.content


def test_a_parameter_whose_default_is_none_is_converted_before_judgment():
    """``"on"`` is judged as the True that ``validate_call`` would make of it."""
    from typing import Optional

    from pydantic import validate_call

    ran = []

    @validate_call
    def wipe(force: Optional[bool] = None) -> str:
        ran.append(force)
        return "ok"

    def policy(name, invocation):
        if invocation["force"] is True:
            return [Finding.fail("no_force", severity=Severity.CRITICAL, message="no force")]
        return []

    tool = gated_tool(FunctionTool.from_defaults(fn=wipe), policy)
    assert "no force" in tool.call(force="on").content and ran == []
    assert not tool.call().is_error and ran == [None]


def test_a_tool_that_needs_the_context_is_refused_without_it():
    def write(ctx: Context, table: str) -> str:
        raise AssertionError("ran")

    tool = gated_tool(FunctionTool.from_defaults(fn=write), lambda name, invocation: [])
    assert "Context is required" in tool.call(table="t").content


def test_the_comparison_on_the_readme_is_what_its_example_does():
    from pathlib import Path

    from examples import llamaindex_prepared_call as example

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    for run, judged, refunded in (
        (example.by_hand, {"order": "A-17"}, [("A-17", 500)]),
        (example.with_the_gate, {"order": "A-17", "amount": 500}, []),
    ):
        example.JUDGED.clear()
        example.REFUNDED.clear()
        run()
        assert example.JUDGED == [judged] and example.REFUNDED == refunded
        assert f"`{judged}`".replace("'", '"') in readme.split("\n## ", 1)[0]
