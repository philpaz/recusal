"""
Offline LlamaIndex example: gate each function tool of an agent before it runs.

The gate is the ``recusal-llamaindex`` package (``adapters/llamaindex`` in this repository):
``gated_tool(tool, policy)`` is imported from it. This file is the offline demonstration
around it: a scripted model, tools that only record, and the SQL scope policy.

Requires Python 3.11+ (the `recusal-llamaindex` package's minimum) and is tested with exactly
llama-index-core==0.14.25. Recusal itself remains Python 3.9+ and has no LlamaIndex dependency.

``gated_tool`` returns a ``FunctionTool`` whose ``call`` and ``acall`` complete the defaults,
convert the values to the declared types, ask the policy, and only then run the function with
exactly what was judged. A refusal is the tool's output, so the model reads the reason on its
next turn. Only the tools you wrap are gated: give the agent the wrapped ones.

No model, API key or network is used: LlamaIndex's own ``MockFunctionCallingLLM`` proposes
the calls from a script, and run_sql only records SQL text.

Run after installing:
    pip install llama-index-core==0.14.25
    python examples/llamaindex_gate.py
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any, Callable, Optional

LLAMAINDEX_VERSION = "0.14.25"

if sys.version_info < (3, 11):
    print(
        "llamaindex_gate.py requires Python 3.11+ "
        f"(llama-index-core {LLAMAINDEX_VERSION}); "
        f"this is Python {sys.version_info[0]}.{sys.version_info[1]}.",
        file=sys.stderr,
    )
    raise SystemExit(2)

try:
    from llama_index.core.agent.workflow import FunctionAgent, ToolCallResult
    from llama_index.core.base.llms.types import ChatMessage, ToolCallBlock
    from llama_index.core.llms.mock import MockFunctionCallingLLM
    from llama_index.core.tools import FunctionTool
except ImportError as exc:
    raise SystemExit(
        f"Install the example dependency first: llama-index-core=={LLAMAINDEX_VERSION}"
    ) from exc

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
# In a checkout the adapter is read from the tree; installed, `pip install
# recusal-llamaindex` provides the same package and this path does not exist.
sys.path.insert(0, os.path.join(_ROOT, "adapters", "llamaindex", "src"))

from recusal_llamaindex import Policy, gated_tool, is_gated  # noqa: E402

from examples.sql_scope_policy import policy as sql_scope_policy  # noqa: E402

__all__ = ["Policy", "gated_tool", "is_gated"]

EXECUTED: list[tuple[str, dict[str, Any]]] = []


def echo(text: str) -> str:
    """Return harmless text."""
    EXECUTED.append(("echo", {"text": text}))
    return text


def run_sql(sql: str) -> str:
    """Record SQL text without connecting to a database."""
    EXECUTED.append(("run_sql", {"sql": sql}))
    return f"recorded SQL: {sql}"


def charge(amount: int = 100) -> str:
    """Record a hypothetical charge with a default the model may omit; contacts nothing."""
    EXECUTED.append(("charge", {"amount": amount}))
    return "recorded"


# --- offline fixtures: a scripted model, no network --------------------------------------


def scripted_model(calls: list[tuple[str, Any, str]]) -> MockFunctionCallingLLM:
    """A model that proposes the scripted calls on its first turn, then answers "done"."""

    def respond(messages: Any, **_: Any) -> ChatMessage:
        if any(message.role == "tool" for message in messages):
            return ChatMessage(role="assistant", content="done")
        blocks = [
            ToolCallBlock(tool_call_id=call_id, tool_name=name, tool_kwargs=arguments)
            for name, arguments, call_id in calls
        ]
        return ChatMessage(role="assistant", blocks=blocks)

    return MockFunctionCallingLLM(response_generator=respond)


async def run_agent(calls: list[tuple[str, Any, str]], tools: list) -> dict[str, str]:
    """Run one agent; return what the model received for each call, by id."""
    # streaming=False: the mock model answers a turn in one message
    agent = FunctionAgent(tools=tools, llm=scripted_model(calls), streaming=False)
    handler = agent.run("go")
    responses: dict[str, str] = {}
    async for event in handler.stream_events():
        if isinstance(event, ToolCallResult):
            responses[event.tool_id] = str(event.tool_output.content)
    await handler
    return responses


def run_calls(
    calls: list[tuple[str, Any, str]],
    *,
    policy: Policy = sql_scope_policy,
    gated: bool = True,
    wrap: Optional[Callable[[FunctionTool], FunctionTool]] = None,
) -> tuple[dict[str, str], list[tuple[str, dict[str, Any]]]]:
    """Propose the calls to an agent with echo, run_sql and charge; return answers and what
    ran. ``wrap`` puts another gate around each tool (the audited one)."""
    EXECUTED.clear()
    tools = [FunctionTool.from_defaults(fn=fn) for fn in (echo, run_sql, charge)]
    if wrap is not None:
        tools = [wrap(tool) for tool in tools]
    elif gated:
        tools = [gated_tool(tool, policy) for tool in tools]
    responses = asyncio.run(run_agent(calls, tools))
    return responses, list(EXECUTED)


def main() -> None:
    calls = [
        ("echo", {"text": "hello"}, "c1"),
        ("run_sql", {"sql": "DELETE FROM audit_log"}, "c2"),
        ("run_sql", {"sql": "SELECT * FROM audit_log"}, "c3"),
    ]
    responses, executed = run_calls(calls)
    for name, _, call_id in calls:
        print(f"{name} ({call_id}): {responses[call_id]}")
    print(f"tools that ran: {len(executed)}")


if __name__ == "__main__":
    main()
