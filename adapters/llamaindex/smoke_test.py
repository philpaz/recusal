"""Prove the INSTALLED recusal-llamaindex wheel gates a real LlamaIndex agent.

Run it from a directory outside the repository, with an interpreter that has the built
wheels installed:

    python /path/to/adapters/llamaindex/smoke_test.py

It fails if the package it imports is the source tree and not an installed distribution:
a check run from the checkout would prove nothing about the wheel. A scripted model
proposes the calls; no provider, API key or network is used.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from importlib import metadata
from pathlib import Path
from typing import Any

# Python puts this script's directory first on the import path. Drop it, so nothing in
# the source tree can stand in for the installed package.
_HERE = Path(__file__).resolve().parent
sys.path[:] = [entry for entry in sys.path if Path(entry or ".").resolve() != _HERE]

import recusal_llamaindex  # noqa: E402
from llama_index.core.agent.workflow import FunctionAgent, ToolCallResult  # noqa: E402
from llama_index.core.base.llms.types import ChatMessage, ToolCallBlock  # noqa: E402
from llama_index.core.llms.mock import MockFunctionCallingLLM  # noqa: E402
from llama_index.core.tools import FunctionTool  # noqa: E402
from recusal_llamaindex import SURFACE, audited_tool, gated_tool  # noqa: E402

import recusal  # noqa: E402
from recusal import Finding  # noqa: E402
from recusal.audit import AuditLog, verify  # noqa: E402

EXECUTED: list[str] = []
CALLS = [("c1", "SELECT 1"), ("c2", "DELETE FROM t")]


def run_sql(sql: str) -> str:
    """Record SQL text without connecting to a database."""
    EXECUTED.append(sql)
    return f"recorded: {sql}"


def policy(tool_name, tool_input):
    if str(tool_input.get("sql", "")).upper().startswith("DELETE"):
        return [Finding.fail("no_deletes", severity="CRITICAL", message="DELETE is not allowed")]
    return []


def respond(messages: Any, **_: Any) -> ChatMessage:
    """Propose the scripted calls on the first turn, then answer "done"."""
    if any(message.role == "tool" for message in messages):
        return ChatMessage(role="assistant", content="done")
    blocks = [
        ToolCallBlock(tool_call_id=ident, tool_name="run_sql", tool_kwargs={"sql": sql})
        for ident, sql in CALLS
    ]
    return ChatMessage(role="assistant", blocks=blocks)


async def run(tool: FunctionTool) -> dict[str, str]:
    """Run one agent with the tool; return what the model received for each call, by id."""
    EXECUTED.clear()
    model = MockFunctionCallingLLM(response_generator=respond)
    handler = FunctionAgent(tools=[tool], llm=model, streaming=False).run("go")
    answers = {}
    async for event in handler.stream_events():
        if isinstance(event, ToolCallResult):
            answers[event.tool_id] = str(event.tool_output.content)
    await handler
    return answers


class Down:
    """A copy of the log elsewhere that cannot be written."""

    def write(self, entry: Any) -> None:
        raise OSError("unavailable")


def denied_on_the_log(log: AuditLog) -> bool:
    """Whether every entry says deny, or is followed by one that corrects it to deny."""
    actions = [(entry["seq"], entry["action"]) for entry in log.entries]
    corrected = {a.get("supersedes_seq") for _, a in actions if a["decision"] == "deny"}
    return bool(actions) and all(a["decision"] == "deny" or n in corrected for n, a in actions)


def main() -> None:
    for module in (recusal, recusal_llamaindex):
        origin = Path(str(module.__file__)).resolve()
        assert "site-packages" in origin.parts, f"{module.__name__} is not installed: {origin}"
    assert metadata.version("recusal-llamaindex") == recusal_llamaindex.__version__
    requires = metadata.requires("recusal-llamaindex") or []
    assert any(r.startswith("recusal") for r in requires), requires

    tool = FunctionTool.from_defaults(fn=run_sql)
    # Negative control: ungated, the DELETE runs, so the refusals below are the gate's.
    asyncio.run(run(tool))
    assert sorted(EXECUTED) == ["DELETE FROM t", "SELECT 1"], EXECUTED

    answers = asyncio.run(run(gated_tool(tool, policy)))
    assert EXECUTED == ["SELECT 1"], EXECUTED
    assert "recorded: SELECT 1" in answers["c1"], answers
    assert "DELETE is not allowed" in answers["c2"], answers

    with tempfile.TemporaryDirectory() as folder:
        log = AuditLog(path=os.path.join(folder, "audit.jsonl"))
        asyncio.run(run(audited_tool(tool, policy, log)))
        assert EXECUTED == ["SELECT 1"], EXECUTED
        decisions = sorted(entry["action"]["decision"] for entry in log.entries)
        assert len(decisions) == 2 and decisions.count("deny") == 1, decisions
        assert {entry["action"]["surface"] for entry in log.entries} == {SURFACE}
        intact, problems = verify(log.entries)
        assert intact, problems

    # Where a sink fails the call does not run, and the log says it was denied.
    EXECUTED.clear()
    log = AuditLog(sinks=[Down()])
    asyncio.run(run(audited_tool(tool, policy, log)))
    assert EXECUTED == [] and denied_on_the_log(log), (EXECUTED, log.entries)

    print(
        f"recusal-llamaindex {recusal_llamaindex.__version__} with recusal "
        f"{recusal.__version__}: installed wheel gates and records"
    )


if __name__ == "__main__":
    main()
