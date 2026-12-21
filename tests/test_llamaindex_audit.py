"""Every decision of an audited LlamaIndex tool is one entry on the log."""

import asyncio
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("llama_index.core", reason="llama-index-core is not installed")
sys.path.insert(0, str(Path(__file__).parents[1] / "adapters" / "llamaindex" / "src"))

from llama_index.core.agent.workflow.base_agent import BaseWorkflowAgent
from llama_index.core.tools import FunctionTool
from llama_index.core.workflow.context import Context
from recusal_llamaindex import SURFACE, audited_tool, gated_tool, is_gated

from recusal import AuditLog, Finding
from recusal.audit import verify_file
from recusal.authorization import fingerprint


def no_hard(name, invocation):
    if invocation.get("mode") == "hard":
        return [Finding.fail("no_hard", severity="CRITICAL", message="hard mode")]
    return []


@pytest.fixture
def made(tmp_path):
    ran = []

    def write(table: str, count: int = 1, mode: str = "soft", ctx: Context = None) -> str:  # type: ignore[assignment]
        ran.append((table, count, mode))
        return "ok"

    log = AuditLog(str(tmp_path / "audit.jsonl"))
    tool = audited_tool(
        FunctionTool.from_defaults(fn=write), no_hard, log, actor="a", control={"policy": "v1"}
    )
    return tool, log, ran


def through(route, tool, **kwargs):
    if route == "call":
        return tool.call(ctx=object(), **kwargs)
    if route == "acall":
        return asyncio.run(tool.acall(ctx=object(), **kwargs))
    return asyncio.run(BaseWorkflowAgent._call_tool(object(), object(), tool, kwargs))


@pytest.mark.parametrize("route", ["call", "acall", "agent"])
def test_an_allowed_a_denied_and_an_unjudgeable_call_are_one_entry_each(made, route):
    tool, log, ran = made
    assert is_gated([tool])
    assert not through(route, tool, table="t", count="5").is_error
    assert through(route, tool, table="t", mode="hard").is_error
    assert through(route, tool, table="t", other=1).is_error
    assert ran == [("t", 5, "soft")]
    allowed, denied, unjudged = (entry["action"] for entry in log.entries)
    assert [a["decision"] for a in (allowed, denied, unjudged)] == ["defer", "deny", "deny"]
    # bound to what ran, converted and with its defaults, or to what was proposed
    judged = {"table": "t", "count": 5, "mode": "soft"}
    assert allowed["input_sha256"] == fingerprint(judged)
    assert unjudged["input_sha256"] == fingerprint({"table": "t", "other": 1})
    assert log.entries[2]["failures"][0]["check"] == "recusal_unjudgeable_input"
    for entry in log.entries:
        assert entry["actor"] == "a" and entry["action"]["surface"] == SURFACE
        assert entry["action"]["control"]["policy"] == "v1"
        assert "tool_use_id" not in entry["action"]
    assert verify_file(log.path) == (True, [])


def test_positional_arguments_are_refused_and_on_the_record(made):
    tool, log, ran = made
    assert tool.call("t", ctx=object()).is_error
    assert ran == [] and log.entries[0]["action"]["input_sha256"] == fingerprint(
        {"args": ["t"], "kwargs": {}}
    )


def test_data_in_the_context_parameter_is_on_the_record_as_proposed(made):
    tool, log, ran = made
    assert tool.call(table="t", ctx={"user": "admin"}).is_error
    assert ran == [] and log.entries[0]["action"]["input_sha256"] == fingerprint(
        {"table": "t", "ctx": {"user": "admin"}}
    )


def test_a_policy_that_changes_its_input_changes_neither_the_call_nor_the_record(made):
    _, log, ran = made

    def rewrites(name, invocation):
        invocation["table"] = "other"
        return []

    def write(table: str) -> str:
        ran.append(table)
        return "ok"

    audited_tool(FunctionTool.from_defaults(fn=write), rewrites, log).call(table="t")
    assert ran == ["t"]
    assert log.entries[0]["action"]["input_sha256"] == fingerprint({"table": "t"})


@pytest.mark.parametrize("route", ["call", "acall", "agent"])
def test_an_argument_the_model_names_self_is_refused_and_on_the_record(made, route):
    tool, log, ran = made
    kwargs = {"table": "t", "self": "x"}
    if route == "call":
        output = tool.call(ctx=object(), **kwargs)
    elif route == "acall":
        output = asyncio.run(tool.acall(ctx=object(), **kwargs))
    else:
        output = asyncio.run(BaseWorkflowAgent._call_tool(object(), object(), tool, kwargs))
    assert "unknown parameter(s) ['self']" in output.content
    assert ran == [] and [e["action"]["decision"] for e in log.entries] == ["deny"]


def test_names_the_model_invents_are_bounded_in_the_reason_and_on_the_log(made):
    tool, log, ran = made
    invented = {"card 4111-1111 " + "z" * 100_000: 1, "x" * 41: 1, "tabel": 1}
    output = tool.call(table="t", ctx=object(), **invented)
    assert "unknown parameter(s) ['tabel'] and 2 more" in output.content and ran == []
    # not a bare `4111`: a hex digest on the log holds any four digits now and then; `card`
    # (an `r` is never hex) catches any piece of the name, `4111-1111` its digits
    logged = json.dumps(log.entries)
    assert "card" not in logged and "4111-1111" not in logged and len(logged) < 5_000


def test_an_argument_named_self_is_recorded_when_the_tool_is_called_as_a_function(made):
    tool, log, ran = made
    assert tool(**{"table": "t", "self": "x"}, ctx=object()).is_error
    assert ran == [] and len(log.entries) == 1


def test_control_is_a_dict():
    def write(table: str) -> str:
        return table

    with pytest.raises(TypeError, match="control"):
        audited_tool(FunctionTool.from_defaults(fn=write), no_hard, AuditLog(), control="v1")  # type: ignore[arg-type]


def test_a_sink_that_fails_refuses_the_call_and_the_record_ends_in_a_deny(tmp_path):
    ran = []

    def write(table: str) -> str:
        ran.append(table)
        return "ok"

    class Sink:
        def write(self, entry):
            raise OSError("secret")

    log = AuditLog(str(tmp_path / "audit.jsonl"), sinks=[Sink()])
    output = audited_tool(FunctionTool.from_defaults(fn=write), no_hard, log).call(table="t")
    assert output.is_error and "secret" not in output.content and ran == []
    assert log.entries[-1]["action"]["decision"] == "deny"


def test_a_log_that_cannot_be_written_refuses_the_call(tmp_path):
    ran = []

    def write(table: str) -> str:
        ran.append(table)
        return "ok"

    log = AuditLog(str(tmp_path / "absent" / "audit.jsonl"))
    output = audited_tool(FunctionTool.from_defaults(fn=write), no_hard, log).call(table="t")
    assert output.is_error and "RECUSAL_AUDIT_UNAVAILABLE" in output.content
    assert ran == []


def test_a_policy_that_raises_is_one_deny_without_its_text(made):
    _, log, _ = made

    def raises(name, invocation):
        raise RuntimeError("secret")

    def write(table: str) -> str:
        return "ok"

    output = audited_tool(FunctionTool.from_defaults(fn=write), raises, log).call(table="t")
    assert output.is_error and len(log.entries) == 1
    assert "secret" not in output.content + json.dumps(log.entries)


def test_the_audited_gate_refuses_what_the_plain_one_does(made):
    def write(table: str) -> str:
        return "ok"

    source = FunctionTool.from_defaults(fn=write)
    with pytest.raises(TypeError):
        audited_tool(source, no_hard, None)  # type: ignore[arg-type]
    plain = gated_tool(source, no_hard).call(tabel="t")
    audited = audited_tool(source, no_hard, made[1]).call(tabel="t")
    assert plain.is_error and audited.is_error
    assert "unknown parameter(s) ['tabel']" in plain.content
    assert "unknown parameter(s) ['tabel']" in audited.content
