"""What the OpenAI SDK hands a loop the application owns, pinned so a new SDK release
cannot change it quietly.

`tests/test_openai_responses_gate.py` proves the gate's behavior. This file pins the SDK
surface that behavior depends on: where the function calls are in a `Response` and in a
`ChatCompletion`, the fields of each the gate reads (the call's id, its name, its
arguments, its `namespace` and `status`, the response's `status`, the choice's
`finish_reason`, the legacy `function_call` field), and the item types the gate names.
And it pins what the gate tells the kernel about how a tool is called: on this path the
SDK hands a function call over as data, its arguments one text, and runs nothing, so the
one call of a tool is the gate's own, by keyword. An ungated dispatch is the negative
control, so a probe that stopped observing anything would fail rather than pass.

The SDK also ships a runner of its own that calls registered functions itself
(`openai.lib.responses_tool_runner`). That is another path, which this gate is not on:
its page says so, and this file pins that the runner is there and how it calls, so the
sentence stays true.

It runs in the pinned CI jobs (the exact version the README names) and weekly against
the newest SDK in `.github/workflows/compat.yml`. A failure there means an SDK release
changed what the gate can see; STABILITY.md says what happens next.
"""

import importlib.util
import inspect
import json
import sys
import typing
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "openai_responses_gate.py"

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 10), reason="the OpenAI SDK requires Python 3.10+"
)


@pytest.fixture(scope="module")
def ex():
    pytest.importorskip("openai", reason="the OpenAI SDK is not installed")
    spec = importlib.util.spec_from_file_location("recusal_openai_api_compat_example", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _literals(annotation):
    """Every literal value an annotation admits, through ``Optional`` and unions."""
    found = set()
    for part in typing.get_args(annotation):
        if isinstance(part, (str, bool, int)) and part is not None:
            found.add(part)
        else:
            found |= _literals(part)
    return found


def test_a_function_call_reaches_the_loop_as_data_with_its_arguments_as_one_text(ex):
    from openai.types.chat.chat_completion_message_function_tool_call import Function
    from openai.types.responses import ResponseFunctionToolCall

    assert ResponseFunctionToolCall.model_fields["arguments"].annotation is str
    assert Function.model_fields["arguments"].annotation is str
    text = json.dumps({"sql": "SELECT 1"})
    (item,) = ex.response_with([ex.function_call("run_sql", text, "c1")]).output
    assert type(item) is ResponseFunctionToolCall
    assert (item.type, item.call_id, item.name, item.arguments) == (
        "function_call",
        "c1",
        "run_sql",
        text,
    )
    assert not callable(item) and not callable(item.arguments)
    completion = ex.completion_with([ex.tool_call("run_sql", text, "c1")])
    (call,) = completion.choices[0].message.tool_calls
    assert (call.type, call.id, call.function.name, call.function.arguments) == (
        "function",
        "c1",
        "run_sql",
        text,
    )
    assert type(call.function) is Function and not callable(call.function)


def test_the_fields_the_gate_reads_exist_with_the_values_it_names(ex):
    from openai.types.chat.chat_completion import Choice
    from openai.types.chat.chat_completion_message import ChatCompletionMessage
    from openai.types.responses import Response, ResponseFunctionToolCall

    gate = sys.modules["recusal_openai._gate"]
    fields = ResponseFunctionToolCall.model_fields
    assert {"arguments", "call_id", "name", "namespace", "status", "type"} <= set(fields)
    assert {"completed", "in_progress", "incomplete"} <= _literals(fields["status"].annotation)
    statuses = _literals(Response.model_fields["status"].annotation)
    assert {"completed", "failed", "in_progress", "cancelled", "queued", "incomplete"} <= statuses
    assert gate._FUNCTION_CALL_FINISHED == {None, "completed"}
    reasons = _literals(Choice.model_fields["finish_reason"].annotation)
    assert gate._CHAT_FINISHED <= reasons and {"length", "content_filter"} <= reasons
    assert {"function_call", "tool_calls"} <= set(ChatCompletionMessage.model_fields)


def test_the_item_types_the_gate_names_are_the_sdks(ex):
    from openai.types.responses import ResponseOutputItem

    gate = sys.modules["recusal_openai._gate"]
    types = set()
    for model in typing.get_args(typing.get_args(ResponseOutputItem)[0]):
        types |= _literals(model.model_fields["type"].annotation)
    assert {"function_call", "custom_tool_call", "mcp_approval_request"} <= types
    assert gate.PASSIVE_OUTPUT_TYPES <= types
    assert gate.HOSTED_RECORD_TYPES <= types


def test_the_gate_answers_under_the_calls_own_id_and_ungated_the_tool_runs(ex):
    ex.EXECUTED.clear()
    response = ex.response_with([ex.function_call("run_sql", {"sql": "DELETE FROM t"}, "c1")])
    (ungated,) = ex.dispatch_ungated(response, ex.TOOLS)
    assert ungated["call_id"] == "c1" and ex.EXECUTED  # the negative control
    ex.EXECUTED.clear()

    def deny(name, tool_input):
        from recusal import Finding

        return [Finding.fail("probe", severity="CRITICAL", message="refused by the probe")]

    (answer,) = ex.gate_function_calls(response, ex.TOOLS, deny)
    assert answer["type"] == "function_call_output" and answer["call_id"] == "c1"
    assert "refused by the probe" in answer["output"] and ex.EXECUTED == []
    completion = ex.completion_with([ex.tool_call("run_sql", {"sql": "DELETE FROM t"}, "c2")])
    (answer,) = ex.gate_tool_calls(completion, ex.TOOLS, deny)
    assert answer["role"] == "tool" and answer["tool_call_id"] == "c2"
    assert "refused by the probe" in answer["content"] and ex.EXECUTED == []


def test_the_sdks_own_runner_is_another_path_which_calls_with_one_dict(ex):
    """The SDK's runner of registered functions is not what this gate is on. It is
    there, and it calls a registered function's ``execute`` with the decoded arguments
    as one dict, by position: another call style than the gate's own call of a tool."""
    from openai.lib import responses_tool_runner as runner

    assert inspect.isclass(runner.ResponsesToolRunner)
    assert "execute" in runner.RegisteredFunction.__dataclass_fields__
    source = inspect.getsource(runner)
    assert "invoke(function.execute, arguments," in source
    gate = Path(sys.modules["recusal_openai._gate"].__file__).read_text(encoding="utf-8")
    assert "responses_tool_runner" not in gate and "ToolRunner" not in gate
