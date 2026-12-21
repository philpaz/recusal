"""Refusals of ``recusal.mcp_fetch`` that the main suites leave unproven.

The module's contract: every irregularity in an observation raises
``McpFetchError`` (never an empty, clean-looking catalog), and every malformed
``.mcp.json`` entry raises ``ValueError`` before anything is launched. Each test
below drives one such irregularity through a scripted stdio server (or a config
file) and asserts the refusal, and its truthful reason, rather than a pass.
"""

import json
import sys
import time
from types import SimpleNamespace

import pytest

from recusal import mcp_fetch
from recusal.mcp_fetch import (
    McpFetchError,
    fetch_server_stdio,
    fetch_tools_stdio,
    resolve_executable_identity,
    servers_from_claude_config,
    split_command,
)

# A server driven by a JSON script: for each request method, a list of actions run on
# every request of that method. "send" writes the object with "__ID__" replaced by the
# request id, "raw" writes a literal line, "close_stdin" closes the read end of the
# server's stdin, "sleep" pauses. "on_start" actions run before any request is read.
SCRIPTED_SERVER = r"""
import json, os, sys, time

SCRIPT = json.load(open(sys.argv[1], encoding="utf-8"))

def run(actions, rid):
    for action in actions:
        if "send" in action:
            obj = dict(action["send"])
            if obj.get("id") == "__ID__":
                obj["id"] = rid
            sys.stdout.write(json.dumps(obj) + "\n")
            sys.stdout.flush()
        elif "raw" in action:
            sys.stdout.write(action["raw"] + "\n")
            sys.stdout.flush()
        elif "close_stdin" in action:
            os.close(0)
        elif "sleep" in action:
            time.sleep(action["sleep"])

run(SCRIPT.get("on_start", []), None)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, rid = msg.get("method"), msg.get("id")
    if rid is None:
        continue
    actions = SCRIPT.get(method)
    if actions is None:
        actions = [{"send": {"jsonrpc": "2.0", "id": "__ID__",
                             "error": {"code": -32601, "message": "Method not found"}}}]
    run(actions, rid)
"""

LEGACY_INIT = {
    "protocolVersion": "2025-06-18",
    "capabilities": {"tools": {}},
    "serverInfo": {"name": "scripted", "version": "0"},
}
TOOL = {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object"}}


def reply(result):
    return {"send": {"jsonrpc": "2.0", "id": "__ID__", "result": result}}


def modern_discover(**overrides):
    body = {
        "supportedVersions": ["2026-07-28"],
        "capabilities": {"tools": {}},
        "resultType": "complete",
    }
    body.update(overrides)
    return body


MODERN_REJECTION = {
    "send": {
        "jsonrpc": "2.0",
        "id": "__ID__",
        "error": {
            "code": -32022,
            "message": "Unsupported protocol version",
            "data": {"supported": ["2026-07-28"]},
        },
    }
}


@pytest.fixture()
def scripted(tmp_path):
    server = tmp_path / "scripted_server.py"
    server.write_text(SCRIPTED_SERVER, encoding="utf-8")

    def _command(script):
        path = tmp_path / "script.json"
        path.write_text(json.dumps(script), encoding="utf-8")
        # The base interpreter, not a venv's: on Windows a venv's python.exe is a launcher
        # that spawns the real interpreter and keeps its own copy of the stdin pipe, so
        # the server closing its stdin would not close the pipe. The server is stdlib only.
        return [getattr(sys, "_base_executable", sys.executable), str(server), str(path)]

    return _command


# --- command handling ---------------------------------------------------------------


def test_split_command_follows_posix_shell_rules_off_windows(monkeypatch):
    monkeypatch.setattr(mcp_fetch, "os", SimpleNamespace(name="posix"))
    assert split_command(r"server a\ b 'c d'") == ["server", "a b", "c d"]


def test_split_command_keeps_backslashes_on_windows(monkeypatch):
    monkeypatch.setattr(mcp_fetch, "os", SimpleNamespace(name="nt"))
    assert split_command(r'py C:\srv\server.py "x y"') == ["py", r"C:\srv\server.py", "x y"]


def test_an_unreadable_resolved_executable_is_refused_not_hashed(tmp_path):
    # a directory exists but is not a readable file: the identity cannot be observed
    with pytest.raises(McpFetchError, match="cannot read resolved executable"):
        resolve_executable_identity([str(tmp_path)])


def test_a_command_the_os_cannot_start_raises_a_fetch_error(tmp_path):
    with pytest.raises(McpFetchError, match="could not start MCP server"):
        fetch_tools_stdio([str(tmp_path)], timeout=10)


# --- the exchange ---------------------------------------------------------------------


def test_blank_lines_between_messages_are_ignored_not_refused(scripted):
    script = {
        "initialize": [{"raw": "   "}, reply(LEGACY_INIT)],
        "tools/list": [{"raw": ""}, reply({"tools": [TOOL]})],
    }
    assert [t["name"] for t in fetch_tools_stdio(scripted(script), timeout=30)] == ["read_file"]


def test_a_server_that_closes_its_stdin_is_refused_with_that_reason(scripted):
    # stdin is closed BEFORE the answer is written, so the client's next write
    # (notifications/initialized) is certain to meet a pipe with no reader
    script = {"initialize": [{"close_stdin": True}, reply(LEGACY_INIT), {"sleep": 30}]}
    with pytest.raises(McpFetchError, match="closed its stdin"):
        fetch_tools_stdio(scripted(script), timeout=5)


def test_an_answer_without_a_result_object_refuses(scripted):
    script = {"initialize": [reply(LEGACY_INIT)], "tools/list": [reply(["not", "an", "object"])]}
    with pytest.raises(McpFetchError, match="no result object for 'tools/list'"):
        fetch_tools_stdio(scripted(script), timeout=30)


def test_non_string_instructions_refuse_the_declaration(scripted):
    init = dict(LEGACY_INIT, instructions={"text": "not a string"})
    script = {"initialize": [reply(init)], "tools/list": [reply({"tools": [TOOL]})]}
    with pytest.raises(McpFetchError, match="non-string initialize instructions"):
        fetch_server_stdio(scripted(script), timeout=30)


def test_a_tools_result_without_a_tools_array_refuses(scripted):
    script = {"initialize": [reply(LEGACY_INIT)], "tools/list": [reply({"tools": {"x": TOOL}})]}
    with pytest.raises(McpFetchError, match="has no 'tools' array"):
        fetch_tools_stdio(scripted(script), timeout=30)


def test_a_catalog_past_max_tools_refuses(scripted, monkeypatch):
    monkeypatch.setattr(mcp_fetch, "MAX_TOOLS", 2)
    tools = [dict(TOOL, name=f"t{i}") for i in range(3)]
    script = {"initialize": [reply(LEGACY_INIT)], "tools/list": [reply({"tools": tools})]}
    with pytest.raises(McpFetchError, match="more than 2 tools"):
        fetch_tools_stdio(scripted(script), timeout=30)


def test_endless_pagination_refuses_after_one_hundred_pages(scripted):
    script = {
        "initialize": [reply(LEGACY_INIT)],
        "tools/list": [reply({"tools": [TOOL], "nextCursor": "more"})],
    }
    with pytest.raises(McpFetchError, match="paginated past 100 pages"):
        fetch_tools_stdio(scripted(script), timeout=30)


def test_a_discovery_with_a_malformed_supported_versions_list_refuses(scripted):
    script = {
        "initialize": [MODERN_REJECTION],
        "server/discover": [reply(modern_discover(supportedVersions="2026-07-28"))],
    }
    with pytest.raises(McpFetchError, match="no supportedVersions list of strings"):
        fetch_server_stdio(scripted(script), timeout=30)


def test_a_modern_tools_page_without_result_type_refuses(scripted):
    # discovery is complete, the page is not: the modern revision requires the field on
    # every result, so the default "complete" a legacy result enjoys does not apply
    script = {
        "initialize": [MODERN_REJECTION],
        "server/discover": [reply(modern_discover())],
        "tools/list": [reply({"tools": [TOOL]})],
    }
    with pytest.raises(McpFetchError, match="tools/list result has no resultType 'complete'"):
        fetch_server_stdio(scripted(script), timeout=30)


# --- the observation deadline, on a controlled clock ---------------------------------


class _SteppingClock:
    """``time.monotonic`` stand-in that advances ``step`` seconds per call, so the
    order of deadline checks inside ``_await`` is exercised deterministically."""

    def __init__(self, step):
        self.now = 0.0
        self.step = step

    def monotonic(self):
        value = self.now
        self.now += self.step
        return value


def test_a_chatty_server_cannot_hold_the_observer_past_the_observation_deadline(
    scripted, monkeypatch
):
    # Calls: deadline=0+45, send join, request deadline, loop check (30), remaining
    # (40 -> 5 real seconds to receive a notification), loop check (50 >= 45). The
    # server never stops talking, so the wait itself never runs out: only the check
    # at the top of the loop can end the observation with the deadline's reason.
    monkeypatch.setattr(mcp_fetch, "time", _SteppingClock(10.0))
    notify = {"send": {"jsonrpc": "2.0", "method": "notifications/message"}}
    script = {"on_start": [notify, {"sleep": 0.2}] * 50, "initialize": [{"sleep": 30}]}
    started = time.monotonic()
    with pytest.raises(McpFetchError, match="observation exceeded 45"):
        fetch_tools_stdio(scripted(script), timeout=100, observation_timeout=45)
    assert time.monotonic() - started < 20


def test_an_already_spent_wait_is_a_timeout_refusal_not_a_crash(scripted, monkeypatch):
    # Calls: deadline=0+35, send join, request deadline, loop check (30 < 35), remaining
    # (35 - 40 < 0): the wait must refuse, not hand queue.get a negative timeout.
    monkeypatch.setattr(mcp_fetch, "time", _SteppingClock(10.0))
    script = {"initialize": [{"sleep": 30}]}
    with pytest.raises(McpFetchError, match="timed out after 100s waiting for 'initialize'"):
        fetch_tools_stdio(scripted(script), timeout=100, observation_timeout=35)


# --- .mcp.json entries the parser must refuse before any launch ----------------------


def _config(tmp_path, entry):
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"srv": entry}}), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize(
    "entry, reason",
    [
        pytest.param({"type": 7, "command": "node"}, "'type' must be a string", id="type-int"),
        pytest.param({"type": "http"}, r"\(http\) needs a string 'url'", id="url-missing"),
        pytest.param({"type": "sse", "url": ""}, r"\(sse\) needs a string 'url'", id="url-empty"),
        pytest.param(
            {"type": "http", "url": "https://x", "headers": {"Authorization": 5}},
            "'headers' must map header names to strings",
            id="header-value-int",
        ),
        pytest.param(
            {"type": "http", "url": "https://x", "headers": {"": "v"}},
            "'headers' must map header names to strings",
            id="header-name-empty",
        ),
        pytest.param(
            {"type": "http", "url": "https://x", "headersHelper": ""},
            "must be a command string",
            id="helper-empty",
        ),
        pytest.param(
            {"type": "http", "url": "https://x", "headersHelper": ["sh"]},
            "must be a command string",
            id="helper-list",
        ),
        pytest.param(
            {"type": "http", "url": "https://x", "oauth": "client"},
            "'oauth' must be an object",
            id="oauth-string",
        ),
        pytest.param(
            {"type": "sse", "url": "https://x", "oauth": {"clientId": "a", "secret": "s"}},
            r"'oauth' carries unclassified fields: \['secret'\]",
            id="oauth-unknown-field",
        ),
        pytest.param(
            {"type": "grpc", "command": "node"}, "unsupported type 'grpc'", id="type-grpc"
        ),
        pytest.param(
            {"command": "node", "headersHelper": "sh -c x"},
            r"cannot classify: \['headersHelper'\]",
            id="stdio-unknown-field",
        ),
        pytest.param({"command": "node", "cwd": 3}, "'cwd' must be a string", id="cwd-int"),
    ],
)
def test_a_malformed_config_entry_is_refused_before_launch(tmp_path, entry, reason):
    with pytest.raises(ValueError, match=reason):
        servers_from_claude_config(_config(tmp_path, entry), base_env={})
