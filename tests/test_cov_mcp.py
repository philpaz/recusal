"""Refusals of the pure MCP pin kernel (``recusal.mcp``) left unproven by the main suites.

The kernel's promise is that a pin certifies exactly one reading of a configuration:
a launch source with a field of the wrong shape, a manifest a hand edit has made
contradictory, or an observation whose shape is off is refused with ``ValueError``
naming what is wrong, never trimmed, coerced or silently accepted. Each test below
hands the kernel one such input and asserts the refusal and its reason.
"""

import copy
import json

import pytest

from recusal.mcp import (
    McpObservation,
    build_manifest,
    diff_instructions,
    diff_observation,
    instructions_record,
    load_manifest,
    normalize_source,
)

HTTP = {"transport": "http", "url_template": "https://mcp.example/${TENANT}"}
STDIO = {"transport": "stdio", "command": "node"}
TOOL = {"name": "read_file", "description": "Read a file.", "inputSchema": {"type": "object"}}


# --- normalize_source: every field of the launch identity is shape-checked -----------


@pytest.mark.parametrize(
    "spec, reason",
    [
        pytest.param(
            dict(STDIO, args="--port 1"), "'args' must be a list of strings", id="args-str"
        ),
        pytest.param(
            dict(STDIO, args=["ok", 2]), "'args' must be a list of strings", id="args-int"
        ),
        pytest.param(dict(STDIO, cwd=7), "'cwd' must be a string or null", id="cwd-int"),
        pytest.param(
            {"transport": "http", "url_template": ""},
            "needs a nonempty string 'url_template'",
            id="url-empty",
        ),
        pytest.param(
            dict(HTTP, header_templates={"Authorization": 1}),
            "'header_templates' must map header names",
            id="header-value-int",
        ),
        pytest.param(
            dict(HTTP, header_templates={"": "x"}),
            "'header_templates' must map header names",
            id="header-name-empty",
        ),
        pytest.param(
            dict(HTTP, headers_helper_template=""),
            "'headers_helper_template' must be the command",
            id="helper-empty",
        ),
        pytest.param(
            dict(HTTP, headers_helper_template=["sh"]),
            "'headers_helper_template' must be the command",
            id="helper-list",
        ),
        pytest.param(
            dict(HTTP, oauth="client"), "'oauth' must be an object or null", id="oauth-str"
        ),
        pytest.param(
            dict(HTTP, oauth={"client_id": "a", "secret": "s"}),
            r"'oauth' carries unknown fields: \['secret'\]",
            id="oauth-unknown",
        ),
        pytest.param(
            dict(HTTP, oauth={"client_id": ""}),
            "'client_id' must be a nonempty string or null",
            id="client-id-empty",
        ),
        pytest.param(
            dict(HTTP, oauth={"auth_server_metadata_url_template": ""}),
            "'auth_server_metadata_url_template' must be a nonempty string",
            id="metadata-empty",
        ),
    ],
)
def test_a_malformed_source_field_is_refused_not_coerced(spec, reason):
    with pytest.raises(ValueError, match=reason):
        normalize_source(spec)


def test_instructions_that_are_not_a_string_are_refused():
    with pytest.raises(ValueError, match="must be a string or absent, got dict"):
        instructions_record(True, {"text": "hi"})


# --- load_manifest: a hand-edited or corrupt pin certifies nothing -------------------


def _manifest(**kwargs):
    return build_manifest({"srv": [TOOL]}, **kwargs)


def _load(tmp_path, data):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_manifest(str(path))


def test_a_valid_manifest_round_trips_through_the_loader(tmp_path):
    manifest = _manifest(sources={"srv": STDIO})
    assert _load(tmp_path, manifest) == manifest


def _edited(mutate, **kwargs):
    data = copy.deepcopy(_manifest(**kwargs))
    mutate(data)
    return data


def _set_server_name(data, name):
    data["servers"] = {name: data["servers"]["srv"]}


@pytest.mark.parametrize(
    "mutate, reason, kwargs",
    [
        pytest.param(
            lambda d: d.update(servers={}), "manifest has no servers", {}, id="no-servers"
        ),
        pytest.param(
            lambda d: _set_server_name(d, ""),
            "server name must be a nonempty string",
            {},
            id="server-name-empty",
        ),
        pytest.param(
            lambda d: d["servers"].update(srv=["not", "an", "object"]),
            "entry is not an object",
            {},
            id="entry-list",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(source={"transport": "carrier-pigeon"}),
            "manifest server 'srv': server source transport must be one of",
            {},
            id="source-invalid",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(source_fingerprint="sha256:" + "0" * 64),
            "source_fingerprint does not match the pinned source",
            {},
            id="fingerprint-mismatch",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(
                resolved_executable={"path": "/bin/node", "sha256": "sha256:" + "0" * 64}
            ),
            "a resolved_executable identity contradicts a external source",
            {},
            id="resolved-on-external",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(server_instructions={"observed": True}),
            "server_instructions needs a boolean 'present'",
            {},
            id="instructions-no-present",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(tools=["read_file"]),
            "has no tools object",
            {},
            id="tools-list",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"]["tools"].update({"": {}}),
            "pins a tool with a non-string/empty name",
            {},
            id="tool-name-empty",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"]["tools"]["read_file"].pop("fingerprint"),
            "has no fingerprint",
            {},
            id="tool-no-fingerprint",
        ),
        pytest.param(
            lambda d: d["servers"]["srv"]["tools"]["read_file"].update(fields=[]),
            "has a non-object 'fields' entry",
            {},
            id="fields-list",
        ),
    ],
)
def test_a_hand_edited_manifest_is_refused_with_its_reason(tmp_path, mutate, reason, kwargs):
    with pytest.raises(ValueError, match=reason):
        _load(tmp_path, _edited(mutate, **kwargs))


# --- the observation's own shape is validated before it is compared ------------------


@pytest.mark.parametrize(
    "fields, reason",
    [
        pytest.param({"catalog": ["srv"]}, "catalog must be a dict", id="catalog-list"),
        pytest.param({"catalog": {"": []}}, "catalog server name must be a nonempty", id="name"),
        pytest.param({"sources": ["srv"]}, "observation sources must be a dict or None", id="src"),
        pytest.param(
            {"instructions": {"": {"observed": False, "text": None}}},
            "observation instructions server name must be a nonempty string",
            id="instr-name",
        ),
        pytest.param(
            {"instructions": {"srv": {"observed": True, "text": 5}}},
            "'text' must be a string or None",
            id="instr-text-int",
        ),
        pytest.param(
            {"sources": {"srv": "node server.js"}},
            "source observation for server 'srv' must be an object, got str",
            id="source-str",
        ),
        pytest.param(
            {"resolved_executables": ["srv"]},
            "resolved_executables must be a dict or None",
            id="resolved-list",
        ),
        pytest.param(
            {"resolved_executables": {"": None}},
            "resolved_executables server name must be a nonempty",
            id="resolved-name",
        ),
    ],
)
def test_a_malformed_observation_is_refused_before_any_comparison(fields, reason):
    base = {"catalog": {"srv": [TOOL]}}
    base.update(fields)
    with pytest.raises(ValueError, match=reason):
        diff_observation(_manifest(), McpObservation(**base))


def test_a_source_that_is_not_an_object_is_refused():
    with pytest.raises(ValueError, match="a server source must be an object, got str"):
        normalize_source("node server.js")


@pytest.mark.parametrize(
    "catalog, kwargs, reason",
    [
        pytest.param({"srv": {"read_file": TOOL}}, {}, "tools must be a list", id="tools-dict"),
        pytest.param({"srv": [dict(TOOL, name="")]}, {}, "a tool name must be nonempty", id="name"),
        pytest.param(
            {"my.plugin": [TOOL]},
            {"runtime_modes": {"my.plugin": "claude_plugin"}},
            "must already use the callable-safe set",
            id="plugin-key",
        ),
    ],
)
def test_a_catalog_that_cannot_be_pinned_unambiguously_is_refused(catalog, kwargs, reason):
    with pytest.raises(ValueError, match=reason):
        build_manifest(catalog, **kwargs)


def test_a_pin_without_an_instructions_record_refuses_critically():
    [finding] = diff_instructions("srv", {}, True, "Use read_file.")
    assert (finding.check, finding.passed, finding.severity.value) == (
        "mcp_instructions_unpinned",
        False,
        "CRITICAL",
    )


def test_an_instruction_blind_observation_of_a_covered_pin_refuses():
    pinned = _manifest(instructions={"srv": "Use read_file."})["servers"]["srv"]
    [finding] = diff_instructions("srv", pinned, False, None)
    assert (finding.check, finding.passed) == ("mcp_instructions_unobserved", False)


def _rename_server(data, name):
    data["servers"] = {name: data["servers"]["srv"]}


@pytest.mark.parametrize(
    "mutate, reason",
    [
        pytest.param(
            lambda d: d.update(manifest_version=2), "manifest_version 2 predates", id="v2"
        ),
        pytest.param(
            lambda d: d["servers"]["srv"].update(server_instructions=None),
            "has no server_instructions record",
            id="instructions-none",
        ),
        pytest.param(
            lambda d: (
                d["servers"]["srv"].update(runtime={"mode": "claude_plugin"}),
                _rename_server(d, "my.srv"),
            ),
            "declares claude_plugin runtime but its key is not callable-safe",
            id="plugin-key",
        ),
    ],
)
def test_more_hand_edits_are_refused(tmp_path, mutate, reason):
    with pytest.raises(ValueError, match=reason):
        _load(tmp_path, _edited(mutate))


def test_a_malformed_resolved_executable_observation_is_refused():
    observation = McpObservation(
        catalog={"srv": [TOOL]}, resolved_executables={"srv": {"path": "/bin/node"}}
    )
    with pytest.raises(ValueError, match="resolved-executable observation for server 'srv'"):
        diff_observation(_manifest(), observation)
