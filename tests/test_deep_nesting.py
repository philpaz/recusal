"""JSON nested too deeply for the parser is refused like any other unreadable input.

``json.loads`` raises ``RecursionError`` on input nested past what it can read, and
``RecursionError`` is not a ``ValueError``. Every reader of a file an operator supplies
caught ``ValueError`` only, so up to 0.18.0 such a file ended ``recusal verdict``,
``recusal audit verify`` and the ``recusal mcp`` commands with a traceback and exit 1
(which for ``verdict`` means RETRY), and the library readers raised ``RecursionError``
where their contract says they report a problem or raise ``ValueError``. The PreToolUse
hook already denied such an event; these tests hold every other reader to the same.

The commands that promise exit 2 for unreadable input are run as real processes too, so
"no traceback" is checked on the stream a traceback would be written to.

How deep is too deep is the interpreter's, and from Python 3.14 the stack's: on Linux a
file of 100,000 ``[`` is too deep for 3.13 and is read to its end by 3.14 and 3.15. So no
depth is written here. ``nesting.too_deep()`` finds one the parser refuses on the
interpreter that runs the tests, and the sweep at the end looks for the limit itself.
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import nesting
import pytest

from recusal import Finding, compute_verdict
from recusal import __main__ as cli
from recusal.__main__ import (
    GATE_FILENAME,
    audit_verify_command,
    doctor_command,
    doctor_findings,
    init,
    mcp_pin_command,
    mcp_verify_command,
    merge_settings,
    repair_launcher,
    verdict_command,
)
from recusal.audit import (
    AuditFramingError,
    AuditIntegrityError,
    AuditLog,
    load,
    verify,
    verify_file,
)
from recusal.authorization import DecisionReceipt
from recusal.claude_code import run_pretooluse_hook
from recusal.mcp import load_manifest, manifest_policy
from recusal.mcp_fetch import servers_from_claude_config

ROOT = Path(__file__).resolve().parents[1]

#: The bound on settings that ``init`` and the launcher repair write back, and the walk
#: that measures them. Read by name so that this file still loads, and its tests fail one
#: by one, beside a kernel that has neither (0.18.0).
SETTINGS_MAX_DEPTH = getattr(cli, "SETTINGS_MAX_DEPTH", 1_000)
_nests_deeper_than = getattr(cli, "_nests_deeper_than", None)

#: Deeper than the parser reads on this interpreter and this stack: a complete JSON value,
#: and the same nesting cut off before it closes. Where the parser refuses none of the
#: depths tried, the tests that need one are skipped and say why.
TOO_DEEP = nesting.too_deep()
CLOSED = "[" * (TOO_DEEP or 1) + "]" * (TOO_DEEP or 1)
OPEN = "[" * (TOO_DEEP or 1)
needs_a_depth_the_parser_refuses = pytest.mark.skipif(TOO_DEEP is None, reason=nesting.SKIP_REASON)


def SHAPES(test):
    shapes = pytest.mark.parametrize("deep", [CLOSED, OPEN], ids=["closed", "open"])
    return needs_a_depth_the_parser_refuses(shapes(test))


def test_the_depth_these_tests_use_is_one_the_parser_refuses_here():
    """Without this every test below could pass on input the parser simply read. Where
    the parser refuses no depth tried, the tests that need one are skipped; under CI that
    is a failure here, so a runner that reads every depth cannot turn them into skips on
    a run that still reads as passed."""
    if TOO_DEEP is None:
        if os.environ.get("CI"):
            pytest.fail(nesting.SKIP_REASON + "; under CI the tests that need one must run")
        pytest.skip(nesting.SKIP_REASON)
    for text in (CLOSED, OPEN):
        with pytest.raises(RecursionError):
            json.loads(text)


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _cli(*args, stdin=None):
    """Run ``python -m recusal`` as a process: its exit code, stdout and stderr."""
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "recusal", *args],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(ROOT),
        timeout=120,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _run(command, *args, **kwargs):
    out = io.StringIO()
    code = command(*args, stdout=out, **kwargs)
    return code, out.getvalue()


def _failed_closed(text):
    payload = json.loads(text)
    assert payload["failed_closed"] is True, payload
    assert payload["decision"] == "FAIL" and payload["exit_code"] == 2, payload
    assert set(payload) == {"decision", "exit_code", "failed_closed", "message"}, payload
    return payload["message"]


def _log(tmp_path, name="audit.jsonl", entries=2):
    path = str(tmp_path / name)
    log = AuditLog(path)
    for index in range(entries):
        log.append(compute_verdict([Finding.ok("check")]), action={"tool": f"t{index}"})
    return path


# --- recusal verdict ---------------------------------------------------------------------


@SHAPES
def test_verdict_fails_closed_on_a_findings_file_nested_too_deeply(tmp_path, deep):
    path = _write(tmp_path, "deep.json", deep)

    code, out, err = _cli("verdict", path)
    assert code == 2, (code, out[:200], err[-400:])
    assert out == "FAIL (failed closed) - findings are nested too deeply to parse\n"
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]

    code, out, err = _cli("verdict", path, "--json")
    assert code == 2, (code, out[:200], err[-400:])
    assert _failed_closed(out) == "findings are nested too deeply to parse"
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]


@SHAPES
def test_verdict_fails_closed_on_stdin_nested_too_deeply(deep):
    code, out, err = _cli("verdict", "-", stdin=deep)
    assert code == 2, (code, out[:200], err[-400:])
    assert out == "FAIL (failed closed) - findings are nested too deeply to parse\n"
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]

    code, out = _run(verdict_command, "-", as_json=True, stdin=io.StringIO(deep))
    assert code == 2
    assert _failed_closed(out) == "findings are nested too deeply to parse"


@needs_a_depth_the_parser_refuses
def test_verdict_fails_closed_where_only_one_finding_nests_too_deeply(tmp_path):
    findings = '[{"check": "c", "status": "pass", "evidence": {"k": ' + CLOSED + "}}]"
    path = _write(tmp_path, "findings.json", findings)
    for lenient in (False, True):
        code, out = _run(verdict_command, path, lenient=lenient)
        assert code == 2
        assert out == "FAIL (failed closed) - findings are nested too deeply to parse\n"


# --- recusal audit verify, and the library's readers of a log ----------------------------


def _with_deep_line(tmp_path, deep, where):
    """A two-entry log with one line of nesting put ``where`` says, and that line's number."""
    path = _log(tmp_path)
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if where == "middle":
        lines.insert(1, deep)
        number = 2
    else:
        lines.append(deep)
        number = 3
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, number


@SHAPES
@pytest.mark.parametrize("where", ["middle", "end"])
def test_audit_verify_reports_a_line_nested_too_deeply_as_a_broken_log(tmp_path, deep, where):
    path, number = _with_deep_line(tmp_path, deep, where)
    named = (
        f"1 nonblank line(s) are nested too deeply to parse (line {number}) - "
        "a line this verifier cannot read is not a verified entry"
    )

    code, out, err = _cli("audit", "verify", path)
    assert code == 1, (code, out[:300], err[-400:])
    assert out.startswith("BROKEN - 2 entries\n"), out[:300]
    assert f"  {named}\n" in out, out[:600]
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]

    code, out, err = _cli("audit", "verify", path, "--json")
    assert code == 1, (code, out[:300], err[-400:])
    payload = json.loads(out)
    assert set(payload) == {"intact", "entries", "head", "problems", "exit_code"}
    assert payload["intact"] is False and payload["exit_code"] == 1
    assert payload["entries"] == 2 and named in payload["problems"]
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]

    # the library's strict verifier says the same thing and does not raise
    # (the entries it could read are in sequence, so the unread line is the one problem)
    assert verify_file(path) == (False, [named])
    assert payload["problems"] == [named]


@SHAPES
def test_audit_verify_reports_a_log_that_is_only_such_a_line(tmp_path, deep):
    path = _write(tmp_path, "audit.jsonl", deep + "\n")
    code, out = _run(audit_verify_command, path, as_json=True)
    payload = json.loads(out)
    assert code == 1 and payload["exit_code"] == 1 and payload["intact"] is False
    assert payload["entries"] == 0
    assert payload["problems"] == [
        "1 nonblank line(s) are nested too deeply to parse (line 1) - "
        "a line this verifier cannot read is not a verified entry"
    ]
    assert verify_file(path) == (False, payload["problems"])


@needs_a_depth_the_parser_refuses
def test_verify_file_names_the_first_five_such_lines(tmp_path):
    path = _write(tmp_path, "audit.jsonl", (CLOSED + "\n") * 7)
    intact, problems = verify_file(path)
    assert intact is False
    assert problems == [
        "7 nonblank line(s) are nested too deeply to parse (line 1, 2, 3, 4, 5, ...) - "
        "a line this verifier cannot read is not a verified entry"
    ]


@SHAPES
@pytest.mark.parametrize("where", ["middle", "end"])
def test_the_tolerant_readers_skip_a_line_nested_too_deeply(tmp_path, deep, where):
    clean = load(_log(tmp_path, "clean.jsonl"))
    path, _ = _with_deep_line(tmp_path, deep, where)

    # ``load`` skips it as it skips a line that is not JSON, and keeps the entries
    entries = load(path)
    assert [e["seq"] for e in entries] == [0, 1]
    assert [e["action"] for e in entries] == [e["action"] for e in clean]

    # a log opened on the file resumes from the entries it can read, both ways
    assert AuditLog(path).last_hash == entries[-1]["hash"]
    assert len(AuditLog(path).entries) == 2
    assert AuditLog(path, resume="tail").last_hash == entries[-1]["hash"]

    # a log asked to verify on open refuses, with the verifier's problem
    with pytest.raises(AuditIntegrityError, match="nested too deeply to parse"):
        AuditLog(path, verify_on_open=True)

    # and an append extends the chain from the last entry that was read
    written = AuditLog(path, resume="tail").append(compute_verdict([Finding.ok("check")]))
    assert written["seq"] == 2 and written["prev_hash"] == entries[-1]["hash"]
    assert [e["seq"] for e in load(path)] == [0, 1, 2]


@SHAPES
def test_append_refuses_an_unterminated_final_line_nested_too_deeply(tmp_path, deep):
    path = _log(tmp_path)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(deep)  # no line terminator after it
    before = Path(path).read_bytes()
    with pytest.raises(AuditFramingError) as caught:
        AuditLog(path, resume="tail").append(compute_verdict([Finding.ok("check")]))
    assert caught.value.length == len(deep)
    assert caught.value.offset == len(before) - len(deep)
    assert Path(path).read_bytes() == before  # nothing was written


# --- recusal mcp pin, recusal mcp verify, and the readers behind them ---------------------


def _pinned(tmp_path):
    catalog = {"srv": [{"name": "t", "description": "d", "inputSchema": {"type": "object"}}]}
    source = _write(tmp_path, "catalog.json", json.dumps(catalog))
    manifest = str(tmp_path / "mcp-manifest.json")
    code, _ = _run(mcp_pin_command, manifest, from_file=source)
    assert code == 0
    return manifest, source


@SHAPES
def test_mcp_pin_from_fails_closed_and_writes_nothing(tmp_path, deep):
    source = _write(tmp_path, "deep.json", deep)
    manifest = str(tmp_path / "mcp-manifest.json")
    told = f"could not observe the catalog: {source} is nested too deeply to parse"

    code, out = _run(mcp_pin_command, manifest, from_file=source)
    assert code == 2 and out == f"FAIL (failed closed) - {told}\n"
    code, out = _run(mcp_pin_command, manifest, from_file=source, server="srv", as_json=True)
    assert code == 2 and _failed_closed(out) == told
    assert not os.path.exists(manifest)

    code, out, err = _cli("mcp", "pin", "--from", source, "--out", manifest)
    assert code == 2, (code, out[:300], err[-400:])
    assert out.startswith("FAIL (failed closed) - could not observe the catalog: ")
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]
    assert not os.path.exists(manifest)


@SHAPES
def test_mcp_pin_claude_config_fails_closed_and_launches_nothing(tmp_path, deep):
    config = _write(tmp_path, ".mcp.json", deep)
    manifest = str(tmp_path / "mcp-manifest.json")
    told = f"{config} is nested too deeply to parse"

    # without the approval the configuration is read first, and that read fails closed
    code, out = _run(mcp_pin_command, manifest, claude_config=config)
    assert code == 2
    assert out == f"FAIL (failed closed) - could not read the configuration: {told}\n"
    code, out = _run(mcp_pin_command, manifest, claude_config=config, as_json=True)
    assert code == 2
    assert _failed_closed(out) == f"could not read the configuration: {told}"
    # the approval changes nothing: the file is read before anything could be launched
    code, out = _run(
        mcp_pin_command, manifest, claude_config=config, approve_server_launch=True, as_json=True
    )
    assert code == 2
    assert _failed_closed(out) == f"could not read the configuration: {told}"
    assert not os.path.exists(manifest)

    with pytest.raises(ValueError, match="is nested too deeply to parse"):
        servers_from_claude_config(config)


@SHAPES
def test_mcp_verify_fails_closed_on_a_manifest_nested_too_deeply(tmp_path, deep):
    _, source = _pinned(tmp_path)
    manifest = _write(tmp_path, "deep-manifest.json", deep)
    told = (
        f"no usable manifest at {manifest!r} (manifest is nested too deeply to parse) - "
        "run `recusal mcp pin`"
    )

    code, out = _run(mcp_verify_command, manifest, from_file=source)
    assert code == 2 and out == f"FAIL (failed closed) - {told}\n"
    code, out = _run(mcp_verify_command, manifest, from_file=source, as_json=True)
    assert code == 2 and _failed_closed(out) == told

    code, out, err = _cli("mcp", "verify", "--manifest", manifest, "--from", source)
    assert code == 2, (code, out[:300], err[-400:])
    assert out.startswith("FAIL (failed closed) - no usable manifest at ")
    assert "Traceback" not in err and "RecursionError" not in err, err[-400:]

    with pytest.raises(ValueError, match="^manifest is nested too deeply to parse$"):
        load_manifest(manifest)


@SHAPES
def test_mcp_verify_fails_closed_on_an_observation_nested_too_deeply(tmp_path, deep):
    manifest, _ = _pinned(tmp_path)
    source = _write(tmp_path, "deep.json", deep)
    told = f"could not observe the catalog: {source} is nested too deeply to parse"

    code, out = _run(mcp_verify_command, manifest, from_file=source, as_json=True)
    assert code == 2 and _failed_closed(out) == told
    code, out = _run(mcp_verify_command, manifest, claude_config=source, as_json=True)
    assert code == 2 and _failed_closed(out) == told


@needs_a_depth_the_parser_refuses
def test_mcp_pin_update_replaces_a_manifest_nested_too_deeply(tmp_path):
    """An existing manifest that does not parse holds no scope claim to compare, and
    ``--update`` replaces it whole; one nested too deeply is replaced the same way."""
    _, source = _pinned(tmp_path)
    manifest = _write(tmp_path, "existing.json", CLOSED)
    code, out = _run(mcp_pin_command, manifest, from_file=source)
    assert code == 2 and "exists with different content" in out
    code, out = _run(mcp_pin_command, manifest, from_file=source, update=True, as_json=True)
    assert code == 0, out
    assert json.loads(out)["scope_change"] is None
    assert load_manifest(manifest)["servers"].keys() == {"srv"}


@SHAPES
def test_the_manifest_policy_refuses_and_does_not_raise(tmp_path, deep):
    manifest = _write(tmp_path, "deep-manifest.json", deep)
    asked = []
    policy = manifest_policy(manifest, policy=lambda name, tool_input: asked.append(name) or [])
    for _ in range(2):  # a failed parse is never cached: it refuses on every call
        findings = policy("mcp__srv__t", {})
        assert [f.check for f in findings] == ["mcp_manifest_unavailable"]
        assert findings[0].passed is False and findings[0].severity.value == "CRITICAL"
        assert "manifest is nested too deeply to parse" in findings[0].message
    assert asked == []  # the wrapped policy is not reached
    assert policy.get_control_identity() == {"manifest_sha256": None}


# --- a decision receipt -------------------------------------------------------------------


@SHAPES
def test_a_receipt_document_nested_too_deeply_is_a_value_error(deep):
    with pytest.raises(ValueError, match="^not a receipt document: nested too deeply to parse$"):
        DecisionReceipt.from_json(deep)


def test_a_receipt_body_the_parser_reads_and_the_walk_cannot_is_a_value_error():
    """Nesting shallow enough to parse can still be deeper than the walk that freezes
    the body can follow; that is refused as a malformed body, by one name or the other."""
    depth = sys.getrecursionlimit()
    nested = "[" * depth + "]" * depth
    document = '{"body": {"k": ' + nested + '}, "digest": "' + "a" * 64 + '"}'
    with pytest.raises(ValueError, match="nested too deeply to (parse|read)$"):
        DecisionReceipt.from_json(document)


# --- settings.json: init, the launcher repair and doctor ----------------------------------


@SHAPES
def test_settings_nested_too_deeply_are_unparseable_to_init_repair_and_doctor(tmp_path, deep):
    assert merge_settings(deep, launcher="posix") == (None, "unparseable")

    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    settings = project / ".claude" / "settings.json"
    settings.write_text(deep, encoding="utf-8")

    code, out = _run(init, str(project))
    assert code == 1 and f"REFUSING to edit {settings} (unparseable)" in out
    code, out = _run(repair_launcher, str(project))
    assert code == 1 and out == f"REFUSING to edit {settings} (unparseable); fix it by hand\n"
    assert settings.read_text(encoding="utf-8") == deep  # left untouched by both

    registered = [f for f in doctor_findings(str(project)) if f.check == "hook_registered"]
    assert len(registered) == 1 and registered[0].passed is False
    assert registered[0].message == f"{settings} does not parse, so no hook in it is registered"
    code, out = _run(doctor_command, str(project), as_json=True)
    assert code == 2 and json.loads(out)["decision"] == "FAIL"


# --- the hook, which already refused: the model for the rest ------------------------------


@SHAPES
def test_the_hook_denies_an_event_nested_too_deeply(deep):
    out = io.StringIO()
    result = run_pretooluse_hook(lambda name, tool_input: [], stdin=io.StringIO(deep), stdout=out)
    assert result is not None
    decision = result["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert "malformed PreToolUse event" in decision["permissionDecisionReason"]


# --- a gate that records to a log holding such a line -------------------------------------


def _hook_with_log(path, resume):
    """One PreToolUse event through a hook that allows on a pass and records to ``path``."""
    event = json.dumps({"tool_name": "Read", "tool_input": {"file_path": "notes.txt"}})
    out = io.StringIO()
    result = run_pretooluse_hook(
        lambda name, tool_input: [Finding.ok("check")],
        allow_on_pass=True,
        audit=AuditLog(path, resume=resume),
        stdin=io.StringIO(event),
        stdout=out,
    )
    return None if result is None else result["hookSpecificOutput"]["permissionDecision"]


@needs_a_depth_the_parser_refuses
@pytest.mark.parametrize("resume", ["tail", "full"])
def test_a_gate_recording_to_a_log_treats_such_a_line_as_it_treats_one_that_is_not_json(
    tmp_path, resume
):
    """A consequence of skipping, stated in the changelog: on 0.18.0 a log holding a
    terminated line nested too deeply made ``AuditLog(path)`` raise, so a gate that opens
    one refused every call. Now that line is skipped, which is what a terminated line
    that is not JSON always was: the gate records and allows. What still refuses is
    unchanged: an unterminated final line, and a log opened with ``verify_on_open``."""
    decisions = {}
    for name, line in (("deep", CLOSED), ("garbage", "{not json")):
        path = _log(tmp_path, f"{name}.jsonl")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + chr(10))
        decisions[name] = _hook_with_log(path, resume)
        entries = load(path)
        assert [e["seq"] for e in entries] == [0, 1, 2]  # the decision is on record
        assert verify_file(path)[0] is False  # and the verifier still reports the log
        with pytest.raises(AuditIntegrityError):
            AuditLog(path, verify_on_open=True)
    assert decisions == {"deep": "allow", "garbage": "allow"}

    # an unterminated final line still refuses the call, deep or not
    for name, line in (("deep-open", CLOSED), ("garbage-open", "{not json")):
        path = _log(tmp_path, f"{name}.jsonl")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
        assert _hook_with_log(path, resume) == "deny", name


# --- around the interpreter's own limit ---------------------------------------------------

#: How deep is too deep is the interpreter's limit and differs between interpreters, so
#: the readers are also called at depths on both sides of it. What is held at every one:
#: an answer the reader's contract allows, and no ``RecursionError``.
DEPTHS = [100, 300, 500, 700, 900, 950, 1_000, 1_100, 1_500, 2_000, 2_500, 3_000, 5_000, 30_000]


#: Settings this far down are written back on every interpreter the kernel supports, from
#: under a test's own frames: up to Python 3.12 the encoder that indents stops at the
#: recursion limit, a little short of ``SETTINGS_MAX_DEPTH``, and how short moves with
#: the caller. Between this and the bound either answer is allowed; past the bound, one.
SETTINGS_SURELY_WRITTEN = 700


def _settings_readers(tmp_path, nested, depth):
    """``init``, the launcher repair and ``doctor`` on a ``settings.json`` that is
    ``nested`` alone, that holds it under a key, and that holds it under a key beside a
    ``PreToolUse`` list. Only the last is one the repair edits: without such a list it
    answers "no PreToolUse hooks registered" before it writes anything, on 0.18.0 too."""
    texts = (
        (nested, depth, False),
        ('{"zz": ' + nested + "}", depth + 1, False),
        ('{"hooks": {"PreToolUse": []}, "zz": ' + nested + "}", depth + 1, True),
    )
    for index, (settings_text, levels, repairable) in enumerate(texts):
        status = merge_settings(settings_text, launcher="posix")[1]
        assert status in ("merged", "unparseable", "unexpected-shape")
        if index:
            assert status != "unexpected-shape"
            if levels > SETTINGS_MAX_DEPTH:
                assert status == "unparseable"
            if levels <= SETTINGS_SURELY_WRITTEN:
                assert status == "merged"
        project = tmp_path / f"project{index}"
        (project / ".claude").mkdir(parents=True)
        settings = project / ".claude" / "settings.json"
        settings.write_text(settings_text, encoding="utf-8")

        code, out = _run(repair_launcher, str(project))
        written = settings.read_text(encoding="utf-8")
        if not repairable:
            assert code == 1 and written == settings_text
        elif levels > SETTINGS_MAX_DEPTH:
            assert code == 1 and written == settings_text
            assert out == f"REFUSING to edit {settings} (unparseable); fix it by hand\n"
        elif levels <= SETTINGS_SURELY_WRITTEN:
            assert code == 0 and GATE_FILENAME in written and written != settings_text
        else:
            assert code in (0, 1) and (code == 0 or written == settings_text)
        settings.write_text(settings_text, encoding="utf-8")

        code, out = _run(init, str(project))
        assert code in (0, 1)
        if code == 1:
            assert "REFUSING to edit" in out and "Add this PreToolUse entry by hand" in out
            assert settings.read_text(encoding="utf-8") == settings_text
        if index and levels > SETTINGS_MAX_DEPTH:
            assert code == 1
        code, out = _run(repair_launcher, str(project))
        assert code in (0, 1)
        code, out = _run(doctor_command, str(project), as_json=True)
        assert code in (0, 1, 2) and json.loads(out)["exit_code"] == code


def _call_every_reader(tmp_path, depth, shape="list", settings_too=True):
    """Every reader, on input nested ``depth`` levels in ``shape``. Each answer is one
    the reader's contract allows whether or not the nesting was read. The readers of
    ``settings.json`` are slow under ``SETTINGS_MAX_DEPTH`` (they write the file back
    with indentation), so a caller that sweeps many levels there may leave them to some;
    past the bound they refuse before they encode and are always called."""
    nested = nesting.text(depth, shape)

    bare = _write(tmp_path, "bare.json", nested)
    code, out = _run(verdict_command, bare, as_json=True)
    assert code == 2 and json.loads(out)["failed_closed"] is True  # never a list of findings
    finding = '[{"check": "c", "status": "pass", "evidence": {"k": ' + nested + "}}]"
    for as_json in (True, False):
        path = _write(tmp_path, "finding.json", finding)
        code, out = _run(verdict_command, path, as_json=as_json)
        assert code in (0, 2) and out

    log = _log(tmp_path)
    lines = Path(log).read_text(encoding="utf-8").splitlines()
    entry = lines[1].replace('"tool": "t1"', '"tool": ' + nested, 1)
    assert entry != lines[1]
    for name, body in (("line", [lines[0], nested, lines[1]]), ("entry", [lines[0], entry])):
        path = _write(tmp_path, f"{name}.jsonl", "".join(line + chr(10) for line in body))
        intact, problems = verify_file(path)
        assert intact is False and problems
        assert load(path)[0]["seq"] == 0
        # (which problem is named can differ between this call and the command's, a few
        # frames further down: at the limit one hashes an entry the other cannot)
        code, out = _run(audit_verify_command, path, as_json=True)
        assert code == 1 and json.loads(out)["intact"] is False
        assert json.loads(out)["problems"]
        code, out = _run(audit_verify_command, path)
        assert code == 1 and out.startswith("BROKEN - ")
        with pytest.raises(AuditIntegrityError):
            AuditLog(path, verify_on_open=True)
        assert AuditLog(path).last_hash
        assert AuditLog(path, resume="tail").append(compute_verdict([Finding.ok("check")]))

    with pytest.raises(ValueError):
        load_manifest(bare)
    with pytest.raises(ValueError):
        servers_from_claude_config(bare)
    servers = _write(tmp_path, "servers.json", '{"mcpServers": {"s": ' + nested + "}}")
    with pytest.raises(ValueError):
        servers_from_claude_config(servers)
    policy = manifest_policy(bare)
    assert [f.check for f in policy("mcp__srv__t", {})] == ["mcp_manifest_unavailable"]
    document = '{"body": {"k": ' + nested + '}, "digest": "' + "a" * 64 + '"}'
    with pytest.raises(ValueError):
        DecisionReceipt.from_json(document)
    with pytest.raises(ValueError):
        DecisionReceipt.from_json(nested)

    if settings_too or depth > SETTINGS_MAX_DEPTH:
        _settings_readers(tmp_path, nested, depth)

    manifest, _ = _pinned(tmp_path)
    catalog = '{"srv": [{"name": "t", "description": "d", "inputSchema": ' + nested + "}]}"
    source = _write(tmp_path, "nested-catalog.json", catalog)
    other = str(tmp_path / "other.json")
    code, out = _run(mcp_pin_command, other, from_file=source, as_json=True)
    assert code in (0, 1, 2) and json.loads(out)["exit_code"] == code  # pinned, review, refused
    code, out = _run(mcp_pin_command, other, from_file=source, force=True)
    assert code in (0, 2) and out
    code, out = _run(mcp_verify_command, manifest, from_file=source, as_json=True)
    assert code == 2 and json.loads(out)["exit_code"] == 2
    code, out = _run(mcp_verify_command, manifest, from_file=source)
    assert code == 2 and out


@pytest.mark.parametrize("shape", nesting.SHAPES)
@pytest.mark.parametrize("depth", DEPTHS)
def test_no_reader_raises_at_a_depth_near_the_interpreters_limit(tmp_path, depth, shape):
    _call_every_reader(tmp_path, depth, shape)


#: Shares of the parser's limit at which the readers are called as well. Where the limit
#: follows the stack (Python 3.14 and later), a step after the parse that needs more
#: stack for each level fails at a share of the limit and not a few levels under it.
SHARES = (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.85, 0.9, 0.95, 0.98, 1.02, 1.1, 1.5)


@needs_a_depth_the_parser_refuses
@pytest.mark.parametrize("shape", nesting.SHAPES)
def test_no_reader_raises_in_the_last_levels_the_parser_reads(tmp_path, shape):
    """Under the limit is where a value parses and a later step cannot follow it:
    ``verify`` raised ``RecursionError`` there while hashing an entry it had been handed.
    The limit is found for each shape on the interpreter and the stack this runs on.
    Every reader is called at each level from 40 under it to 4 over it (every eighth level
    where the limit is past 5,000, since each level is then a file of that many
    brackets), and at the shares of it named above. The readers of ``settings.json``
    are called at every one of those levels past ``SETTINGS_MAX_DEPTH``; under it, where
    they are slow, at the shares, at the limit and one past it, and at every tenth level
    of the rest. The test after this one runs them over the levels around the bound."""
    limit = nesting.deepest_parsed(shape)
    if limit is None:
        pytest.skip(nesting.SKIP_REASON)
    assert 100 < limit < nesting.refused_rung(shape)
    step = 1 if limit < 5_000 else 8
    depths = set(range(limit - 40, limit + 5, step)) | {limit, limit + 1}
    depths |= {int(limit * share) for share in SHARES}
    shares = {int(limit * share) for share in SHARES} | {limit, limit + 1}
    for index, depth in enumerate(sorted(depths)):
        folder = tmp_path / str(depth)
        folder.mkdir()
        _call_every_reader(folder, depth, shape, settings_too=depth in shares or index % 10 == 0)


@pytest.mark.parametrize("shape", nesting.SHAPES)
def test_no_reader_of_a_receipt_or_of_settings_raises_at_any_depth_a_walk_reaches(tmp_path, shape):
    """The steps written in Python (the walks that freeze and check a receipt's body, and
    up to Python 3.12 the encoder that writes settings back with indentation) stop at the
    recursion limit and not at the parser's, so the levels that matter to them are the
    first thousand or so. A receipt is read at every one of them, to 60 past the
    recursion limit. Settings holding a ``PreToolUse`` list are merged and repaired at
    every level from 30 under ``SETTINGS_MAX_DEPTH`` on, which is where the encoder and
    then the bound refuse, and under that, where each is slow and writes the file, at
    every twenty-fifth level."""
    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    settings = project / ".claude" / "settings.json"
    for depth in range(1, sys.getrecursionlimit() + 60):
        nested = nesting.text(depth, shape)
        document = '{"body": {"k": ' + nested + '}, "digest": "' + "a" * 64 + '"}'
        with pytest.raises(ValueError):
            DecisionReceipt.from_json(document)
        levels = depth + 1
        if levels < SETTINGS_MAX_DEPTH - 30 and depth % 25:
            continue
        settings_text = '{"hooks": {"PreToolUse": []}, "zz": ' + nested + "}"
        status = merge_settings(settings_text, launcher="posix")[1]
        settings.write_text(settings_text, encoding="utf-8")
        code, out = _run(repair_launcher, str(project))
        written = settings.read_text(encoding="utf-8")
        if levels > SETTINGS_MAX_DEPTH:
            assert status == "unparseable" and code == 1 and written == settings_text
        elif levels <= SETTINGS_SURELY_WRITTEN:
            assert status == "merged" and code == 0 and GATE_FILENAME in written
        else:
            assert status in ("merged", "unparseable")
            assert code in (0, 1) and (code == 0 or written == settings_text)


# --- the bound on settings that init and the repair write back -----------------------------


def test_the_walk_that_measures_settings_counts_levels_and_does_not_recurse():
    assert cli.SETTINGS_MAX_DEPTH == 1_000  # the package's own, not the one given in its place
    for value in (None, 1, "text", {}, [], {"a": 1}, [1, 2, 3]):
        assert _nests_deeper_than(value, 1) is False, value
        assert _nests_deeper_than(value, 0) is isinstance(value, (dict, list)), value
    assert _nests_deeper_than({"a": [{"b": 1}]}, 3) is False
    assert _nests_deeper_than({"a": [{"b": 1}]}, 2) is True
    # wide and shallow is not deep, and the deepest branch decides wherever it hangs
    wide = {str(n): [n, {"k": n}] for n in range(5_000)}
    assert _nests_deeper_than(wide, 3) is False and _nests_deeper_than(wide, 2) is True
    for shape in nesting.SHAPES:
        for levels in (999, 1_000):
            value = (
                json.loads(nesting.text(levels, shape)) if nesting.parses(levels, shape) else None
            )
            if value is not None:
                assert _nests_deeper_than(value, SETTINGS_MAX_DEPTH) is False, (shape, levels)
                assert _nests_deeper_than(value, levels - 1) is True, (shape, levels)
                assert _nests_deeper_than({"side": 1, "deep": value}, SETTINGS_MAX_DEPTH) is (
                    levels == 1_000
                )
    # far past any recursion limit, and past what any parser here reads: built in memory
    for levels in (1_000, 1_001, 300_000):
        value = nesting.nested_list(levels - 1)  # the innermost list is a level too
        try:
            assert _nests_deeper_than(value, SETTINGS_MAX_DEPTH) is (levels > 1_000), levels
        finally:
            nesting.take_apart(value)


@pytest.mark.parametrize("shape", nesting.SHAPES)
def test_settings_past_the_bound_are_refused_before_anything_is_encoded(
    tmp_path, monkeypatch, shape
):
    """What the bound is for: on Python 3.13 the parser reads nearly 10,000 levels and
    from 3.14 tens of thousands, and the encoder follows it, so without the bound ``init``
    and the repair write settings back at a size that grows with the square of the depth
    (0.18.0 wrote 200 MB for 9,990 levels on 3.13.18). Here
    the encoder is made to fail the test if it is called at all. At the bound itself, and
    under it, it is called."""
    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    settings = project / ".claude" / "settings.json"
    limit = nesting.deepest_parsed(shape)
    deepest = [] if limit is None else [limit - 50, limit // 2]
    real_dumps = json.dumps
    encoded = []

    def recording(value, *args, **kwargs):
        encoded.append(1)
        return real_dumps(value, *args, **kwargs)

    def refusing(value, *args, **kwargs):
        raise AssertionError("settings past the bound reached the encoder")

    for levels in [1_001, 1_002, 1_500, 2_900, 9_000, 50_000, *deepest, 1_000, 999, 500]:
        if levels < 10:
            continue
        settings_text = (
            '{"hooks": {"PreToolUse": []}, "zz": ' + nesting.text(levels - 1, shape) + "}"
        )
        past = levels > SETTINGS_MAX_DEPTH
        try:
            json.loads(settings_text)
        except RecursionError:
            read = False
        else:
            read = True
        settings.write_text(settings_text, encoding="utf-8")
        del encoded[:]
        with monkeypatch.context() as patched:
            patched.setattr(cli.json, "dumps", refusing if past else recording)
            status = cli.merge_settings(settings_text, launcher="posix")[1]
            merges = len(encoded)
            out = io.StringIO()
            code = cli.repair_launcher(str(project), stdout=out)
        if past:
            assert status == "unparseable" and code == 1, levels
            assert settings.read_text(encoding="utf-8") == settings_text, levels
            assert "REFUSING to edit" in out.getvalue(), levels
        elif read:
            # at the bound and under it the file goes to the encoder, which writes it
            # or (up to Python 3.12, near the bound) refuses it
            assert merges == 1 and len(encoded) == 2, (levels, merges, len(encoded))
            assert status in ("merged", "unparseable") and code in (0, 1), levels
            if levels <= SETTINGS_SURELY_WRITTEN:
                assert status == "merged" and code == 0, levels


def test_verify_names_an_entry_nested_too_deeply_to_hash():
    """Held without a file: an entry handed to ``verify`` that is too deep to serialize
    for its hash is a problem with its position, and the entries beside it are checked.
    The depth is one ``json.dumps`` refuses on this interpreter and this stack."""
    depth = nesting.too_deep_to_serialize()
    if depth is None:
        pytest.skip("json.dumps serialized every depth tried on this interpreter and stack")
    log = AuditLog()
    for index in range(3):
        log.append(compute_verdict([Finding.ok("check")]), action={"tool": f"t{index}"})
    entries = [dict(entry) for entry in log.entries]
    nested = nesting.nested_list(2 * depth)
    entries[1]["action"] = nested
    try:
        intact, problems = verify(entries)
    finally:
        del entries[1]["action"]
        nesting.take_apart(nested)
    assert intact is False
    assert problems == [
        "entry 1 (seq 1): nested too deeply to hash - its content cannot be checked"
    ]
