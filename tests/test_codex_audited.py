"""The audited Codex gate: ``recusal init --host codex --audit PATH``.

Every record states the input judged (its fingerprint), the ruling, and who reached it
(``decided_by``: the policy, or the gate's own refusal), and it is the answer written to
Codex. ``execution`` says Codex reports nothing back once it has the answer. A record that
cannot be written refuses the call. The watchdog's refusal is on the record as the gate's
own, and never next to a policy decision Codex was not given without naming it.
"""

import errno
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

import recusal.__main__ as cli
from recusal import audit as audit_mod
from recusal import codex
from recusal.audit import AuditLog, load, verify_file
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
DESTRUCTIVE = "rm -rf /"


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, as the gate's ``-I`` needs."""
    top = tmp_path_factory.mktemp("codex audited python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


def _init(project, python, **kwargs):
    out = io.StringIO()
    code = codex.init(str(project), python=python, stdout=out, **kwargs)
    return code, out.getvalue()


def _event(project, command="ls", tool_use_id="u1", **extra):
    return {
        "session_id": "s",
        "turn_id": "t",
        "cwd": str(project),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": tool_use_id,
        **extra,
    }


def _gate_file(project):
    return project / ".codex" / "hooks" / codex.GATE_FILENAME


def _run(python, gate, event, timeout=60, env=None):
    return subprocess.run(
        [python, *codex.interpreter_flags(), str(gate)],
        input=json.dumps(event).encode("utf-8"),
        capture_output=True,
        cwd=str(gate.parent),
        timeout=timeout,
        env=env,
    )


def _deny_reason(ran):
    return json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecisionReason"]


def _actions(log):
    return [e["action"] for e in load(str(log))]


def _verified(log):
    out = io.StringIO()
    assert cli.audit_verify_command(str(log), stdout=out) == 0, out.getvalue()
    intact, problems = verify_file(str(log))
    assert intact, problems


def _with(gate, tmp_path, name, lines):
    """A copy of ``gate`` with ``lines`` run after recusal is imported (a test-only change)."""
    source = gate.read_text(encoding="utf-8")
    marker = "except BaseException as exc:  # noqa: BLE001 - a gate that cannot start"
    assert source.count(marker) == 1
    patched = source.replace(marker, lines + marker, 1)
    copy = gate.parent / name
    copy.write_text(patched, encoding="utf-8")
    return copy


# --- the gate source ----------------------------------------------------------------------

#: sha256 of the gate each posture wrote before audited gates existed (the allowlist with its
#: root written as ROOT): a gate installed without --audit is that gate, byte for byte
_UNAUDITED = {
    "deny-list": "8c3cbfaaeba0a63f073442c7a3e84828b58b4e78d331c8d8fc742732d3a23c2c",
    "allowlist": "a1eaf12a50240742ec1e601436efa0b632a80ffea737b3c8a348c1d62f52de47",
}


@pytest.mark.parametrize("posture", ["deny-list", "allowlist"])
def test_a_gate_without_audit_is_byte_identical_to_before(tmp_path, posture):
    root = str(tmp_path / "root")
    source = codex.gate_source(posture, root if posture == "allowlist" else None)
    if posture == "allowlist":
        assert source.count(repr(root)) == 1
        source = source.replace(repr(root), "ROOT")
    assert hashlib.sha256(source.encode("utf-8")).hexdigest() == _UNAUDITED[posture]
    assert "AUDIT_LOG" not in source and "audit=" not in source


def test_init_without_audit_writes_the_unaudited_gate(tmp_path, python):
    code, out = _init(tmp_path, python)
    assert code == 0, out
    assert _gate_file(tmp_path).read_text(encoding="utf-8") == codex.gate_source()
    assert "audited" not in out


@pytest.mark.parametrize("posture", ["deny-list", "allowlist"])
def test_an_audited_gate_names_its_log_and_passes_it(tmp_path, posture):
    log = str(tmp_path / "a.jsonl")
    source = codex.gate_source(posture, str(tmp_path) if posture == "allowlist" else None, log)
    assert codex.gate_audit_log(source) == log
    assert "run_codex_hook(policy, audit=audit, safe_errors=True)" in source
    assert 'audit = AuditLog(AUDIT_LOG, resume="tail")' in source
    with pytest.raises(ValueError, match="absolute"):
        codex.gate_source(posture, str(tmp_path), "relative.jsonl")


# --- init --audit -------------------------------------------------------------------------


def test_a_relative_audit_path_is_resolved_against_the_project(tmp_path, python, monkeypatch):
    project = tmp_path / "p"
    project.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)  # not the current folder: the project
    code, out = _init(project, python, audit=os.path.join("logs", "recusal.jsonl"))
    assert code == 0, out
    log = str(project / "logs" / "recusal.jsonl")
    assert codex.gate_audit_log(_gate_file(project).read_text(encoding="utf-8")) == log
    assert (project / "logs").is_dir() and not os.path.exists(log)  # the first record makes it
    assert f"audited: every decision is put on {log}" in out
    assert "audit verify" in out


def test_a_user_scope_gate_holds_an_absolute_path_too(tmp_path, python, monkeypatch):
    home = tmp_path / "codex home"
    monkeypatch.setenv("CODEX_HOME", str(home))
    project = tmp_path / "p"
    project.mkdir()
    code, out = _init(project, python, scope="user", audit="recusal.jsonl")
    assert code == 0, out
    gate = home / "hooks" / codex.GATE_FILENAME
    assert codex.gate_audit_log(gate.read_text(encoding="utf-8")) == str(project / "recusal.jsonl")


def test_the_cli_passes_audit_to_codex_only(tmp_path, python, capsys):
    log = tmp_path / "a.jsonl"
    code = cli.main(
        ["init", "--host", "codex", "--dir", str(tmp_path), "--python", python, "--audit", str(log)]
    )
    assert code == 0
    assert codex.gate_audit_log(_gate_file(tmp_path).read_text(encoding="utf-8")) == str(log)
    with pytest.raises(SystemExit) as exc:
        cli.main(["init", "--dir", str(tmp_path / "cc"), "--audit", str(log)])
    assert exc.value.code == 2
    assert "--audit" in capsys.readouterr().err


@pytest.mark.parametrize("before", [None, "other.jsonl"])
def test_an_existing_gate_that_does_not_record_there_is_refused(tmp_path, python, before):
    assert _init(tmp_path, python, audit=before)[0] == 0
    written = _gate_file(tmp_path).read_text(encoding="utf-8")
    code, out = _init(tmp_path, python, audit="a.jsonl")
    assert code == 1 and "REFUSING" in out and "never overwritten" in out, out
    assert _gate_file(tmp_path).read_text(encoding="utf-8") == written
    # the same log again is the same install
    if before is not None:
        assert _init(tmp_path, python, audit=before)[0] == 0


def test_init_refuses_a_log_it_cannot_write(tmp_path, python):
    (tmp_path / "a.jsonl").mkdir()
    code, out = _init(tmp_path, python, audit="a.jsonl")
    assert code == 1 and "is a folder" in out, out
    assert not _gate_file(tmp_path).exists()
    assert not (tmp_path / ".codex" / "hooks.json").exists()


# --- the record, from the generated gate as Codex runs it ---------------------------------


@pytest.fixture
def audited(tmp_path, python):
    project = tmp_path / "project"
    project.mkdir()
    log = project / "audit" / "recusal.jsonl"
    code, out = _init(project, python, audit=str(log))
    assert code == 0, out
    return project, _gate_file(project), log


def test_allowed_and_refused_calls_are_recorded_as_answered(audited, python):
    project, gate, log = audited
    ran = _run(python, gate, _event(project, "ls", "u-allow"))
    assert ran.returncode == 0 and ran.stdout == b"", ran.stderr
    ran = _run(python, gate, _event(project, DESTRUCTIVE, "u-deny"))
    assert ran.returncode == 2, ran.stderr
    reason = _deny_reason(ran)
    _verified(log)
    allow, deny = _actions(log)
    entries = load(str(log))
    for action in (allow, deny):
        assert action["surface"] == "codex.pretooluse" and action["tool"] == "Bash"
        assert action["decided_by"] == "policy"
        assert action["execution"] == "not_reported"
        assert len(action["input_sha256"]) == 64 and action["turn_id"] == "t"
        assert "supersedes_seq" not in action
    assert allow["decision"] == "defer" and allow["tool_use_id"] == "u-allow"
    assert deny["decision"] == "deny" and deny["tool_use_id"] == "u-deny"
    assert deny["reason"] == reason  # the words Codex was given
    assert allow["input_sha256"] != deny["input_sha256"]
    assert [e["decision"] for e in entries] == ["PASS", "FAIL"]
    assert all(e["actor"] == "s" for e in entries)


def test_a_watchdog_refusal_is_recorded_as_the_gates_own(audited, python, tmp_path):
    project, gate, log = audited
    slow = _with(
        gate,
        tmp_path,
        "slow_gate.py",
        "    import time\n"
        "    import recusal.codex as _c\n"
        "    _c._GATE_SECONDS = 1.0\n"
        "    _inner = policy\n"
        "    policy = lambda name, data: time.sleep(30) or _inner(name, data)\n",
    )
    ran = _run(python, slow, _event(project, "ls", "u-slow"))
    assert ran.returncode == 2, ran.stderr
    reason = _deny_reason(ran)
    assert "not judged within 1 seconds" in reason
    _verified(log)
    [action] = _actions(log)  # the policy's decision never reached the log
    assert action["decided_by"] == "gate:timed_out"
    assert action["decision"] == "deny" and action["reason"] == reason
    assert action["tool_use_id"] == "u-slow" and action["execution"] == "not_reported"
    assert len(action["input_sha256"]) == 64
    assert "manifest_sha256" not in action["control"]
    [entry] = load(str(log))
    assert entry["decision"] == "FAIL" and entry["failures"][0]["check"] == "recusal_timed_out"


def test_a_committed_policy_record_is_superseded_by_the_watchdogs(audited, python, tmp_path):
    # the policy's record is on the log, then the gate stalls before it answers: the
    # watchdog answers, and its entry follows the policy's and names it
    project, gate, log = audited
    stall = _with(
        gate,
        tmp_path,
        "stall_gate.py",
        "    import time\n"
        "    import recusal.codex as _c\n"
        "    _c._GATE_SECONDS = 1.0\n"
        "    _real = _c._record\n"
        "    _c._record = lambda *a, **k: (_real(*a, **k), time.sleep(30))[0]\n",
    )
    ran = _run(python, stall, _event(project, "ls", "u-stall"))
    assert ran.returncode == 2, ran.stderr
    reason = _deny_reason(ran)
    _verified(log)
    first, second = load(str(log))
    assert first["action"]["decided_by"] == "policy" and first["action"]["decision"] == "defer"
    assert second["action"]["decided_by"] == "gate:timed_out"
    assert second["action"]["decision"] == "deny" and second["action"]["reason"] == reason
    assert second["action"]["supersedes_seq"] == first["seq"]
    assert second["action"]["supersedes_hash"] == first["hash"]
    assert second["action"]["tool_use_id"] == first["action"]["tool_use_id"] == "u-stall"


_STALL_THEN_FAIL = (
    "    import time\n"
    "    import recusal.codex as _c\n"
    "    import recusal.audit as _a\n"
    "    _c._GATE_SECONDS = 1.0\n"
    "    _real = _c._record\n"
    "    _c._record = lambda *a, **k: (_real(*a, **k), time.sleep(30))[0]\n"
    "    def _full(*a, **k):\n"
    "        raise OSError(28, 'No space left on device')\n"
    "    _a.AuditLog._write = _full\n"
)


def test_a_recorded_deny_is_the_answer_when_the_refusal_cannot_follow_it(audited, python, tmp_path):
    # _record is wrapped before _write is broken, so the policy's own record lands first
    project, gate, log = audited
    gate_copy = _with(
        gate,
        tmp_path,
        "fallback_gate.py",
        _STALL_THEN_FAIL.replace(
            "    _a.AuditLog._write = _full\n",
            "    _w = _a.AuditLog._write\n"
            "    _n = []\n"
            "    def _once(*a, **k):\n"
            "        _n.append(1)\n"
            "        return _w(*a, **k) if len(_n) == 1 else _full()\n"
            "    _a.AuditLog._write = _once\n",
        ),
    )
    ran = _run(python, gate_copy, _event(project, DESTRUCTIVE, "u-fb"))
    assert ran.returncode == 2, ran.stderr
    [only] = _actions(log)
    assert only["decided_by"] == "policy" and only["decision"] == "deny"
    assert _deny_reason(ran) == only["reason"]  # Codex was told what the record says
    assert b"could not be put on the audit log" in ran.stderr
    assert b"recorded deny's own reason" in ran.stderr


def test_a_recorded_pass_the_refusal_cannot_follow_is_said_on_stderr(audited, python, tmp_path):
    project, gate, log = audited
    gate_copy = _with(
        gate,
        tmp_path,
        "residual_gate.py",
        _STALL_THEN_FAIL.replace(
            "    _a.AuditLog._write = _full\n",
            "    _w = _a.AuditLog._write\n"
            "    _n = []\n"
            "    def _once(*a, **k):\n"
            "        _n.append(1)\n"
            "        return _w(*a, **k) if len(_n) == 1 else _full()\n"
            "    _a.AuditLog._write = _once\n",
        ),
    )
    ran = _run(python, gate_copy, _event(project, "ls", "u-res"))
    assert ran.returncode == 2, ran.stderr
    assert "not judged within" in _deny_reason(ran)
    assert b"is not the answer Codex was given" in ran.stderr


def test_the_watchdog_and_its_record_answer_inside_codexs_limit():
    assert codex._GATE_SECONDS + codex._RECORD_SECONDS + 5 <= codex.HOOK_TIMEOUT


def test_the_watchdog_keeps_a_late_policy_record_off_the_log(tmp_path, monkeypatch):
    monkeypatch.setattr(codex, "_GATE_SECONDS", 3600.0)
    log = AuditLog(str(tmp_path / "a.jsonl"))
    watchdog = codex._Watchdog(io.StringIO(), io.StringIO(), log)
    try:
        with watchdog.lock:
            watchdog.answered = watchdog.fired = True  # the watchdog has answered Codex
        from recusal.evidence import compute_verdict

        decision, _ = codex._record(
            log,
            compute_verdict([]),
            surface=codex.CODEX_SURFACE,
            tool_name="Bash",
            decision="defer",
            reason="ok",
            input_sha256=None,
            event_ids={"decided_by": "policy"},
            policy=deny_list_policy(),
            control=None,
            actor=None,
            fail_closed=True,
            guard=watchdog.commit,
        )
        assert decision == "deny"
        assert load(str(tmp_path / "a.jsonl")) == []
        assert not watchdog.claim()
    finally:
        watchdog.timer.cancel()


def test_a_record_committed_before_the_watchdog_is_the_one_it_names(tmp_path, monkeypatch):
    monkeypatch.setattr(codex, "_GATE_SECONDS", 3600.0)
    log = AuditLog(str(tmp_path / "a.jsonl"))
    watchdog = codex._Watchdog(io.StringIO(), io.StringIO(), log)
    try:
        from recusal.evidence import compute_verdict

        codex._record(
            log,
            compute_verdict([]),
            surface=codex.CODEX_SURFACE,
            tool_name="Bash",
            decision="defer",
            reason="ok",
            input_sha256=None,
            event_ids={"decided_by": "policy"},
            policy=deny_list_policy(),
            control=None,
            actor=None,
            fail_closed=True,
            guard=watchdog.commit,
        )
        [entry] = load(str(tmp_path / "a.jsonl"))
        assert watchdog.written is not None and watchdog.written["hash"] == entry["hash"]
        assert watchdog.writing is None
    finally:
        watchdog.timer.cancel()


# --- fail closed: a record that cannot be written refuses the call ------------------------


def _hook(tmp_path, audit, command="ls", policy=None):
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        policy or deny_list_policy(),
        audit=audit,
        stdin=io.StringIO(json.dumps(_event(tmp_path, command))),
        stdout=out,
        stderr=err,
        safe_errors=True,
    )
    return code, out.getvalue(), err.getvalue()


def _refused_for_the_record(code, out, err):
    assert code == 2
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "audit log unavailable" in reason and "the record is part of the control" in reason
    assert reason in err


def test_a_log_path_that_is_a_folder_refuses(tmp_path):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    (tmp_path / "a.jsonl").mkdir()  # after the log was opened: the append meets it
    _refused_for_the_record(*_hook(tmp_path, log))


@pytest.mark.skipif(not WINDOWS and os.geteuid() == 0, reason="root writes a read-only file")
def test_a_read_only_log_refuses(tmp_path):
    log = tmp_path / "a.jsonl"
    log.write_text("")
    log.chmod(stat.S_IREAD)
    try:
        _refused_for_the_record(*_hook(tmp_path, AuditLog(str(log))))
    finally:
        log.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert log.read_text() == ""


def test_a_full_disk_refuses(tmp_path, monkeypatch):
    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(AuditLog, "_write", full)
    _refused_for_the_record(*_hook(tmp_path, AuditLog(str(tmp_path / "a.jsonl"))))


def test_a_lock_that_cannot_be_taken_refuses(tmp_path, monkeypatch):
    @contextmanager
    def held(lock_path):
        raise OSError(f"could not acquire the audit lock {lock_path!r} within 60s")
        yield  # pragma: no cover

    monkeypatch.setattr(audit_mod, "_interprocess_lock", held)
    code, out, err = _hook(tmp_path, AuditLog(str(tmp_path / "a.jsonl")))
    _refused_for_the_record(code, out, err)
    assert not (tmp_path / "a.jsonl").exists()


class _FailingSink:
    def write(self, entry):
        raise OSError("the mirror is down")


@pytest.mark.parametrize("command", ["ls", DESTRUCTIVE])
def test_a_sink_failure_refuses_and_the_correction_says_so(tmp_path, command):
    log = tmp_path / "a.jsonl"
    code, out, err = _hook(tmp_path, AuditLog(str(log), sinks=[_FailingSink()]), command)
    _refused_for_the_record(code, out, err)
    first, correction = load(str(log))
    assert first["action"]["decided_by"] == "policy"
    assert correction["action"]["decided_by"] == "gate:audit_unavailable"
    assert correction["action"]["decision"] == "deny"
    assert (
        correction["action"]["reason"]
        == json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    )
    assert correction["action"]["supersedes_hash"] == first["hash"]
    assert correction["action"]["execution"] == "not_reported"


def test_the_generated_gate_refuses_when_its_log_cannot_be_written(audited, python):
    project, gate, log = audited
    log.write_text("")
    log.chmod(stat.S_IREAD)
    try:
        if not WINDOWS and os.geteuid() == 0:
            pytest.skip("root writes a read-only file")
        ran = _run(python, gate, _event(project, "ls"))
    finally:
        log.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert ran.returncode == 2
    assert "audit log unavailable" in _deny_reason(ran)
    assert b"audit log unavailable" in ran.stderr
    assert log.read_text() == ""


def test_the_generated_gate_refuses_when_its_log_is_a_folder(audited, python):
    project, gate, log = audited
    log.mkdir()
    ran = _run(python, gate, _event(project, "ls"))
    assert ran.returncode == 2 and ran.stderr.strip(), ran.stderr


# --- who decided ---------------------------------------------------------------------------


def _decided_by(tmp_path, stdin_text, policy=None):
    log = AuditLog(str(tmp_path / "a.jsonl"))
    code = codex.run_codex_hook(
        policy or deny_list_policy(),
        audit=log,
        stdin=io.StringIO(stdin_text),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
        safe_errors=True,
    )
    [action] = [e["action"] for e in load(str(tmp_path / "a.jsonl"))]
    return code, action


def test_a_malformed_event_is_the_gates_refusal(tmp_path):
    code, action = _decided_by(tmp_path, "{not json")
    assert code == 2 and action["decided_by"] == "gate:malformed_event"
    assert action["decision"] == "deny" and action["execution"] == "not_reported"


def test_a_policy_that_raises_is_the_gates_refusal(tmp_path):
    def broken(name, data):
        raise RuntimeError("boom")

    code, action = _decided_by(tmp_path, json.dumps(_event(tmp_path)), broken)
    assert code == 2 and action["decided_by"] == "gate:policy_error"


def test_a_policy_that_exits_is_the_gates_refusal(tmp_path):
    def leaves(name, data):
        raise SystemExit(0)

    code, action = _decided_by(tmp_path, json.dumps(_event(tmp_path)), leaves)
    assert code == 2 and action["decided_by"] == "gate:policy_did_not_finish"


def test_a_refusal_before_any_policy_names_its_rule(tmp_path):
    folder = tmp_path / ".git"
    folder.mkdir()
    code, action = _decided_by(tmp_path, json.dumps(_event(folder, "touch x")))
    assert code == 2 and action["decided_by"] == "gate:codex_protected_cwd"


def test_a_deny_is_recorded_in_the_words_codex_is_given(tmp_path):
    from recusal.evidence import Finding

    def spaced(name, data):
        return [Finding.fail("spaced", severity="CRITICAL", message="two\n   lines\tapart")]

    log = AuditLog(str(tmp_path / "a.jsonl"))
    out = io.StringIO()
    code = codex.run_codex_hook(
        spaced,
        audit=log,
        stdin=io.StringIO(json.dumps(_event(tmp_path))),
        stdout=out,
        stderr=io.StringIO(),
    )
    assert code == 2
    given = json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecisionReason"]
    [action] = _actions(tmp_path / "a.jsonl")
    assert action["reason"] == given and "two lines apart" in given


# --- the gate protects its own log, wherever it is ------------------------------------------

#: where an audited gate's log is put, both outside `.codex/hooks`: inside the project, and an
#: absolute path outside it with two blanks in a folder (a shell line is read with one) and
#: one in the name
_LOG_PLACES = {
    "in the project": lambda tmp: tmp / "project" / "audit" / "recusal.jsonl",
    "outside, with spaces": lambda tmp: tmp / "audit  logs" / "recusal audit.jsonl",
}


@pytest.fixture
def guarded(request, tmp_path, python):
    """An audited gate in the posture and with the log place the test is parametrized with.
    The allowlist's writable root is the project, so a log in the project is one it could
    otherwise write."""
    posture, place = request.param
    project = tmp_path / "project"
    project.mkdir()
    log = _LOG_PLACES[place](tmp_path)
    extra = {"writable_root": str(project)} if posture == "allowlist" else {}
    code, out = _init(project, python, posture=posture, audit=str(log), **extra)
    assert code == 0, out
    return project, _gate_file(project), log


def _refused_as_protected(ran):
    assert ran.returncode == 2, (ran.stdout, ran.stderr)
    reason = _deny_reason(ran)
    assert "protected" in reason, reason
    return reason


def _write_event(project, tool, path, tool_use_id):
    if tool == "Write":
        tool_input = {"file_path": str(path), "content": "{}\n"}
    else:  # Codex's own file edit
        tool_input = {"command": f"*** Begin Patch\n*** Delete File: {path}\n*** End Patch\n"}
    return _event(project, tool_use_id=tool_use_id, tool_name=tool, tool_input=tool_input)


_SHELL_WRITES = [
    ": > {log}",
    "rm {log}",
    "mv {log} x",
    "echo x >> {log}",
    "Clear-Content {log}",
    "Remove-Item {log}",
    "echo x > {lock}",
]


@pytest.mark.parametrize(
    "guarded", [("deny-list", place) for place in _LOG_PLACES], indirect=True, ids=list(_LOG_PLACES)
)
@pytest.mark.parametrize("line", _SHELL_WRITES)
def test_the_gate_refuses_a_shell_line_that_writes_its_log(guarded, python, line):
    project, gate, log = guarded
    for path in (str(log), log.as_posix()):  # as Windows and as a POSIX shell write it
        command = line.format(log=f'"{path}"', lock=f'"{path}.lock"')
        _refused_as_protected(_run(python, gate, _event(project, command, "u-w")))
    _verified(log)
    assert {a["decision"] for a in _actions(log)} == {"deny"}


#: a log's names that only the given spelling matches: one in the project is named from it,
#: and one in the home folder outside the project from home, or as Git Bash writes it
_OTHER_NAMES = {
    "from the project": (
        ("project", "audit", "recusal.jsonl"),
        ["audit/recusal.jsonl", "./audit/recusal.jsonl", "audit\\recusal.jsonl"],
    ),
    "from home": (
        ("logs", "recusal.jsonl"),
        [
            "~/logs/recusal.jsonl",
            "$HOME/logs/recusal.jsonl",
            "${HOME}/logs/recusal.jsonl",
            "$env:USERPROFILE\\logs\\recusal.jsonl",
            "${env:USERPROFILE}\\logs\\recusal.jsonl",
            "%USERPROFILE%\\logs\\recusal.jsonl",
        ],
    ),
    "as Git Bash writes it": (("logs", "recusal.jsonl"), None),
}


@pytest.mark.parametrize("spelling", list(_OTHER_NAMES))
def test_the_gate_reads_the_log_by_its_other_names(tmp_path, python, spelling):
    parts, names = _OTHER_NAMES[spelling]
    home = tmp_path
    project = home / "project"
    project.mkdir()
    log = home.joinpath(*parts)
    assert _init(project, python, audit=str(log))[0] == 0
    if names is None:
        if not WINDOWS:
            pytest.skip("a drive letter is a Windows path's")
        drive, rest = os.path.splitdrive(str(log))
        names = ["/" + drive[0].lower() + rest.replace("\\", "/")]
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    for name in names:
        ran = _run(python, _gate_file(project), _event(project, f"rm {name}", "u-n"), env=env)
        _refused_as_protected(ran)
    assert [a["decision"] for a in _actions(log)] == ["deny"] * len(names)


_GUARDED_FILE_TOOLS = [
    ("deny-list", "in the project"),
    ("deny-list", "outside, with spaces"),
    ("allowlist", "in the project"),
]


@pytest.mark.parametrize(
    "guarded", _GUARDED_FILE_TOOLS, indirect=True, ids=["-".join(p) for p in _GUARDED_FILE_TOOLS]
)
@pytest.mark.parametrize("tool", ["Write", "apply_patch"])
@pytest.mark.parametrize("suffix", ["", ".lock"])
def test_the_gate_refuses_a_file_tool_on_its_log_or_lock(guarded, python, tool, suffix):
    project, gate, log = guarded
    target = Path(str(log) + suffix)
    _refused_as_protected(_run(python, gate, _write_event(project, tool, target, "u-f")))
    if log.parent.parent == project:  # named relative to the project, as Codex is often given
        relative = target.relative_to(project).as_posix()
        _refused_as_protected(_run(python, gate, _write_event(project, tool, relative, "u-r")))
    _verified(log)


@pytest.mark.parametrize(
    "guarded",
    [("deny-list", "outside, with spaces"), ("allowlist", "in the project")],
    indirect=True,
    ids=["deny-list", "allowlist"],
)
def test_reading_the_log_stays_allowed(guarded, python):
    project, gate, log = guarded
    reads = [f'cat "{log.as_posix()}"']  # the allowlist runs `cat` with no quoting tricks
    if "deny_list_policy" in gate.read_text(encoding="utf-8"):
        reads = [f'cat "{log}"', f'Get-Content "{log}"', f'recusal audit verify "{log}"'] + reads
    for command in reads:
        ran = _run(python, gate, _event(project, command, "u-read"))
        assert ran.returncode == 0 and ran.stdout == b"", (command, ran.stdout, ran.stderr)
    assert [a["decision"] for a in _actions(log)] == ["defer"] * len(reads)


@pytest.mark.parametrize("posture", ["deny-list", "allowlist"])
def test_only_an_audited_gate_names_its_log_as_protected(tmp_path, posture):
    root = str(tmp_path) if posture == "allowlist" else None
    assert "audit_protected_paths" not in codex.gate_source(posture, root)
    source = codex.gate_source(posture, root, str(tmp_path / "a.jsonl"))
    assert source.count("audit_protected_paths(AUDIT_LOG, __file__)") == 1


@pytest.mark.parametrize(
    "guarded", [("allowlist", "in the project")], indirect=True, ids=["allowlist"]
)
def test_the_allowlist_reads_a_file_tools_path_from_the_calls_folder(guarded, python):
    # the bare name in the log's own folder is the log: a file path is resolved where the
    # call runs (a shell line is refused by the allowlist's own rules before any path is read)
    project, gate, log = guarded
    for tool in ("Write", "apply_patch"):
        event = _write_event(project, tool, log.name, "u-bare")
        event["cwd"] = str(log.parent)
        _refused_as_protected(_run(python, gate, event))


def test_the_log_is_protected_by_each_name_it_has(tmp_path, monkeypatch):
    home = tmp_path / "Home  Dir"
    project = home / "Project"
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    log = project / "Audit" / "Recusal.jsonl"
    forms = codex.audit_protected_paths(str(log), str(gate))
    full = str(log).lower().replace("\\", "/")
    expected = [full, full.replace("  ", " ")]
    if WINDOWS:
        git_bash = "/" + full[0] + full[2:]
        expected += [git_bash, git_bash.replace("  ", " ")]
    expected.append("audit/recusal.jsonl")
    for name in (
        "~",
        "$home",
        "${home}",
        "$env:userprofile",
        "${env:userprofile}",
        "%userprofile%",
    ):
        expected.append(name + "/project/audit/recusal.jsonl")
    assert forms == tuple(expected)
    # outside the project and the home folder, only its absolute names
    elsewhere = tmp_path / "logs" / "a.jsonl"
    elsewhere_full = str(elsewhere).lower().replace("\\", "/")
    found = codex.audit_protected_paths(str(elsewhere), str(gate))
    assert found[0] == elsewhere_full and not any(".." in f for f in found)
    assert len(found) == (2 if WINDOWS else 1)
    if WINDOWS:  # on another drive no relative name exists
        other = "Q:" if not str(tmp_path).upper().startswith("Q:") else "R:"
        far = codex.audit_protected_paths(other + r"\logs\a.jsonl", str(gate))
        assert far == (other.lower() + "/logs/a.jsonl", "/" + other[0].lower() + "/logs/a.jsonl")


# --- doctor ---------------------------------------------------------------------------------


def _audit_check(project, **kwargs):
    [found] = [f for f in codex.doctor_findings(str(project), **kwargs) if f.check == "codex_audit"]
    return found


def test_doctor_reports_an_audited_gate_and_where_it_records(audited):
    project, _, log = audited
    found = _audit_check(project)
    assert found.passed and "audited" in found.message and str(log) in found.message
    assert not log.exists() and not Path(str(log) + ".lock").exists()  # doctor creates nothing


def test_doctor_reports_an_unaudited_gate(tmp_path, python):
    assert _init(tmp_path, python)[0] == 0
    found = _audit_check(tmp_path)
    assert found.passed and found.message.startswith("not audited")


def test_doctor_fails_a_log_the_gate_cannot_write(audited):
    project, _, log = audited
    log.parent.rmdir()
    found = _audit_check(project)
    assert not found.passed and found.severity.value == "ERROR"
    assert "does not exist" in found.message and "refuse every call" in found.message
    assert not log.parent.exists()
    log.parent.mkdir()
    log.mkdir()
    found = _audit_check(project)
    assert not found.passed and "is a folder" in found.message


def test_doctor_on_the_command_line_shows_the_audit_check(audited, capsys):
    project, _, log = audited
    cli.main(["doctor", "--host", "codex", "--dir", str(project)])
    shown = capsys.readouterr().out
    assert f"[ok  ] codex_audit: audited: every decision is put on {log}" in shown
