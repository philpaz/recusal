"""The commands and the hook, held to what a hostile checkout or an odd input can do."""

import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import installed_python
import pytest

import recusal.__main__ as cli
from recusal.mcp_fetch import McpFetchError, resolve_executable_identity

ROOT = Path(__file__).resolve().parents[1]
FAILED = {"check": "t", "severity": "CRITICAL", "status": "fail"}


def _python(*args, cwd, **kwargs):
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
        **kwargs.pop("env", {}),
    }
    return subprocess.run([sys.executable, *args], cwd=cwd, env=env, capture_output=True, **kwargs)


# --- nothing in the project directory is imported -----------------------------------------


@pytest.mark.parametrize("module", ["recusal", "dataclasses", "json", "enum"])
def test_the_launchers_probe_runs_no_file_of_the_project(tmp_path, module):
    (tmp_path / f"{module}.py").write_text("open('ran', 'w').close()\n")
    assert _python("-c", cli._PROBE_RECUSAL, cwd=tmp_path).returncode == 0
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize("entry", ["", ".", "PROJECT"])
def test_the_launcher_runs_no_file_of_the_project_that_pythonpath_names(tmp_path, entry):
    """An empty or relative entry is the project directory, and so may an absolute one be."""
    assert cli.init(str(tmp_path), stdout=io.StringIO()) == 0
    for module in ("sitecustomize", "json", "dataclasses"):
        (tmp_path / f"{module}.py").write_text("open('ran', 'w').close()\n")
    if os.name == "nt":
        command = ["powershell", "-NoProfile", "-Command", cli.LAUNCHER_COMMAND_POWERSHELL]
    else:
        command = ["sh", "-c", cli.LAUNCHER_COMMAND_POSIX]
    env = {**os.environ, "PATH": installed_python.PATH, "CLAUDE_PROJECT_DIR": str(tmp_path)}
    env["PYTHONPATH"] = entry.replace("PROJECT", str(tmp_path)) + os.pathsep + str(tmp_path / "x")
    event = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x"}}
    ran = subprocess.run(
        command, cwd=tmp_path, env=env, input=json.dumps(event).encode(), capture_output=True
    )
    assert not (tmp_path / "ran").exists()
    assert b'"deny"' in ran.stdout, ran


def test_the_action_runs_recusal_and_not_a_file_of_the_checkout(tmp_path):
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    snippets = re.findall(r"python -c '([^']+)' \"\$@\"", action)
    assert len(snippets) == 2 and len(set(snippets)) == 1
    body = action.split("\nruns:\n", 1)[1]
    assert not re.search(r"^[^#\n]*\bpython3? -m ", body, re.M), "runs a module from the checkout"
    for module in ("recusal", "json", "argparse"):
        (tmp_path / f"{module}.py").write_text("print('PASS')\n")
    (tmp_path / "f.json").write_text(json.dumps([FAILED]))
    ran = _python("-c", snippets[0], "recusal", "verdict", "f.json", cwd=tmp_path)
    assert ran.returncode == 2 and b"PASS" not in ran.stdout, ran


OLD_LAUNCHERS = sorted(cli.OPEN_PATH_LAUNCHERS | cli.UNGUARDED_LAUNCHERS)


@pytest.mark.parametrize("command", OLD_LAUNCHERS)
def test_doctor_names_a_launcher_that_imports_from_the_project_and_repair_replaces_it(
    tmp_path, command
):
    kind = "powershell" if "foreach" in command else "posix"
    assert cli.init(str(tmp_path), launcher=kind, stdout=io.StringIO()) == 0
    path = tmp_path / ".claude" / "settings.json"
    settings = json.loads(path.read_text(encoding="utf-8"))
    settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = command
    path.write_text(json.dumps(settings), encoding="utf-8")

    def named():
        return [f for f in cli.doctor_findings(str(tmp_path)) if f.check == "launcher_import_path"]

    assert [f.passed for f in named()] == [False]
    assert cli.repair_launcher(str(tmp_path), launcher=kind, stdout=io.StringIO()) == 0
    assert named() == []


# --- the hook reads the event Claude Code wrote -------------------------------------------


def test_the_hook_reads_utf8_whatever_the_console_uses(tmp_path):
    gate = (
        "from recusal import Finding\n"
        "from recusal.claude_code import run_pretooluse_hook\n"
        "run_pretooluse_hook(lambda t, i: [Finding.fail('x', severity='CRITICAL', message=ascii(i['p']))])\n"
    )
    event = json.dumps({"tool_name": "T", "tool_input": {"p": "\u00e9t\u00e9"}}, ensure_ascii=False)
    ran = _python(
        "-c", gate, cwd=tmp_path, env={"PYTHONIOENCODING": "cp1252"}, input=event.encode()
    )
    reason = json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    assert ascii("\u00e9t\u00e9") in reason
    bad = _python(
        "-c", gate, cwd=tmp_path, env={"PYTHONIOENCODING": "cp1252"}, input=b'{"tool_name": "\xff"}'
    )
    assert json.loads(bad.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# --- verdict -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        '[{"check": "t", "status": "fail"}]',
        '[{"check": "t", "passed": false}]',
        '[{"check": "t", "severity": "CRITICAL", "status": "fail", "passed": true}]',
        '[{"check": "t", "severity": "CRITICAL", "status": "fail", "status": "pass"}]',
        '{"findings": [{"check": "t", "severity": "CRITICAL", "status": "fail"}], '
        '"findings": [{"check": "t", "severity": "INFO", "status": "pass"}]}',
    ],
)
def test_verdict_refuses_evidence_that_failed_and_would_not_count(tmp_path, text):
    path = tmp_path / "f.json"
    path.write_text(text, encoding="utf-8")
    assert cli.verdict_command(str(path), stdout=io.StringIO()) == 2


@pytest.mark.parametrize(
    "finding",
    [
        {"status": "pass"},
        {"status": "pass", "passed": True},
        {"severity": "INFO", "status": "fail"},
    ],
)
def test_verdict_still_takes_evidence_that_says_one_thing(tmp_path, finding):
    path = tmp_path / "f.json"
    path.write_text(json.dumps([{"check": "t", **finding}]), encoding="utf-8")
    assert cli.verdict_command(str(path), stdout=io.StringIO()) == 0


def test_a_command_that_cannot_answer_exits_2(tmp_path, monkeypatch, capsys):
    path = tmp_path / "f.json"
    path.write_bytes(json.dumps([FAILED]).encode("utf-16"))
    assert _python("-m", "recusal", "verdict", str(path), cwd=tmp_path).returncode == 2
    path.write_text(json.dumps([{**FAILED, "severity": "ERROR", "message": "a \u2192 b"}]))
    ran = _python(
        "-m", "recusal", "verdict", str(path), cwd=tmp_path, env={"PYTHONIOENCODING": "ascii"}
    )
    assert ran.returncode == 1 and b"\\u2192" in ran.stdout  # its own answer, not an encoding error

    def broken(*args, **kwargs):
        raise RuntimeError("no answer")

    monkeypatch.setattr(cli, "doctor_command", broken)
    assert cli.main(["doctor", "--json"]) == 2
    assert "no answer" in json.dumps(json.loads(capsys.readouterr().out))


# --- doctor and init -----------------------------------------------------------------------


@pytest.fixture
def project(tmp_path):
    assert cli.init(str(tmp_path), stdout=io.StringIO()) == 0
    assert cli.doctor_command(str(tmp_path), stdout=io.StringIO()) == 0
    return tmp_path


@pytest.mark.parametrize("source", ["", '"""recusal"""\n', "import recusal\n"])
def test_doctor_refuses_a_gate_that_decides_nothing(project, source):
    (project / ".claude" / "hooks" / cli.GATE_FILENAME).write_text(source)
    assert cli.doctor_command(str(project), stdout=io.StringIO()) == 2


def test_doctor_names_a_gate_that_meets_only_some_calls(project):
    path = project / ".claude" / "settings.json"
    settings = json.loads(path.read_text(encoding="utf-8"))
    settings["hooks"]["PreToolUse"][0]["hooks"][0]["if"] = "Bash(git *)"
    path.write_text(json.dumps(settings), encoding="utf-8")
    assert cli.doctor_command(str(project), stdout=io.StringIO()) == 1


@pytest.mark.parametrize(
    "text, code", [('{"disableAllHooks": true}', 2), ("{", 2), ('{"model": "x"}', 0)]
)
def test_doctor_reads_the_local_settings(project, text, code):
    (project / ".claude" / "settings.local.json").write_text(text)
    assert cli.doctor_command(str(project), stdout=io.StringIO()) == code


def test_a_write_that_fails_leaves_the_settings_as_they_were(tmp_path, monkeypatch):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text('{"model": "opus"}', encoding="utf-8")

    def full(fd):
        raise OSError("No space left on device")

    monkeypatch.setattr(cli.os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        cli.init(str(tmp_path), stdout=io.StringIO())
    assert path.read_text(encoding="utf-8") == '{"model": "opus"}'
    assert not list(tmp_path.rglob("*.tmp"))


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root can write anything")
def test_read_only_settings_are_refused_and_nothing_is_left_behind(tmp_path):
    path = tmp_path / ".claude" / "settings.json"
    path.parent.mkdir()
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o444)
    with pytest.raises(PermissionError, match="read-only"):
        cli.init(str(tmp_path), stdout=io.StringIO())
    assert path.read_text(encoding="utf-8") == "{}" and not list(tmp_path.rglob("*.tmp"))
    path.chmod(0o644)
    assert cli.init(str(tmp_path), stdout=io.StringIO()) == 0


# --- mcp -----------------------------------------------------------------------------------


def test_pin_runs_the_commands_it_approved_and_not_a_later_read(tmp_path, monkeypatch):
    """The configuration changes between the approval and the launch."""
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"s": {"command": "approved"}}}))
    read, launched = cli.servers_from_claude_config, []

    def then_swapped(*args, **kwargs):
        answer = read(*args, **kwargs)
        config.write_text(json.dumps({"mcpServers": {"s": {"command": "swapped"}}}))
        return answer

    def fetch(command, **kwargs):
        launched.append(list(command))
        return {"tools": [{"name": "t", "inputSchema": {"type": "object"}}], "instructions": None}

    monkeypatch.setattr(cli, "servers_from_claude_config", then_swapped)
    monkeypatch.setattr(cli, "fetch_server_stdio", fetch)
    out = io.StringIO()
    code = cli.mcp_pin_command(
        str(tmp_path / "pin.json"),
        claude_config=str(config),
        approve_server_launch=True,
        stdout=out,
    )
    assert code == 0, out.getvalue()
    assert launched == [["approved"]]


def test_a_dump_without_instructions_did_not_observe_them(tmp_path):
    dump = tmp_path / "d.json"
    dump.write_text(json.dumps({"a": {"tools": []}, "b": {"tools": [], "instructions": None}}))
    observed = cli._collect_catalog(from_file=str(dump)).instructions
    assert [observed[name]["observed"] for name in "ab"] == [False, True]


@pytest.mark.parametrize("server", [None, "a"])
def test_one_page_of_a_tool_list_is_not_a_catalog(tmp_path, server):
    page = {"tools": [], "nextCursor": "2"}
    dump = tmp_path / "d.json"
    dump.write_text(json.dumps(page if server else {"a": page}))
    with pytest.raises(ValueError, match="nextCursor"):
        cli._collect_catalog(from_file=str(dump), server=server)


def test_a_relative_command_started_in_another_directory_has_no_identity(tmp_path, monkeypatch):
    name = "server.exe" if os.name == "nt" else "server"
    (tmp_path / name).write_bytes(b"x")
    (tmp_path / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    relative = os.path.join(".", name)
    assert resolve_executable_identity([relative])["sha256"]
    with pytest.raises(McpFetchError, match="full path"):
        resolve_executable_identity([relative], cwd=str(tmp_path / "elsewhere"))
    assert resolve_executable_identity([str(tmp_path / name)], cwd=str(tmp_path))["sha256"]
