"""The Codex CLI hook: setup, the health check, the launch commands, and the record.

The contract with Codex itself (which answers refuse a call, which let it run, which files a
patch touches) is held by tests/test_codex_contract.py against Codex's source at a pinned
release. These tests hold Recusal's own side: what ``init --host codex`` writes, what
``doctor --host codex`` reports, and that the registered command starts the gate in the
shells Codex uses.
"""

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import installed_python
import pytest

import recusal.__main__ as cli
from recusal import codex
from recusal.audit import AuditLog
from recusal.claude_code import decide
from recusal.deny_list import deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
PS_WRAP = "\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1"


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, as ``pip install`` would make it:
    importable with no PYTHONPATH, which the gate's ``-I`` ignores."""
    top = tmp_path_factory.mktemp("codex python é")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(str(ROOT))
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


def _init(project, python, **kwargs):
    out = io.StringIO()
    code = codex.init(str(project), python=python, stdout=out, **kwargs)
    return code, out.getvalue()


def _event(project, tool_name="Bash", tool_input=None, **extra):
    return {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(project),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": {"command": "ls"} if tool_input is None else tool_input,
        "tool_use_id": "u",
        **extra,
    }


def _handler(project):
    hooks = json.loads((project / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    return hooks["hooks"]["PreToolUse"][-1]["hooks"][0]


# --- init ---------------------------------------------------------------------------------


def test_init_registers_one_blocking_handler_for_every_tool(tmp_path, python):
    code, text = _init(tmp_path, python)
    assert code == 0, text
    hooks = json.loads((tmp_path / ".codex" / "hooks.json").read_text(encoding="utf-8"))
    assert set(hooks) == {"hooks"} and set(hooks["hooks"]) == {"PreToolUse"}
    [group] = hooks["hooks"]["PreToolUse"]
    assert group["matcher"] == "*"
    [handler] = group["hooks"]
    assert handler["type"] == "command" and handler["onFailure"] == "block"
    assert "async" not in handler and handler["timeout"] == codex.HOOK_TIMEOUT
    assert "trust" in text  # the step without which Codex never runs the hook
    gate = tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME
    assert str(gate) in handler["command"] or str(gate).replace("\\", "/") in handler["command"]


def test_init_twice_changes_nothing(tmp_path, python):
    assert _init(tmp_path, python)[0] == 0
    before = {p: p.read_bytes() for p in (tmp_path / ".codex").rglob("*") if p.is_file()}
    code, text = _init(tmp_path, python)
    assert code == 0 and "already registers" in text and "left untouched" in text
    assert {p: p.read_bytes() for p in (tmp_path / ".codex").rglob("*") if p.is_file()} == before


def test_init_keeps_every_other_hook_and_the_description(tmp_path, python):
    folder = tmp_path / ".codex"
    folder.mkdir()
    theirs = {
        "description": "team hooks",
        "hooks": {
            "Stop": [{"hooks": [{"type": "command", "command": "echo stop"}]}],
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "lint"}]}],
        },
    }
    (folder / "hooks.json").write_text(json.dumps(theirs), encoding="utf-8")
    assert _init(tmp_path, python)[0] == 0
    hooks = json.loads((folder / "hooks.json").read_text(encoding="utf-8"))
    assert hooks["description"] == "team hooks"
    assert hooks["hooks"]["Stop"] == theirs["hooks"]["Stop"]
    assert hooks["hooks"]["PreToolUse"][0] == theirs["hooks"]["PreToolUse"][0]
    assert len(hooks["hooks"]["PreToolUse"]) == 2


@pytest.mark.parametrize(
    "text",
    [
        "",
        " \n",
        "{not json",
        "[]",
        '{"hooks": []}',
        '{"hooks": {"PreToolUse": {}}}',
        '{"extra": 1}',
    ],
)
def test_init_refuses_a_hooks_file_codex_would_not_read(tmp_path, python, text):
    folder = tmp_path / ".codex"
    folder.mkdir()
    (folder / "hooks.json").write_text(text, encoding="utf-8")
    code, out = _init(tmp_path, python)
    assert code == 1 and "REFUSING" in out
    assert (folder / "hooks.json").read_text(encoding="utf-8") == text
    assert not (folder / "hooks").exists()  # nothing half-installed


def test_init_never_overwrites_a_gate(tmp_path, python):
    gate = tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME
    gate.parent.mkdir(parents=True)
    gate.write_text("# my policy\n", encoding="utf-8")
    code, out = _init(tmp_path, python)
    assert code == 0 and "left untouched" in out
    assert gate.read_text(encoding="utf-8") == "# my policy\n"


def test_init_preserves_a_hooks_file_with_invalid_utf8(tmp_path, python):
    folder = tmp_path / ".codex"
    folder.mkdir()
    path = folder / "hooks.json"
    path.write_bytes(b"\xff")
    code, out = _init(tmp_path, python)
    assert code == 1 and "REFUSING" in out
    assert path.read_bytes() == b"\xff" and not (folder / "hooks").exists()


@pytest.mark.parametrize("package", ["missing", "incompatible", "exits"])
def test_init_refuses_an_interpreter_without_the_gate_api(tmp_path, package):
    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True)
    exe = bare / ("Scripts/python.exe" if WINDOWS else "bin/python")
    if package == "incompatible":
        installed = next(bare.rglob("site-packages")) / "recusal"
        installed.mkdir()
        (installed / "__init__.py").touch()
        (installed / "codex.py").touch()
    if package == "exits":  # ends the process with 0 before the gate is ready, past every handler
        installed = next(bare.rglob("site-packages")) / "recusal"
        installed.mkdir()
        (installed / "__init__.py").write_text("import os\nos._exit(0)\n", encoding="utf-8")
    code, out = _init(tmp_path / "p", str(exe))
    assert code == 1 and "cannot import recusal" in out
    assert not (tmp_path / "p" / ".codex").exists()


def test_init_refuses_where_only_pythonpath_has_recusal(tmp_path, monkeypatch):
    """The gate runs with ``-I``, so a PYTHONPATH that init could see is not one it will have."""
    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True)
    exe = bare / ("Scripts/python.exe" if WINDOWS else "bin/python")
    monkeypatch.setenv("PYTHONPATH", str(ROOT))
    assert _init(tmp_path / "p", str(exe))[0] == 1


def test_init_user_scope_writes_to_codex_home(tmp_path, python, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("CODEX_HOME", str(home))
    code, out = _init(tmp_path / "p", python, scope="user")
    assert code == 0, out
    assert (home / "hooks.json").is_file() and (home / "hooks" / codex.GATE_FILENAME).is_file()
    assert not (tmp_path / "p" / ".codex").exists()


def test_init_keeps_a_hooks_file_saved_while_it_runs(tmp_path, python, monkeypatch):
    folder = tmp_path / ".codex"
    folder.mkdir()
    path = folder / "hooks.json"
    path.write_text("{}", encoding="utf-8")
    edited = '{"hooks": {"Stop": []}}'
    fsync = os.fsync

    def saved_meanwhile(fd):
        fsync(fd)
        if (folder / "hooks" / codex.GATE_FILENAME).exists():
            path.write_text(edited, encoding="utf-8")

    monkeypatch.setattr(cli.os, "fsync", saved_meanwhile)
    with pytest.raises(OSError, match="run this again"):
        _init(tmp_path, python)
    assert path.read_text(encoding="utf-8") == edited


def test_the_allowlist_gate_names_an_absolute_root(tmp_path, python):
    assert _init(tmp_path, python, posture="allowlist", writable_root="out")[0] == 0
    source = (tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME).read_text(encoding="utf-8")
    assert repr(str(tmp_path / "out")) in source
    with pytest.raises(ValueError, match="absolute"):
        codex.gate_source("allowlist", "relative")


@pytest.mark.parametrize("posture", ["deny-list", "allowlist"])
def test_a_gate_that_cannot_start_refuses_by_itself(tmp_path, posture):
    """No ``onFailure`` needed: exit 2 with a reason refuses in every Codex that has hooks.
    The interpreter's environment holds no recusal, and nor does the folder the gate names."""
    gate = tmp_path / "gate.py"
    source = codex.gate_source(posture, str(tmp_path), folder=str(tmp_path))
    gate.write_text(source, encoding="utf-8")
    bare = installed_python.without_recusal(tmp_path / "bare")
    ran = subprocess.run(
        [bare, "-I", "-S", str(gate)], input=b"{}", capture_output=True, cwd=tmp_path
    )
    assert ran.returncode == 2 and b"could not start" in ran.stderr


@pytest.mark.parametrize("posture", ["deny-list", "allowlist"])
def test_a_policy_that_cannot_be_built_refuses(tmp_path, posture, python):
    """recusal imports, but the edited policy raises while it is built: still a refusal."""
    gate = tmp_path / "gate.py"
    source = codex.gate_source(posture, str(tmp_path))
    source = source.replace("    policy = ", "    policy = 1 / 0 or ", 1)
    gate.write_text(source, encoding="utf-8")
    ran = subprocess.run([python, "-E", str(gate)], input=b"{}", capture_output=True, cwd=tmp_path)
    assert ran.returncode == 2 and b"ZeroDivisionError" in ran.stderr


# --- the commands Codex runs --------------------------------------------------------------


@pytest.mark.parametrize("version", [(3, 9), (3, 10), (3, 11), (3, 14)])
def test_the_gate_starts_isolated_on_every_version(version):
    """-I: no PYTHON* variable, no user site folder or its .pth files, not the gate's folder.
    -S: no .pth or start-up file of the interpreter's own site-packages."""
    assert codex.interpreter_flags(version) == ["-I", "-S", "-u"]
    commands = codex.hook_commands("/py", "/gate.py", version)
    assert " -I -S -u " in commands["command"] and " -I -S -u " in commands["commandWindows"]


@pytest.mark.parametrize("name", ["plain", "with space", "it's", "é ü", "a$b`c"])
def test_the_commands_start_the_gate_from_any_folder_name(tmp_path, name, python):
    project = tmp_path / name
    project.mkdir()
    assert _init(project, python)[0] == 0
    handler = _handler(project)
    event = json.dumps(_event(project, tool_input={"command": "rm -rf /"})).encode()
    runs = []
    if WINDOWS:
        runs.append(["powershell", "-NoProfile", "-Command", handler["commandWindows"] + PS_WRAP])
        bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if bash.exists():
            runs.append([str(bash), "-lc", handler["command"]])
    else:
        runs.append(["/bin/sh", "-lc", handler["command"]])
    for argv in runs:
        ran = subprocess.run(argv, input=event, capture_output=True, cwd=tmp_path)
        assert ran.returncode == 2, (argv[0], ran.stderr)
        assert json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert ran.stderr.strip()


# --- doctor -------------------------------------------------------------------------------


def _failed(project, **kwargs):
    return {f.check for f in codex.doctor_findings(str(project), **kwargs) if not f.passed}


@pytest.mark.skipif(not WINDOWS, reason="a path's case matters only on Windows")
def test_a_repeat_install_accepts_the_same_launcher_in_another_case(tmp_path, python):
    # the drive letter as another terminal reports it: the same interpreter and gate
    assert _init(tmp_path, python)[0] == 0
    other = str(tmp_path)
    other = (other[0].lower() if other[0].isupper() else other[0].upper()) + other[1:]
    code, out = _init(other, python)
    assert code == 0 and "already registers the gate" in out, out
    assert _failed(other) == set()


def test_a_launcher_without_its_call_operator_is_not_the_same(tmp_path):
    # PowerShell cannot run a quoted path without `&`: that registration never starts the gate
    from recusal.codex import _same_launcher

    py, gate = tmp_path / "python.exe", tmp_path / "recusal_gate.py"
    py.write_text("")
    gate.write_text("")
    expected = f"& '{py}' -I -u '{gate}'"
    assert _same_launcher(expected, expected, True)
    assert not _same_launcher(f"'{py}' -I -u '{gate}'", expected, True)
    assert not _same_launcher(f"& '{py}' -u -I '{gate}'", expected, True)
    if os.name == "nt":
        other = str(py).swapcase()[:1] + str(py)[1:]
        assert _same_launcher(f"& '{other}' -I -u '{gate}'", expected, True)


def test_doctor_passes_a_fresh_install(tmp_path, python):
    assert _init(tmp_path, python)[0] == 0
    assert _failed(tmp_path) == set()
    assert cli.main(["doctor", "--host", "codex", "--dir", str(tmp_path)]) == 0


def test_doctor_reports_no_install(tmp_path):
    assert {"codex_gate", "codex_hooks_file"} <= _failed(tmp_path)
    assert cli.main(["doctor", "--host", "codex", "--dir", str(tmp_path)]) == 2


@pytest.mark.parametrize(
    "change, check",
    [
        (lambda h, g: h.pop("onFailure"), "codex_on_failure"),
        (lambda h, g: h.update({"async": True}), "codex_registration"),
        (lambda h, g: g.update({"matcher": "Bash"}), "codex_matcher"),
        (
            lambda h, g: h.update(
                {k: h[k].replace(" -I ", " ") for k in ("command", "commandWindows")}
            ),
            "codex_launcher",
        ),
        (
            lambda h, g: h.update(
                {
                    "command": "'/nowhere/python' -E " + h["command"].split(" -I ", 1)[1],
                    "commandWindows": "& 'C:\\nowhere\\python.exe' -E "
                    + h["commandWindows"].split(" -I ", 1)[1],
                }
            ),
            "codex_interpreter",
        ),
    ],
)
def test_doctor_names_a_registration_that_lets_calls_through(tmp_path, python, change, check):
    assert _init(tmp_path, python)[0] == 0
    path = tmp_path / ".codex" / "hooks.json"
    hooks = json.loads(path.read_text(encoding="utf-8"))
    group = hooks["hooks"]["PreToolUse"][0]
    handler = group["hooks"][0]
    change(handler, group)  # each change still names the gate
    path.write_text(json.dumps(hooks), encoding="utf-8")
    assert check in _failed(tmp_path)
    before = path.read_bytes()
    code, out = _init(tmp_path, python)
    assert code == 1 and "existing gate registration" in out
    assert path.read_bytes() == before


def test_doctor_runs_nothing_the_project_names(tmp_path, python):
    """A cloned project's hooks.json and gate are its author's code: doctor reads them only."""
    assert _init(tmp_path, python)[0] == 0
    marker = tmp_path / "ran"
    gate = tmp_path / ".codex" / "hooks" / codex.GATE_FILENAME
    gate.write_text(f"open({str(marker)!r}, 'w').close()\n", encoding="utf-8")
    codex.doctor_findings(str(tmp_path))
    assert not marker.exists()


@pytest.mark.parametrize(
    "handler, windows, expected",
    [
        (
            {"commandWindows": r"& 'C:\a b\it''s\python.exe' -E 'g'"},
            True,
            r"C:\a b\it's\python.exe",
        ),
        ({"commandWindows": r"C:\py.exe g"}, True, r"C:\py.exe"),
        ({"command_windows": r"C:\py.exe g", "command": "unused"}, True, r"C:\py.exe"),
        ({"commandWindows": "& 'unterminated"}, True, None),
        ({"command": "'/a b/python' -E g"}, False, "/a b/python"),
        ({"command": "'unterminated"}, False, None),
    ],
)
def test_doctor_reads_the_interpreter_codex_starts(handler, windows, expected):
    assert codex._python_of(handler, windows=windows) == expected


def test_doctor_says_trust_is_not_checked(tmp_path, python):
    assert _init(tmp_path, python)[0] == 0
    trust = [f for f in codex.doctor_findings(str(tmp_path)) if f.check == "codex_trust"]
    assert trust and "not checked" in trust[0].message


def test_codex_options_are_refused_for_claude_code(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["init", "--dir", str(tmp_path), "--scope", "user"])
    with pytest.raises(SystemExit):
        cli.main(["init", "--dir", str(tmp_path), "--host", "codex", "--repair-launcher"])


# --- the record ---------------------------------------------------------------------------


def test_a_codex_decision_is_recorded_as_codex(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    event = _event(tmp_path, tool_input={"command": "rm -rf /"}, agent_id="a1")
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        deny_list_policy(), audit=log, stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err
    )
    assert code == 2
    [entry] = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    action = entry["action"]
    assert action["surface"] == codex.CODEX_SURFACE and action["decision"] == "deny"
    assert action["tool_use_id"] == "u" and action["turn_id"] == "t"
    assert action["runtime"]["runtime_model"] == "m"
    assert action["runtime"]["provenance"] == "codex_pretooluse_event"
    assert entry["actor"] == "s"


def test_only_the_codex_hook_writes_the_codex_label(tmp_path):
    with pytest.raises(ValueError, match="reserved"):
        decide(
            "Bash",
            {},
            lambda *_: [],
            audit=AuditLog(str(tmp_path / "a")),
            surface="codex.pretooluse",
        )
    from recusal._adjudicate import _RESERVED_SURFACES

    assert codex.CODEX_SURFACE in _RESERVED_SURFACES


def test_an_unwritable_log_refuses(tmp_path):
    class Broken:
        def append(self, *a, **k):
            raise OSError("disk full")

    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        lambda *_: [],
        audit=Broken(),
        stdin=io.StringIO(json.dumps(_event(tmp_path))),
        stdout=out,
        stderr=err,
    )
    assert code == 2 and "audit log unavailable" in err.getvalue()


def test_a_pass_writes_nothing_at_all(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = codex.run_codex_hook(
        deny_list_policy(), stdin=io.StringIO(json.dumps(_event(tmp_path))), stdout=out, stderr=err
    )
    assert (code, out.getvalue(), err.getvalue()) == (0, "", "")


def test_fail_open_is_a_choice_that_is_recorded(tmp_path):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    code = codex.run_codex_hook(
        lambda *_: [],
        fail_closed=False,
        audit=log,
        stdin=io.StringIO("not json"),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert code == 0
    [entry] = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert (
        entry["action"]["decision"] == "defer" and entry["action"]["surface"] == "codex.pretooluse"
    )


def test_the_policy_reads_relative_paths_where_the_call_runs(tmp_path, monkeypatch):
    seen = []
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(tmp_path)
    codex.run_codex_hook(
        lambda name, _input: seen.append(os.getcwd()) or [],
        stdin=io.StringIO(json.dumps(_event(work))),
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert seen and os.path.samefile(seen[0], work)


def test_codex_settings_are_protected_paths():
    policy = deny_list_policy()
    for path in (".codex/hooks.json", ".codex/hooks/recusal_gate.py", ".codex/config.toml"):
        patch = f"*** Begin Patch\n*** Update File: {path}\n@@\n-a\n+b\n*** End Patch\n"
        assert policy("apply_patch", {"command": patch}), path
        assert policy("Bash", {"command": f"echo x > {path}"}), path
    assert policy("Bash", {"command": "cat ~/.codex/config.toml"}) == []


def test_a_sub_agent_prompt_naming_a_protected_path_is_not_a_write():
    # as the Codex gate builds its policy; the default keeps main's list (test_codex_review12)
    from recusal.deny_list import CODEX_READ_ONLY_TOOLS

    policy = deny_list_policy(read_only_tools=CODEX_READ_ONLY_TOOLS, patch_tool=True)
    assert policy("spawn_agent", {"message": "explain .codex/hooks.json"}) == []


@pytest.mark.skipif(shutil.which("powershell") is None, reason="needs Windows PowerShell")
def test_powershell_hands_the_whole_event_to_the_gate(tmp_path, python):
    """A large event, and letters outside ASCII, reach the gate intact through PowerShell."""
    assert _init(tmp_path, python)[0] == 0
    handler = _handler(tmp_path)
    big = "x" * 200_000
    # the refusal depends on the field after the large one: it must arrive, letters intact
    event = _event(tmp_path, "mcp__fs__write", {"content": big, "path": ".claude/hooks/é.py"})
    ran = subprocess.run(
        ["powershell", "-NoProfile", "-Command", handler["commandWindows"] + PS_WRAP],
        input=json.dumps(event, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
    )
    assert ran.returncode == 2 and ".claude/hooks/é.py" in ran.stderr.decode("utf-8")
