"""The Codex gate ``recusal init --host codex`` writes reads the settings files: the home
folder's, and for a project gate the project's at the root it is installed in. A user-scope
gate serves every project, so it has no project root. Run as Codex runs it: the installed
interpreter with ``-I``, a real PreToolUse event on stdin, its ``cwd`` the call's folder.

Every test writes its own home folder and project in a temporary folder and points HOME,
USERPROFILE and CODEX_HOME there: no test reads or writes a real settings file."""

import io
import json
import os
import subprocess
import sys

import pytest

from recusal import codex
from recusal.settings import SETTINGS_NAME

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WINDOWS = sys.platform == "win32"
CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, importable under ``-I``."""
    top = tmp_path_factory.mktemp("codex settings python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(ROOT)
    return str(top / "v" / ("Scripts/python.exe" if WINDOWS else "bin/python"))


@pytest.fixture
def place(tmp_path, monkeypatch):
    home = tmp_path / "home"
    project = tmp_path / "project"
    for folder in (home / ".codex", project / "build", project / "infra"):
        folder.mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    return home, project


def _ask(python, gate, home, cwd, command):
    """The gate's decision for one shell call made in ``cwd``: "deny" or "" (no opinion)."""
    event = {
        "session_id": "s",
        "turn_id": "t",
        "transcript_path": None,
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
        "model": "m",
        "permission_mode": "default",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "u",
    }
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    ran = subprocess.run(
        [python, "-I", "-u", str(gate)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=str(cwd),
    )
    if not ran.stdout.strip():
        assert ran.returncode == 0, ran.stderr
        return "", ""
    out = json.loads(ran.stdout)["hookSpecificOutput"]
    return out["permissionDecision"], out.get("permissionDecisionReason", "")


def test_a_project_gate_applies_the_home_cleanup_and_its_project_file(place, python):
    home, project = place
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    assert _ask(python, gate, home, project, "rm -rf build")[0] == "deny"
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    assert _ask(python, gate, home, project, "rm -rf build") == ("", "")
    (project / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "protect": ["infra/"]}), encoding="utf-8"
    )
    decision, reason = _ask(python, gate, home, project, "echo x > infra/main.tf")
    assert decision == "deny" and "'infra/'" in reason


def test_a_project_gate_gives_no_exception_to_a_call_made_in_another_folder(
    place, python, tmp_path
):
    home, project = place
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    other = tmp_path / "other"
    (other / "build").mkdir(parents=True)
    # the event's cwd is the model's choice: it places a relative target, never the root
    assert _ask(python, gate, home, other, "rm -rf build")[0] == "deny"


def test_a_user_scope_gate_has_no_project_root(place, python):
    home, project = place
    assert codex.init(str(project), python=python, scope="user", stdout=io.StringIO()) == 0
    gate = home / ".codex" / "hooks" / codex.GATE_FILENAME
    assert gate.exists()
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    (project / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "protect": ["infra/"]}), encoding="utf-8"
    )
    # no root: no cleanup exception, and no project's file is read
    assert _ask(python, gate, home, project, "rm -rf build")[0] == "deny"
    assert _ask(python, gate, home, project, "echo x > infra/main.tf") == ("", "")


def test_a_user_scope_gate_never_takes_the_home_folder_for_a_project_root(place, python):
    home, project = place
    assert codex.init(str(project), python=python, scope="user", stdout=io.StringIO()) == 0
    gate = home / ".codex" / "hooks" / codex.GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    (home / "build").mkdir()
    # the gate is installed under the home folder, which is no project
    assert _ask(python, gate, home, home, "rm -rf build")[0] == "deny"
