"""The gate ``python -m recusal init`` writes reads the settings files: the one in the home
folder and the one at the project root, which is where the gate is installed. Run as a
real subprocess with a real PreToolUse event on stdin, the seam Claude Code uses.

Every test writes its own home folder and project in a temporary folder and points HOME
and USERPROFILE there: no test reads or writes a real settings file."""

import io
import json
import os
import subprocess
import sys

import installed_python
import pytest

from recusal.__main__ import GATE_FILENAME, init
from recusal.settings import SETTINGS_NAME

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}


def _place(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    for folder in (home, project / "build", project / "infra"):
        folder.mkdir(parents=True)
    init(str(project), stdout=io.StringIO())
    return home, project


def _ask(home, cwd, gate, command):
    """The gate's decision for one Bash call made in ``cwd``: "deny", or "" where it has no
    opinion (Claude Code's own flow decides), and the refusal's reason."""
    env = {
        **os.environ,
        "PYTHONPATH": REPO_ROOT,
        "PATH": installed_python.PATH,
        "HOME": str(home),
        "USERPROFILE": str(home),
    }
    event = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    proc = subprocess.run(
        [sys.executable, str(gate)],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=str(cwd),
    )
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return "", ""
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    return out["permissionDecision"], out.get("permissionDecisionReason", "")


def test_the_init_gate_applies_the_home_cleanup_entry_inside_its_project(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    assert _ask(home, project, gate, "rm -rf build")[0] == "deny"  # no settings: refused
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    assert _ask(home, project, gate, "rm -rf build") == ("", "")
    assert _ask(home, project, gate, "rm -rf build src")[0] == "deny"


def test_the_init_gate_reads_its_own_project_file_and_names_the_entry(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    path = project / SETTINGS_NAME
    path.write_text(json.dumps({"version": 1, "protect": ["build/", "infra/"]}), encoding="utf-8")
    decision, reason = _ask(home, project, gate, "rm -rf build")
    assert decision == "deny" and "'build/'" in reason
    decision, reason = _ask(home, project, gate, "echo x > infra/main.tf")
    assert decision == "deny" and "'infra/'" in reason


def test_the_root_is_where_the_gate_is_installed_never_the_folder_the_call_runs_in(tmp_path):
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    other = tmp_path / "other"
    (other / "build").mkdir(parents=True)
    # a call made in another folder names a `build` that is not this project's
    assert _ask(home, other, gate, "rm -rf build")[0] == "deny"
    # and a settings file there is never read as the project's
    (other / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "refuse": [{"program": "ls", "words": ["x"]}]}), encoding="utf-8"
    )
    assert _ask(home, other, gate, "ls x") == ("", "")


def test_a_gate_installed_in_the_home_folder_reads_that_file_once_as_the_home_file(tmp_path):
    home = tmp_path / "home"
    (home / "build").mkdir(parents=True)
    init(str(home), stdout=io.StringIO())
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    gate = home / ".claude" / "hooks" / GATE_FILENAME
    # read twice, the home file's `allow` would be a project file's error refusing every call
    assert _ask(home, home, gate, "ls") == ("", "")
    assert _ask(home, home, gate, "rm -rf build") == ("", "")


@pytest.mark.parametrize(
    "text",
    [
        '{"version": 1, "refuse": ' + "[" * 30000 + "]" * 30000 + "}",
        '{"version": 1}' + " " * 70000,
        '{"version": 1, "protect": [' + ", ".join(['"a/"'] * 65) + "]}",
    ],
    ids=["nested", "large", "many"],
)
def test_a_crafted_project_file_makes_the_gate_refuse_never_crash(tmp_path, text):
    """A project's settings file arrives with any repository opened. One built to break the
    reader (nesting the JSON parser cannot follow, a huge file, too many entries) must make
    the installed gate refuse each call, never exit with an error Claude Code may let pass."""
    home, project = _place(tmp_path)
    gate = project / ".claude" / "hooks" / GATE_FILENAME
    (project / SETTINGS_NAME).write_text(text, encoding="utf-8")
    decision, reason = _ask(home, project, gate, "ls")
    assert decision == "deny" and SETTINGS_NAME in reason
