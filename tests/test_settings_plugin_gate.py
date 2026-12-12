"""The Claude Code plugin's gate reads the settings file in the home folder, from its own
vendored runtime. It has no trusted project root (where CLAUDE_PROJECT_DIR comes from is
not yet confirmed for the plugin's launch), so no project's file is read, even one that
variable names.

Every test writes its own home folder and project in a temporary folder and points HOME and
USERPROFILE there: no test reads or writes a real settings file."""

import json
import os
import subprocess
import sys

from recusal.settings import SETTINGS_NAME

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE_SCRIPT = os.path.join(REPO_ROOT, "claude-plugin", "scripts", "recusal_gate.py")


def _ask(home, cwd, command, project_dir=None):
    """The plugin gate's decision for one Bash call made in ``cwd``: "deny" or "" (no
    opinion), with the refusal's reason. No PYTHONPATH: the vendored runtime decides."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "CLAUDE_PROJECT_DIR")}
    env.update({"HOME": str(home), "USERPROFILE": str(home)})
    if project_dir is not None:
        env["CLAUDE_PROJECT_DIR"] = str(project_dir)
    proc = subprocess.run(
        [sys.executable, GATE_SCRIPT],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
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


def test_the_plugin_applies_the_home_settings_file(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    assert _ask(home, tmp_path, "npm publish") == ("", "")
    path = home / SETTINGS_NAME
    path.write_text(
        json.dumps({"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}),
        encoding="utf-8",
    )
    decision, reason = _ask(home, tmp_path, "npm publish")
    assert decision == "deny" and "npm publish" in reason


def test_a_broken_home_settings_file_refuses_every_call_naming_it(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / SETTINGS_NAME).write_text('{"version": 1, "mode": "off"}', encoding="utf-8")
    decision, reason = _ask(home, tmp_path, "ls")
    assert decision == "deny" and SETTINGS_NAME in reason


def test_the_plugin_has_no_project_root_so_no_project_file_is_read(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    for folder in (home, project / "build", project / "infra"):
        folder.mkdir(parents=True)
    (home / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}),
        encoding="utf-8",
    )
    (project / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "protect": ["infra/"]}), encoding="utf-8"
    )
    for project_dir in (None, project):
        # no root: the cleanup exception is withheld and the project's protect is not read
        assert _ask(home, project, "rm -rf build", project_dir)[0] == "deny"
        assert _ask(home, project, "echo x > infra/main.tf", project_dir) == ("", "")
