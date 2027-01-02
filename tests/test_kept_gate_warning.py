"""A gate written before 0.22 ignores settings files. After an upgrade, rerunning init keeps
that gate (it is the user's policy) and must say, then and there, what doctor says: the
settings present are inactive, and how to change that. doctor marks it a warning, [WARN],
never [FAIL] beside a passing verdict; a failure that refuses (a broken settings file) is
still [FAIL].

Every test points HOME, USERPROFILE and CODEX_HOME at a temporary folder."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from installed_python import EXE

from recusal import __main__ as cli
from recusal import codex
from recusal.settings import SETTINGS_NAME

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = str(Path(__file__).resolve().parents[1])
#: the deny-list gates init wrote in 0.21.0, byte for byte (generated from the v0.21.0 tag)
GATE_021 = (FIXTURES / "gate_0_21_0_claude_deny_list.py.txt").read_text(encoding="utf-8")
CODEX_GATE_021 = (FIXTURES / "gate_0_21_0_codex_deny_list.py.txt").read_text(encoding="utf-8")
CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}
INACTIVE = "settings_read: settings present but inactive"


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setenv("CODEX_HOME", str(folder / ".codex"))
    return folder


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, as the Codex gate's -I needs."""
    top = tmp_path_factory.mktemp("kept gate python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(REPO_ROOT)
    return str(top / "v" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))


def _claude_project_with_a_0_21_gate(tmp_path):
    project = tmp_path / "project"
    gate = project / ".claude" / "hooks" / cli.GATE_FILENAME
    gate.parent.mkdir(parents=True)
    gate.write_text(GATE_021, encoding="utf-8")  # first, so that it is registered as it was
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    return project, gate


def _main(argv, capsys):
    code = cli.main(argv)
    return code, capsys.readouterr().out


def test_rerunning_init_over_a_0_21_gate_says_its_settings_are_inactive(home, tmp_path, capsys):
    project, gate = _claude_project_with_a_0_21_gate(tmp_path)
    code, out = _main(["init", "--dir", str(project), "--allow-cleanup", "no"], capsys)
    assert code == 0 and INACTIVE not in out  # no settings file: nothing to warn about
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    code, out = _main(["init", "--dir", str(project), "--allow-cleanup", "no"], capsys)
    assert code == 0 and "gate exists, left untouched" in out
    assert f"WARNING: {INACTIVE}" in out and "run init again" in out
    assert str(home / SETTINGS_NAME) in out
    assert gate.read_text(encoding="utf-8") == GATE_021  # still kept, byte for byte


def test_a_0_21_gate_put_over_a_new_one_is_kept_and_both_things_are_said(home, tmp_path, capsys):
    """Its settings are inactive, and the command that is registered cannot run it."""
    project = tmp_path / "project"
    project.mkdir()
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    gate = project / ".claude" / "hooks" / cli.GATE_FILENAME
    gate.write_text(GATE_021, encoding="utf-8")
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    code, out = _main(["init", "--dir", str(project), "--allow-cleanup", "no"], capsys)
    assert code == 0 and "gate exists, left untouched" in out
    assert f"WARNING: {INACTIVE}" in out and "--repair-launcher" in out
    assert gate.read_text(encoding="utf-8") == GATE_021
    code, out = _main(["doctor", "--dir", str(project)], capsys)
    assert code != 0 and f"[WARN] {INACTIVE}" in out and "[FAIL] gate_start" in out


def test_doctor_marks_inactive_settings_as_a_warning_never_a_failure(home, tmp_path, capsys):
    project, _gate = _claude_project_with_a_0_21_gate(tmp_path)
    (project / SETTINGS_NAME).write_text(json.dumps({"version": 1, "protect": ["infra/"]}))
    code, out = _main(["doctor", "--dir", str(project)], capsys)
    assert f"[WARN] {INACTIVE}" in out and "[FAIL]" not in out
    assert code == 0 and "PASS" in out.splitlines()[-1]


def test_a_broken_settings_file_beside_a_0_22_gate_is_still_a_failure(
    home, tmp_path, capsys, monkeypatch
):
    # a Python with recusal installed: doctor warns of the one that runs it where it has none
    monkeypatch.setattr(sys, "executable", EXE)
    project = tmp_path / "project"
    project.mkdir()
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    (project / SETTINGS_NAME).write_text("{not json", encoding="utf-8")
    code, out = _main(["doctor", "--dir", str(project)], capsys)
    assert "[FAIL] settings_file" in out and "[WARN]" not in out and code != 0
    code, out = _main(["init", "--dir", str(project), "--allow-cleanup", "no"], capsys)
    assert "WARNING: settings_file: the gate refuses every call" in out


def test_a_current_gate_kept_by_init_gives_no_warning(home, tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    code, out = _main(["init", "--dir", str(project), "--allow-cleanup", "no"], capsys)
    assert code == 0 and "gate exists, left untouched" in out and "WARNING:" not in out


def test_rerunning_codex_init_over_a_0_21_gate_says_its_settings_are_inactive(
    home, tmp_path, python
):
    project = tmp_path / "project"
    project.mkdir()
    assert codex.init(str(project), python=python, stdout=io.StringIO()) == 0
    gate = project / ".codex" / "hooks" / codex.GATE_FILENAME
    gate.write_text(CODEX_GATE_021, encoding="utf-8")
    (project / SETTINGS_NAME).write_text(json.dumps({"version": 1, "protect": ["infra/"]}))
    out = io.StringIO()
    assert codex.init(str(project), python=python, stdout=out) == 0
    assert f"WARNING: {INACTIVE}" in out.getvalue()
    assert str(project / SETTINGS_NAME) in out.getvalue()
    assert gate.read_text(encoding="utf-8") == CODEX_GATE_021
