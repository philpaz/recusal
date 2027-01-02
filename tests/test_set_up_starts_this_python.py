"""``init`` and ``doctor`` for Claude Code start the gate's own start once with the Python that
runs them, so a Python in which it finds no recusal is named at set-up and not by the first
refused call. They say so and change nothing for it, and start no Python a project names."""

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from installed_python import EXE, without_recusal
from released_gates import FIXTURES

from recusal import __main__ as cli

OLD_GATE = (FIXTURES / "gate_0_23_2_claude_deny_list.py.txt").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def pythons(tmp_path_factory):
    """Interpreters that cannot start the gate, each with the words that say why."""
    top = tmp_path_factory.mktemp("pythons")
    bare = without_recusal(top / "bare")
    editable = without_recusal(top / "editable")
    site = next((top / "editable").rglob("site-packages"))
    (site / "recusal-0.0.1.dist-info").mkdir()
    return {
        "bare": (bare, "no recusal is installed"),
        "editable": (editable, "editable mode"),
        "gone": (str(top / "gone" / Path(EXE).name), "could not be started"),
    }


@pytest.fixture(autouse=True)
def a_home_of_its_own(tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "APPDATA"):
        monkeypatch.setenv(name, str(tmp_path / "home"))


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def _said(run, project):
    out = io.StringIO()
    assert run(str(project), stdout=out) == 0, out.getvalue()
    return out.getvalue()


def _found(project):
    return [f for f in cli.doctor_findings(str(project)) if f.check == "gate_python"]


def _commands(project):
    settings = json.loads((project / ".claude" / "settings.json").read_text(encoding="utf-8"))
    return [hook["command"] for entry in settings["hooks"]["PreToolUse"] for hook in entry["hooks"]]


def _gate(project):
    return project / ".claude" / "hooks" / cli.GATE_FILENAME


def test_a_python_that_starts_the_gate_is_not_noted(project, monkeypatch):
    monkeypatch.setattr(sys, "executable", EXE)
    assert "NOTE" not in _said(cli.init, project)
    [found] = _found(project)
    assert found.passed and EXE in found.message


@pytest.mark.parametrize("which", ["bare", "editable", "gone"])
def test_a_python_that_does_not_is_named_with_the_reason(project, pythons, monkeypatch, which):
    python, why = pythons[which]
    monkeypatch.setattr(sys, "executable", python)
    said = _said(cli.init, project)
    [note] = [line for line in said.splitlines() if line.startswith("NOTE")]
    assert python in note and why in note
    [found] = _found(project)
    assert not found.passed and found.severity.value == "WARNING"
    assert note == f"NOTE: {found.message}"
    assert _said(cli.doctor_command, project)  # said, and no failure of the project's
    # never back to the start that reads the site module
    assert all(" -I -S -u " in command for command in _commands(project))


def test_a_repair_says_the_same(project, pythons, monkeypatch):
    _gate(project).parent.mkdir(parents=True)
    _gate(project).write_text(OLD_GATE, encoding="utf-8")
    _said(cli.init, project)
    python, why = pythons["bare"]
    monkeypatch.setattr(sys, "executable", python)
    said = _said(cli.repair_launcher, project)
    assert f"NOTE: {_found(project)[0].message}" in said.splitlines() and why in said
    assert all(" -I -S -u " in command for command in _commands(project))


def test_a_project_on_the_old_start_starts_nothing(project, monkeypatch):
    _gate(project).parent.mkdir(parents=True)
    _gate(project).write_text(OLD_GATE, encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", None)
    _said(cli.init, project)
    assert _found(project) == []


def test_only_this_python_is_started_and_no_code_of_the_project(project, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "executable", EXE)
    started = []
    run = subprocess.run

    def noted(argv, **kwargs):
        started.append((argv, kwargs["cwd"]))
        return run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", noted)
    mark = tmp_path / "it ran"
    _gate(project).parent.mkdir(parents=True)
    mine = f"\nopen({str(mark)!r}, 'w').close()\n"
    _gate(project).write_text(cli.gate_source("deny-list") + mine, encoding="utf-8")
    _said(cli.init, project)
    settings = project / ".claude" / "settings.json"
    other = settings.read_text(encoding="utf-8").replace("python3", "/another/python")
    settings.write_text(other, encoding="utf-8")
    assert _found(project)[0].passed
    assert len(started) == 2 and not mark.exists()
    for argv, folder in started:
        assert argv[:4] == [EXE, "-I", "-S", "-u"]
        assert not any(Path(place).exists() for place in (argv[4], folder))  # taken away again
        assert str(project) not in (folder, str(Path(argv[4]).parent))
