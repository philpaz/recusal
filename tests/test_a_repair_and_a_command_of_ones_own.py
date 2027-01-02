"""What ``init --repair-launcher`` and ``doctor`` say where the repair is not the way: a registered
command of the person's own, a gate file that is missing, and one with a byte order mark."""

import json

import pytest
from test_gate_start_kept import (  # noqa: F401 - the fixture is used by every test here
    HOSTS,
    OLD_GATE,
    Project,
    no_interpreter_is_asked,
)

from recusal import __main__ as cli
from recusal._gate_start import CLAUDE, OWN_COMMAND


@pytest.fixture(params=HOSTS)
def project(request, tmp_path):
    return Project(tmp_path, request.param)


def _own_command(project, command):
    said = json.loads(project.registration.read_text(encoding="utf-8"))
    hook = said["hooks"]["PreToolUse"][0]["hooks"][0]
    for name in ("command", "commandWindows"):
        if name in hook:
            hook[name] = command(hook[name])
    project.registration.write_text(json.dumps(said), encoding="utf-8")


def test_a_command_of_one_s_own_that_reads_site_is_named_by_doctor(project):
    project.init()
    _own_command(project, lambda text: text.replace(" -I -S ", " -E "))
    severity, message = project.start()
    assert severity == "WARNING" and OWN_COMMAND in message
    before = project.registration.read_text(encoding="utf-8")
    code, said = project.repair()
    assert code == 1, said
    if project.host == CLAUDE:
        assert OWN_COMMAND in said and "left 1 customized" in said
    else:  # a Codex command that is not init's stops the repair, in doctor's own words
        assert project.registration.read_text(encoding="utf-8") == before
        assert "fix the existing gate registration" in said


def test_a_repair_names_a_gate_file_that_is_missing(tmp_path):
    project = Project(tmp_path, CLAUDE)
    project.init()
    project.gate.unlink()
    before = project.registration.read_bytes()
    _, said = project.repair()
    assert f"there is no gate file at {project.gate}" in said
    assert project.registration.read_bytes() == before


@pytest.mark.parametrize("made", ["today", "by 0.23.2"])
def test_doctor_reads_a_gate_with_a_byte_order_mark_as_python_does(tmp_path, made):
    project = Project(tmp_path, CLAUDE)
    if made == "by 0.23.2":
        project.gate.parent.mkdir(parents=True)
        project.gate.write_text(OLD_GATE[CLAUDE], encoding="utf-8")
    project.init()
    project.gate.write_bytes(b"\xef\xbb\xbf" + project.gate.read_bytes())
    found = [f for f in cli.doctor_findings(str(tmp_path)) if f.check == "gate_script"]
    assert [f.passed for f in found] == [True], found
