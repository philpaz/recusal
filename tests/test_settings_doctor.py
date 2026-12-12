"""``doctor`` says what an installed gate does with the settings files: whether it reads
them (a gate written before 0.22 does not, and init leaves it as it is), which files are in
force and whether they can be read, the project root or that there is none, and whether an
exception it lets through is on any record.

Every test writes its own home folder and project in a temporary folder and points HOME and
USERPROFILE there: no test reads or writes a real settings file."""

import io
import json
from pathlib import Path

import pytest

from recusal.__main__ import GATE_FILENAME, doctor_findings, init
from recusal.settings import SETTINGS_NAME, doctor_settings_findings

CLEANUP = {"version": 1, "allow": [{"rule": "destructive_command", "remove": ["build"]}]}
FIXTURES = Path(__file__).parent / "fixtures"
#: the deny-list gates init wrote in 0.21.0, byte for byte (generated from the v0.21.0 tag)
GATE_021 = (FIXTURES / "gate_0_21_0_claude_deny_list.py.txt").read_text(encoding="utf-8")
CODEX_GATE_021 = (FIXTURES / "gate_0_21_0_codex_deny_list.py.txt").read_text(encoding="utf-8")


@pytest.fixture
def place(tmp_path, monkeypatch):
    home = tmp_path / "home"
    project = tmp_path / "project"
    home.mkdir()
    project.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    return home, project


def _by_check(findings):
    return {f.check: f for f in findings}


def test_a_gate_written_before_0_22_is_named_when_a_settings_file_would_be_ignored(place):
    home, project = place
    quiet = _by_check(doctor_settings_findings(GATE_021, str(project), str(home)))
    assert quiet["settings_read"].passed
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    found = _by_check(doctor_settings_findings(GATE_021, str(project), str(home)))
    warning = found["settings_read"]
    assert not warning.passed and warning.severity == "WARNING"
    assert str(home / SETTINGS_NAME) in warning.message and "before 0.22" in warning.message


def test_doctor_names_the_files_in_force_the_root_and_whether_a_log_is_kept(place):
    home, project = place
    init(str(project), stdout=io.StringIO())
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    (project / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "protect": ["infra/"]}), encoding="utf-8"
    )
    found = _by_check(doctor_findings(str(project)))
    assert found["settings_file"].passed
    message = found["settings_file"].message
    assert str(home / SETTINGS_NAME) in message and str(project / SETTINGS_NAME) in message
    assert f"project root {project}" in message
    assert "settings_read" not in found  # this gate reads them
    assert "keeps no audit log" in found["settings_record"].message


def test_doctor_says_plainly_when_a_gate_has_no_project_root(place):
    home, _project = place
    from recusal import codex

    gate = codex.gate_source("deny-list", scope="user")
    found = _by_check(doctor_settings_findings(gate, None, str(home)))
    assert "this gate has no project root; project settings are not applied" in (
        found["settings_file"].message
    )


def test_a_broken_settings_file_is_critical_and_named(place):
    home, project = place
    init(str(project), stdout=io.StringIO())
    path = project / SETTINGS_NAME
    path.write_text('{"version": 1, "allow": []}', encoding="utf-8")
    found = _by_check(doctor_findings(str(project)))
    broken = found["settings_file"]
    assert not broken.passed and broken.severity == "CRITICAL"
    assert str(path) in broken.message


def test_an_init_gate_reads_settings_and_doctor_says_so(place):
    _home, project = place
    init(str(project), stdout=io.StringIO())
    assert (project / ".claude" / "hooks" / GATE_FILENAME).exists()
    found = _by_check(doctor_findings(str(project)))
    assert "settings_read" not in found
    assert found["settings_file"].passed and "no settings file" in found["settings_file"].message


def test_the_codex_doctor_names_a_user_gate_as_having_no_project_root(place, monkeypatch):
    import subprocess
    import sys

    from recusal import codex

    home, project = place
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    python = sys.executable
    venv = home.parent / "v"
    subprocess.run([python, "-m", "venv", "--without-pip", str(venv)], check=True)
    site = next(venv.rglob("site-packages"))
    (site / "recusal.pth").write_text(str(__import__("pathlib").Path(__file__).parents[1]))
    exe = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    assert codex.init(str(project), python=str(exe), scope="user", stdout=io.StringIO()) == 0
    found = _by_check(codex.doctor_findings(str(project), scope="user"))
    assert "this gate has no project root" in found["settings_file"].message
    assert codex.init(str(project), python=str(exe), stdout=io.StringIO()) == 0
    found = _by_check(codex.doctor_findings(str(project)))
    assert f"project root {project}" in found["settings_file"].message


def test_the_0_21_0_gates_are_read_as_written_before_0_22(place):
    home, project = place
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    for gate in (GATE_021, CODEX_GATE_021):
        found = _by_check(doctor_settings_findings(gate, str(project), str(home)))
        assert not found["settings_read"].passed
        assert "before 0.22" in found["settings_read"].message


def test_an_allowlist_gate_is_never_called_old_or_told_to_move_aside(place):
    from recusal import codex
    from recusal.__main__ import gate_source

    home, project = place
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    for gate in (codex.gate_source("allowlist", str(project)), gate_source("allowlist")):
        read = _by_check(doctor_settings_findings(gate, str(project), str(home)))["settings_read"]
        assert read.passed and "allowlist gate" in read.message and "by design" in read.message
        assert "before 0.22" not in read.message and "Move the gate aside" not in read.message


#: the words doctor once searched for, only in a comment and a string
DECOY = (
    "# settings_policy(PROJECT_ROOT) run_pretooluse_hook(policy, audit=AuditLog(x))\n"
    'TEXT = "policy = settings_policy(None); run_codex_hook(policy, audit=log)"\n'
    "import sys\n"
)
CUSTOM = (
    "from recusal.claude_code import run_pretooluse_hook\n"
    "def policy(tool_name, tool_input):\n"
    "    return []\n"
    "run_pretooluse_hook(policy)\n"
)
REASSIGNED = (
    "from recusal.claude_code import run_pretooluse_hook\n"
    "from recusal.settings import settings_policy\n"
    "policy = settings_policy(None)\n"
    "policy = lambda tool_name, tool_input: []\n"
    "run_pretooluse_hook(policy)\n"
)
OTHER_RUNNER_ARG = (
    "from recusal.claude_code import run_pretooluse_hook\n"
    "from recusal.settings import settings_policy\n"
    "policy = settings_policy(None)\n"
    "run_pretooluse_hook(lambda tool_name, tool_input: [])\n"
)


@pytest.mark.parametrize("gate", [DECOY, CUSTOM, REASSIGNED, OTHER_RUNNER_ARG, "def (:\n"])
def test_a_gate_init_does_not_write_could_not_be_verified(place, gate):
    home, project = place
    quiet = _by_check(doctor_settings_findings(gate, str(project), str(home)))
    assert quiet["settings_read"].passed
    assert "could not be verified" in quiet["settings_read"].message
    assert "settings_file" not in quiet and "settings_record" not in quiet
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    found = _by_check(doctor_settings_findings(gate, str(project), str(home)))
    assert not found["settings_read"].passed and found["settings_read"].severity == "WARNING"
    assert "could not be verified" in found["settings_read"].message


def test_an_audit_log_is_configured_only_where_the_runner_is_handed_one(place):
    from recusal import codex

    home, project = place
    audited = codex.gate_source("deny-list", audit_log=str(project / "audit.jsonl"))
    plain = codex.gate_source("deny-list")
    on = _by_check(doctor_settings_findings(audited, str(project), str(home)))
    off = _by_check(doctor_settings_findings(plain, str(project), str(home)))
    assert "configured to record" in on["settings_record"].message
    assert "shows only in the log itself" in on["settings_record"].message
    assert "keeps no audit log" in off["settings_record"].message
    none_given = plain.replace("run_codex_hook(policy,", "run_codex_hook(policy, audit=None,")
    assert none_given != plain
    found = _by_check(doctor_settings_findings(none_given, str(project), str(home)))
    assert "keeps no audit log" in found["settings_record"].message
