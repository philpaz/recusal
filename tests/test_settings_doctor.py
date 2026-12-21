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
    # an edited gate is not one init writes: nothing is claimed about its log
    none_given = plain.replace("run_codex_hook(policy,", "run_codex_hook(policy, audit=None,")
    assert none_given != plain
    found = _by_check(doctor_settings_findings(none_given, str(project), str(home)))
    assert "settings_record" not in found
    assert "could not be verified" in found["settings_read"].message


#: the review's examples (2026-12-12): what doctor cannot establish, it does not claim
UNUSED_EXAMPLE = (
    "import sys\n"
    "def example():\n"
    "    from recusal.claude_code import run_pretooluse_hook\n"
    "    from recusal.settings import settings_policy\n"
    "    policy = settings_policy(None)\n"
    "    run_pretooluse_hook(policy, safe_errors=True)\n"
    "sys.exit(0)\n"
)


def test_code_that_never_runs_and_a_log_set_to_none_are_not_credited(place):
    from recusal import codex

    home, project = place
    (home / SETTINGS_NAME).write_text(json.dumps(CLEANUP), encoding="utf-8")
    found = _by_check(doctor_settings_findings(UNUSED_EXAMPLE, str(project), str(home)))
    assert "could not be verified" in found["settings_read"].message
    assert "settings_file" not in found and "settings_record" not in found
    audited = codex.gate_source("deny-list", audit_log=str(project / "audit.jsonl"))
    disabled = audited.replace(
        '    audit = AuditLog(AUDIT_LOG, resume="tail")\n', "    audit = None\n"
    )
    assert disabled != audited
    found = _by_check(doctor_settings_findings(disabled, str(project), str(home)))
    assert "could not be verified" in found["settings_read"].message
    assert "settings_record" not in found


def test_only_a_string_may_stand_where_init_writes_a_path_and_nothing_may_be_added(place):
    """Where init writes a folder or a log path, an installed gate may hold any path, but
    only a written string: None or a name is something else. A statement added anywhere,
    after the last one too, makes it a gate init did not write."""
    from recusal import codex
    from recusal.settings import gate_shape

    _home, project = place
    audited = codex.gate_source("deny-list", audit_log=str(project / "a.jsonl"))
    assert gate_shape(audited) == ("settings", True)
    line = f"AUDIT_LOG = {str(project / 'a.jsonl')!r}\n"
    assert audited.count(line) == 1
    for value in ("None", "LOG_PATH", "str(project)", "b'a.jsonl'"):
        assert gate_shape(audited.replace(line, f"AUDIT_LOG = {value}\n")) == ("custom", False)
    for extra in ("policy = None\n", "import os\n", "sys.exit(0)\n"):
        assert gate_shape(audited + extra) == ("custom", False), extra
        assert gate_shape(extra + audited) == ("custom", False), extra


def test_every_gate_init_writes_is_recognised_as_written(place, tmp_path):
    from recusal import codex
    from recusal.__main__ import gate_source

    home, project = place
    root = str(tmp_path / "work")
    log = str(tmp_path / "a.jsonl")
    shapes = {
        "claude deny-list": (gate_source("deny-list"), ("settings", False)),
        "claude allowlist": (gate_source("allowlist", root), ("allowlist", False)),
        "codex deny-list": (codex.gate_source("deny-list"), ("settings", False)),
        "codex user": (codex.gate_source("deny-list", scope="user"), ("settings", False)),
        "codex audited": (codex.gate_source("deny-list", audit_log=log), ("settings", True)),
        "codex user audited": (
            codex.gate_source("deny-list", audit_log=log, scope="user"),
            ("settings", True),
        ),
        "codex allowlist": (codex.gate_source("allowlist", root), ("allowlist", False)),
        "codex allowlist audited": (
            codex.gate_source("allowlist", root, log),
            ("allowlist", True),
        ),
        "0.21.0 claude": (GATE_021, ("deny-list", False)),
        "0.21.0 codex": (CODEX_GATE_021, ("deny-list", False)),
        "0.21.0 codex audited": (
            (FIXTURES / "gate_0_21_0_codex_deny_list_audited.py.txt").read_text("utf-8"),
            ("deny-list", True),
        ),
    }
    from recusal.settings import gate_shape

    for name, (source, shape) in shapes.items():
        assert gate_shape(source) == shape, name


def test_doctor_says_what_each_entry_in_force_does(place):
    home, project = place
    _write = lambda folder, doc: (folder / SETTINGS_NAME).write_text(json.dumps(doc), "utf-8")  # noqa: E731
    _write(
        home,
        {
            "version": 1,
            "allow": [
                {"rule": "destructive_command", "remove": ["build", "dist"]},
                {"rule": "destructive_command", "git": ["clean -fdx"]},
            ],
            "refuse": [{"program": "npm", "words": ["publish"]}],
        },
    )
    _write(project, {"version": 1, "protect": ["build/keep/"]})
    from recusal import codex

    message = _by_check(
        doctor_settings_findings(codex.gate_source("deny-list"), str(project), str(home))
    )["settings_file"].message
    assert (
        "does not refuse removing build, removing dist, git clean up to -fdx at the project "
        "root (recusal defers; the host's own permission flow still decides)"
    ) in message
    assert "allows" not in message  # an exception defers to the host; it grants nothing
    assert "protects build/keep/" in message and "refuses npm publish" in message
    assert "protect wins" in message
    rootless = _by_check(
        doctor_settings_findings(codex.gate_source("deny-list", scope="user"), None, str(home))
    )["settings_file"].message
    assert "apply to no folder here" in rootless and "protect wins" not in rootless


def test_the_0_21_0_templates_doctor_rebuilds_are_byte_for_byte_what_0_21_0_wrote():
    """doctor recognises a 0.21.0 gate by rebuilding 0.21.0's text from today's template;
    the rebuild must be exactly what the v0.21.0 tag generates (the fixtures)."""
    from recusal import codex
    from recusal.__main__ import gate_source
    from recusal.settings import (
        _CLAUDE_0_21,
        _CLAUDE_0_22,
        _CODEX_0_21,
        _CODEX_0_22,
        _as_written_by_0_21,
    )

    audited = (FIXTURES / "gate_0_21_0_codex_deny_list_audited.py.txt").read_text("utf-8")
    assert _as_written_by_0_21(gate_source("deny-list"), _CLAUDE_0_22, _CLAUDE_0_21) == GATE_021
    assert _as_written_by_0_21(codex.gate_source("deny-list"), _CODEX_0_22, _CODEX_0_21) == (
        CODEX_GATE_021
    )
    rebuilt = codex.gate_source("deny-list", audit_log="/AUDIT/a.jsonl")
    assert _as_written_by_0_21(rebuilt, _CODEX_0_22, _CODEX_0_21) == audited
