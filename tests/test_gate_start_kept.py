"""The start part of a gate file, as a file: every gate has the one text, ``doctor`` says when it
is missing or changed and which command repairs it, and ``init`` and its repair register the
start without the site module only beside a gate file that can take it. How the started gates
behave is held by the tests that start them."""

import hashlib
import io
import json
import sys
from pathlib import Path

import pytest
from released_gates import FIXTURES

from recusal import __main__ as cli
from recusal import _gate_start, codex
from recusal._gate_start import CLAUDE, CODEX, REPAIR, start_text
from recusal.settings import gate_shape

HOSTS = [CLAUDE, CODEX]
OLD_GATE = {
    CLAUDE: (FIXTURES / "gate_0_23_2_claude_deny_list.py.txt").read_text(encoding="utf-8"),
    CODEX: (FIXTURES / "gate_0_23_2_codex_deny_list.py.txt").read_text(encoding="utf-8"),
}


@pytest.fixture(autouse=True)
def no_interpreter_is_asked(monkeypatch):
    """What an interpreter has installed is asked by the tests that start one."""
    monkeypatch.setattr(codex, "_recusal_folder", lambda python: _gate_start.own_folder())
    monkeypatch.setattr(codex, "_interpreter_ok", lambda python, source: True)


class Project:
    def __init__(self, folder, host):
        self.folder, self.host = folder, host
        config = folder / (".claude" if host == CLAUDE else ".codex")
        self.gate = config / "hooks" / cli.GATE_FILENAME
        self.registration = config / ("settings.json" if host == CLAUDE else "hooks.json")

    def init(self):
        out = io.StringIO()
        run = cli.init if self.host == CLAUDE else codex.init
        assert run(str(self.folder), stdout=out) == 0, out.getvalue()
        return out.getvalue()

    def repair(self):
        out = io.StringIO()
        run = cli.repair_launcher if self.host == CLAUDE else codex.repair_launcher
        return run(str(self.folder), stdout=out), out.getvalue()

    def commands(self):
        hooks = json.loads(self.registration.read_text(encoding="utf-8"))["hooks"]
        hook = hooks["PreToolUse"][0]["hooks"][0]
        return [hook[name] for name in ("command", "commandWindows") if name in hook]

    def start(self):
        """What doctor says of the start: its severity and message, or None where it is well."""
        run = cli.doctor_findings if self.host == CLAUDE else codex.doctor_findings
        found = [f for f in run(str(self.folder)) if f.check == "gate_start"]
        assert len(found) == 1, found
        return None if found[0].passed else (found[0].severity.value, found[0].message)

    def edit_gate(self, old, new):
        text = self.gate.read_text(encoding="utf-8")
        assert text.count(old) == 1
        self.gate.write_text(text.replace(old, new), encoding="utf-8")


@pytest.fixture(params=HOSTS)
def project(request, tmp_path):
    return Project(tmp_path, request.param)


def _with_an_old_gate(project):
    project.gate.parent.mkdir(parents=True)
    project.gate.write_text(OLD_GATE[project.host], encoding="utf-8")


def test_every_gate_init_writes_has_the_one_start():
    root = str(Path(sys.executable).parent)
    claude = [cli.gate_source(posture) for posture in ("deny-list", "allowlist")]
    for text in claude:
        assert text.count(start_text(CLAUDE)) == 1
    here = start_text(CODEX, _gate_start.own_folder())
    for posture in ("deny-list", "allowlist"):
        for log in (None, str(Path(root) / "log.jsonl")):
            assert codex.gate_source(posture, root, log).count(here) == 1
    # one look for both hosts: only what each hands to it differs
    look = _gate_start._LOOK
    assert look in start_text(CLAUDE) and look in here


#: The start's text as it was last decided, with FOLDER for the folder a Codex gate names. A gate
#: file keeps the text it was written with, and doctor reports every other one as changed: a new
#: hash here is a decision that every project has to be repaired.
START_TEXT = {
    CLAUDE: "bed09edace76ccf6b9d0f1cba3982c92193c1d0f9245d8cb2ced3d197763aaf7",
    CODEX: "c0f1e24f968bb138c83f6a84b7583e5453a03043e4e7f8ce459cb9f3dc43242e",
}


@pytest.mark.parametrize("host", HOSTS)
def test_the_start_s_text_changes_only_by_decision(host):
    text = start_text(host, "FOLDER")
    assert hashlib.sha256(text.encode("utf-8")).hexdigest() == START_TEXT[host]


@pytest.mark.parametrize("host", HOSTS)
def test_a_repaired_gate_is_the_gate_init_writes_today(host):
    folder = _gate_start.own_folder()
    new, why = _gate_start.with_start(OLD_GATE[host], host, folder)
    assert why is None
    assert new == (cli.gate_source("deny-list") if host == CLAUDE else codex.gate_source())
    assert _gate_start.with_start(new, host, folder) == (new, None)
    assert _gate_start.without_start(new) == OLD_GATE[host]


def test_doctor_finds_a_new_start_well(project):
    project.init()
    assert project.start() is None


def test_doctor_names_the_repair_of_an_old_start_and_the_repair_ends_it(project):
    _with_an_old_gate(project)
    said = project.init()
    assert not any(" -S " in command for command in project.commands())
    assert REPAIR[project.host] in said
    severity, message = project.start()
    assert severity == "WARNING" and REPAIR[project.host] in message
    code, said = project.repair()
    assert code == 0, said
    assert all(" -I -S -u " in command for command in project.commands())
    assert project.start() is None


@pytest.mark.parametrize(
    "old, new",
    [
        ("import importlib.util\n", "import importlib.util\n    import json\n"),
        (_gate_start._BEGIN, "import json\n" + _gate_start._BEGIN),
        (_gate_start._END, "# an end of my own"),
    ],
    ids=["a line in it", "a line before it", "its last line"],
)
def test_doctor_says_that_a_start_was_changed(project, old, new):
    project.init()
    project.edit_gate(old, new)
    severity, message = project.start()
    assert severity == "ERROR" and REPAIR[project.host] in message
    assert gate_shape(project.gate.read_text(encoding="utf-8"))[0] == "custom"


def test_a_repair_writes_a_changed_start_again_and_keeps_the_policy(project):
    project.init()
    wrote = project.gate.read_text(encoding="utf-8")
    project.edit_gate("import importlib.util\n", "import importlib.util\n    import json\n")
    project.gate.write_text(project.gate.read_text(encoding="utf-8") + "# mine\n", encoding="utf-8")
    code, said = project.repair()
    assert code == 0, said
    assert project.gate.read_text(encoding="utf-8") == wrote + "# mine\n"


def test_doctor_says_that_a_gate_without_the_start_refuses_every_call(project):
    project.init()
    project.gate.write_text(OLD_GATE[project.host], encoding="utf-8")
    severity, message = project.start()
    assert severity == "ERROR" and REPAIR[project.host] in message


@pytest.mark.parametrize("line", ["import yaml", "from my_rules import policy", "import runpy"])
def test_a_gate_that_a_start_without_site_may_break_is_left_and_named(project, line):
    _with_an_old_gate(project)
    project.init()
    text = OLD_GATE[project.host] + f"\n\ndef mine():\n    {line}\n"
    project.gate.write_text(text, encoding="utf-8")
    before = project.registration.read_bytes()
    code, said = project.repair()
    assert code == 1 and str(project.gate) in said and "site module" in said, said
    assert project.gate.read_text(encoding="utf-8") == text
    assert project.registration.read_bytes() == before


@pytest.mark.parametrize(
    "line, name",
    [
        ("import runpy", "runpy"),
        ("import importlib.util", "importlib.util"),
        ("from importlib import import_module", "importlib"),
        ("import pkgutil", "pkgutil"),
        ("import site", "site"),
        ("json = __import__('json')", "__import__"),
    ],
)
def test_what_imports_by_a_name_is_named_with_that_reason(line, name):
    """It is found: what it would import is what the repair cannot see."""
    new, why = _gate_start.with_start(OLD_GATE[CLAUDE] + f"\n\n{line}\n", CLAUDE)
    assert new is None
    assert f"it uses {name}, " in why and "by a name that is not read here" in why, why


def test_a_codex_repair_starts_no_interpreter_the_project_names(tmp_path, monkeypatch):
    project = Project(tmp_path, CODEX)
    _with_an_old_gate(project)
    project.init()
    other = tmp_path / "other" / Path(sys.executable).name
    other.parent.mkdir()
    other.write_text("", encoding="utf-8")
    monkeypatch.setattr(sys, "executable", str(other))
    asked = []
    monkeypatch.setattr(codex, "_recusal_folder", asked.append)
    before = project.registration.read_bytes()
    code, said = project.repair()
    assert code == 1 and "REFUSING" in said and REPAIR[CODEX] in said, said
    assert asked == [] and project.registration.read_bytes() == before
    assert project.gate.read_text(encoding="utf-8") == OLD_GATE[CODEX]
