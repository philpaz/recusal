"""``recusal init`` asks once whether to allow routine cleanup (Philip 2026-12-10: "yes,
add the init question to .22"). A yes, from the person running init, writes the allow entry
for build, dist and node_modules to the home settings file; the separate git clean consent
is never implied. Asked only at a terminal; anywhere else nothing is asked or written,
unless --allow-cleanup answers. A second run keeps every entry and adds no second consent;
a broken file is left as it is; a write that fails leaves the old file whole.

Every test points HOME and USERPROFILE at a temporary folder: no real settings file is read
or written."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from recusal import __main__ as cli
from recusal.settings import (
    MAX_SETTINGS_BYTES,
    SETTINGS_NAME,
    SettingsError,
    grant_cleanup,
    load_settings,
    settings_policy,
)

REPO_ROOT = str(Path(__file__).resolve().parents[1])


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(folder))
    monkeypatch.setenv("CODEX_HOME", str(folder / ".codex"))
    return folder


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def _ask(home, answer=None, *, reply=None, posture="deny-list", code=0):
    out, err = (_Terminal() if reply is not None else io.StringIO()), io.StringIO()
    stdin = _Terminal(reply) if reply is not None else io.StringIO()
    result = cli.cleanup_question(
        code, posture, answer, stdin=stdin, stdout=out, stderr=err, home=str(home)
    )
    return result, out.getvalue(), err.getvalue()


def test_yes_writes_the_cleanup_entry_and_never_the_git_clean_consent(home):
    code, out, _err = _ask(home, "yes")
    assert code == 0 and str(home / SETTINGS_NAME) in out
    settings = load_settings(str(home), None)
    assert settings.cleanup == frozenset({"build", "dist", "node_modules"})
    assert settings.git_clean is False


@pytest.mark.parametrize("reply", ["y\n", "YES\n", "yes\n"])
def test_a_yes_at_the_terminal_writes_it(home, reply):
    code, out, _err = _ask(home, reply=reply)
    assert code == 0 and cli.CLEANUP_QUESTION in out
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})


@pytest.mark.parametrize("reply", ["\n", "n\n", "no\n", "sure\n", ""])
def test_anything_but_yes_at_the_terminal_writes_nothing(home, reply):
    code, out, _err = _ask(home, reply=reply)
    assert code == 0 and "Nothing written" in out
    assert not (home / SETTINGS_NAME).exists()


def test_not_at_a_terminal_nothing_is_asked_or_written(home):
    code, out, _err = _ask(home)
    assert code == 0 and cli.CLEANUP_QUESTION not in out
    assert "not at a terminal" in out and "--allow-cleanup yes" in out
    assert not (home / SETTINGS_NAME).exists()


def test_no_writes_nothing_and_an_allowlist_or_a_failed_init_is_not_asked(home):
    assert _ask(home, "no")[0] == 0
    assert _ask(home, "yes", posture="allowlist")[0] == 0
    assert _ask(home, "yes", code=2)[0] == 2
    assert not (home / SETTINGS_NAME).exists()


def test_a_second_yes_keeps_every_entry_and_adds_no_second_consent(home):
    existing = {
        "version": 1,
        "allow": [
            {"rule": "destructive_command", "remove": ["build"]},
            {"rule": "destructive_command", "git": ["clean -fdx"]},
        ],
        "refuse": [{"program": "npm", "words": ["publish"]}],
    }
    (home / SETTINGS_NAME).write_text(json.dumps(existing), encoding="utf-8")
    path, added = grant_cleanup(str(home))
    assert added == ["dist", "node_modules"]
    doc = json.loads((home / SETTINGS_NAME).read_text(encoding="utf-8"))
    # the folders join the entry that already names cleanup folders: no entry is added
    assert doc["allow"] == [
        {"rule": "destructive_command", "remove": ["build", "dist", "node_modules"]},
        existing["allow"][1],
    ]
    assert doc["refuse"] == existing["refuse"]
    before = (home / SETTINGS_NAME).read_bytes()
    assert grant_cleanup(str(home)) == (path, [])
    code, out, _err = _ask(home, "yes")
    assert code == 0 and "already allowed" in out
    assert (home / SETTINGS_NAME).read_bytes() == before


def test_a_broken_home_file_is_left_exactly_as_it_is(home):
    (home / SETTINGS_NAME).write_text('{"version": 1, "allow": [', encoding="utf-8")
    before = (home / SETTINGS_NAME).read_bytes()
    with pytest.raises(SettingsError):
        grant_cleanup(str(home))
    code, _out, err = _ask(home, "yes")
    assert code == 1 and "cleanup not asked" in err
    assert (home / SETTINGS_NAME).read_bytes() == before


def test_a_write_that_fails_leaves_the_old_file_whole_and_no_temporary_file(home, monkeypatch):
    (home / SETTINGS_NAME).write_text(
        json.dumps({"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}),
        encoding="utf-8",
    )
    before = (home / SETTINGS_NAME).read_bytes()

    def failing_replace(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", failing_replace)
    code, _out, err = _ask(home, "yes")
    assert code == 1 and "cleanup not written" in err
    assert (home / SETTINGS_NAME).read_bytes() == before
    assert sorted(p.name for p in home.iterdir()) == [SETTINGS_NAME]


@pytest.fixture(scope="module")
def python(tmp_path_factory):
    """An interpreter with this checkout's recusal installed, as the Codex gate's -I needs."""
    top = tmp_path_factory.mktemp("cleanup question python")
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(top / "v")], check=True)
    site = next((top / "v").rglob("site-packages"))
    (site / "recusal.pth").write_text(REPO_ROOT)
    return str(top / "v" / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))


def test_the_cli_answers_from_the_flag_and_the_gate_then_allows_the_cleanup(
    home, tmp_path, monkeypatch
):
    project = tmp_path / "project"
    (project / "build").mkdir(parents=True)
    assert cli.main(["init", "--dir", str(project), "--allow-cleanup", "yes"]) == 0
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})
    monkeypatch.chdir(project)
    assert settings_policy(str(project))("Bash", {"command": "rm -rf build"}) == []


def test_the_codex_cli_asks_only_after_its_gate_is_written(home, tmp_path, python):
    refused = tmp_path / "refused"
    refused.mkdir()
    # an interpreter without recusal: init refuses, and the question is never reached
    no_recusal = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(no_recusal)], check=True)
    bare = str(no_recusal / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    argv = ["init", "--host", "codex", "--allow-cleanup", "yes", "--dir"]
    assert cli.main(argv + [str(refused), "--python", bare]) == 1
    assert not (home / SETTINGS_NAME).exists()
    written = tmp_path / "written"
    written.mkdir()
    assert cli.main(argv + [str(written), "--python", python]) == 0
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})


def test_the_cli_writes_nothing_when_not_at_a_terminal(home, tmp_path, capsys):
    project = tmp_path / "project"
    project.mkdir()
    assert cli.main(["init", "--dir", str(project)]) == 0
    assert "not at a terminal" in capsys.readouterr().out
    assert not (home / SETTINGS_NAME).exists()


GIT_ENTRY = {"rule": "destructive_command", "git": ["clean -fdx"]}


def _home_file(home, doc):
    path = home / SETTINGS_NAME
    path.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
    load_settings(str(home), None)  # the starting file is one the gate reads
    return path, path.read_bytes()


def test_at_the_entry_limit_nothing_is_written_and_init_says_so(home):
    path, before = _home_file(home, {"version": 1, "allow": [GIT_ENTRY] * 64})
    with pytest.raises(SettingsError, match="nothing written"):
        grant_cleanup(str(home))
    assert path.read_bytes() == before
    code, _out, err = _ask(home, "yes")
    assert code == 1 and "nothing written" in err and path.read_bytes() == before
    assert sorted(p.name for p in home.iterdir()) == [SETTINGS_NAME]


def test_at_the_entry_limit_an_entry_naming_cleanup_folders_is_extended(home):
    entries = [GIT_ENTRY] * 63 + [{"rule": "destructive_command", "remove": ["build"]}]
    _home_file(home, {"version": 1, "allow": entries})
    assert grant_cleanup(str(home))[1] == ["dist", "node_modules"]
    settings = load_settings(str(home), None)  # still read by the gate
    assert settings.cleanup == frozenset({"build", "dist", "node_modules"})
    assert len(json.loads((home / SETTINGS_NAME).read_text(encoding="utf-8"))["allow"]) == 64


def test_a_file_the_cleanup_would_take_past_the_byte_limit_is_left_as_it_is(home):
    words = ["abcdefghij"] * 64
    refuse = [{"program": f"tool{i}", "words": words} for i in range(64)]
    path, before = _home_file(home, {"version": 1, "refuse": refuse})
    assert len(before) < MAX_SETTINGS_BYTES  # read by the gate as it stands
    with pytest.raises(SettingsError, match="nothing written.*larger than"):
        grant_cleanup(str(home))
    assert path.read_bytes() == before


def test_an_edit_seen_before_the_move_is_kept_and_nothing_is_written(home, monkeypatch):
    path, _before = _home_file(home, {"version": 1})
    edited = b'{"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}'
    real = os.fsync
    edits = []

    def edit_while_written(fd):
        # another writer, between the read and the move: the new file is written beside the
        # old (the one atomic write every writer shares), then this edit lands
        real(fd)
        path.write_bytes(edited)
        edits.append(fd)

    monkeypatch.setattr(os, "fsync", edit_while_written)
    with pytest.raises(SettingsError, match="changed while"):
        grant_cleanup(str(home))
    assert len(edits) == 1  # the edit landed during the write, not before it
    assert path.read_bytes() == edited
    assert sorted(p.name for p in home.iterdir()) == [SETTINGS_NAME]


# The question is asked only where the installed gate uses the grant (review of 7b0ad5b):
# a successful init does not by itself mean the gate it leaves reads settings files.
FIXTURES = Path(__file__).parent / "fixtures"
GATE_021 = (FIXTURES / "gate_0_21_0_claude_deny_list.py.txt").read_text(encoding="utf-8")


def _project_with_gate(tmp_path, source=None):
    project = tmp_path / "project"
    project.mkdir()
    gate = project / ".claude" / "hooks" / "recusal_gate.py"
    if source is not None:
        gate.parent.mkdir(parents=True)
        gate.write_text(source, encoding="utf-8")
    assert cli.init(str(project), stdout=io.StringIO()) == 0
    return str(gate), str(project)


def test_a_gate_init_writes_is_asked(home, tmp_path):
    gate = _project_with_gate(tmp_path)
    out, err = _Terminal(), io.StringIO()
    code = cli.cleanup_question(
        0,
        "deny-list",
        None,
        stdin=_Terminal("y\n"),
        stdout=out,
        stderr=err,
        home=str(home),
        gate=gate,
    )
    assert code == 0 and cli.CLEANUP_QUESTION in out.getvalue()
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})


@pytest.mark.parametrize(
    "source, why",
    [(GATE_021, "written before 0.22"), (GATE_021 + "\nEDITED = True\n", "not one init writes")],
    ids=["kept from 0.21", "custom"],
)
def test_a_gate_that_ignores_settings_is_not_asked_and_home_is_unchanged(
    home, tmp_path, source, why
):
    gate = _project_with_gate(tmp_path, source)
    out = _Terminal()
    code = cli.cleanup_question(
        0,
        "deny-list",
        None,
        stdin=_Terminal("y\n"),
        stdout=out,
        stderr=io.StringIO(),
        home=str(home),
        gate=gate,
    )
    assert code == 0 and cli.CLEANUP_QUESTION not in out.getvalue()
    assert why in out.getvalue() and "Home settings unchanged" in out.getvalue()
    assert not (home / SETTINGS_NAME).exists()


def test_a_gate_with_no_project_root_is_not_asked(home, tmp_path):
    gate, _root = _project_with_gate(tmp_path)
    out = _Terminal()
    code = cli.cleanup_question(
        0,
        "deny-list",
        None,
        stdin=_Terminal("y\n"),
        stdout=out,
        stderr=io.StringIO(),
        home=str(home),
        gate=(gate, None),
    )
    assert code == 0 and cli.CLEANUP_QUESTION not in out.getvalue()
    assert "no project root" in out.getvalue() and not (home / SETTINGS_NAME).exists()


def test_a_codex_user_install_is_not_asked_and_its_gate_never_uses_the_grant(
    home, tmp_path, python, monkeypatch
):
    project = tmp_path / "project"
    (project / "build").mkdir(parents=True)
    argv = ["init", "--host", "codex", "--scope", "user", "--dir", str(project)]
    assert cli.main(argv + ["--python", python]) == 0
    assert not (home / SETTINGS_NAME).exists()
    # provisioning still writes it, and says plainly where it applies
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert cli.main(argv + ["--python", python, "--allow-cleanup", "yes"]) == 0
    assert "This gate does not use it: this gate has no project root" in out.getvalue()
    assert "every other project whose gate reads settings files" in out.getvalue()
    monkeypatch.chdir(project)
    assert settings_policy(None)("Bash", {"command": "rm -rf build"}) != []


def test_a_kept_021_gate_with_the_flag_writes_and_says_this_gate_does_not_use_it(
    home, tmp_path, capsys
):
    project = tmp_path / "project"
    gate = project / ".claude" / "hooks" / "recusal_gate.py"
    gate.parent.mkdir(parents=True)
    gate.write_text(GATE_021, encoding="utf-8")
    assert cli.main(["init", "--dir", str(project), "--allow-cleanup", "yes"]) == 0
    out = capsys.readouterr().out
    assert "This gate does not use it: the gate kept here was written before 0.22" in out
    assert load_settings(str(home), None).cleanup == frozenset({"build", "dist", "node_modules"})
