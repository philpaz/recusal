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


def test_an_edit_made_while_the_cleanup_is_added_is_never_overwritten(home, monkeypatch):
    import tempfile

    path, _before = _home_file(home, {"version": 1})
    edited = b'{"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}'
    real = tempfile.mkstemp

    def edit_then_make(*args, **kwargs):
        path.write_bytes(edited)  # another writer, between the read and the write
        return real(*args, **kwargs)

    monkeypatch.setattr(tempfile, "mkstemp", edit_then_make)
    with pytest.raises(SettingsError, match="changed while"):
        grant_cleanup(str(home))
    assert path.read_bytes() == edited
    assert sorted(p.name for p in home.iterdir()) == [SETTINGS_NAME]
