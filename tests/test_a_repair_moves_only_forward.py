"""``init --repair-launcher`` never leaves a project worse than it was: it takes no start away,
loses no launcher and none of the person's text, and what it says is so. Where it cannot mend a
gate it says what the person must do, ends with an exit other than 0, and ``doctor`` says the
same. Held on the files; how the started gates answer is held by the tests that start them."""

import difflib
import io
import json
import os
import re
import sys
from pathlib import Path

import pytest
from released_gates import FIXTURES
from test_gate_start_kept import (  # noqa: F401 - the fixture is used by every test here
    HOSTS,
    OLD_GATE,
    Project,
    no_interpreter_is_asked,
)

from recusal import __main__ as cli
from recusal import _gate_start, codex
from recusal._gate_start import CLAUDE, CODEX

MARKS = f"{_gate_start._BEGIN}\nbetween my own words\n{_gate_start._END}\n"
DESCRIBED = {
    CLAUDE: "Recusal PreToolUse gate, scaffolded",
    CODEX: "Recusal gate for Codex CLI, scaffolded",
}
WITHOUT_SITE = re.compile(r" -I -S\b")
#: What only a project whose start reads the site module may be told.
STAYS_WITH_SITE = re.compile(r"\bstays?\b[^.]*\breads\b[^.]*\bsite\b")
RUN_THE_REPAIR = re.compile(r"\brun `recusal init[^`]*--repair-launcher")


@pytest.fixture(params=HOSTS)
def project(request, tmp_path):
    return Project(tmp_path, request.param)


def _old(project, change):
    """A project an earlier release made, with the gate's text as ``change`` left it."""
    project.gate.parent.mkdir(parents=True)
    text = change(OLD_GATE[project.host])
    project.gate.write_bytes(text.encode("utf-8"))
    project.init()
    return project.gate.read_bytes(), project.registration.read_bytes()


def _below_the_description(text, line):
    end = text.index('"""\n', text.index('"""') + 3) + 4
    return text[:end] + line + text[end:]


# --- a gate that has the start keeps it ----------------------------------------------------------


@pytest.mark.parametrize("edit", ["description", "byte order mark", "second end mark"])
def test_a_repair_never_takes_the_start_without_site_away(project, edit):
    project.init()
    text = project.gate.read_text(encoding="utf-8")
    if edit == "description":
        assert text.count(DESCRIBED[project.host]) == 1
        text = text.replace(DESCRIBED[project.host], "Our team's gate, scaffolded")
    elif edit == "byte order mark":
        text = "\ufeff" + text
    else:
        text += _gate_start._END + "\n"
    project.gate.write_bytes(text.encode("utf-8"))
    assert all(map(WITHOUT_SITE.search, project.commands())), "the set-up"
    _, said = project.repair()
    assert all(map(WITHOUT_SITE.search, project.commands())), said
    assert not STAYS_WITH_SITE.search(said), said


def test_a_policy_that_imports_another_package_is_named_and_nothing_changes(project):
    project.init()
    with open(project.gate, "a", encoding="utf-8") as fh:
        fh.write("import yaml\n")
    before = project.gate.read_bytes(), project.registration.read_bytes()
    code, said = project.repair()
    assert (project.gate.read_bytes(), project.registration.read_bytes()) == before, said
    assert code != 0 and "yaml" in said, (code, said)
    assert not STAYS_WITH_SITE.search(said), said


# --- no way round in a circle ----------------------------------------------------------------------


def _same_words(one, other):
    """The longest run of the same text in both: both give one instruction."""
    match = difflib.SequenceMatcher(None, one, other, autojunk=False)
    found = match.find_longest_match(0, len(one), 0, len(other))
    return one[found.a : found.a + found.size]


@pytest.mark.parametrize("where", ["above the start", "beside the description"])
def test_what_doctor_sends_to_the_repair_the_repair_ends_or_explains(project, where):
    if where == "above the start":
        project.init()
        project.edit_gate(_gate_start._BEGIN + "\n", "import os\n" + _gate_start._BEGIN + "\n")
    else:
        _old(
            project,
            lambda text: _below_the_description(text, "@").replace('"""\n@', '"""; import os\n'),
        )
    assert project.start() is not None, "the set-up"
    code, said = project.repair()
    now = project.start()
    assert "import os\n" in project.gate.read_text(encoding="utf-8")
    if code == 0:
        assert now is None, (said, now)
        return
    assert now is not None and not RUN_THE_REPAIR.search(now[1]), now
    assert len(_same_words(said, now[1]).strip()) >= 30, (said, now)


# --- the launchers a project has -------------------------------------------------------------------


@pytest.mark.parametrize("windows", [True, False], ids=["on Windows", "elsewhere"])
@pytest.mark.parametrize("made", ["today", "by 0.23.2"])
@pytest.mark.parametrize("launchers", ["both", "auto"])
def test_a_repair_keeps_as_many_launchers_as_there_are(
    tmp_path, monkeypatch, windows, made, launchers
):
    """A project shared by two systems registers one for each."""
    monkeypatch.setattr(cli, "_WINDOWS", windows)
    project = Project(tmp_path, CLAUDE)
    if made == "by 0.23.2":
        project.gate.parent.mkdir(parents=True)
        project.gate.write_text(OLD_GATE[CLAUDE], encoding="utf-8")
        name = "settings_0_23_2_claude_both_launchers.json"
        settings = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        if launchers == "auto":
            groups = settings["hooks"]["PreToolUse"]
            settings["hooks"]["PreToolUse"] = [
                group for group in groups if ("shell" in group["hooks"][0]) == windows
            ]
        project.registration.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    else:
        assert cli.init(str(tmp_path), launcher=launchers, stdout=io.StringIO()) == 0

    def hooks():
        said = json.loads(project.registration.read_text(encoding="utf-8"))
        return [hook for group in said["hooks"]["PreToolUse"] for hook in group["hooks"]]

    shells = sorted(str(hook.get("shell")) for hook in hooks())
    assert len(shells) == (2 if launchers == "both" else 1), "the set-up"
    code, said = project.repair()
    assert code == 0, said
    assert sorted(str(hook.get("shell")) for hook in hooks()) == shells, said
    assert all(WITHOUT_SITE.search(hook["command"]) for hook in hooks())
    before = project.gate.read_bytes(), project.registration.read_bytes()
    code, said = project.repair()
    assert code == 0, said
    assert (project.gate.read_bytes(), project.registration.read_bytes()) == before


# --- what the Codex repair tells a person to run -----------------------------------------------------


def test_a_codex_repair_gives_no_program_of_the_project_to_run(tmp_path):
    """The path stands in a file of the project, which whoever wrote the project chose."""
    project = Project(tmp_path, CODEX)
    named = tmp_path / "tools" / Path(sys.executable).name
    named.parent.mkdir()
    named.write_text("", encoding="utf-8")
    assert codex.init(str(tmp_path), python=str(named), stdout=io.StringIO()) == 0
    code, said = project.repair()
    assert code != 0, said
    spelled = said.replace("\\", "/")
    path = named.as_posix()
    assert not re.search(re.escape(path) + r"\W*\s+-", spelled), said
    for sentence in re.split(r"(?<=[.;:])\s", spelled):
        if "--repair-launcher" in sentence or re.search(r"\brun\b", sentence, re.IGNORECASE):
            assert path not in sentence, said
    assert "--repair-launcher" in said and "environment" in said, said


# --- texts the start does not go into as they are ------------------------------------------------------


@pytest.mark.parametrize("made", ["old", "today"])
def test_marked_lines_in_a_string_of_the_person_s_are_only_text(project, made):
    mine = f'\nNOTE = """\n{MARKS}"""\n'
    if made == "old":
        _old(project, lambda text: text + mine)
    else:
        project.init()
        with open(project.gate, "a", encoding="utf-8", newline="") as fh:
            fh.write(mine)
    code, said = project.repair()
    assert code == 0, said
    assert mine in project.gate.read_text(encoding="utf-8"), said
    assert project.start() is None, project.start()
    assert all(map(WITHOUT_SITE.search, project.commands()))


def test_a_byte_order_mark_is_kept_or_is_the_reason_given(project):
    before = _old(project, lambda text: "\ufeff" + text)
    code, said = project.repair()
    raw = project.gate.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    if code == 0:
        assert project.start() is None, project.start()
        return
    assert (raw, project.registration.read_bytes()) == before
    assert re.search(r"byte order mark|\bBOM\b", said), said


def test_a_future_import_is_named_with_what_to_do(project):
    line = "from __future__ import annotations\n"
    before = _old(project, lambda text: _below_the_description(text, line))
    code, said = project.repair()
    assert code != 0
    assert (project.gate.read_bytes(), project.registration.read_bytes()) == before
    assert "__future__" in said, said
    assert re.search(r"\b(move|remove|put|take|delete)\b", said), said


@pytest.mark.parametrize("made", ["old", "today"])
@pytest.mark.parametrize("line", ["# mine\rX = 1\n", "# \x00\n"], ids=["a lone CR", "a zero byte"])
def test_a_character_the_repair_cannot_take_is_named_by_both(project, made, line):
    """An old Mac line end from a paste, and a zero byte as a broken disk leaves them. Nobody is
    sent round between the two, and neither ends in an error of its own."""
    if made == "old":
        _old(project, lambda text: text)
    else:
        project.init()
    with open(project.gate, "ab") as fh:
        fh.write(line.encode("utf-8"))
    before = project.gate.read_bytes()
    project.init()  # keeps the file, and says what it finds
    code, said = project.repair()
    now = project.start()
    if code == 0:
        assert now is None, (said, now)
        return
    assert project.gate.read_bytes() == before and str(project.gate) in said, said
    assert now is not None and not RUN_THE_REPAIR.search(now[1]), (said, now)
    assert len(_same_words(said, now[1]).strip()) >= 30, (said, now)


@pytest.mark.parametrize("made", ["old", "today"])
def test_the_words_for_a_gate_file_that_is_gone_lead_out(tmp_path, made):
    project = Project(tmp_path, CLAUDE)
    if made == "old":
        _old(project, lambda text: text)
    else:
        project.init()
    project.gate.unlink()
    _, said = project.repair()
    assert str(project.gate) in said and "run `recusal init`" in said, said
    project.init()
    now = project.start()
    if now is not None:  # the command of the earlier release is still the registered one
        assert made == "old" and RUN_THE_REPAIR.search(now[1]), now
        code, said = project.repair()
        assert code == 0, said
        assert project.start() is None, project.start()


# --- a repair that is broken off, or that meets another writer --------------------------------------------


def test_a_repair_broken_off_between_its_two_writes_leaves_a_gate_that_runs(project, monkeypatch):
    """The gate file is the first: with its start in it, it runs under the old command too. The
    new command beside the old gate file would refuse every call."""
    _, registered = _old(project, lambda text: text)
    replace, moves = os.replace, []

    def second_fails(source, target, **kwargs):
        moves.append(str(target))
        if len(moves) == 2:
            raise OSError("made to fail")
        return replace(source, target, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", second_fails)
        with pytest.raises(OSError, match="made to fail"):
            project.repair()
    assert len(moves) == 2, "the set-up"
    assert _gate_start.has_start(project.gate.read_text(encoding="utf-8"))
    assert project.registration.read_bytes() == registered
    code, said = project.repair()
    assert code == 0, said
    assert project.start() is None


def test_a_gate_file_the_person_saves_during_a_repair_is_kept(project, monkeypatch, capsys):
    _old(project, lambda text: text)
    mine = OLD_GATE[project.host] + "\n# saved just now\n"
    fsync, saved = os.fsync, []

    def saves(descriptor):
        if not saved:
            saved.append(project.gate.write_bytes(mine.encode("utf-8")))
        return fsync(descriptor)

    monkeypatch.setattr(os, "fsync", saves)
    options = ["--host", "codex"] if project.host == CODEX else []
    code = cli.main(["init", "--dir", str(project.folder), "--repair-launcher", *options])
    assert saved, "the set-up"
    assert project.gate.read_bytes() == mine.encode("utf-8")
    assert code != 0, capsys.readouterr()
