"""``doctor`` says which settings an installed gate reads only where it knows that the gate does.

A gate is judged by the recusal its own start finds, which need not be the one ``doctor`` belongs
to. Where that one is from before settings files the gate refuses every call, and "settings in
force" is wrong. So a finding, ``gate_recusal``, says which Python and which recusal the gate
runs with, one of three ways:

- a recusal like ``doctor``'s own is there: it passes;
- the one there cannot read settings files, or is older than the gate's own start: CRITICAL, since
  every call is refused, and nothing is said to be in force;
- it "could not be established", another release's recusal among such cases: never as a guess. A
  WARNING that says it was "not checked" where a settings file exists. Where Windows' launcher
  ``py`` chooses the Python, and any it could choose that is found by reading would do, the same
  is said as plain information.

Of the three the first alone calls a settings file "in force"; with the last, those there are named.

Where the gate finds none, or one that is not whole, either of the last two will do.

The authority is the gate itself: every layout is also asked of the registered gate, with its look
and with a call. ``doctor`` starts none of it, and reads files only.

The project root is the gate's too. The Codex gate for every project has none, wherever its file
stands, and a project gate has the folder above the one it is installed in."""

import ctypes
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import List, NamedTuple

import pytest
import released_gates
import started_gates
import test_the_look_on_the_pythons_of_this_machine as machine
import test_where_a_gate_finds_recusal as where
from started_gates import (
    CODEX,
    DAMAGED,
    HOSTS,
    NOTHING,
    POSIX,
    POWERSHELL,
    WINDOWS,
    Python,
    World,
    cleared,
    look_world,
)

import recusal
from recusal import _gate_recusal, _gate_start, codex
from recusal.__main__ import doctor_command
from recusal.settings import SETTINGS_NAME

LINE = "gate_recusal"
UNSURE = "could not be established"
#: this release, as ``doctor``'s own is
SAME = recusal.__version__
OLD = "0.21.0"

HOME_FILE = {"version": 1, "refuse": [{"program": "npm", "words": ["publish"]}]}
PROJECT_FILE = {"version": 1, "protect": ["infra/"]}
NO_ROOT = "this gate has no project root; project settings are not applied"


class Said(NamedTuple):
    code: int
    checks: List[dict]
    #: what is said of them all: the decision, the highest severity, the failures, the warnings
    whole: dict

    def of(self, check):
        return [c for c in self.checks if c["check"] == check]

    def failed(self, severity):
        return [c for c in self.checks if not c["passed"] and c["severity"] == severity]


def _write_settings(folder, document):
    (folder / SETTINGS_NAME).write_text(json.dumps(document), encoding="utf-8")


def _forget_settings(world):
    for file in [world.home / SETTINGS_NAME, *world.top.glob(f"*/{SETTINGS_NAME}")]:
        if file.exists():
            file.unlink()


def printed(world, how, project, path=None, scope="project", own=None, as_json=False, **extra):
    """How ``doctor`` ends in ``project``, and its text, in the environment the host starts the
    gate in. ``own``: the Python it is run by, where that is not the one that runs the tests."""
    path = [world.env.exe.parent] if path is None else path
    env = world.variables(path, **extra)
    out = io.StringIO()
    before = os.getcwd()
    with pytest.MonkeyPatch.context() as patch:
        for name in list(os.environ):
            patch.delenv(name)
        for name, value in env.items():
            patch.setenv(name, value)
        if own is not None:
            patch.setattr(sys, "executable", str(own.exe))
        os.chdir(project)
        try:
            host = "codex" if how == CODEX else "claude-code"
            code = doctor_command(str(project), as_json=as_json, stdout=out, host=host, scope=scope)
        finally:
            os.chdir(before)
    return code, out.getvalue()


def doctor(world, how, project, path=None, scope="project", own=None, **extra):
    """What ``doctor`` says there, check by check."""
    code, text = printed(world, how, project, path, scope, own, as_json=True, **extra)
    said = json.loads(text)
    assert said["exit_code"] == code
    return Said(code, said.pop("checks"), said)


def state(said):
    """ "sure", "unsure" or "refuses", and that the finding is written as that one is."""
    lines = said.of(LINE)
    assert len(lines) == 1, f"doctor has no one line on the recusal the gate runs with: {lines}"
    [line] = lines
    if UNSURE in line["message"]:
        return "unsure"
    if line["passed"]:
        return "sure"
    assert line["severity"] == "CRITICAL", line
    return "refuses"


def holds(said, answer):
    """``doctor`` agrees with what the gate did, or says that it could not tell; there is a
    settings file."""
    found = state(said)
    if found == "unsure":
        [line] = said.of(LINE)
        assert not line["passed"] and line["severity"] == "WARNING", line
        assert "not checked" in line["message"], line
        only_found(said)
    if answer.kind == "refused":
        assert found != "sure", (said.of(LINE), answer.words)
    else:
        assert found != "refuses", (said.of(LINE), answer)
        assert said.code == 0 and not said.failed("CRITICAL"), said
    if found == "refuses":
        assert said.code == 2
        in_force = [c for c in said.checks if c["passed"] and "in force" in c["message"]]
        assert not in_force, in_force
    return found


def only_found(said):
    """The lines that name a settings file, where the gate's recusal is not known to be like
    doctor's own: none says that one is in force."""
    lines = [c["message"] for c in said.checks if SETTINGS_NAME in c["message"]]
    in_force = [line for line in lines if "in force" in line]
    assert not in_force, in_force
    return lines


def the_files_are_only_found(world, project, said):
    """They are named, and not as checked."""
    files = [str(folder / SETTINGS_NAME) for folder in (world.home, project)]
    lines = [line for line in only_found(said) if "not checked" in line]
    assert any(all(file in line for file in files) for line in lines), said.checks


def from_before_settings(package):
    (package / "settings.py").unlink()


def from_before_the_start(package):
    """As 0.23.2 is: whole, with settings files, and with no ``_gate_start``. What this release's
    other modules take from that one is there under another name."""
    (package / "_gate_start.py").rename(package / "_of_another_name.py")
    for file in package.glob("*.py"):
        text = file.read_text(encoding="utf-8")
        if "from ._gate_start import " in text:
            text = text.replace("from ._gate_start import ", "from ._of_another_name import ")
            file.write_text(text, encoding="utf-8")


def put(world, site, right):
    """A recusal of this release, or one from before settings files."""
    if right:
        world.put(site, SAME)
    else:
        from_before_settings(world.put(site, OLD))


def look(world, how, project, python, **extra):
    """The gate's own look, by the interpreter alone: 0 where it finds a recusal, or half of one,
    and 1 where there is none."""
    gate = released_gates.gate_file(project, how)
    ran = subprocess.run(
        [str(python.exe), "-I", "-S", "-u", str(gate), "--look"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=str(project),
        env=world.variables(**extra),
        timeout=60,
    )
    return ran.returncode


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    return look_world(tmp_path_factory.mktemp("doctor"))


@pytest.fixture
def world(made):
    _write_settings(made.home, HOME_FILE)
    for project in ("env project", "base project"):
        if (made.top / project).is_dir():
            _write_settings(made.top / project, PROJECT_FILE)
    yield made
    _forget_settings(made)
    cleared(made)


# --- the layouts ----------------------------------------------------------------------------------


@pytest.mark.parametrize("right", [True, False], ids=["right where it looks", "old there"])
@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("name", where.ROWS)
def test_doctor_agrees_with_the_gate_on_every_layout(world, name, how, right):
    """``right``: the recusal the gate comes to is this release's and every other is an old one;
    else the other way round, so an answer from the wrong folder is a wrong answer."""
    row = where.ROWS[name]
    wanted = where._judges(row, how)
    python, extra = where._set_up(world, row, how)
    for place in row.holds.split():
        site = {
            "env": world.env.site,
            "base": world.base.site if world.base else None,
            "user": world.user_site(python),
            "beside": world.beside(),
        }[place]
        world.empty(site)
        put(world, site, right == (where.PLACES[place] == wanted))
    project = world.top / f"{row.python} project"
    path = [python.exe.parent]
    # the look says nothing of the folder that a Codex gate has in writing
    found = where._wanted(row, how)
    assert look(world, how, project, python, **extra) == (1 if found is None else 0)
    answer = world.ask(how, project, path=path, **extra)
    assert (answer.kind == "refused") == (wanted is None or not right), ("the set-up", answer)
    holds(doctor(world, how, project, path, **extra), answer)


@pytest.mark.parametrize("how", HOSTS)
def test_an_environment_s_own_recusal_is_established(world, how):
    """The everyday layout: not one to be unsure of."""
    put(world, world.env.site, True)
    said = doctor(world, how, world.top / "env project")
    [line] = said.of(LINE) or [None]
    assert line, "doctor says nothing of the recusal the gate runs with"
    assert state(said) == "sure"
    assert str(world.env.top).lower() in line["message"].lower() and SAME in line["message"]
    if how != CODEX:  # the host's PATH may be another than doctor's
        assert "PATH" in line["message"]


@pytest.mark.parametrize("files", [True, False], ids=["settings", "no settings"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_from_before_settings_files_is_critical(world, how, files):
    put(world, world.env.site, False)
    if not files:
        _forget_settings(world)
    project = world.top / "env project"
    answer = world.ask(how, project)
    assert answer.kind == "refused"
    said = doctor(world, how, project)
    assert holds(said, answer) == "refuses"
    [line] = said.of(LINE)
    assert str(world.env.top).lower() in line["message"].lower() and "settings" in line["message"]


@pytest.mark.parametrize("files", [True, False], ids=["settings", "no settings"])
@pytest.mark.parametrize("how", HOSTS)
def test_another_release_s_recusal_is_not_taken_for_doctor_s_own(world, how, files):
    """It has settings files, and which of their entries it reads is not known here."""
    world.put(world.env.site, "0.22.0")
    if not files:
        _forget_settings(world)
    project = world.top / "env project"
    assert world.ask(how, project).kind == "pass"
    said = doctor(world, how, project)
    assert state(said) == "unsure"
    [line] = said.of(LINE)
    assert "0.22.0" in line["message"]
    assert line["passed"] is (not files)
    assert said.code == 0 and not said.failed("CRITICAL")
    if files:
        the_files_are_only_found(world, project, said)


@pytest.mark.parametrize("files", [True, False], ids=["settings", "no settings"])
@pytest.mark.parametrize("made_of", ["this release", "0.23.2 itself"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_from_before_the_start_is_critical(world, how, made_of, files, monkeypatch):
    """0.23.2 is whole and reads settings files, but this gate's start asks it for a part that it
    does not have, so every call is refused."""
    if made_of == "this release":
        from_before_the_start(world.put(world.env.site, "0.23.2"))
    else:
        monkeypatch.setattr(started_gates, "ROOT", started_gates.release_0_23_2())
        world.put(world.env.site, "0.23.2")
    if not files:
        _forget_settings(world)
    project = world.top / "env project"
    answer = world.ask(how, project)
    assert answer.kind == "refused" and answer.loaded == {"0.23.2"}, ("the set-up", answer)
    said = doctor(world, how, project)
    assert holds(said, answer) == "refuses"
    [line] = said.of(LINE)
    words = " ".join(line["message"].split())
    assert "older than this gate file" in words, words
    assert os.path.normcase(str(world.env.site)) in os.path.normcase(words), words


@pytest.mark.parametrize("what", ["has no deny_list.py", *NOTHING, "is installed editable"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_recusal_that_is_not_whole_is_not_called_right(world, how, what):
    if what == "is installed editable":
        world.put_editable(world.env.site, SAME)
    else:
        DAMAGED[what](world.put(world.env.site, SAME))
    project = world.top / "env project"
    answer = world.ask(how, project)
    assert answer.kind == "refused"
    holds(doctor(world, how, project), answer)


@pytest.mark.parametrize("how", HOSTS)
def test_a_python_that_is_not_there_is_not_called_right(world, how, tmp_path):
    project = world.top / "env project"
    path = [tmp_path]
    if how == CODEX:
        registered = released_gates.registration(project, how)
        text = registered.read_text(encoding="utf-8")
        gone = text.replace(world.env.exe.name, "gone-" + world.env.exe.name)
        assert gone != text
        registered.write_text(gone, encoding="utf-8")
    try:
        said = doctor(world, how, project, path)
    finally:
        if how == CODEX:
            registered.write_text(text, encoding="utf-8")
    assert state(said) != "sure"


# --- Claude Code: which Python the launcher takes ---------------------------------------------------


@pytest.mark.parametrize("first", ["none", "old", "right"])
def test_the_first_python_on_the_path_is_the_one_that_counts(world, first):
    """A launcher asks one file for each name, the first on PATH."""
    other = world.environment(f"other, {first}")
    if first != "none":
        put(world, other.site, first == "right")
    put(world, world.env.site, first != "right")
    project = world.top / "env project"
    path = [other.exe.parent, world.env.exe.parent]
    answer = world.ask(HOSTS[0], project, path=path)
    assert (answer.kind == "pass") == (first == "right"), ("the set-up", answer)
    holds(doctor(world, HOSTS[0], project, path), answer)


def test_a_command_on_the_path_that_is_no_python_itself_is_not_guessed_at(world):
    """As a version manager puts one there: only running it would say where it leads."""
    put(world, world.env.site, True)
    how, project = HOSTS[0], world.top / "env project"
    path = [world.shims("shims for doctor", how, python3=world.env.exe)]
    answer = world.ask(how, project, path=path)
    assert answer.kind == "pass", answer
    world.forget()
    said = doctor(world, how, project, path)
    assert holds(said, answer) == "unsure"
    assert world.started() == []
    the_files_are_only_found(world, project, said)


# --- Claude Code on Windows: the launcher py ---------------------------------------------------------

ON_WINDOWS = pytest.mark.skipif(not WINDOWS, reason="Windows has the launcher py")


@pytest.fixture
def py(tmp_path):
    """A folder that holds ``py`` alone: a copy of this machine's, which is not started here."""
    found = shutil.which("py")
    if found is None:
        pytest.skip("no py on this machine")
    folder = tmp_path / "launcher"
    folder.mkdir()
    try:
        shutil.copyfile(found, str(folder / "py.exe"))
    except OSError:
        pytest.skip("the py of this machine is a name for an app, and is not copied")
    return folder


def _registered_with(world, name, launcher):
    """A project whose settings hold one launcher: PowerShell's, as ``recusal init`` writes it on
    Windows, or the one for sh. "env project" has both."""
    project = world.project(name)
    world.init(project)
    file = project / ".claude" / "settings.json"
    text = json.loads(file.read_text(encoding="utf-8"))
    kept = []
    for matched in text["hooks"]["PreToolUse"]:
        matched["hooks"] = [h for h in matched["hooks"] if ("shell" in h) == (launcher != POSIX)]
        kept += matched["hooks"]
    assert len(kept) == 1, "the set-up"
    text["hooks"]["PreToolUse"] = [m for m in text["hooks"]["PreToolUse"] if m["hooks"]]
    file.write_text(json.dumps(text), encoding="utf-8")
    return project


def _is_only_told(world, path, own, project=None):
    """``py`` picks a Python by the registry and by files of its own. Doctor does not make that
    choice again: it says so, and that is no fault of the project."""
    said = doctor(world, HOSTS[0], project or world.top / "env project", path, own=own)
    assert state(said) == "unsure"
    [line] = said.of(LINE)
    # a line that passed is printed as `ok`, which would say that it was checked
    assert line["severity"] == "INFO" and not line["passed"], line
    words = line["message"].replace("`", " ").replace(",", " ").split()
    assert "py" in words and "not checked" in line["message"], line
    assert said.code == 0
    only_found(said)
    return said


def _is_a_warning(world, path, own, project=None):
    said = doctor(world, HOSTS[0], project or world.top / "env project", path, own=own)
    assert state(said) == "unsure"
    [line] = said.of(LINE)
    assert not line["passed"] and line["severity"] == "WARNING" and "not checked" in line["message"]
    assert said.code == 0
    only_found(said)
    return line


@ON_WINDOWS
@pytest.mark.parametrize("files", [True, False], ids=["settings", "no settings"])
@pytest.mark.parametrize("others", [0, 1], ids=["one Python", "two Pythons"])
def test_windows_own_launcher_is_not_guessed_at(world, py, others, files):
    """Every ``python`` and ``python3`` in a folder of PATH has a recusal like doctor's own, and
    so has the Python doctor is run by."""
    put(world, world.env.site, True)
    path = [world.env.exe.parent]
    for number in range(others):
        other = world.environment(f"another like it {number} {files}")
        put(world, other.site, True)
        path.append(other.exe.parent)
    [line] = _is_only_told(world, [*path, py], world.env).of(LINE)
    if not files:
        _forget_settings(world)
    said = _is_only_told(world, [*path, py], world.env)
    assert said.of(LINE) == [line]
    healthy = doctor(world, HOSTS[0], world.top / "env project", path, own=world.env)
    assert state(healthy) == "sure" and healthy.code == 0
    assert said.whole == healthy.whole and said.whole["highest_severity"] == "INFO"


@ON_WINDOWS
def test_the_line_on_the_launcher_is_marked_as_told(world, py):
    """As a person reads it: not `ok`, which would say that it was checked, and no `WARN`."""
    put(world, world.env.site, True)
    project, path = world.top / "env project", [world.env.exe.parent, py]
    code, text = printed(world, HOSTS[0], project, path, own=world.env)
    [line] = [line for line in text.splitlines() if f"] {LINE}: " in line]
    assert line.startswith("  [info] ") and UNSURE in line and code == 0
    assert "[WARN]" not in text and "[FAIL]" not in text, text


@ON_WINDOWS
def test_the_settings_files_beside_the_launcher_are_only_found(world, py):
    put(world, world.env.site, True)
    project = world.top / "env project"
    said = _is_only_told(world, [world.env.exe.parent, py], world.env)
    the_files_are_only_found(world, project, said)


@ON_WINDOWS
@pytest.mark.parametrize("where_it_is", ["base", "env"])
def test_a_free_threaded_python_is_not_read_as_doctor_s_own(world, where_it_is):
    """Windows' installer puts ``python3.13t.exe`` beside ``python.exe``, and it keeps a user's
    packages in a folder of its own."""
    python = world.the_base() if where_it_is == "base" else world.env
    put(world, python.site, True)
    project = world.top / f"{where_it_is} project"
    said = doctor(world, CODEX, project, own=python)
    assert state(said) == "sure", ("the set-up", said.checks)
    free = python.exe.with_name(f"python3.{sys.version_info[1]}t.exe")
    shutil.copyfile(str(python.exe), str(free))
    registered = released_gates.registration(project, CODEX)
    before = registered.read_text(encoding="utf-8")
    text = json.loads(before)
    entry = codex.hook_entry(str(free), str(released_gates.gate_file(project, CODEX)))
    text["hooks"]["PreToolUse"][0]["hooks"] = [entry]
    registered.write_text(json.dumps(text), encoding="utf-8")
    try:
        said = doctor(world, CODEX, project, own=python)
    finally:
        free.unlink()
        registered.write_text(before, encoding="utf-8")
    assert state(said) == "unsure", said.of(LINE)
    [line] = said.of(LINE)
    assert not line["passed"] and line["severity"] == "WARNING" and said.code == 0
    assert free.name in line["message"] and "not read here" in line["message"], line
    the_files_are_only_found(world, project, said)


@ON_WINDOWS
@pytest.mark.parametrize("first", [True, False], ids=["first", "last"])
@pytest.mark.parametrize("name", ["python", "python3"])
@pytest.mark.parametrize("what", ["old", "none"])
def test_the_launcher_beside_a_python_that_would_not_do_is_a_warning(world, py, what, name, first):
    """``py`` may choose that one, wherever on PATH it stands. PowerShell's launcher alone asks
    ``py`` first."""
    put(world, world.env.site, True)
    project = _registered_with(world, f"for PowerShell, {what} {name} {first}", POWERSHELL)
    other = world.environment(f"beside py, {what} {name} {first}")
    if what == "old":
        put(world, other.site, False)
    if name != "python":
        other.exe.rename(other.exe.with_name(f"{name}.exe"))
    path = [world.env.exe.parent, other.exe.parent]
    _is_a_warning(world, [*(path[::-1] if first else path), py], world.env, project)


@ON_WINDOWS
def test_the_launcher_beside_another_release_is_a_warning(world, py):
    """It loads settings files, and which of their entries it reads is not known here."""
    put(world, world.env.site, True)
    project = _registered_with(world, "for PowerShell, another release", POWERSHELL)
    other = world.environment("beside py, another release")
    world.put(other.site, "0.22.0")
    _is_a_warning(world, [world.env.exe.parent, other.exe.parent, py], world.env, project)


@ON_WINDOWS
@pytest.mark.parametrize("launcher", ["py", "no py"])
def test_an_old_recusal_that_the_launcher_for_sh_comes_to_is_critical(world, py, launcher):
    """Where both are registered both judge a call, and the one for sh asks ``python3`` first and
    ``py`` last. What ``py`` would choose does not matter then."""
    put(world, world.env.site, True)
    other = world.environment(f"for sh, old, {launcher}")
    put(world, other.site, False)
    python3 = other.exe.with_name("python3.exe")
    other.exe.rename(python3)
    path = [world.env.exe.parent, other.exe.parent, *([py] if launcher == "py" else [])]
    project = world.top / "env project"
    answer = world.ask(POSIX, project, path=path)
    assert answer.kind == "refused", ("the set-up", answer)
    if launcher != "py":
        assert world.ask(POWERSHELL, project, path=path).kind == "pass", "the set-up"
    said = doctor(world, HOSTS[0], project, path, own=world.env)
    assert holds(said, answer) == "refuses" and said.code == 2
    [line] = said.of(LINE)
    assert str(other.top).lower() in line["message"].lower()


@ON_WINDOWS
@pytest.mark.parametrize("what", ["old", "none"])
def test_the_launcher_and_a_python_of_doctor_s_own_that_would_not_do(world, py, what):
    """``none``: as where doctor is run from a checkout, or from an editable install."""
    put(world, world.env.site, True)
    own = world.environment(f"doctor's own, {what}")
    if what == "old":
        put(world, own.site, False)
    _is_a_warning(world, [world.env.exe.parent, py], own)


@ON_WINDOWS
@pytest.mark.parametrize("path", ["a python", "no python"])
def test_the_launcher_and_no_recusal_anywhere_is_a_warning(world, py, path):
    """In no Python on PATH, or there is none there, and none in doctor's own."""
    _is_a_warning(world, [*([world.env.exe.parent] if path == "a python" else []), py], world.env)


# What Windows itself puts on PATH for a Python that is not installed: `python.exe` and
# `python3.exe` in a folder `WindowsApps`, links to the app that opens its store.


def _stub(file):
    """Such a link, as Windows makes it: of no length, not to be opened as a file, and told by
    its tag. Its words are those of Windows' own."""
    app = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"
    program = rf"C:\Program Files\WindowsApps\{app}\AppInstallerPythonRedirector.exe"
    told = "".join(part + "\0" for part in (app, f"{app}!PythonRedirector", program, "0"))
    data = struct.pack("<I", 3) + told.encode("utf-16-le")
    data = struct.pack("<IHH", stat.IO_REPARSE_TAG_APPEXECLINK, len(data), 0) + data
    file.write_bytes(b"")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    # to write, shared with none, one that is there, the name itself and not where it leads
    handle = kernel.CreateFileW(str(file), 0x40000000, 0, None, 3, 0x02200000, None)
    assert handle != ctypes.c_void_p(-1).value, ctypes.get_last_error()
    done, set_it = ctypes.c_uint32(), 0x900A4
    ok = kernel.DeviceIoControl(
        *(ctypes.c_void_p(handle), set_it, data, len(data), None, 0, ctypes.byref(done), None)
    )
    error = ctypes.get_last_error()
    kernel.CloseHandle(ctypes.c_void_p(handle))
    assert ok, error
    made = os.lstat(str(file))
    assert (made.st_size, made.st_reparse_tag) == (0, stat.IO_REPARSE_TAG_APPEXECLINK)
    with pytest.raises(OSError):
        file.read_bytes()


@pytest.fixture
def store(tmp_path):
    folder = tmp_path / "WindowsApps"
    folder.mkdir()
    for name in ("python.exe", "python3.exe"):
        _stub(folder / name)
    return folder


@ON_WINDOWS
@pytest.mark.parametrize("launcher", ["py", "no py"])
def test_a_link_to_the_store_behind_a_good_python_adds_no_warning(world, py, store, launcher):
    put(world, world.env.site, True)
    path = [world.env.exe.parent, store]
    project = _registered_with(world, f"for PowerShell, the store and {launcher}", POWERSHELL)
    if launcher == "py":
        said = _is_only_told(world, [*path, py], world.env, project)
    else:
        said = doctor(world, HOSTS[0], project, path, own=world.env)
        assert state(said) == "sure" and said.code == 0
    assert said.whole["highest_severity"] == "INFO", said.checks


@ON_WINDOWS
@pytest.mark.parametrize("behind", ["a good python", "nothing"])
def test_a_link_to_the_store_that_is_asked_before_the_launcher(world, py, store, behind):
    """The launcher for sh asks ``python3`` and ``python`` first and ``py`` last. A link is no
    Python, so ``py`` is what answers, and the line says which file was not read."""
    put(world, world.env.site, True)
    project = _registered_with(world, f"for sh, {behind}", POSIX)
    path = [store, py] if behind == "nothing" else [store, py, world.env.exe.parent]
    said = doctor(world, POSIX, project, path, own=world.env)
    assert state(said) == "unsure"
    [line] = said.of(LINE)
    assert line["severity"] == "INFO" and not line["passed"], line
    assert "not checked" in line["message"]
    assert str(store).lower() in line["message"].lower() and "not read" in line["message"]


@ON_WINDOWS
def test_a_link_to_the_store_that_is_asked_first_without_the_launcher_is_a_warning(world, store):
    put(world, world.env.site, True)
    _is_a_warning(world, [store, world.env.exe.parent], world.env)


# --- the Pythons of this machine ------------------------------------------------------------------


@pytest.mark.parametrize("kind", machine.KINDS)
def test_doctor_agrees_with_the_gate_on_such_a_python(tmp_path, kind):
    """A copy of it, so nothing is written into a real one: its environment, and its own folder."""
    found = machine._here(kind)[0]
    exe = machine._copy(found, tmp_path / "copy")
    if exe is None:
        pytest.skip(f"a copy of one that is {kind} does not run from another folder")
    print("met:", kind, *found)
    world = machine.Theirs(tmp_path / "world", exe)
    _write_settings(world.home, HOME_FILE)
    own = [Path(p) for p in machine._ordinary(world, exe, CODEX)]
    assert own, ("the set-up", kind, found)
    pythons = [world.env, *(Python(Path(exe), site, site) for site in own)]
    for number, python in enumerate(pythons):
        assert tmp_path.resolve() in python.site.resolve().parents
        put(world, python.site, True)
        project = world.project(f"project {number}")
        world.init(project, python)
        for right in (True, False):
            world.empty(python.site)
            put(world, python.site, right)
            for how in HOSTS:
                answer = world.ask(how, project, path=[python.exe.parent])
                assert (answer.kind == "pass") == right, ("the set-up", kind, how, answer)
                holds(doctor(world, how, project, [python.exe.parent]), answer)
        world.empty(python.site)


@pytest.mark.parametrize("style", machine.STYLES)
def test_doctor_agrees_with_the_gate_on_a_homebrew(tmp_path, style):
    """One made here: for the Python itself, by its own name and by the one Homebrew gives it,
    and for an environment that shares its packages, doctor says which recusal the gate finds."""
    brew = machine.a_homebrew(tmp_path / "brew", style)
    world = machine.Theirs(tmp_path / "world", str(brew.exe))
    world.shares("true")
    _write_settings(world.home, HOME_FILE)
    by_name = brew.opt / "bin" / "python3"
    # what is in the folder of every release, and what in the Python's own
    placed = [(True, None), (False, None)]
    if not brew.own.is_symlink():
        placed += [(True, False), (False, True)]
    # Homebrew's Python takes its prefix from the name it is started by; one made here of a
    # Python that follows every link does not, and doctor reads files only
    as_homebrews = os.path.abspath(machine._prefixes(world, by_name)[0]) == str(brew.opt)
    for number, exe in enumerate((brew.exe, by_name, world.env.exe)):
        python = Python(exe, brew.site, brew.site)
        put(world, brew.site, True)
        project = world.project(f"project {number}")
        world.init(project, python)
        for shared, own in placed:
            world.empty(brew.site, brew.own)
            put(world, brew.site, shared)
            if own is not None:
                if exe != brew.exe and not as_homebrews:
                    continue
                put(world, brew.own, own)
            prefix, _ = machine._prefixes(world, exe)
            before = own is not None and brew.folders(prefix)[0] == os.path.realpath(str(brew.own))
            right = own if before else shared
            for how in HOSTS:
                answer = world.ask(how, project, path=[exe.parent])
                met = (style, exe, how, "prefix", prefix, "shared", shared, "own", own)
                assert (answer.kind == "pass") == right, ("the set-up", *met, answer)
                found = holds(doctor(world, how, project, [exe.parent]), answer)
                assert found == ("sure" if right else "refuses"), met
        world.empty(brew.site, brew.own)


@pytest.mark.skipif(WINDOWS, reason="Homebrew is for macOS and Linux")
@pytest.mark.parametrize("how", HOSTS)
@pytest.mark.parametrize("minor", [9, 11, 12, 15])
def test_doctor_reads_the_framework_homebrew_installs_on_macos(tmp_path, minor, how):
    """Its files alone, for every system that has links: the program that the usual names lead to
    is in a framework in the release's folder, and none of its library is beside those names."""
    top = Path(os.path.realpath(str(tmp_path))) / "homebrew"
    version = f"3.{minor}"
    if os.path.exists(f"/lib/python{version}/os.py"):
        pytest.skip(f"this system's own {version} stands above every folder made here")
    keg = top / "Cellar" / f"python@{version}" / f"{version}.1"
    framework = keg / "Frameworks" / "Python.framework" / "Versions" / version
    library, one = (at / "lib" / f"python{version}" for at in (framework, top))
    for folder in (framework / "bin", library, one / "site-packages", keg / "bin", top / "opt"):
        folder.mkdir(parents=True)
    (library / "os.py").write_text("", encoding="utf-8")
    program = framework / "bin" / f"python{version}"
    program.write_bytes(_gate_recusal._PROGRAM[0])
    (keg / "bin" / f"python{version}").symlink_to(program)
    opt = top / "opt" / f"python@{version}"
    opt.symlink_to(keg)
    if minor < 12:
        (library / "site-packages").symlink_to(one / "site-packages")
    else:
        (library / "site-packages").mkdir()
    own = library / "site-packages"
    named = f"sys.path = [p.replace('{own}', '{one / 'site-packages'}') for p in sys.path]\n"
    (library / "sitecustomize.py").write_text(named, encoding="utf-8")
    env = tmp_path / "env"
    (env / "bin").mkdir(parents=True)
    (env / "lib" / f"python{version}" / "site-packages").mkdir(parents=True)
    (env / "bin" / "python3").symlink_to(opt / "bin" / f"python{version}")
    lines = f"home = {opt / 'bin'}\ninclude-system-site-packages = true\nversion = {version}.1\n"
    (env / "pyvenv.cfg").write_text(lines, encoding="utf-8")
    start = _gate_start.start_text(_gate_start.CODEX if how == CODEX else _gate_start.CLAUDE)
    for exe in (opt / "bin" / f"python{version}", env / "bin" / "python3"):
        place, why, _ = _gate_recusal._look(start, str(exe))
        assert place is None, (exe, why)
        package = one / "site-packages" / "recusal"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        for left_over in (False, True):  # in the framework's own folder, which is not read then
            if left_over and minor >= 12:
                shutil.copytree(str(package), str(own / "recusal"))
            place, why, _ = _gate_recusal._look(start, str(exe))
            assert place and os.path.realpath(place) == str(one / "site-packages"), (exe, why)
        shutil.rmtree(str(package))
        shutil.rmtree(str(own / "recusal"), ignore_errors=True)


# --- a gate from before the start ------------------------------------------------------------------


@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_that_starts_the_old_way_is_not_called_right_with_an_old_recusal(tmp_path, how):
    """Its Python reads path files and start-up files, which are not followed here."""
    world = World(tmp_path / "world", base=False)
    project = world.project("project")
    gate = "0_23_2_codex_deny_list" if how == CODEX else "0_23_2_claude_deny_list"
    released_gates.write(world, project, released_gates.Made(how, gate))
    put(world, world.env.site, False)
    _write_settings(project, PROJECT_FILE)
    answer = world.ask(how, project)
    assert answer.kind == "refused", ("the set-up", answer)
    assert state(doctor(world, how, project)) != "sure"


# --- what a healthy project is told ---------------------------------------------------------------


@pytest.mark.parametrize("how", HOSTS)
def test_the_line_on_the_settings_of_a_healthy_project_stays_as_it_is(world, how):
    put(world, world.env.site, True)
    project = world.top / "env project"
    assert world.ask(how, project).kind == "pass"
    said = doctor(world, how, project)
    [line] = said.of("settings_file")
    assert line["passed"] and line["message"] == (
        f"settings in force: {world.home / SETTINGS_NAME}, {project / SETTINGS_NAME}; "
        f"project root {project}; protects infra/; refuses npm publish"
    )
    assert said.code == 0 and not said.failed("CRITICAL") and not said.failed("ERROR")


@pytest.mark.parametrize("how", HOSTS)
def test_a_healthy_project_with_no_settings_file_stays_healthy(world, how):
    put(world, world.env.site, True)
    _forget_settings(world)
    project = world.top / "env project"
    said = doctor(world, how, project)
    [line] = said.of("settings_file")
    assert line["passed"]
    assert line["message"] == f"settings in force: no settings file; project root {project}"
    assert said.code == 0 and not said.failed("CRITICAL") and not said.failed("ERROR")


@pytest.mark.parametrize("how", HOSTS)
def test_the_other_exits_stay_as_they_are(world, how, tmp_path):
    """2 where there is no gate, and 2 where the gate refuses for a settings file it cannot read."""
    assert doctor(world, how, tmp_path).code == 2
    put(world, world.env.site, True)
    project = world.top / "env project"
    (project / SETTINGS_NAME).write_text("{", encoding="utf-8")
    said = doctor(world, how, project)
    [line] = said.of("settings_file")
    assert said.code == 2 and not line["passed"] and line["severity"] == "CRITICAL"


# --- whose project root ----------------------------------------------------------------------------


def _codex_text(world, scope, audited=False):
    log = str(world.top / "audit.jsonl") if audited else None
    return codex.gate_source("deny-list", audit_log=log, scope=scope, folder=str(world.env.site))


@pytest.fixture
def one(tmp_path):
    """A world of one project, with a gate of each host and a recusal like doctor's own."""
    world = World(tmp_path / "world", base=False)
    put(world, world.env.site, True)
    project = world.project("project")
    world.init(project, world.env)
    _write_settings(world.home, HOME_FILE)
    _write_settings(project, PROJECT_FILE)
    return world, project


def _write_in(folder):
    return {"file_path": str(folder / "infra" / "a.tf"), "content": "x"}


@pytest.mark.parametrize("audited", [False, True], ids=["plain", "audited"])
@pytest.mark.parametrize("how", HOSTS)
def test_a_gate_for_every_project_has_no_root_in_a_project_either(one, how, audited):
    """Its file in a project, where the host starts it for that project: it reads the home file."""
    world, project = one
    gate = released_gates.gate_file(project, how)
    gate.write_text(_codex_text(world, "user", audited), encoding="utf-8")
    if how == CODEX:
        answer = world.ask(how, project, _write_in(project), tool="Write")
        assert answer.kind == "pass", ("the gate reads no project file", answer)
    said = doctor(world, how, project)
    [line] = said.of("settings_file")
    assert line["passed"]
    assert str(world.home / SETTINGS_NAME) in line["message"] and NO_ROOT in line["message"]
    assert str(project / SETTINGS_NAME) not in line["message"]
    assert "infra" not in line["message"] and "refuses npm publish" in line["message"]


@pytest.mark.parametrize("how", HOSTS)
def test_a_project_file_that_the_gate_does_not_read_is_a_warning(one, how):
    world, project = one
    gate = released_gates.gate_file(project, how)
    gate.write_text(_codex_text(world, "user"), encoding="utf-8")
    # Claude Code's gate with Codex's start is told to be repaired, as it is without a file
    code = 0 if how == CODEX else 1
    file = str(project / SETTINGS_NAME)
    said = doctor(world, how, project)
    named = [c for c in said.failed("WARNING") if file in c["message"]]
    assert len(named) == 1 and "does not read" in named[0]["message"], said.checks
    assert said.code == code and not said.failed("CRITICAL")
    (project / SETTINGS_NAME).unlink()
    said = doctor(world, how, project)
    assert said.code == code and not [c for c in said.checks if file in c["message"]]


def test_a_project_gate_in_the_folder_for_every_project_has_the_folder_above_it(one):
    """The gate takes its root from where its file stands, whatever ``--scope`` says."""
    world, project = one
    above = world.top / "above"
    hooks = above / "codex"
    shutil.copytree(str(project / ".codex"), str(hooks))
    _write_settings(above, PROJECT_FILE)
    registered = hooks / "hooks.json"
    text = json.loads(registered.read_text(encoding="utf-8"))
    entry = codex.hook_entry(str(world.env.exe), str(hooks / "hooks" / codex.GATE_FILENAME))
    text["hooks"]["PreToolUse"][0]["hooks"] = [entry]
    registered.write_text(json.dumps(text), encoding="utf-8")

    def write(folder):
        event = {
            **{"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(folder)},
            **{"tool_name": "Write", "tool_input": _write_in(folder), "turn_id": "t"},
            **{"model": "m", "permission_mode": "default"},
        }
        command = entry["commandWindows" if WINDOWS else "command"]
        env = world.variables([world.env.exe.parent])
        return world.start(CODEX, command, json.dumps(event), env, folder)

    refused = write(above)
    assert refused.kind == "refused" and str(above / SETTINGS_NAME) in refused.words, refused
    assert write(project).kind == "pass"
    said = doctor(world, CODEX, project, scope="user", CODEX_HOME=str(hooks))
    [line] = said.of("settings_file")
    assert line["passed"] and f"project root {above}" in line["message"]
    assert str(above / SETTINGS_NAME) in line["message"] and "protects infra/" in line["message"]
    assert NO_ROOT not in line["message"]
    assert said.code == 0


def test_the_gate_for_every_project_in_its_own_folder_is_told_as_before(one):
    world, project = one
    hooks = world.home / ".codex"
    shutil.copytree(str(project / ".codex"), str(hooks), dirs_exist_ok=True)
    gate = hooks / "hooks" / codex.GATE_FILENAME
    gate.write_text(_codex_text(world, "user"), encoding="utf-8")
    registered = hooks / "hooks.json"
    text = json.loads(registered.read_text(encoding="utf-8"))
    # the copied one starts the project's gate
    text["hooks"]["PreToolUse"][0]["hooks"] = [codex.hook_entry(str(world.env.exe), str(gate))]
    registered.write_text(json.dumps(text), encoding="utf-8")
    [line] = doctor(world, CODEX, project, scope="user").of("settings_file")
    assert line["passed"] and line["message"] == (
        f"settings in force: {world.home / SETTINGS_NAME}; {NO_ROOT}; refuses npm publish"
    )


# --- a start that is not ours ----------------------------------------------------------------------

#: The lines of a gate's start above which a person's own is put.
CHANGED = {
    "above it": "# --- recusal's start: ",
    "in it": "def _recusal_start(",
    "in its function": "    import importlib.util\n",
    "before it is called": "_recusal_start(\n    user=",
}


@pytest.mark.parametrize("place", CHANGED)
@pytest.mark.parametrize("how", HOSTS)
def test_a_start_that_was_changed_is_not_run(one, how, place):
    """``doctor`` runs a gate's start in its own process, so only the one this release writes."""
    world, project = one
    gate = released_gates.gate_file(project, how)
    text, below = gate.read_text(encoding="utf-8"), CHANGED[place]
    assert text.count(below) == 1, "the set-up"
    mine = world.mark("the start") + "\n"
    mine = "    " + mine if below.startswith(" ") else mine
    gate.write_text(text.replace(below, mine + below), encoding="utf-8")
    assert "the start" in world.ask(how, project).marks, "the set-up"
    world.forget()
    said = doctor(world, how, project)
    assert state(said) == "unsure"
    assert not world.log.exists(), world.log.read_text(encoding="utf-8")
    only_found(said)


@pytest.mark.parametrize("how", HOSTS)
def test_the_look_leaves_doctor_s_process_as_it_was(one, how):
    world, project = one
    names = ("path", "argv", "stdout", "stderr", "meta_path", "path_hooks")

    def held():
        own = {n: m for n, m in sys.modules.items() if n.partition(".")[0] == "recusal"}
        values = [getattr(sys, name) for name in names]
        return own, values, [list(v) if isinstance(v, list) else v for v in values]

    # so that doctor's own import of it is none of what is found below
    assert sys.modules["recusal._gate_recusal"] is _gate_recusal
    modules, values, shown = held()
    said = doctor(world, how, project)
    assert state(said) == "sure"
    modules_now, values_now, shown_now = held()
    assert modules_now.keys() == modules.keys()
    assert all(modules_now[name] is modules[name] for name in modules)
    assert all(now is then for now, then in zip(values_now, values)) and shown_now == shown
    assert not world.log.exists(), "the recusal the gate loads was loaded"


FOLDER_LINES = {
    "no Python": "(",
    "None": "None",
    "a number": "7",
    "no whole path": "'recusal'",
    "a name": "a_name",
    "a call": "open('a')",
    "a list as a key": "{[]: 1}",
    "a list in a set": "{[]}",
    "a zero byte": r"'C:\\a\x00b'" if WINDOWS else r"'/a\x00b'",
}


@pytest.mark.parametrize("name", FOLDER_LINES)
def test_a_folder_line_that_cannot_be_read_is_not_established(one, name):
    """A Codex gate's start names the folder of recusal in one line; ``doctor`` reads its value."""
    world, project = one
    world.empty(world.env.site)
    gate = released_gates.gate_file(project, CODEX)
    text = gate.read_text(encoding="utf-8")
    [line] = [line for line in text.split("\n") if line.startswith("_RECUSAL_FOLDER = ")]
    mine = f"_RECUSAL_FOLDER = {FOLDER_LINES[name]}"
    gate.write_text(text.replace(line, mine), encoding="utf-8")
    said = doctor(world, CODEX, project)
    assert state(said) == "unsure"
    only_found(said)


# --- nothing of the project's runs -----------------------------------------------------------------


@pytest.mark.parametrize("how", HOSTS)
def test_doctor_runs_no_file_of_the_project_and_not_the_gate_s_python(one, how, monkeypatch):
    """The project names everything it can: files Python runs by itself, commands on PATH, and for
    Codex the interpreter. Each would leave a mark, and so would the recusal the gate loads."""
    world, project = one
    names = ("sitecustomize", "usercustomize", "recusal", "json", "site", "encodings")
    for name in names:
        world.put_mark(project / f"{name}.py", f"{name}.py")
    world.put_mark(project / "recusal" / "__init__.py", "the package")
    (project / "a.pth").write_text(world.mark("a.pth") + "\n", encoding="utf-8")
    gate = released_gates.gate_file(project, how)
    mine = gate.read_text(encoding="utf-8")
    gate.write_text(mine + "\n" + world.mark("the gate") + "\n", encoding="utf-8")
    commands = ("python3", "python", "py")
    for command in commands:
        shim = project / command
        shim.write_bytes(f"#!/bin/sh\necho = {command} >> '{world.starts.as_posix()}'\n".encode())
        shim.chmod(0o755)
        for ending in (".cmd", ".bat"):
            (project / (command + ending)).write_text(
                f'@echo = {command}>> "{world.starts}"\r\n', encoding="utf-8"
            )
    if how == CODEX:
        registered = released_gates.registration(project, how)
        text = json.loads(registered.read_text(encoding="utf-8"))
        python = project / ("python.cmd" if WINDOWS else "python3")
        entry = codex.hook_entry(str(python), str(gate))
        text["hooks"]["PreToolUse"][0]["hooks"] = [entry]
        registered.write_text(json.dumps(text), encoding="utf-8")
    world.forget()
    started = []
    begin = subprocess.Popen.__init__

    def noted(self, args, *more, **named):
        started.append(args)
        return begin(self, args, *more, **named)

    monkeypatch.setattr(subprocess.Popen, "__init__", noted)
    for path in ([project, world.env.exe.parent], [world.env.exe.parent, project]):
        doctor(world, how, project, path)
        assert not world.log.exists(), world.log.read_text(encoding="utf-8")
        assert not world.starts.exists(), world.starts.read_text(encoding="utf-8")
    # its own Python, once, for a start in an empty folder: never one the project or PATH names
    assert all(not isinstance(args, str) and args[0] == sys.executable for args in started), started
    assert not any(str(project) in str(part) for args in started for part in args)
