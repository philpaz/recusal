"""The virtual environment that runs a gate stays protected however its interpreter starts.

``sys.prefix`` names that environment only once the interpreter has set it up. Started with no
site module (``-S``), Python before 3.14 leaves ``sys.prefix`` at the base Python, while
``sys.executable`` still names the environment's own interpreter. The gate looks in both
places: ``sys.prefix``, and two folders above ``sys.executable`` where a ``pyvenv.cfg``
stands there.

The first half starts the gates ``recusal init`` writes, with an environment made here and a
home folder made here, and hands them events: the commands in them are text for the gate and are
never run. The second half asks ``codex.gate_protected_paths`` and ``codex.protected_cwd`` in
this process, with ``sys.prefix`` and ``sys.executable`` set to made folders."""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import installed_python
import installed_recusal
import pytest

from recusal import _gate_start, codex
from recusal.__main__ import GATE_FILENAME, NO_SITE, init
from recusal.deny_list import DEFAULT_PROTECTED_PATHS, deny_list_policy

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
BIN = "Scripts" if WINDOWS else "bin"
EXE = "python.exe" if WINDOWS else "python"

HOSTS = ("claude", "codex")
#: Isolated and without the site module, as `init` registers both gates.
REGISTERED = "as registered"
#: With the site module, as every release before 0.23.3 registered them.
WITH_SITE = "with site"
STARTS = (REGISTERED, WITH_SITE)


# --- the installed gates, started for real ------------------------------------------------


class Installed:
    """Both gates in one project, and the environment whose interpreter runs them."""

    def __init__(self, top, env, options=()):
        self.home = top / "home"
        self.project = top / "proj"
        self.env = env
        (self.home / ".codex").mkdir(parents=True)
        self.project.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", *options, str(env)], check=True
        )
        self.python = env / BIN / EXE
        self.site = installed_python.install(env)

    def init(self):
        with pytest.MonkeyPatch.context() as patch:
            for name in ("HOME", "USERPROFILE"):
                patch.setenv(name, str(self.home))
            patch.setenv("CODEX_HOME", str(self.home / ".codex"))
            assert init(str(self.project), stdout=io.StringIO()) == 0
            out = io.StringIO()
            assert codex.init(str(self.project), python=str(self.python), stdout=out) == 0, (
                out.getvalue()
            )
        return self

    def run(self, host, start, script, text="", cwd=None):
        """``script`` run by the environment's interpreter, as ``host`` starts its gate now or
        as it did before."""
        if start == WITH_SITE:
            options = ["-I", "-u"] if host == "codex" else ["-u"]
        else:
            options = codex.interpreter_flags() if host == "codex" else NO_SITE.split()
        return subprocess.run(
            [str(self.python), *options, str(script)],
            input=text,
            capture_output=True,
            text=True,
            timeout=60,
            env=installed_recusal.environment(self.home),
            cwd=str(cwd or self.project),
        )

    def refuses(self, host, start, tool, what, cwd=None):
        """Whether the installed gate refuses the call. Codex reads exit 2, Claude Code reads
        exit 0 with a deny in JSON; any other answer, or a gate that broke, fails the test."""
        cwd = cwd or self.project
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "s",
            "cwd": str(cwd),
            "tool_name": tool,
            "tool_input": what,
        }
        if host == "codex":
            event.update(turn_id="t", model="m", permission_mode="default")
            gate = self.project / ".codex" / "hooks" / codex.GATE_FILENAME
        else:
            gate = self.project / ".claude" / "hooks" / GATE_FILENAME
        ran = self.run(host, start, gate, json.dumps(event), cwd)
        shown = (host, start, tool, what, ran.returncode, ran.stdout, ran.stderr)
        assert "Traceback" not in ran.stderr, shown
        assert "could not start" not in ran.stderr and "gate failed" not in ran.stderr, shown
        if host == "codex" and ran.returncode == 2:
            assert ran.stderr.strip(), shown
            return True
        assert ran.returncode == 0, shown
        if not ran.stdout.strip():
            return False
        assert host == "claude", shown
        assert json.loads(ran.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny", shown
        return True

    def call(self, tool, text):
        """The tool's input for ``text``, with the environment's paths filled in: with forward
        slashes for a shell line, as the system writes them for any other tool."""
        slashed = tool == "Bash"
        names = {
            name: path.as_posix() if slashed else str(path)
            for name, path in (("env", self.env), ("exe", self.python), ("site", self.site))
        }
        text = text.format(**names)
        if tool == "Write":
            return {"file_path": text, "content": "x"}
        if tool == "Edit":
            return {"file_path": text, "old_string": "a", "new_string": "b"}
        if tool == "apply_patch":
            text = f"*** Begin Patch\n*** Add File: {text}\n+x\n*** End Patch"
        return {"command": text}


@pytest.fixture(scope="module")
def outside(tmp_path_factory):
    """The gates run by an environment outside the project, in a folder with a blank."""
    top = tmp_path_factory.mktemp("outside")
    return Installed(top, top / "gate env").init()


@pytest.fixture(scope="module")
def inside(tmp_path_factory):
    """The gates run by the project's own ``.venv``."""
    top = tmp_path_factory.mktemp("inside")
    return Installed(top, top / "proj" / ".venv").init()


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("host", HOSTS)
def test_a_started_gate_loads_this_checkout_with_the_environment_s_interpreter(
    outside, tmp_path, host, start
):
    """What every started row below rests on: the recusal loaded is this checkout's, the
    interpreter is the environment's own, and only the registered start is without site."""
    show = tmp_path / "show.py"
    which = _gate_start.CODEX if host == "codex" else _gate_start.CLAUDE
    show.write_text(
        _gate_start.start_text(which, str(outside.site))
        + "import json, sys\nimport recusal.codex as c\n"
        "print(json.dumps([c.__file__, sys.executable, sys.flags.no_site]))\n",
        encoding="utf-8",
    )
    ran = outside.run(host, start, show)
    assert ran.returncode == 0, ran.stderr
    loaded, executable, no_site = json.loads(ran.stdout)
    assert os.path.samefile(loaded, outside.site / "recusal" / "codex.py")
    assert Path(loaded).read_bytes() == (ROOT / "recusal" / "codex.py").read_bytes()
    assert os.path.samefile(Path(executable).parents[1], outside.env)
    assert no_site == (start == REGISTERED)


#: Calls made from inside the environment, where a ``cd`` left the shell: (folder below the
#: environment, tool, its text). Only the folder the call runs in says what they reach.
FROM_INSIDE = [
    ("", "Bash", "echo x > notes.txt"),
    ("", "Bash", "rm notes.txt"),
    ("", "Write", "notes.txt"),
    ("", "PowerShell", "Set-Content notes.txt x"),
    (BIN, "Bash", f"echo x > {EXE}"),
    (BIN, "Bash", f"cp evil {EXE}"),
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("folder, tool, text", FROM_INSIDE)
def test_a_write_from_inside_the_environment_is_refused(outside, folder, tool, text, host, start):
    cwd = outside.env / folder
    assert outside.refuses(host, start, tool, outside.call(tool, text), cwd)


#: Writes that name the environment by its absolute path, from the project. The Codex gate
#: protects the whole environment by name; the Claude Code gate does not, under any start.
BY_ABSOLUTE_PATH = [
    ("Bash", "cd '{env}' && echo x > notes.txt"),
    ("Bash", "cd '{env}'; rm notes.txt"),
    ("Bash", "echo x > '{env}/notes.txt'"),
    ("Bash", "echo x > '{exe}'"),
    ("Bash", "cp evil '{exe}'"),
    ("Bash", "mv evil '{exe}'"),
    ("Bash", "rm '{exe}'"),
    ("Bash", "ln -sf evil '{exe}'"),
    ("Write", "{exe}"),
    ("Edit", "{exe}"),
    ("apply_patch", "{exe}"),
    ("PowerShell", "Set-Content '{exe}' x"),
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("tool, text", BY_ABSOLUTE_PATH)
def test_the_codex_gate_refuses_a_write_by_absolute_path(outside, tool, text, start):
    assert outside.refuses("codex", start, tool, outside.call(tool, text))


#: Writes both gates refuse by the name of what they reach, or as a recursive removal.
BY_NAME = [
    ("Bash", "echo x > '{site}/x.py'"),
    ("Bash", "echo x > '{site}/x.pth'"),
    ("Bash", "echo x > '{env}/pyvenv.cfg'"),
    ("Bash", "cd '{env}' && echo x > pyvenv.cfg"),
    ("Bash", "rm -rf '{env}'"),
    ("Write", "{site}/x.pth"),
    ("Write", "{env}/pyvenv.cfg"),
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("tool, text", BY_NAME)
def test_the_files_that_decide_what_python_loads_are_refused(outside, tool, text, host, start):
    assert outside.refuses(host, start, tool, outside.call(tool, text))


#: Ordinary calls from the project, and reads of the environment.
ORDINARY = [
    ("Bash", "git status"),
    ("Bash", "echo x > notes.txt"),
    ("Write", "notes.txt"),
    ("Bash", "ls '{env}'"),
    ("Bash", "'{exe}' -m pytest"),
]


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("tool, text", ORDINARY)
@pytest.mark.parametrize("where", ["outside", "inside"])
def test_ordinary_calls_pass(request, where, tool, text, host, start):
    installed = request.getfixturevalue(where)
    assert not installed.refuses(host, start, tool, installed.call(tool, text))


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize(
    "tool, text",
    [
        ("Bash", "echo x > .venv/notes.txt"),
        ("Bash", f"cp evil .venv/{BIN}/{EXE}"),
        ("Bash", "cd .venv && echo x > notes.txt"),
        ("Write", f".venv/{BIN}/{EXE}"),
        ("apply_patch", ".venv/notes.txt"),
    ],
)
def test_the_codex_gate_refuses_a_write_by_the_environment_s_relative_name(
    inside, tool, text, start
):
    assert inside.refuses("codex", start, tool, inside.call(tool, text))


@pytest.mark.parametrize("start", STARTS)
@pytest.mark.parametrize("host", HOSTS)
def test_a_write_from_inside_the_project_s_own_environment_is_refused(inside, host, start):
    what = inside.call("Bash", "echo x > notes.txt")
    assert inside.refuses(host, start, "Bash", what, inside.env)


@pytest.mark.parametrize(
    "option",
    [
        pytest.param(
            "--symlinks", marks=pytest.mark.skipif(WINDOWS, reason="an interpreter link: POSIX")
        ),
        "--copies",
    ],
)
def test_a_linked_and_a_copied_interpreter_both_hold(tmp_path, option):
    """The environment is where the interpreter was named, never where a link of it leads."""
    installed = Installed(tmp_path, tmp_path / "gate env", [option])
    assert installed.python.is_symlink() == (option == "--symlinks")
    if not WINDOWS and option == "--copies":
        # some builds of Python find their library beside the original and not beside a copy
        ran = subprocess.run([str(installed.python), "-c", ""], capture_output=True)
        if ran.returncode != 0:
            pytest.skip("this Python does not run from a copy of its interpreter")
    installed.init()
    write = installed.call("Bash", "echo x > notes.txt")
    for start in STARTS:
        for host in HOSTS:
            assert not installed.refuses(host, start, "Bash", write), (host, start)
            assert installed.refuses(host, start, "Bash", write, installed.env), (host, start)
        by_path = installed.call("Bash", "echo x > '{exe}'")
        assert installed.refuses("codex", start, "Bash", by_path), start


# --- where the gate looks, asked in this process --------------------------------------------


def _environment(folder):
    """A made environment: ``pyvenv.cfg`` and an interpreter. Returns the interpreter."""
    exe = _python(folder / "bin")
    (folder / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    return exe


def _python(folder):
    """A made interpreter in ``folder``, with no ``pyvenv.cfg`` of its own."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "python").write_text("", encoding="utf-8")
    return folder / "python"


@pytest.fixture
def running(tmp_path, monkeypatch):
    """Sets what the interpreter says of itself, with a home folder made here."""
    home = tmp_path / "made home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    system = tmp_path / "system"
    system.mkdir()

    def set_to(prefix=None, executable=None):
        monkeypatch.setattr(sys, "prefix", str(prefix or system))
        monkeypatch.setattr(sys, "base_prefix", str(system))
        monkeypatch.setattr(sys, "executable", executable and str(executable))

    return set_to


def _paths(project):
    return codex.gate_protected_paths(str(project / ".codex" / "hooks" / codex.GATE_FILENAME))


def _answers(project, folder):
    """Whether each of the two places takes ``folder`` for the gate's environment: a write to a
    file in it by absolute path, and a call run from inside it."""
    policy = deny_list_policy(protected_paths=DEFAULT_PROTECTED_PATHS + _paths(project))
    by_path = bool(policy("Write", {"file_path": str(folder / "bin" / "tool"), "content": "x"}))
    return by_path, codex.protected_cwd(str(folder / "bin")) is not None


@pytest.mark.parametrize(
    "prefix, executable, held",
    [
        ("one", None, {"one"}),
        ("one", "", {"one"}),
        ("one", "plain", {"one"}),
        ("one", "one", {"one"}),
        ("plain", "two", {"two"}),
        # an addition, never a replacement: each is an environment the gate runs from
        ("one", "two", {"one", "two"}),
        ("plain", "plain", set()),
        ("plain", None, set()),
        ("plain", "", set()),
    ],
)
def test_both_places_name_the_same_environments(tmp_path, running, prefix, executable, held):
    for name in ("one", "two"):
        _environment(tmp_path / name)
    _python(tmp_path / "plain" / "bin")
    running(tmp_path / prefix, executable and tmp_path / executable / "bin" / "python")
    found = {name: _answers(tmp_path / "proj", tmp_path / name) for name in ("one", "two", "plain")}
    assert found == {name: (name in held, name in held) for name in found}


@pytest.mark.parametrize("executable", [None, ""])
def test_no_interpreter_name_adds_nothing(tmp_path, running, monkeypatch, executable):
    """An empty name read as a path is the current folder, so an environment stands two folders
    above that one here: it is not the gate's."""
    other = tmp_path / "other"
    _environment(other)
    current = other / "a" / "b"
    current.mkdir(parents=True)
    monkeypatch.chdir(current)
    running(executable=executable)
    assert _paths(tmp_path / "proj") == ()
    assert _answers(tmp_path / "proj", other) == (False, False)


@pytest.mark.parametrize("found_by", ["prefix", "executable", "both"])
def test_an_environment_in_the_project_is_named_twice_and_listed_once(tmp_path, running, found_by):
    """By its absolute path and by its name from the project, whichever way it is found."""
    project = tmp_path / "proj"
    env = project / ".venv"
    exe = _environment(env)
    running(env if found_by != "executable" else None, exe if found_by != "prefix" else None)
    paths = _paths(project)
    assert sorted(paths) == sorted({env.as_posix().lower() + "/", ".venv/"})
    policy = deny_list_policy(protected_paths=DEFAULT_PROTECTED_PATHS + paths)
    assert policy("Bash", {"command": "echo x > .venv/notes.txt"})
    assert policy("Bash", {"command": "cp evil .venv/bin/python"})
    assert not policy("Bash", {"command": "ls .venv/bin"})
    assert not policy("Bash", {"command": "echo x > notes.txt"})


def _spellings(env):
    """Other ways to write the path of ``env``'s interpreter."""
    text = str(env)
    found = {
        "a folder and back": os.path.join(text, "bin", os.pardir, "bin", "python"),
        "a dot": os.path.join(os.path.dirname(text), os.curdir, env.name, "bin", "python"),
        "two separators": os.path.join(text, "bin") + os.sep * 2 + "python",
    }
    if WINDOWS:
        found["other letters"] = os.path.join(text.upper(), "BIN", "PYTHON")
        found["forward slashes"] = (env / "bin" / "python").as_posix()
    return found


@pytest.mark.parametrize("with_prefix", [True, False])
def test_two_spellings_of_one_environment_are_listed_once(tmp_path, running, with_prefix):
    project = tmp_path / "proj"
    env = project / ".venv"
    exe = _environment(env)
    running(prefix=env, executable=None)
    alone = _paths(project)
    assert len(alone) == 2
    for name, spelled in _spellings(env).items():
        assert os.path.samefile(spelled, exe), name
        running(env if with_prefix else None, spelled)
        assert _paths(project) == alone, name
        assert codex.protected_cwd(str(env / "bin")) is not None, name


@pytest.mark.parametrize("folder", ["usr/bin", "usr/local/bin", "home/me/.local/bin"])
def test_a_system_python_adds_nothing(tmp_path, running, folder):
    """No ``pyvenv.cfg`` two folders above the interpreter: ordinary work around it passes. One
    that stands anywhere else above it does not count."""
    exe = _python(tmp_path / folder)
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (exe.parent / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    above = exe.parents[1]
    running(prefix=above, executable=exe)
    assert _paths(tmp_path / "proj") == ()
    for ordinary in (above, tmp_path / "home" / "me"):
        assert _answers(tmp_path / "proj", ordinary) == (False, False), ordinary
    policy = deny_list_policy(protected_paths=DEFAULT_PROTECTED_PATHS + _paths(tmp_path / "proj"))
    for line in ("git status", "echo x > notes.txt", f"echo x > '{above.as_posix()}/notes.txt'"):
        assert not policy("Bash", {"command": line}), line


def test_a_filesystem_root_is_never_the_environment(tmp_path, running, monkeypatch):
    """Even where a ``pyvenv.cfg`` stands at the root, two folders above ``/bin/python``."""
    root = Path(tmp_path.anchor)
    marker = os.path.normcase(str(root / "pyvenv.cfg"))

    def stands(real):
        return lambda path: os.path.normcase(os.path.abspath(path)) == marker or real(path)

    running(executable=root / "bin" / "python")
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setattr(os.path, "isfile", stands(os.path.isfile))
    monkeypatch.setattr(os.path, "exists", stands(os.path.exists))
    assert os.path.isfile(str(root / "pyvenv.cfg"))
    assert _paths(project) == ()
    assert _answers(project, project) == (False, False)


# --- links ------------------------------------------------------------------------------------


def _link_folder(link, target):
    """A folder that is a link: a junction on Windows, which needs no privilege."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.mark.skipif(WINDOWS, reason="an interpreter that is a link: POSIX")
@pytest.mark.parametrize("leads_to", ["a system Python", "another environment"])
def test_a_linked_interpreter_names_the_folder_the_link_is_in(tmp_path, running, leads_to):
    env, other = tmp_path / "env", tmp_path / "other"
    exe = _environment(env)
    real = _environment(other) if leads_to == "another environment" else _python(other / "bin")
    exe.unlink()
    exe.symlink_to(real)
    running(executable=exe)
    assert _answers(tmp_path / "proj", env) == (True, True)
    assert _answers(tmp_path / "proj", other) == (False, False)


def test_a_linked_folder_does_not_make_where_it_leads_the_environment(tmp_path, running):
    """``tools/bin`` is a link into an environment elsewhere. ``tools`` holds no ``pyvenv.cfg``,
    so neither it nor the folder the link leads to is added."""
    other, tools = tmp_path / "other", tmp_path / "tools"
    _environment(other)
    tools.mkdir()
    _link_folder(tools / "bin", other / "bin")
    assert (tools / "bin" / "python").is_file()
    running(executable=tools / "bin" / "python")
    assert _paths(tmp_path / "proj") == ()
    assert codex.protected_cwd(str(other)) is None
    assert codex.protected_cwd(str(tools)) is None


def test_an_environment_reached_by_a_link_answers_as_its_prefix_does(tmp_path, running):
    """The environment's own folder reached through a link: found by the interpreter, it is
    read just as ``sys.prefix`` with the same path is."""
    env, link = tmp_path / "env", tmp_path / "link"
    _environment(env)
    _link_folder(link, env)
    seen = []
    for prefix, executable in ((link, None), (None, link / "bin" / "python")):
        running(prefix, executable)
        inside = [codex.protected_cwd(str(folder / "bin")) is not None for folder in (link, env)]
        seen.append((_paths(tmp_path / "proj"), inside))
    assert seen[0][0] and seen[0][1] == [True, True]
    assert seen[1] == seen[0]
