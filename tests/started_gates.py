"""Installed gates started just as their hosts start them, by interpreters made for a test.

A :class:`World` is a folder with a home, a base Python that has a ``site-packages`` of its own,
and a virtual environment of that base. A test puts copies of this checkout's recusal where it
wants them, each with its own version, and asks a registered gate about one call. Every copy
leaves a mark when it is loaded, and at the end of the process says what the process had loaded:
so a test sees which recusal judged, never only that something did.

Nothing here reads or writes this machine's own home folder, or a folder of its own Python."""

import atexit
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set

import installed_recusal
import pytest

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
BIN = "Scripts" if WINDOWS else "bin"
EXE = "python.exe" if WINDOWS else "python3"

CODEX = "codex"
POSIX = "claude, posix launcher"
POWERSHELL = "claude, powershell launcher"
#: The launcher ``recusal init`` registers for Claude Code on this system.
CLAUDE = POWERSHELL if WINDOWS else POSIX
HOSTS = (CLAUDE, CODEX)
#: Every way a gate is registered that this system can start.
ALL = (POSIX, POWERSHELL, CODEX) if WINDOWS else (POSIX, CODEX)

PASSES = {"command": "git status"}
#: Text for the gate to judge; nothing runs it.
REFUSED = {"command": "rm -rf /"}

#: How the tests of the Codex gate read ``commandWindows``, with the exit code kept.
_PS_EXIT = "\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1"

_TAIL = """

import atexit as _atexit


def _tell(what, log={log!r}, version={version!r}):
    import json
    import sys

    modules = {{}}
    for name, module in list(sys.modules.items()):
        places = [getattr(module, "__file__", None)]
        if places == [None]:
            try:
                places = [str(place) for place in module.__path__]
            except Exception:
                places = []
        modules[name] = places
    said = dict(what=what, version=version, file=__file__, path=list(sys.path), modules=modules)
    said["flags"] = [sys.flags.isolated, sys.flags.no_site]
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(said) + "\\n")


_tell("loaded")
_atexit.register(_tell, "end")
"""


class Answer(NamedTuple):
    """What a host reads. ``kind``: "pass", "deny" (judged, Claude Code's JSON) or "refused"
    (exit 2 with a reason). ``loaded``: the versions of recusal that any process of the start
    loaded. ``marks``: the names of the other marked files that ran. ``ends``: what each
    process that loaded recusal held when it ended."""

    kind: str
    words: str
    loaded: Set[str]
    marks: Set[str]
    ends: List[dict]


class Python(NamedTuple):
    exe: Path
    site: Path
    #: the folder that holds ``bin`` or ``Scripts`` (the base's own folder on Windows)
    top: Path


def _run(argv, **kwargs):
    return subprocess.run(
        [str(a) for a in argv], capture_output=True, text=True, timeout=120, **kwargs
    )


@lru_cache(maxsize=None)
def _compiled(root: str) -> Path:
    """This checkout's package, compiled once, for every copy a run makes."""
    top = Path(tempfile.mkdtemp(prefix="recusal-package-"))
    atexit.register(shutil.rmtree, str(top), ignore_errors=True)
    shutil.copytree(
        str(Path(root) / "recusal"),
        str(top / "recusal"),
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    _run([sys.executable, "-m", "compileall", "-q", top / "recusal"], check=True)
    for cached in (top / "recusal" / "__pycache__").glob("__init__.*"):
        cached.unlink()  # each copy's own says its version
    return top / "recusal"


@lru_cache(maxsize=None)
def release_0_23_2() -> Path:
    """A folder with the package of 0.23.2 itself, out of this repository's history: the last one
    that has no part in a gate's start. A checkout without its history skips the test."""
    commit = "01a00413488db43066df3cf72a3ad73203a35ca6"
    packed = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=zip", commit, "recusal"],
        capture_output=True,
        timeout=120,
    )
    if packed.returncode != 0:
        pytest.skip("this checkout does not have the commit of 0.23.2")
    top = Path(tempfile.mkdtemp(prefix="recusal-0.23.2-"))
    atexit.register(shutil.rmtree, str(top), ignore_errors=True)
    with zipfile.ZipFile(io.BytesIO(packed.stdout)) as files:
        files.extractall(str(top))
    assert not (top / "recusal" / "_gate_start.py").exists()
    return top


def _made_base(top: Path) -> Optional[Python]:
    """A Python with no ``pyvenv.cfg``, whose own ``site-packages`` is this test's to fill: the
    running one's files, copied or linked, without what is installed in it. None where a copy
    of this Python does not run from another folder (a macOS framework one does not)."""
    top.mkdir(parents=True)
    if WINDOWS:
        source = Path(sys.base_prefix)
        for name in [*source.glob("*.dll"), source / "python.exe"]:
            shutil.copy2(str(name), str(top / name.name))
        if (source / "DLLs").is_dir():
            shutil.copytree(str(source / "DLLs"), str(top / "DLLs"))
        left_out = ("site-packages", "test", "idlelib", "tkinter", "ensurepip", "lib2to3")
        left_out += ("turtledemo", "pydoc_data", "__pycache__")
        shutil.copytree(
            str(source / "Lib"), str(top / "Lib"), ignore=shutil.ignore_patterns(*left_out)
        )
        made = Python(top / "python.exe", top / "Lib" / "site-packages", top)
    else:
        library = Path(os.path.realpath(os.__file__)).parent
        (top / "bin").mkdir()
        shutil.copy2(os.path.realpath(sys.executable), str(top / "bin" / "python3"))
        (top / "bin" / "python").symlink_to("python3")
        copy = top / "lib" / library.name
        copy.mkdir(parents=True)
        for entry in library.iterdir():
            if entry.name not in ("site-packages", "dist-packages", "__pycache__"):
                (copy / entry.name).symlink_to(entry)
        for shared in library.parent.glob("libpython*"):
            (top / "lib" / shared.name).symlink_to(shared)
        made = Python(top / "bin" / "python3", copy / "site-packages", top)
    made.site.mkdir()
    ask = "import site, sys; print(sys.prefix); print('\\n'.join(site.getsitepackages()))"
    try:
        ran = _run([made.exe, "-I", "-c", ask])
    except OSError:
        return None
    said = [os.path.normcase(os.path.realpath(line)) for line in ran.stdout.splitlines()]
    here = [os.path.normcase(os.path.realpath(str(p))) for p in (top, made.site)]
    if ran.returncode != 0 or said[:1] != here[:1] or here[1] not in said:
        return None
    return made


class World:
    def __init__(self, top: Path, base: bool = True):
        self.top = top
        self.home = top / "home"
        self.log = top / "marks.jsonl"
        self.starts = top / "starts.log"
        for folder in (self.home / ".codex", self.home / "AppData" / "Roaming"):
            folder.mkdir(parents=True)
        self.base = _made_base(top / "base") if base else None
        self.env = self.environment("env")

    def beside(self) -> Path:
        """Where the environment's packages are for an interpreter that takes the folder its
        ``pyvenv.cfg`` stands in for the environment's, with that file beside the interpreter."""
        return self.env.exe.parent / self.env.site.relative_to(self.env.top)

    # --- interpreters ----------------------------------------------------------------------

    def environment(self, name: str) -> Python:
        maker = self.base.exe if self.base else sys.executable
        folder = self.top / name
        _run([maker, "-m", "venv", "--without-pip", folder], check=True, env=self.variables())
        return Python(folder / BIN / EXE, next(folder.rglob("site-packages")), folder)

    def the_base(self) -> Python:
        if self.base is None:
            pytest.skip("a copy of this Python does not run from another folder")
        return self.base

    def shares(self, value: Optional[str], beside: bool = False) -> None:
        """Writes the environment's ``pyvenv.cfg``: ``value`` for whether it shares the base's
        packages, None for a file without that line; ``beside``, next to the interpreter."""
        above, near = self.env.top / "pyvenv.cfg", self.env.exe.parent / "pyvenv.cfg"
        at = above if above.exists() else near
        lines = [
            line
            for line in at.read_text(encoding="utf-8").splitlines()
            if not line.startswith("include-system-site-packages")
        ]
        if value is not None:
            lines.append(f"include-system-site-packages = {value}")
        at.unlink()
        (near if beside else above).write_text("\n".join(lines) + "\n", encoding="utf-8")

    def variables(self, path=(), **extra: str) -> Dict[str, str]:
        """The process environment of a host: a home made here, no variable that names a Python,
        and on PATH only ``path`` and the system's own folders."""
        named = ("PYTHON", "CLAUDE", "CODEX", "VIRTUAL_ENV", "CONDA", "PYENV", "XDG")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(named)}
        for name in ("HOME", "USERPROFILE"):
            env[name] = str(self.home)
        env["APPDATA"] = str(self.home / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(self.home / "AppData" / "Local")
        env["CODEX_HOME"] = str(self.home / ".codex")
        if WINDOWS:
            system = Path(os.environ["SYSTEMROOT"]) / "System32"
            folders = [system, system / "WindowsPowerShell" / "v1.0"]
        else:
            folders = [Path("/usr/bin"), Path("/bin")]
        env["PATH"] = os.pathsep.join(str(p) for p in [*path, *folders])
        env.update(extra)
        return env

    def user_site(self, python: Python, **extra: str) -> Path:
        """The user's own folder for ``python``, as that Python names it."""
        ask = "import site; print(site.getusersitepackages())"
        ran = _run([python.exe, "-I", "-S", "-c", ask], env=self.variables(**extra), check=True)
        return Path(ran.stdout.strip())

    def library(self, python: Python) -> List[str]:
        """The folders ``python`` reads its standard library from, by its own answer."""
        ask = "import json, sys; print(json.dumps(sys.path))"
        ran = _run([python.exe, "-I", "-S", "-c", ask], env=self.variables(), check=True)
        return [os.path.normcase(os.path.realpath(p)) for p in json.loads(ran.stdout) if p]

    # --- what is installed -----------------------------------------------------------------

    def put(self, site: Path, version: str, info: bool = True) -> Path:
        """A whole recusal in ``site``, marked, with its dist-info as pip leaves one."""
        package = site / "recusal"
        shutil.copytree(str(_compiled(str(ROOT))), str(package))
        init = package / "__init__.py"
        text = init.read_text(encoding="utf-8")
        text = re.sub(r'(?m)^__version__ = ".*"$', f'__version__ = "{version}"', text)
        assert f'__version__ = "{version}"' in text
        tail = _TAIL.format(log=str(self.log), version=version)
        init.write_text(text + tail, encoding="utf-8")
        if info:
            self.put_info(site, f"recusal-{version}.dist-info")
        return package

    def put_info(self, site: Path, name: str) -> Path:
        info = site / name
        info.mkdir(parents=True)
        (info / "METADATA").write_text("Metadata-Version: 2.1\nName: recusal\n", encoding="utf-8")
        (info / "INSTALLER").write_text("pip\n", encoding="utf-8")
        return info

    def put_editable(self, site: Path, version: str) -> Path:
        """An editable install: the dist-info and a path file, and no package in ``site``.
        Returns the checkout's folder, which holds the package."""
        checkout = self.top / "checkout"
        if not checkout.exists():
            checkout.mkdir()
            self.put(checkout, version, info=False)
        self.put_info(site, "recusal-9.9.9.dist-info")
        (site / "_editable_impl_recusal.pth").write_text(str(checkout) + "\n", encoding="utf-8")
        return checkout

    def put_mark(self, file: Path, name: str) -> None:
        """A Python file that leaves ``name`` in the log when it runs."""
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(self.mark(name) + "\n", encoding="utf-8")

    def mark(self, name: str) -> str:
        said = json.dumps({"what": "mark", "name": name}) + "\n"
        return f"import os; open({str(self.log)!r}, 'a').write({said!r})"

    def empty(self, *sites: Path) -> None:
        """Takes every recusal, dist-info and path file out of ``sites``, and the checkout."""
        for site in sites:
            for entry in list(site.glob("*")) if site.is_dir() else []:
                if entry.is_dir():
                    shutil.rmtree(str(entry))
                else:
                    entry.unlink()
        shutil.rmtree(str(self.top / "checkout"), ignore_errors=True)

    # --- gates -----------------------------------------------------------------------------

    def project(self, name: str) -> Path:
        project = self.top / name
        project.mkdir()
        return project

    def init(self, project: Path, codex_python: Optional[Python] = None, **kwargs) -> None:
        """``recusal init`` of this checkout: both Claude Code launchers, and the Codex gate where
        an interpreter for it is given (which must find a recusal)."""
        from recusal import codex
        from recusal.__main__ import init

        with pytest.MonkeyPatch.context() as patch:
            for name in list(os.environ):
                if name.upper().startswith(("PYTHON", "CLAUDE", "VIRTUAL_ENV")):
                    patch.delenv(name)
            for name, value in self.variables().items():
                patch.setenv(name, value)
            out = io.StringIO()
            assert init(str(project), launcher="both", stdout=out) == 0, out.getvalue()
            if codex_python is not None:
                exe = str(codex_python.exe)
                code = codex.init(str(project), python=exe, stdout=out, **kwargs)
                assert code == 0, out.getvalue()
        self.forget()

    def forget(self) -> None:
        for log in (self.log, self.starts):
            if log.exists():
                log.unlink()

    def registered(self, how: str, project: Path) -> str:
        """The command line registered for ``how``, as the host reads it from its file."""
        if how == CODEX:
            hooks = json.loads((project / ".codex" / "hooks.json").read_text(encoding="utf-8"))
            handler = hooks["hooks"]["PreToolUse"][0]["hooks"][0]
            return handler["commandWindows" if WINDOWS else "command"]
        text = (project / ".claude" / "settings.json").read_text(encoding="utf-8")
        found = [
            hook["command"]
            for group in json.loads(text)["hooks"]["PreToolUse"]
            for hook in group["hooks"]
            if (hook.get("shell") == "powershell") == (how == POWERSHELL)
        ]
        assert len(found) == 1, found
        return found[0]

    def ask(
        self,
        how: str,
        project: Path,
        tool_input: Optional[dict] = None,
        tool: str = "Bash",
        cwd: Optional[Path] = None,
        path=None,
        **extra: str,
    ) -> Answer:
        """One call, judged by the gate registered in ``project``, started by its own command.
        ``path``: the folders a Claude Code launcher finds interpreters in (the environment's by
        default). An end the host would let the call through on, or not understand, fails."""
        cwd = cwd or project
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "s",
            "cwd": str(cwd),
            "tool_name": tool,
            "tool_input": PASSES if tool_input is None else tool_input,
        }
        if how == CODEX:
            event.update(turn_id="t", model="m", permission_mode="default")
        path = [self.env.exe.parent] if path is None else path
        env = self.variables(path, **extra)
        env["CLAUDE_PROJECT_DIR"] = project.as_posix()
        return self.start(how, self.registered(how, project), json.dumps(event), env, cwd)

    def start(self, how: str, command: str, event: str, env: dict, cwd: Path) -> Answer:
        if how == POWERSHELL or (how == CODEX and WINDOWS):
            command += _PS_EXIT if how == CODEX else ""
            shell = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]
        elif how == CODEX:
            shell = ["/bin/sh", "-c"]
        else:
            bash = installed_recusal.git_bash()
            if bash is None:
                pytest.skip("no bash for the launcher")
            shell = [bash, "-c"]
        self.forget()
        ran = _run([*shell, command], input=event, env=env, cwd=str(cwd))
        shown = (how, ran.returncode, ran.stdout, ran.stderr)
        words = ran.stderr
        if ran.returncode == 2:
            assert ran.stderr.strip(), ("refused with no words", shown)
            kind = "refused"
        else:
            assert ran.returncode == 0, ("an exit the host does not refuse on", shown)
            kind = "pass"
            if ran.stdout.strip():
                said = json.loads(ran.stdout)["hookSpecificOutput"]
                assert how != CODEX and said["permissionDecision"] == "deny", shown
                kind, words = "deny", said["permissionDecisionReason"] + ran.stderr
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        said = [json.loads(line) for line in lines]
        return Answer(
            kind,
            words,
            {s["version"] for s in said if s["what"] == "loaded"},
            {s["name"] for s in said if s["what"] == "mark"},
            [s for s in said if s["what"] == "end"],
        )

    # --- interpreters that say how they were started ----------------------------------------

    def shims(self, name: str, how: str, **interpreters: Path) -> Path:
        """A folder of commands (``python3=...``), each of which writes its arguments down and
        then is the interpreter given for it."""
        folder = self.top / name
        folder.mkdir()
        for command, exe in interpreters.items():
            if how == POWERSHELL:
                log = str(self.starts).replace("'", "''")
                quoted = str(exe).replace("'", "''")
                (folder / f"{command}.ps1").write_text(
                    f"Add-Content -LiteralPath '{log}' -Value (@('= {command}') + $args)\n"
                    # what a pipe gives a script does not reach a program in it by itself
                    f"if ($MyInvocation.ExpectingInput) {{ $input | & '{quoted}' @args }}\n"
                    f"else {{ & '{quoted}' @args }}\nexit $LASTEXITCODE\n",
                    encoding="utf-8",
                )
            else:
                shim = folder / command
                log = shlex.quote(self.starts.as_posix())
                text = f"#!/bin/sh\nprintf '%s\\n' '= {command}' \"$@\" >> {log}\n"
                text += f'exec {shlex.quote(exe.as_posix())} "$@"\n'
                shim.write_bytes(text.encode("utf-8"))
                shim.chmod(0o755)
        return folder

    def started(self) -> List[List[str]]:
        """Each start the shims wrote down: the command's name, then the interpreter's options
        up to the program (``-c`` or a file)."""
        found: List[List[str]] = []
        if not self.starts.exists():
            return found
        for line in self.starts.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("= "):
                found.append([line[2:]])
                open_ = True
            elif found and open_:
                open_ = line.startswith("-") and line != "-c"
                if open_:
                    found[-1].append(line)
        return found


def letters(options: List[str]) -> Set[str]:
    """The one-letter options in ``options``: ``-I -S`` and ``-IS`` are the same."""
    return {c for option in options if not option.startswith("--") for c in option[1:]}


#: How the words of a refusal name the way back.
REPAIR = re.compile(r"recusal init\b[^\n]*--repair-launcher")


def refuses(how, answer, name):
    """As the host reads a judged refusal: Claude Code a deny in JSON with exit 0, to which its
    launcher adds nothing, and Codex exit 2. The words name the import and the way out."""
    words = " ".join(answer.words.split())
    wanted = "refused" if how == CODEX else "deny"
    assert (answer.kind, answer.marks) == (wanted, set()), (answer.kind, answer.marks, words)
    assert "Traceback" not in words and "refus" in words, words
    assert "did not run" not in words, words
    assert re.search(rf"(?<![\w.]){re.escape(name)}(?![\w])", words), (name, words)
    assert re.search(r"(?i)\b(put|move|copy|write|goes?|belongs?)\b[^.]*\bgate file", words), words
    # that command leaves such a gate as it is
    assert not REPAIR.search(words), words


# --- one world for the tests of which recusal judges ---------------------------------------------

ENV, USER, BASE, CHECKOUT = "0.0.1", "0.0.22", "0.0.333", "0.0.4444"


def look_world(top: Path) -> World:
    """One world, and a project for each interpreter: the environment's and the base's."""
    world = World(top)
    for name, python in (("env", world.env), ("base", world.base)):
        if python is None:
            continue
        world.put(python.site, "0")
        world.init(world.project(f"{name} project"), python)
        world.empty(python.site)
    return world


def cleared(world: World) -> None:
    pythons = [p for p in (world.env, world.base) if p]
    world.empty(*[p.site for p in pythons], *[world.user_site(p) for p in pythons])
    world.empty(world.beside())
    world.shares("false")


def imports(world: World, how: str, python: Python, project: Path, **extra: str) -> Optional[str]:
    """The recusal an ordinary start of ``python`` imports, as this host started its gate up to
    0.23.2: isolated for Codex, with the current folder off the path for Claude Code."""
    ask = "import sys; sys.path[:] = filter(None, sys.path); import recusal as r; "
    ask += "print(r.__version__)"
    options = ["-I"] if how == CODEX else []
    env = world.variables(**extra)
    ran = _run([python.exe, *options, "-c", ask], cwd=str(project), env=env)
    if ran.returncode != 0:
        assert "ModuleNotFoundError" in ran.stderr, ran.stderr
        return None
    return ran.stdout.strip()


def asked(world: World, how: str, name: str, **extra: str) -> Answer:
    """``git status`` asked of the gate that the ``name`` interpreter, "env" or "base", runs."""
    python = world.env if name == "env" else world.the_base()
    return world.ask(how, world.top / f"{name} project", path=[python.exe.parent], **extra)


# --- a package that is not whole ------------------------------------------------------------


def _first_line(text):
    def damage(package):
        init = package / "__init__.py"
        init.write_text(text + "\n" + init.read_text(encoding="utf-8"), encoding="utf-8")

    return damage


def _without(name):
    return lambda package: (package / name).unlink()


#: What is wrong with the package the look comes to first.
DAMAGED = {
    "raises": _first_line("raise RuntimeError('made to fail')"),
    "ends the process with 0": _first_line("raise SystemExit(0)"),
    "is interrupted": _first_line("raise KeyboardInterrupt"),
    "does not parse": _first_line("def ("),
    "has no deny_list.py": _without("deny_list.py"),
    "has no __init__.py": _without("__init__.py"),
    "is an empty folder": lambda package: [
        shutil.rmtree(str(p)) if p.is_dir() else p.unlink() for p in package.iterdir()
    ],
}


#: A folder named recusal that is no package and has no dist-info beside it.
NOTHING = ("has no __init__.py", "is an empty folder")
