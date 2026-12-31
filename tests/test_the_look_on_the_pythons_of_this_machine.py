"""The look of a started gate, on the Pythons that are really here.

A gate starts without the site module and works out for itself where its Python keeps packages.
Where it gets that wrong, every call of the project is refused. So each kind of Python that a
distributor lays out in its own way is a row, and a kind this machine does not have is skipped
by name: a run shows which were met.

Nothing here writes into a folder of a Python that was not made for the test. The real ones are
started with ``-B`` and only asked: which folders does the look come to, and which does an
ordinary start import from. What is installed goes into a copy, an environment of that copy, or a
home folder made here. Only where ``RECUSAL_TEST_THROWAWAY_MACHINE`` is ``1``, as on a hosted
runner, is a recusal put into the real folders too, and taken out again."""

import json
import os
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

import pytest
from started_gates import (
    BIN,
    CODEX,
    EXE,
    HOSTS,
    WINDOWS,
    Python,
    World,
    _made_base,
    imports,
)

from recusal import _gate_start

THROWAWAY = "RECUSAL_TEST_THROWAWAY_MACHINE"
IS_THROWAWAY = os.environ.get(THROWAWAY) == "1"

DEBIAN = "the system's, of Debian or Ubuntu"
SYSTEM = "the system's, of another kind"
HOMEBREW = "Homebrew's"
FRAMEWORK = "python.org's framework"
INSTALLER = "python.org's for Windows"
CONDA = "conda's"
PYENV = "pyenv's"
UV = "uv's"
TOOL_CACHE = "the runner's tool cache"
STORE = "the Windows Store's"
NIX = "Nix's"
OTHER = "of no kind known here"
KINDS = [DEBIAN, SYSTEM, HOMEBREW, FRAMEWORK, INSTALLER, CONDA, PYENV, UV, TOOL_CACHE, STORE, NIX]
KINDS.append(OTHER)


class Found(NamedTuple):
    exe: str
    base: str
    #: the folder of its standard library
    library: str
    version: Tuple[int, ...]


# --- which Pythons are here ----------------------------------------------------------------------

_ABOUT = """
import json, os, site, sys
print(json.dumps([
    getattr(sys, "_base_executable", None) or sys.executable, sys.prefix, sys.base_prefix,
    os.path.dirname(os.path.realpath(os.__file__)), list(sys.version_info[:3]),
    site.getsitepackages(),
]))
"""


def _run(argv, **kwargs) -> str:
    """What a program says, or "" where it does not start or does not end well."""
    try:
        ran = subprocess.run(
            [str(arg) for arg in argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            **kwargs,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""
    return ran.stdout if ran.returncode == 0 else ""


def _candidates() -> List[str]:
    """The files that may be a Python: this one, what PATH names, and each distributor's places."""
    home, env = Path.home(), os.environ
    found = [sys.executable, getattr(sys, "_base_executable", None) or sys.executable]
    # the first of a folder's names that is there is taken below
    places: List[Tuple[Optional[str], str]] = [
        (env.get("CONDA"), "."),
        (env.get("CONDA_PREFIX"), "."),
        (env.get("RUNNER_TOOL_CACHE") or env.get("AGENT_TOOLSDIRECTORY"), "Python/3.*/*"),
        (env.get("PYENV_ROOT") or str(home / ".pyenv"), "versions/3.*"),
        (env.get("UV_PYTHON_INSTALL_DIR"), "cpython-3.*"),
    ]
    places += [(str(home), name) for name in ("miniconda3", "miniforge3", "anaconda3")]
    if WINDOWS:
        # every Python that is registered, whoever installed it
        found += re.findall(r"(?m)([A-Za-z]:\\.*?\.exe)\s*$", _run(["py", "-0p"]))
        places += [
            (env.get("LOCALAPPDATA"), "Programs/Python/Python3*"),
            (env.get("LOCALAPPDATA"), "Python/pythoncore-3*"),
            # the folder of the installed app; the bare python.exe above it may only open a shop
            (env.get("LOCALAPPDATA"), "Microsoft/WindowsApps/PythonSoftwareFoundation.Python.3*"),
            (env.get("ProgramFiles"), "Python3*"),
            (env.get("APPDATA"), "uv/python/cpython-3.*"),
            (env.get("PYENV_ROOT") or str(home / ".pyenv"), "pyenv-win/versions/3.*"),
        ]
        names = ["python.exe"]
    else:
        # Apple's python3 is a stub that asks to install where the tools below it are missing
        apple = Path("/Library/Developer/CommandLineTools/usr/bin/python3").exists()
        if sys.platform != "darwin" or apple:
            found.append("/usr/bin/python3")
        found += [path for path in [shutil.which("python3")] if path and path != "/usr/bin/python3"]
        for brew in ("/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"):
            places.append((brew, "opt/python@3.*"))
        places += [
            ("/Library/Frameworks/Python.framework/Versions", "3.*"),
            ("/opt/miniconda3", "."),
            ("/usr/share/miniconda", "."),
            (str(home / ".local/share/uv/python"), "cpython-3.*"),
        ]
        names = ["bin/python3", *(f"bin/python3.{minor}" for minor in range(9, 20))]
    for top, pattern in places:
        folders = [Path(top)] if top and pattern == "." else Path(top).glob(pattern) if top else []
        for folder in folders:
            there = [folder / name for name in names if (folder / name).is_file()]
            found += [str(path) for path in there[:1]]
    return found


def _about(exe: str):
    said = _run([exe, "-B", "-I", "-c", _ABOUT])
    try:
        return json.loads(said.splitlines()[-1])
    except (IndexError, ValueError):
        return None


def _kind(exe: str, base: str, sites: List[str]) -> str:
    """Whose it is, by what stands on the disk and never by its version."""
    at = base.replace("\\", "/").lower()
    real = os.path.realpath(exe).replace("\\", "/").lower()
    cache = os.environ.get("RUNNER_TOOL_CACHE") or os.environ.get("AGENT_TOOLSDIRECTORY")
    if os.path.isdir(os.path.join(base, "conda-meta")):
        return CONDA
    if at.startswith("/nix/store/"):
        return NIX
    if "/.pyenv/" in at or (os.environ.get("PYENV_ROOT") or "\0").replace("\\", "/").lower() in at:
        return PYENV
    if "/hostedtoolcache/" in at or (cache or "\0").replace("\\", "/").lower() in at:
        return TOOL_CACHE
    if "/windowsapps/" in at:
        return STORE
    if "/cellar/" in real or "/homebrew/" in at or "/.linuxbrew/" in at:
        return HOMEBREW
    if re.match(r"/library/frameworks/pythont?\.framework/", at):  # the T is free-threaded
        return FRAMEWORK
    if re.match(r"cpython-3\.\d+(\.\d+)?(\+\w+)?-(windows|linux|macos)", os.path.basename(at)):
        return UV
    if WINDOWS and re.match(r"(python3\d+|pythoncore-3)", os.path.basename(at)):
        return INSTALLER
    if any(os.path.basename(site) == "dist-packages" for site in sites):
        return DEBIAN
    if at == "/usr" or at.startswith(("/library/developer/", "/applications/xcode")):
        return SYSTEM
    return OTHER


@lru_cache(maxsize=None)
def pythons() -> Dict[str, List[Found]]:
    """Every Python here that recusal supports, by kind, the newest first."""
    found: Dict[str, List[Found]] = {kind: [] for kind in KINDS}
    seen = set()
    for exe in _candidates():
        about = _about(exe)
        if about and about[1] != about[2]:  # an environment: the Python it was made of
            for base in (about[0], os.path.realpath(exe)):
                about, exe = _about(base), base
                if about and about[1] == about[2]:
                    break
        if not about or about[1] != about[2] or tuple(about[4]) < (3, 9):
            continue
        _, _, base, library, version, sites = about
        key = os.path.normcase(os.path.realpath(base)), tuple(version[:2])
        if key not in seen:
            seen.add(key)
            found[_kind(exe, base, sites)].append(Found(exe, base, library, tuple(version)))
    return {kind: sorted(those, key=lambda f: f.version)[::-1] for kind, those in found.items()}


def _here(kind: str) -> List[Found]:
    if not pythons()[kind]:
        pytest.skip(f"no Python on this machine is {kind}")
    return pythons()[kind]


def test_this_python_is_among_those_found():
    """A search that finds nothing would skip every row."""
    base = os.path.realpath(sys.base_prefix)
    every = [found for those in pythons().values() for found in those]
    for found in every:
        print(_kind(found.exe, found.base, []), found)
    assert any(os.path.realpath(found.base) == base for found in every), every


# --- where the look goes, on the Python as it stands ---------------------------------------------

#: Runs a gate's start with its look, and says every folder it asks for a recusal. None is found,
#: so it comes to all of them.
_WATCH = """
import json, os, sys
start = sys.argv.pop()
asked, is_file = [], os.path.isfile
def isfile(path):
    folder, name = os.path.split(path)
    if name == "__init__.py" and os.path.basename(folder) == "recusal":
        asked.append(os.path.dirname(folder))
        return False
    return is_file(path)
os.path.isfile, os.listdir = isfile, lambda folder: []
try:
    exec(start, {})
except SystemExit as ended:
    print(json.dumps([ended.code, asked]))
"""


class Theirs(World):
    """A world whose environments are made by another Python."""

    def __init__(self, top: Path, maker: str):
        self.maker = maker
        top.mkdir()
        super().__init__(top, base=False)

    def environment(self, name: str) -> Python:
        folder = self.top / name
        subprocess.run(
            [self.maker, "-B", "-m", "venv", "--without-pip", str(folder)],
            check=True,
            env=self.variables(),
        )
        return Python(folder / BIN / EXE, next(folder.rglob("site-packages")), folder)


def _places(paths: List[str]) -> List[str]:
    """The folders for packages in ``paths`` that are there, each once, in their order."""
    real = [os.path.normcase(os.path.realpath(path)) for path in paths if os.path.isdir(path)]
    named = [p for p in real if os.path.basename(p) in ("site-packages", "dist-packages")]
    return list(dict.fromkeys(named))


_PATH = "import json, sys; print(json.dumps([p for p in sys.path if p]))"
#: The site module's own work, with no path file to be seen in any folder.
_NO_PATH_FILE = """
import os, site
listdir = os.listdir
os.listdir = lambda *folder: [n for n in listdir(*folder) if not n.endswith((".pth", ".start"))]
site.main()
"""


def _every(world: World, exe, how: str) -> List[str]:
    """Where an ordinary start imports packages from, as this host started its gate before."""
    options = ["-B", "-I"] if how == CODEX else ["-B"]
    said = _run([exe, *options, "-c", _PATH], env=world.variables(), cwd=str(world.top))
    return _places(json.loads(said))


def _ordinary(world: World, exe, how: str) -> List[str]:
    """The same without the folders that only a path file leads to: a started gate reads no path
    file, by design."""
    options = ["-B", "-S", "-I"] if how == CODEX else ["-B", "-S"]
    ask = _NO_PATH_FILE + _PATH
    said = _run([exe, *options, "-c", ask], env=world.variables(), cwd=str(world.top))
    own = _places(json.loads(said))
    every = _every(world, exe, how)
    print("only by a path file:", [place for place in every if place not in own])
    return [place for place in every if place in own]


def _looked(world: World, exe, how: str) -> List[str]:
    start = _gate_start.start_text(_gate_start.CODEX if how == CODEX else _gate_start.CLAUDE)
    argv = [exe, "-B", "-I", "-S", "-u", "-c", _WATCH, "--look", start]
    said = _run(argv, env=world.variables(), cwd=str(world.top))
    assert said, f"the look did not end on {exe}"
    code, asked = json.loads(said)
    assert code == 1, (code, asked)
    return _places(asked)


@pytest.mark.parametrize("how", HOSTS)
def test_a_folder_that_only_a_path_file_leads_to_is_left_out(tmp_path, how):
    """Of what an ordinary start reads, that folder alone; one that is read anyway stays, also
    where a path file names it."""
    world = Theirs(tmp_path / "world", sys.executable)
    elsewhere = tmp_path / "elsewhere" / "dist-packages"
    elsewhere.mkdir(parents=True)
    lines = f"{elsewhere}\n{world.env.site}\n"
    (world.env.site / "elsewhere.pth").write_text(lines, encoding="utf-8")
    own, there = _places([str(world.env.site)]), _places([str(elsewhere)])
    assert _every(world, world.env.exe, how) == own + there, "the set-up"
    assert _ordinary(world, world.env.exe, how) == own
    assert _looked(world, world.env.exe, how) == own


@pytest.mark.parametrize("kind", KINDS)
def test_the_look_comes_to_the_folders_an_ordinary_start_imports_from(tmp_path, kind):
    """The same folders in the same order, for the Python itself, for an environment of it, and
    for one that shares its packages. What only a path file leads to is left out."""
    for number, found in enumerate(_here(kind)):
        print("met:", kind, *found)
        world = Theirs(tmp_path / str(number), found.exe)
        world.user_site(Python(Path(found.exe), Path(), Path())).mkdir(parents=True)
        for who, exe, shared in (
            ("itself", found.exe, None),
            ("an environment", world.env.exe, "false"),
            ("an environment that shares", world.env.exe, "true"),
        ):
            if shared:
                world.shares(shared)
            for how in HOSTS:
                ordinary = _ordinary(world, exe, how)
                # an isolated start of a Python whose own folders are not there has none
                assert ordinary or (who, how) == ("itself", CODEX), ("the set-up", kind, found, who)
                assert _looked(world, exe, how) == ordinary, (kind, found, who, how)


# --- a Homebrew made here ------------------------------------------------------------------------

#: What Homebrew's own start-up file does with the folders for packages. It runs in an ordinary
#: start, and in no gate's. The Python's own folder is replaced only where it has the name written
#: there: that of the release's folder in the Cellar, not the one through the link in opt.
_START_UP = """
import os, re, site, sys
if os.path.realpath(sys.executable).startswith({rack!r}):
    {replaced}
    if sys.prefix == sys.base_prefix:
        sys.executable = sys._base_executable = {program!r}
for name in ("prefix", "exec_prefix"):
    old = getattr(sys, "base_" + name)
    if os.path.realpath(old).startswith({rack!r}):
        new = old.replace({release!r}, {opt!r})
        site.PREFIXES[:] = [new if x == old else x for x in site.PREFIXES]
        if getattr(sys, name) == old:
            setattr(sys, name, new)
        setattr(sys, "base_" + name, new)
"""
_BY_NAME = "sys.path = [p.replace({own!r}, {shared!r}) for p in sys.path]"
_BY_PATTERN = """long_prefix = re.compile(r'{rack}/[0-9\\._abrc]+/{inside}')
    sys.path = [long_prefix.sub({shared!r}, p) for p in sys.path]"""
#: From 3.12 on: the one folder is added, at the end where it is not on the path yet.
_ALSO = """
if sys.base_prefix in site.PREFIXES:
    site.PREFIXES.insert(site.PREFIXES.index(sys.base_prefix), {top!r})
    site.addsitedir({shared!r})
"""
FROM_3_12 = "from 3.12 on, with a folder of its own"
FREE_THREADED = "as the free-threaded one, with a folder of its own"
BEFORE_3_12 = "before 3.12, with a link"
STYLES = [FROM_3_12, FREE_THREADED, BEFORE_3_12]


def start_up_text(style: str, top: str, formula: str, release: str, library: str) -> str:
    """That file for a Homebrew in ``top``; ``library``: the folder's name in the release's."""
    keg, inside = f"{top}/Cellar/{formula}/{release}", f"{library}/site-packages"
    named = {
        "rack": f"{top}/Cellar/{formula}",
        "release": keg,
        "opt": f"{top}/opt/{formula}",
        "program": f"{top}/opt/{formula}/bin/python3",
        "own": f"{keg}/{inside}",
        "shared": f"{top}/{inside}",
        "inside": inside,
        "top": top,
    }
    replaced = (_BY_NAME if style == FROM_3_12 else _BY_PATTERN).format(**named)
    text = _START_UP + ("" if style == BEFORE_3_12 else _ALSO)
    return text.format(replaced=replaced, **named)


class Brew(NamedTuple):
    exe: Path
    #: the name Homebrew gives the Python's folder, a link that stays when it is upgraded
    opt: Path
    #: the one folder for packages of every release of this version, which pip installs into
    site: Path
    #: the one in the Python's own folder: a link to it, or a folder for its own pip
    own: Path
    #: the file that an ordinary start runs
    start_up: Path

    def folders(self, prefix: str) -> List[str]:
        """Those an ordinary start has where Python named its prefix so, in their order."""
        named = {str(self.exe.parent.parent): [self.site], str(self.opt): [self.own, self.site]}
        assert os.path.abspath(prefix) in named, (prefix, list(named))
        return list(dict.fromkeys(_real(place) for place in named[os.path.abspath(prefix)]))


def a_homebrew(top: Path, style: str) -> Brew:
    """This Python laid out as Homebrew lays one out. Skipped where a copy of it does not run."""
    if WINDOWS:
        pytest.skip("Homebrew is for macOS and Linux")
    top.mkdir()
    top = Path(os.path.realpath(str(top)))
    version = "%d.%d" % sys.version_info[:2]
    formula = f"python@{version}"
    release = "%d.%d.%d" % sys.version_info[:3]
    made = _made_base(top / "Cellar" / formula / release)
    if made is None:
        pytest.skip("a copy of this Python does not run from another folder")
    library = made.site.parent
    site = top / library.relative_to(made.top) / "site-packages"
    site.mkdir(parents=True)
    if style == BEFORE_3_12:
        made.site.rmdir()
        made.site.symlink_to(site)
    opt = top / "opt" / formula
    opt.parent.mkdir()
    opt.symlink_to(made.top)
    start_up = library / "sitecustomize.py"
    if start_up.is_symlink():  # the system's Python has one, which is only linked here
        start_up.unlink()
    inside = library.relative_to(made.top).as_posix()
    text = start_up_text(style, str(top), formula, release, inside)
    start_up.write_text(text, encoding="utf-8")
    return Brew(made.exe, opt, site, made.site, start_up)


def _real(folder: Path) -> str:
    return os.path.realpath(str(folder))


def _prefixes(world: World, exe) -> Tuple[str, str]:
    """What Python found for its prefixes, before any start-up file; an environment's base's."""
    ask = "import json, sys; print(json.dumps([sys.base_prefix, sys.base_exec_prefix]))"
    said = _run([exe, "-B", "-I", "-S", "-c", ask], env=world.variables(), cwd=str(world.top))
    prefix, other = json.loads(said)
    return prefix, other


def _started(world: World, brew: Brew):
    """Each way to start the Python of ``brew``, and whether the packages it has are shared."""
    return (
        ("itself", brew.exe, None),
        ("itself, by its other name", brew.opt / "bin" / "python3", None),
        ("an environment", world.env.exe, "false"),
        ("an environment that shares", world.env.exe, "true"),
    )


@pytest.mark.parametrize("style", STYLES)
def test_the_look_comes_to_the_folder_homebrew_keeps_for_every_release(tmp_path, style):
    """And to the Python's own before it, where an ordinary start does: that depends on the name
    Python gives its prefix, which is the one it was started by."""
    brew = a_homebrew(tmp_path / "brew", style)
    world = Theirs(tmp_path / "world", str(brew.exe))
    for who, exe, shared in _started(world, brew):
        if shared:
            world.shares(shared)
        prefix, other = _prefixes(world, exe)
        wanted = brew.folders(prefix) if shared != "false" else []
        if shared:
            wanted.insert(0, _real(world.env.site))
        print("met:", style, who, exe, "prefix", prefix, "exec_prefix", other)
        for how in HOSTS:
            ordinary, looked = _ordinary(world, exe, how), _looked(world, exe, how)
            print(how, "ordinary", ordinary, "looked", looked, "wanted", wanted)
            if other != prefix and _real(brew.own) not in wanted:
                # a Python that names its two prefixes apart, as none of Homebrew's does
                ordinary = [place for place in ordinary if place != _real(brew.own)]
            assert ordinary == wanted, ("the set-up", who, how, prefix, other)
            assert looked == wanted, (who, how, prefix, other)


@pytest.mark.parametrize("style", [FROM_3_12, FREE_THREADED])
def test_of_two_a_gate_judges_with_the_one_an_ordinary_start_of_homebrews_imports(tmp_path, style):
    """One in the Python's own folder and one in the folder of every release."""
    brew = a_homebrew(tmp_path / "brew", style)
    world = Theirs(tmp_path / "world", str(brew.exe))
    world.put(brew.own, OTHER_VERSION)
    world.put(brew.site, VERSION)
    for number, (who, exe, shared) in enumerate(_started(world, brew)):
        if shared == "false":
            continue
        if shared:
            world.shares(shared)
        prefix, other = _prefixes(world, exe)
        own = brew.folders(prefix)[0] == _real(brew.own)
        python = Python(exe, brew.site, brew.site)
        project = _project(world, f"two {number}", python, HOSTS)
        for how in HOSTS:
            imported = imports(world, how, python, project)
            path = [world.shims(f"{number} for {how[:6]}", how, python3=exe)]
            answer = world.ask(how, project, path=path)
            print("met:", style, who, how, exe, "prefix", prefix, other, imported, answer)
            assert imported == (OTHER_VERSION if own else VERSION), ("the set-up", who, how, prefix)
            assert (answer.kind, answer.loaded) == ("pass", {imported}), (who, how, answer)


def test_the_folder_is_not_looked_in_where_no_start_up_file_names_it(tmp_path):
    """An ordinary start then keeps to the Python's own folder, and so does the look."""
    brew = a_homebrew(tmp_path / "brew", FROM_3_12)
    world = Theirs(tmp_path / "world", str(brew.exe))
    elsewhere = str(tmp_path / "elsewhere" / "site-packages")
    text = brew.start_up.read_text(encoding="utf-8")
    for change in (
        None,
        text.replace(str(brew.site), elsewhere).replace(str(brew.own), "/no/such"),
    ):
        brew.start_up.unlink(missing_ok=True)
        if change is not None:
            brew.start_up.write_text(change, encoding="utf-8")
        for how in HOSTS:
            assert _ordinary(world, brew.exe, how) == [_real(brew.own)], ("the set-up", how)
            assert _looked(world, brew.exe, how) == [_real(brew.own)], how


@pytest.mark.parametrize("style", STYLES)
def test_a_gate_finds_a_recusal_installed_for_a_homebrew(tmp_path, style):
    """In its one folder: for the Python itself and for an environment that shares it."""
    brew = a_homebrew(tmp_path / "brew", style)
    world = Theirs(tmp_path / "world", str(brew.exe))
    _asks(world, "itself", brew.exe, brew.site, HOSTS)
    world.shares("true")
    _asks(world, "shared", world.env.exe, brew.site, HOSTS)


# --- what a registered gate finds there --------------------------------------------------------------

VERSION, OTHER_VERSION = "0.0.7", "0.0.8"
_LEFT_OUT = shutil.ignore_patterns(
    *("site-packages", "dist-packages", "__pycache__", "test", "idlelib", "tkinter", "config-3*"),
    *("ensurepip", "lib2to3", "turtledemo", "pydoc_data"),
)


def _copy(found: Found, top: Path) -> Optional[str]:
    """A copy of a Python with its own folders for packages, empty; None where a copy does not
    run from another folder, as a macOS framework's does not."""
    base, library = Path(found.base), Path(found.library)
    try:
        if WINDOWS:
            top.mkdir()
            for file in [*base.glob("*.dll"), base / "python.exe"]:
                shutil.copy2(str(file), str(top / file.name))
            for name in ("DLLs", "Library/bin"):
                if (base / name).is_dir():
                    dlls = [p.name for p in (base / name).iterdir() if p.suffix == ".exe"]
                    ignore = shutil.ignore_patterns(*dlls)
                    shutil.copytree(str(base / name), str(top / name), ignore=ignore)
            shutil.copytree(str(library), str(top / "Lib"), ignore=_LEFT_OUT)
            exe = top / "python.exe"
        else:
            (top / "bin").mkdir(parents=True)
            exe = top / "bin" / "python3"
            shutil.copy2(os.path.realpath(found.exe), str(exe))
            at = top / library.parent.name
            shutil.copytree(str(library), str(at / library.name), ignore=_LEFT_OUT)
            # one that brings its own libraries looks for them beside; the system's does not
            shared = [] if base == Path("/usr") else library.parent.glob("lib*.so*")
            for file in shared:
                (at / file.name).symlink_to(file)
    except (OSError, shutil.Error):
        return None
    about = _about(str(exe))
    if not about or not os.path.isdir(about[2]) or not os.path.samefile(about[2], str(top)):
        return None
    for site in about[5]:
        if os.path.basename(site) in ("site-packages", "dist-packages"):
            if top.resolve() not in Path(site).resolve().parents:
                return None  # it still names a folder of the real one
            os.makedirs(site, exist_ok=True)
    return str(exe)


def _project(world: World, name: str, python: Python, hosts) -> Path:
    """One with a gate of each host. The folder a Codex gate has in writing would hide a look that
    fails, so it is taken out."""
    project = world.project(name)
    world.init(project, python if CODEX in hosts else None)
    if CODEX in hosts:
        gate = project / ".codex" / "hooks" / "recusal_gate.py"
        text = gate.read_text(encoding="utf-8")
        text, times = re.subn(r"(?m)^_RECUSAL_FOLDER = .+$", "_RECUSAL_FOLDER = None", text)
        assert times == 1
        gate.write_text(text, encoding="utf-8")
    return project


def _asks(world: World, name: str, exe: Path, site: Path, hosts) -> None:
    """A recusal in ``site``, and a gate of each host registered for ``exe``: it judges with the
    recusal that an ordinary start imports, found by its own look."""
    python = Python(exe, site, site)
    planted = [site / "recusal", site / f"recusal-{VERSION}.dist-info"]
    try:
        world.put(site, VERSION)
        project = _project(world, name, python, hosts)
        for how in hosts:
            assert imports(world, how, python, project) == VERSION, ("the set-up", str(site))
            path = [world.shims(f"{name} for {how[:6]}", how, python3=exe)]
            answer = world.ask(how, project, path=path)
            assert (answer.kind, answer.loaded) == ("pass", {VERSION}), (str(site), answer)
    finally:
        for folder in planted:
            shutil.rmtree(str(folder), ignore_errors=True)


@pytest.mark.parametrize("kind", KINDS)
def test_a_gate_finds_a_recusal_installed_for_such_a_python(tmp_path, kind):
    """In an environment, in the user's own folder, and in each folder of the Python's own: all
    of a copy, so none of the real one's folders is written to."""
    found = _here(kind)[0]
    exe = _copy(found, tmp_path / "copy")
    if exe is None:
        pytest.skip(f"a copy of one that is {kind} does not run from another folder")
    print("met:", kind, *found)
    world = Theirs(tmp_path / "world", exe)
    _asks(world, "environment", world.env.exe, world.env.site, HOSTS)
    itself = Python(Path(exe), Path(), Path())
    user = world.user_site(itself)
    assert world.top.resolve() in user.resolve().parents, user
    user.mkdir(parents=True)
    # Codex starts its gate isolated, where Python leaves the user's own folder out
    _asks(world, "user", Path(exe), user, [how for how in HOSTS if how != CODEX])
    own = [Path(p) for p in _ordinary(world, exe, CODEX)]
    assert own, ("the set-up", kind, found)
    for number, site in enumerate(own):
        assert Path(os.path.realpath(str(tmp_path))) in Path(os.path.realpath(str(site))).parents
        _asks(world, f"own {number}", Path(exe), site, HOSTS)


@pytest.mark.parametrize("kind", KINDS)
def test_a_gate_finds_a_recusal_in_the_real_folders_of_such_a_python(tmp_path, kind):
    """The same without a copy, where the machine is thrown away after the run."""
    found = _here(kind)[0]
    if not IS_THROWAWAY:
        pytest.skip(f"writes into a real Python's folders: only where {THROWAWAY}=1")
    print("met:", kind, *found)
    world = Theirs(tmp_path / "world", found.exe)
    _asks(world, "environment", world.env.exe, world.env.site, HOSTS)
    own = [Path(p) for p in _ordinary(world, found.exe, CODEX)]
    taken = [str(site) for site in own if list(site.glob("recusal*"))]
    if taken:
        pytest.skip(f"a recusal is already installed in {', '.join(taken)}")
    closed = [str(site) for site in own if not os.access(str(site), os.W_OK)]
    assert own and not closed, f"{THROWAWAY}=1, but these cannot be written to: {closed}"
    for number, site in enumerate(own):
        _asks(world, f"own {number}", Path(found.exe), site, HOSTS)
