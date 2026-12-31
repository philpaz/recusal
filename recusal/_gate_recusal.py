"""Which recusal an installed gate runs with, read for ``doctor``: no Python is started and no
file of a project runs.

The gate's own start says where it looks. That text is run here, in this process, with another
Python's values in the place of ``sys`` and up to the moment it has chosen a folder, so the order
is told once. What this module adds is those values, read from the files beside the interpreter
(``pyvenv.cfg``, the library's folder), and which interpreter a Claude Code launcher comes to on
PATH. What such files do not say is "could not be established", never a guess."""

import ast
import builtins
import io
import os
import re
import site
import stat
import sys
import types
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from . import __version__
from ._gate_start import ASK, CLAUDE, CODEX, _parted, own_folder, start_is_ours, start_text
from .evidence import Finding
from .settings import NOT_CHECKED

_WINDOWS = os.name == "nt"
_UNSURE = "which recusal the gate runs with could not be established"
#: How a program file begins, not a script: Windows, Linux, macOS.
_PROGRAM = (b"MZ",) if _WINDOWS else (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
#: What the start and the gate load of recusal and older releases do not have.
_NEEDED = ("settings.py", "_gate_start.py")
_PYTHON = re.compile(r"python(?:(3)(?:\.(\d+))?)?(t?)(?:\.exe)?")


class _Unread(Exception):
    """Why something could not be read."""


class Reading(NamedTuple):
    """``state``: "sure" (a recusal like this one), "old" (one without a module the gate needs),
    "none", "unsure" with the reason in ``words``, or "chosen": ``py`` or a
    Store link chooses the Python, and each one that could be read has a recusal like this one."""

    state: str
    words: str


class _Version(NamedTuple):
    major: int
    minor: int
    micro: int = 0
    releaselevel: str = "final"
    serial: int = 0


class _Sys:
    """``sys`` as another Python would have it; what is not set here is this one's."""

    base_prefix: str
    platlibdir: str
    winver: str
    _framework: str
    argv: List[str]
    stderr: Any

    def __init__(self, **values: Any):
        self.__dict__.update(values)

    def __getattr__(self, name: str) -> Any:
        return getattr(sys, name)


class _Values(NamedTuple):
    #: the values of ``sys`` the look reads
    system: _Sys
    #: False where a folder of that Python's may be missing from them
    whole: bool


class _Chosen(BaseException):
    """The look has chosen its folder; nothing is loaded."""


# --- the values of a Python that is not started ----------------------------------------------------


def _values(exe: str) -> _Values:
    exe = os.path.abspath(exe)
    if _store_link(exe):
        raise _Unread(f"{exe} is a link to a Store app, which cannot be read")
    try:
        with open(exe, "rb") as fh:
            begins = fh.read(4)
    except OSError:
        raise _Unread(f"{exe} is not there or cannot be read") from None
    real = exe if _WINDOWS else os.path.realpath(exe)
    if "/Cellar/" in real and "/Python.framework/" not in real:
        real = _followed(exe)  # Homebrew's look depends on the name it was started by
    named = _PYTHON.fullmatch(os.path.basename(real).lower())
    if named is None or not begins.startswith(_PROGRAM):
        raise _Unread(f"{exe} is not itself a Python, and only running it would say what it starts")
    if named.group(3):
        raise _Unread(f"{exe} is a free-threaded Python, whose folders are not read here")
    minor = int(named.group(2)) if named.group(2) else None
    beside = os.path.dirname(exe)
    above = os.path.dirname(beside)
    configs = [os.path.join(folder, "pyvenv.cfg") for folder in (beside, above)]
    config = next((file for file in configs if os.path.isfile(file)), None)
    base: Optional[str]
    if config:
        said = _config(config)
        told = re.match(r"3\.(\d+)", said.get("version") or said.get("version_info") or "")
        if told is None or minor not in (None, int(told.group(1))):
            raise _Unread(f"{config} does not say which Python {exe} is")
        minor = int(told.group(1))
        if not _WINDOWS and not os.path.isdir(os.path.join(above, "lib", f"python3.{minor}")):
            raise _Unread(f"{above} has no folder for the Python {config} names")
        base, library = _base_of(said.get("home", ""), minor)
    else:
        base, minor, library = _base(os.path.dirname(real), minor)
        if not _WINDOWS and beside != os.path.dirname(real):
            try:
                other: Optional[str] = _base(beside, minor)[0]
            except _Unread:
                other = None
            if other is not None and os.path.realpath(other) != os.path.realpath(base):
                raise _Unread(f"{exe} could belong to more than one Python")
    # from 3.14 on the environment is the folder the file stands in, the one above first
    top = beside if config and minor >= 14 and not os.path.isfile(configs[1]) else above
    system = _Sys(
        executable=exe,
        version_info=_Version(3, minor),
        prefix=base if config is None else top,
        base_prefix=base or "",  # no whole path: the look passes it over
        platlibdir=library,
    )
    here = os.path.normcase(os.path.realpath(sys.base_prefix))
    if base and os.path.normcase(os.path.realpath(base)) == here and minor == sys.version_info[1]:
        system.platlibdir = sys.platlibdir
        return _Values(system, True)
    # a distribution's own Python has folders that only its own site module names
    if not _WINDOWS and base in ("/", "/usr"):
        base, system.base_prefix = None, ""
    system.winver = f"3.{minor}"
    system._framework = "Python" if base and "/Python.framework/" in base else ""
    return _Values(system, bool(base))


def _followed(exe: str) -> str:
    """The file a program's name leads to, the folders above it as they are named: so Python
    finds its prefix, which through a link to its folder keeps the name of that link."""
    for _ in range(40):  # as many as Python follows
        try:
            exe = os.path.normpath(os.path.join(os.path.dirname(exe), os.readlink(exe)))
        except OSError:
            break
    return exe


def _store_link(path: str) -> bool:
    """Whether a file is Windows' link to a Store app: one that only offers to install Python, or
    a Python from the Store. The file itself is empty and does not say which."""
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except OSError:
        return False
    return bool(tag) and tag == getattr(stat, "IO_REPARSE_TAG_APPEXECLINK", None)


def _config(path: str) -> Dict[str, str]:
    try:
        with open(path, encoding="utf-8") as fh:
            parts = [line.partition("=") for line in fh]
    except (OSError, ValueError):
        raise _Unread(f"{path} cannot be read") from None
    return {key.strip().lower(): value.strip() for key, equals, value in parts if equals}


def _base(folder: str, minor: Optional[int]) -> Tuple[str, int, str]:
    """The prefix of the Python whose program is in ``folder``, its minor version and the name
    of its library's folder."""
    unread = _Unread(f"nothing beside {folder} says which Python it is")
    if not os.path.isabs(folder):
        raise unread
    if _WINDOWS:
        found = [m for m in range(9, 100) if os.path.isfile(rf"{folder}\python3{m}.dll")]
        own_path = any(os.path.isfile(rf"{folder}\python3{m}._pth") for m in found)
        stands = os.path.isfile(os.path.join(folder, "Lib", "os.py"))
        if len(found) != 1 or minor not in (None, found[0]) or own_path or not stands:
            raise unread
        return folder, found[0], sys.platlibdir
    prefix = folder
    while True:
        for name in ("lib", "lib64"):
            library = os.path.join(prefix, name)
            wanted = [f"python3.{minor}"] if minor is not None else _names(library)
            named = [re.fullmatch(r"python3\.(\d+)", n) for n in wanted]
            minors = [
                int(m.group(1))
                for m in named
                if m and os.path.isfile(os.path.join(library, m.group(), "os.py"))
            ]
            if len(minors) == 1:
                return prefix, minors[0], name
            if minors:
                raise unread
        if prefix == os.path.dirname(prefix):
            raise unread
        prefix = os.path.dirname(prefix)


def _base_of(home: str, minor: int) -> Tuple[Optional[str], str]:
    """The prefix of the Python an environment was made of, by the folder its file names, and the
    name of that one's library folder; None where neither says."""
    try:
        base, _, library = _base(home, minor)
        return base, library
    except _Unread:
        pass
    # a macOS framework's program may be a link in that folder, as Homebrew has it
    real = os.path.realpath(os.path.join(home, f"python3.{minor}"))
    if os.path.isabs(home) and "/Python.framework/" in real:
        try:
            base, _, library = _base(os.path.dirname(real), minor)
            return base, library
        except _Unread:
            pass
    return None, sys.platlibdir


def _names(folder: str) -> List[str]:
    try:
        return os.listdir(folder)
    except OSError:
        return []


# --- the gate's own look, with those values ---------------------------------------------------------


def _look(start: str, exe: str) -> Tuple[Optional[str], str, bool]:
    """The folder ``start`` takes recusal from when ``exe`` runs it, or None; what it says is
    wrong otherwise, "" where there is nothing and a launcher goes on to its next Python; and
    whether every folder it looks in was known."""
    system, whole = _values(exe)
    missed: List[str] = []

    def user_site() -> str:
        folder = str(own["getusersitepackages"]())
        # Pythons of one version keep separate folders by their kind: python3.14t, Python312-32
        mine = os.path.basename(os.path.dirname(folder)).lower()
        beside = _names(os.path.dirname(os.path.dirname(folder)))
        kinds = [n for n in beside if re.fullmatch(re.escape(mine) + r"(t|-\w+|t-\w+)", n.lower())]
        if system.base_prefix and (whole or not kinds):
            return folder
        missed.append(folder)
        system.base_prefix = ""  # nor is what stands behind it first then
        return ""

    # this library's functions, reading that Python's values
    own: Dict[str, Any] = {**vars(site), "sys": system, "USER_BASE": None, "USER_SITE": None}
    for name, value in vars(site).items():
        if isinstance(value, types.FunctionType):
            own[name] = types.FunctionType(
                value.__code__, own, name, value.__defaults__, value.__closure__
            )

    place: List[str] = []

    def chosen(name: str, path: str, **_: Any) -> None:
        place.append(os.path.dirname(os.path.dirname(path)))
        raise _Chosen

    stands_in = {
        "sys": system,
        "site": types.SimpleNamespace(
            getsitepackages=own["getsitepackages"], getusersitepackages=user_site
        ),
        "importlib.util": types.SimpleNamespace(
            util=types.SimpleNamespace(spec_from_file_location=chosen)
        ),
    }

    def take(name: str, *more: Any) -> Any:
        return stands_in[name] if name in stands_in else __import__(name, *more)

    def run(*arguments: str) -> Any:
        system.argv = ["", *arguments]
        try:
            exec(code, {"__builtins__": {**vars(builtins), "__import__": take}})
        except SystemExit as end:
            return end.code
        return None

    code = compile(start, "<the start of a gate>", "exec")
    said = system.stderr = io.StringIO()
    base = system.base_prefix  # user_site may take it out
    run()
    system.base_prefix = base
    why = said.getvalue().partition("could not start: ")[2].partition("; refusing")[0]
    if run(ASK) == 1:
        why = ""
    return (place[0] if place else None), why, whole and not missed


def _runs_with(start: str, exe: str) -> Reading:
    """What ``start`` comes to when ``exe`` runs it."""
    try:
        place, why, certain = _look(start, exe)
    except _Unread as unread:
        return Reading("unsure", str(unread))
    if place is not None:
        return _recusal_in(place, exe)
    if why:
        return Reading("unsure", f"{exe}: {why}")
    if certain:
        return Reading("none", f"no recusal was found for {exe}")
    return Reading("unsure", f"no recusal was found for {exe} in the folders read here")


def _recusal_in(place: str, exe: str) -> Reading:
    package = os.path.join(place, "recusal")
    said = re.search(rb'(?m)^__version__ = "([\w.+-]+)"', _bytes(package, "__init__.py") or b"")
    version = said.group(1).decode() if said else "of an unknown version"
    found = f"{exe} finds recusal {version} in {place}"
    if not all(os.path.lexists(os.path.join(package, name)) for name in _NEEDED):
        return Reading("old", found)
    if version != __version__:
        return Reading("unsure", f"{found}, which is not this release ({__version__})")
    own = os.path.join(own_folder(), "recusal")
    for name in _names(own):
        if name.endswith(".py") and name != "__init__.py":
            if _bytes(package, name) != _bytes(own, name):
                return Reading("unsure", f"{found}, and its {name} is not this release's")
    return Reading("sure", found)


def _bytes(folder: str, name: str) -> Optional[bytes]:
    try:
        with open(os.path.join(folder, name), "rb") as fh:
            return fh.read().replace(b"\r\n", b"\n")
    except OSError:
        return None


# --- which Python: the registered one, or the one on PATH -------------------------------------------


def _on_path(name: str) -> Optional[str]:
    """The file a launcher starts for ``name``, None without one. Raises where that is more
    than one file's name says."""
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if _WINDOWS:
            folder = folder.strip('"')
            found = _named(folder, name)
        else:
            file = os.path.join(folder, name)
            found = [name] if os.path.isfile(file) and os.access(file, os.X_OK) else []
        if not found:
            continue
        file = os.path.join(folder, found[0])
        if not os.path.isabs(folder):
            raise _Unread(f"PATH gives {name} from {folder or '.'}, which is no whole path")
        if len(found) > 1:
            raise _Unread(f"PATH gives more than one {name} in {folder}")
        return file
    return None


def _has_py() -> bool:
    try:
        return _on_path("py") is not None
    except _Unread:
        return False


def _named(folder: str, name: str) -> List[str]:
    """The files Windows starts for ``name`` in a folder of PATH: by PATHEXT, a script of
    PowerShell's, or with no ending, as the shell has it."""
    if not folder:
        return []
    found = [n for n in _names(folder) if os.path.splitext(n.lower())[0] == name]
    found = [n for n in found if not os.path.isdir(os.path.join(folder, n))]
    endings = os.environ.get("PATHEXT", ".EXE").lower().split(";") + [".ps1", ""]
    return [n for n in found if os.path.splitext(n.lower())[1] in endings]


def _chosen_by(chooses: str, start: str) -> Reading:
    """What is known where ``py`` chooses the Python, or a Store link is asked before it;
    ``chooses`` says which. The choice is not guessed at: each ``python`` and ``python3`` on PATH
    is read, and doctor's own, and what cannot be read is named."""
    pythons = []
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        for name in ("python", "python3"):
            pythons += [os.path.join(folder, found) for found in _named(folder, name)]
    pythons.append(sys.executable or "")
    read: Dict[str, str] = {}
    unread: Dict[str, str] = {}
    for exe in pythons:
        key = os.path.normcase(os.path.abspath(exe))
        if key in read or key in unread:
            continue
        try:
            if not os.path.isabs(exe):
                raise _Unread(f"{exe or 'the Python doctor runs with'} has no whole path")
            _values(exe)
        except _Unread as why:
            unread[key] = str(why)
            continue
        reading = _runs_with(start, exe)
        if reading.state != "sure":
            return Reading("unsure", f"{chooses}. Of those read here, {reading.words}")
        read[key] = exe
    if not read:
        return Reading("unsure", f"{chooses}. No Python could be read here")
    words = f"{chooses}. Read here, and with this release of recusal: {', '.join(read.values())}"
    if unread:
        words += f"; not read: {'; '.join(unread.values())}"
    return Reading("chosen", words)


def for_launchers(gate_text: str, launchers: Sequence[Optional[Sequence[str]]]) -> Reading:
    """For Claude Code. ``launchers``: for each registered command, the names it asks in their
    order, None for a command ``init`` does not register for a gate with the start."""
    readings = []
    for names in launchers:
        if names is None:
            readings.append(Reading("unsure", "the registered command is not one init writes now"))
        else:
            readings.append(_launched(gate_text, names))
    return _least(gate_text, readings)


def _launched(gate_text: str, names: Sequence[str]) -> Reading:
    asked = []
    for name in names:
        try:
            exe = _on_path(name)
        except _Unread as why:
            return Reading("unsure", str(why))
        if exe is None:
            continue
        if _WINDOWS and name == "py":
            chooses = f"py ({exe}) chooses the Python, and which one was not checked"
            return _chosen_by(chooses, _start_of(gate_text))
        if _store_link(exe) and _has_py():
            chooses = f"{exe} is asked before py, and whether it starts a Python was not checked"
            return _chosen_by(chooses, _start_of(gate_text))
        reading = _runs_with(_start_of(gate_text), exe)
        if reading.state != "none":  # with none, the launcher asks the next name
            return reading
        asked.append(exe)
    if asked:
        return Reading("unsure", f"no recusal was found for {', '.join(asked)}")
    return Reading("unsure", f"PATH has none of {', '.join(names)}")


def for_pythons(gate_text: str, pythons: Sequence[str]) -> Reading:
    """For Codex. ``pythons``: the interpreter each registered command names; empty where none
    could be read, or a command is not one ``init`` writes."""
    return _least(gate_text, [_runs_with(_start_of(gate_text), exe) for exe in pythons])


def _start_of(gate_text: str) -> str:
    """The start of a gate that has ours, as this release writes it; "" for any other."""
    parted = _parted(gate_text) if start_is_ours(gate_text) else None
    if parted is None:
        return ""
    named = re.search(r"(?m)^_RECUSAL_FOLDER = (.+?)\r?$", parted[1])
    if named is None:
        return start_text(CLAUDE)
    return start_text(CODEX, str(ast.literal_eval(named.group(1))))


def _least(gate_text: str, readings: List[Reading]) -> Reading:
    """The one of several that says least good of the gate: every registered command runs."""
    if not start_is_ours(gate_text):
        return Reading("unsure", "the gate file does not have the start this recusal writes")
    if not readings:
        return Reading("unsure", "no registered command that starts it could be read")
    order = ("old", "unsure", "none", "chosen", "sure")
    return min(readings, key=lambda reading: order.index(reading.state))


# --- what doctor says -----------------------------------------------------------------------------


def with_recusal(reading: Reading, settings: List[Finding], *, from_path: bool) -> List[Finding]:
    """``settings``, what ``doctor`` says of an installed gate's settings files (in force only
    where ``reading`` is sure), and before it the recusal the gate runs with. Where that one
    cannot load them, nothing is said of what they do."""
    inferred = " (inferred from this PATH; the host's own may differ)" if from_path else ""
    if reading.state == "old":
        message = (
            f"the gate refuses every call: {reading.words}{inferred}, and that one is older than "
            f"this gate file. No settings are applied. Install recusal {__version__} for that Python"
        )
        kept = [f for f in settings if not (f.check == "settings_file" and f.passed)]
        return [Finding.fail("gate_recusal", severity="CRITICAL", message=message), *kept]
    if reading.state == "sure":
        message = f"the gate's Python {reading.words}{inferred}"
        return [Finding.ok("gate_recusal", severity="INFO", message=message), *settings]
    message = f"{_UNSURE}{inferred}: {reading.words}"
    if reading.state == "chosen":
        return [Finding.fail("gate_recusal", severity="INFO", message=message), *settings]
    if any(f.check == "settings_file" and f.passed and f.context["sources"] for f in settings):
        message += f". Settings files were found; {NOT_CHECKED}"
        return [Finding.fail("gate_recusal", severity="WARNING", message=message), *settings]
    return [Finding.ok("gate_recusal", severity="WARNING", message=message), *settings]
