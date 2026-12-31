"""The start of a gate file: how a gate finds recusal and loads it.

``recusal init`` registers a gate with ``-I -S``: the interpreter reads no ``PYTHON*`` variable,
no path file and no start-up file, so no file of the project runs before the gate. The packages
installed for it are then not on its import path either, so the gate file finds recusal itself,
looking where an ordinary start of that Python would have, and loads it by its place. The code
that does so is :func:`start_text`, one text for both hosts: ``init`` writes it into each gate
file, between two marked lines and before anything of the person's own.

This module also reads it back: ``doctor`` asks :func:`start_findings` whether a gate has the
start and whether it was changed, and ``init --repair-launcher`` asks :func:`with_start` for a
gate file with today's start in it and the rest as it was."""

import ast
import io
import os
import re
import sys
import sysconfig
import tokenize
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .evidence import Finding

CLAUDE = "claude-code"
CODEX = "codex"

#: What the launcher adds to the gate's path to ask whether an interpreter has a recusal: the
#: start then only looks, and ends 0 where the launcher is to run the gate, 1 where it finds
#: nothing.
ASK = "--look"

#: The command that writes a gate's start again.
REPAIR = {
    CLAUDE: "recusal init --repair-launcher",
    CODEX: "recusal init --host codex --repair-launcher",
}


def repair_command(host: str, user: bool = False) -> str:
    """The repair, for a Codex gate of every project where ``user``."""
    return REPAIR[host] + (" --scope user" if user else "")


_BEGIN = (
    "# --- recusal's start: written by `recusal init`, not for editing (`recusal doctor` checks it)"
)
_END = "# --- the end of recusal's start"
_NAME = "_recusal_start"
#: The one line that differs between two Codex gates: the folder recusal stood in for ``init``.
_FOLDER_LINE = re.compile(r"^_RECUSAL_FOLDER = (.+)$", re.MULTILINE)

_LOOK = """\
# The interpreter runs with -I -S: it reads no path file and no start-up file, so no file of the
# project runs before this. recusal is looked for where this Python keeps its packages and loaded
# by its place; nothing is put on the import path. Without it the call is refused.
def _recusal_start(user, written, claude_code, way_back):
    import importlib.util
    import os
    import re
    import site
    import sys

    def whole(folder):
        return bool(folder) and os.path.normpath(folder) == os.path.abspath(folder)

    def packages(prefix, environment=False):
        # Python's own list, without the prefix itself, which Windows puts in it
        named = [f for f in site.getsitepackages([prefix]) if f != prefix]
        if environment and not any(os.path.basename(f) == "site-packages" for f in named):
            # Debian's list leaves it out where the site module has not run
            version = "python%d.%d" % sys.version_info[:2]
            named.insert(0, os.path.join(prefix, "lib", version, "site-packages"))
        return named

    def shared_by_releases(prefix):
        # Homebrew's Python has one folder for every release of a version, outside its own, and
        # an ordinary start is sent there by a start-up file of Homebrew's, which only is read here.
        # It puts that folder in the place of the Python's own where this has the name the file
        # gives it, and behind it otherwise, as where Python was started by its name in opt
        brew, cellar, _ = os.path.realpath(prefix).partition("/Cellar/")
        named = packages(prefix)
        for folder in named if cellar else []:
            start_up = os.path.join(os.path.dirname(folder), "sitecustomize.py")
            one = os.path.join(brew, os.path.relpath(folder, prefix))
            if os.path.isfile(start_up):
                with open(start_up, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                if f"'{one}'" in text:
                    own = os.path.abspath(folder)
                    names = re.findall(r"re\\.compile\\(r'(.+/site-packages)'\\)", text)
                    if f"'{own}'" in text or any(re.fullmatch(name, own) for name in names):
                        return [one]
                    return [folder, one]
        return named

    def folders():
        if not whole(sys.executable):
            raise RuntimeError("this Python does not say where it stands")
        beside = os.path.dirname(os.path.abspath(sys.executable))
        above = os.path.dirname(beside)
        configs = [os.path.join(folder, "pyvenv.cfg") for folder in (beside, above)]
        config = next((file for file in configs if os.path.isfile(file)), None)
        shared = "true"  # also where the file does not say
        if config:
            with open(config, encoding="utf-8") as fh:
                for line in fh:
                    key, equals, value = line.partition("=")
                    if equals and key.strip().lower() == "include-system-site-packages":
                        shared = value.strip().lower()
        # from 3.14 on an environment is the folder its file stands in, as Python found it;
        # before, always the one above
        top = sys.prefix if sys.version_info >= (3, 14) else above
        found = packages(top, environment=True) if config else []
        if shared == "true":
            if user and not os.environ.get("PYTHONNOUSERSITE"):
                found.append(site.getusersitepackages())
            found += shared_by_releases(sys.base_prefix if config else sys.prefix)
        return [folder for folder in found if whole(folder)]

    def package(folder):
        return os.path.isfile(os.path.join(folder, "recusal", "__init__.py"))

    def installed(folder):
        # by the name alone, recusal-<version>.dist-info: no adapter's and no leftover's
        try:
            names = [name.lower() for name in os.listdir(folder)]
        except (FileNotFoundError, NotADirectoryError):
            return False
        ends = [name[8:] for name in names if name.startswith("recusal-")]
        return any(end.endswith(".dist-info") and end.count("-") == 1 for end in ends)

    place, nothing, judged, why = None, True, False, f"no recusal is installed for {sys.executable}"
    try:
        for folder in folders() if sys.version_info >= (3, 9) else []:
            if package(folder):
                place, nothing = folder, False
                break
            if installed(folder):
                nothing = False
                why = f"recusal is installed in editable mode in {folder}, or is not whole there"
                break
        if place is None and whole(written) and package(written):
            place = written
    except BaseException as exc:
        nothing, why = False, f"the look for recusal ended in {type(exc).__name__}: {exc}"
    if sys.argv[1:] == ["--look"]:
        sys.exit(1 if nothing else 0)
    if place is not None:
        try:
            top = os.path.join(place, "recusal")
            spec = importlib.util.spec_from_file_location(
                "recusal", os.path.join(top, "__init__.py"), submodule_search_locations=[top]
            )
            sys.modules["recusal"] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(sys.modules["recusal"])
            import recusal.deny_list
            import recusal.settings
        except BaseException as exc:
            why = f"the recusal in {place} did not load ({type(exc).__name__}: {exc})"
        else:
            # what this gate file imports is read before any of its own code runs
            try:
                why = recusal._gate_start.not_found_here(__file__)
                if why is None:
                    return
                way_back = (
                    "Put all the code the gate needs into the gate file: with this start it can "
                    "import recusal and Python's own library, and nothing else."
                )
                judged = claude_code
            except BaseException as exc:
                told = f"{type(exc).__name__}: {exc}"
                why = f"what this gate file imports could not be read ({told})"
                if not hasattr(recusal, "_gate_start"):  # from before a gate had this start
                    why = f"the recusal in {place} is older than this gate file"
                    way_back = f"Upgrade recusal for {sys.executable}."
    why = " ".join(why.split())
    words = f"Recusal gate could not start: {why}; refusing the call. {way_back}"
    if judged:  # on Claude Code as the gate refuses a call: its launcher adds nothing to that
        try:
            recusal.claude_code.write_answer("deny", words, sys.stdout)
            sys.stdout.flush()
        except BaseException:
            pass
        else:
            sys.exit(0)
    sys.stderr.write(words + "\\n")
    sys.exit(2)


"""

_CALLS = {
    CLAUDE: """\
_recusal_start(
    user=True,
    written=None,
    claude_code=True,
    way_back="Install recusal there as a package, not editable (without -e). If the gate still "
    "does not start, run `recusal init --repair-launcher`.",
)
""",
    CODEX: """\
_recusal_start(
    user=False,
    written=_RECUSAL_FOLDER,
    claude_code=False,
    way_back="Install recusal for this Python again, then run "
    "`recusal init --host codex --repair-launcher` (with --scope user for a gate of every project).",
)
""",
}


def own_folder() -> str:
    """The folder that holds the recusal that is running."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def start_text(host: str, folder: Optional[str] = None) -> str:
    """The start as ``init`` writes it for ``host``, both marked lines included. ``folder``,
    for Codex: where recusal stands for the interpreter the hook runs, the last place the
    look comes to. A Claude Code gate is shared with the project, so it names no folder."""
    line = f"_RECUSAL_FOLDER = {folder!r}\n\n\n" if host == CODEX else ""
    return f"{_BEGIN}\n{line}{_LOOK}{_CALLS[host]}del _recusal_start\n{_END}\n"


def _marks(text: str) -> List[int]:
    """The lines, from 0, that hold one of the two marked lines as a comment; the same words
    inside a string of the person's are only text."""
    comments = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT and token.start[1] == 0:
                comments.append((token.start[0] - 1, token.string))
    except (tokenize.TokenError, SyntaxError, SystemError):  # no Python: every line is asked
        comments = list(enumerate(text.split("\n")))
    return [line for line, said in comments if said.rstrip("\r") in (_BEGIN, _END)]


def _parted(text: str) -> Optional[Tuple[str, str, str]]:
    """``text`` before its start, the start, and after it; None without one. Raises
    ``ValueError`` where the two marked lines are not there once each and in order, or the
    start is there without them."""
    text, mark = _unmarked(text)
    marks = _marks(text)
    if not marks and not _defines_the_start(text):
        return None
    lines = text.split("\n")
    if [lines[i].rstrip("\r") for i in marks] != [_BEGIN, _END]:
        raise ValueError(
            "its start does not stand between its two marked lines, once each: take those lines "
            f"out, and the start with them to its line `del _recusal_start`{_AGAIN}"
        )
    first, last = marks[0], marks[1] + 1
    parts = (lines[:first], lines[first:last], lines[last:])
    before, start, after = ("\n".join(part) for part in parts)
    return mark + before + ("\n" if first else ""), start + "\n", after


def _defines_the_start(text: str) -> bool:
    try:
        body = ast.parse(text).body
    except (SyntaxError, ValueError, RecursionError):
        return False
    return any(isinstance(node, ast.FunctionDef) and node.name == _NAME for node in body)


def _unmarked(text: str) -> Tuple[str, str]:
    """``text`` without its byte order mark, and the mark, which Python takes from a file and
    not from a text."""
    return (text[1:], text[0]) if text.startswith("\ufeff") else (text, "")


def without_start(text: str) -> str:
    """A gate's text without its start: the policy and what runs it."""
    try:
        parted = _parted(text)
    except ValueError:
        return text
    return text if parted is None else parted[0] + parted[2]


def has_start(text: str) -> bool:
    """Whether a gate finds recusal by itself, so that ``-I -S`` may start it."""
    try:
        return _parted(text) is not None
    except ValueError:
        return False


def start_is_ours(text: str, host: Optional[str] = None) -> bool:
    """Whether a gate's start is the one this release writes (for ``host``, where given), with
    nothing but the file's own description before it."""
    try:
        parted = _parted(text)
        if parted is None:
            return False
        before = ast.parse(_unmarked(parted[0])[0]).body
        start = parted[1].replace("\r\n", "\n")
        named = _FOLDER_LINE.search(start)
        folder = ast.literal_eval(named.group(1)) if named else None
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return False
    if len(before) > 1 or not all(_words(statement) is not None for statement in before):
        return False
    if named and not (isinstance(folder, str) and os.path.isabs(folder)):
        return False
    wrote_for = CODEX if named else CLAUDE
    return host in (None, wrote_for) and start == start_text(wrote_for, folder)


# --- a gate file that has no start, or an old one ---------------------------------------------

#: The first line of every gate ``init`` has written, by host.
_SCAFFOLDED = {
    CLAUDE: "Recusal PreToolUse gate, scaffolded by ``python -m recusal init``.",
    CODEX: "Recusal gate for Codex CLI, scaffolded by ``recusal init --host codex``.",
}
#: Names the site module defines.
_NEEDS_SITE = frozenset({"exit", "quit"})
#: What imports by a name that this cannot read: the modules, and the built-in.
_IMPORTERS = frozenset({"importlib", "runpy", "pkgutil", "site", "__import__"})


def _words(statement: ast.stmt) -> Optional[str]:
    """The text of a statement that is only a string, as a file's description is."""
    value = getattr(statement, "value", None)
    if isinstance(statement, ast.Expr) and isinstance(value, ast.Constant):
        return value.value if isinstance(value.value, str) else None
    return None


#: The library's modules that not every system has: Python 3.9 has no list of names, and its
#: folders show those of their own system alone.
_NOT_ON_EVERY_SYSTEM = frozenset(
    """fcntl grp msvcrt nis nt ossaudiodev posix pwd pyexpat readline resource select spwd syslog
    termios unicodedata winreg winsound""".split()
)


def _library() -> Set[str]:
    """The names of the standard library's modules, with ``tomllib``, which came with Python
    3.11."""
    named = getattr(sys, "stdlib_module_names", None)
    if named is not None:
        return {"tomllib", *named}
    found = {"tomllib", *_NOT_ON_EVERY_SYSTEM, *sys.builtin_module_names}
    folder = sysconfig.get_path("stdlib")
    for place in (folder, os.path.join(folder, "lib-dynload"), os.path.join(sys.prefix, "DLLs")):
        if os.path.isdir(place):
            found.update(name.split(".")[0] for name in os.listdir(place))
    return found


#: How each reason below ends: what the person does, after which the repair can go on.
_AGAIN = ", then repeat the repair"
#: The reason for a file that is not UTF-8, and as the repair gives it.
_NOT_UTF8 = "it is not UTF-8 text: save it as UTF-8"
NOT_UTF8 = _NOT_UTF8 + _AGAIN


def not_found_here(path: str) -> Optional[str]:
    """Why the gate at ``path`` cannot run with the start it has, or None: what the start asks
    before any of the gate's own code runs, and the repair and ``doctor`` too. Raises where the
    file cannot be read, is not UTF-8 or does not parse."""
    try:
        text = read_code(path)
    except UnicodeDecodeError:
        raise ValueError(_NOT_UTF8) from None
    parted = _parted(text)
    return _cannot_take(text if parted is None else parted[0] + parted[2], path)


def _modules(folder: str) -> Dict[str, str]:
    """What stands in ``folder`` that an import could mean, by the name it is imported by."""
    found = {}
    with os.scandir(folder) as entries:
        for entry in entries:
            name, _, kind = entry.name.partition(".")
            if kind in ("py", "pyw", "pyc") or kind.endswith(("pyd", "so")):
                found[name] = entry.name
            elif not kind and entry.is_dir():
                found.setdefault(name, entry.name + "/")
    return found


def _taken(folder: str, beside: Dict[str, str], dotted: List[str]) -> Optional[str]:
    """What stands in ``folder``, the gate's own, for an import of ``dotted`` (`xml.sax`, by its
    parts), or None. ``beside``: what :func:`_modules` finds there. A folder with no
    ``__init__`` gives way to Python's own module, but for what the import names in it."""
    stands = beside.get(dotted[0])
    if stands is None or not stands.endswith("/"):
        return stands
    inside = _modules(os.path.join(folder, dotted[0]))
    if "__init__" in inside:
        return stands
    return next((stands + inside[part] for part in dotted[1:2] if part in inside), None)


def _cannot_take(text: str, path: Optional[str] = None) -> Optional[str]:
    """Why a gate's own text cannot stand beside the start, and what to do, or None: only one
    that imports nothing but recusal and the standard library, since nothing else is found with
    ``-I -S``, and none of them by a name that a module beside the gate at ``path`` has too: an
    ordinary start of Python looks there first, this one does not."""
    library = _library()
    folder = os.path.dirname(os.path.realpath(path)) if path is not None else ""
    beside = _modules(folder) if folder else {}
    for node in ast.walk(ast.parse(text)):
        names: List[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = ["." * node.level + (node.module or "")]
        elif isinstance(node, ast.Name) and node.id == "__import__":
            names = [node.id]
        for name in names:
            if name.split(".")[0] in _IMPORTERS:
                return (
                    f"it uses {name}, which can import a package by a name that is not read here, "
                    "and a start without the site module may not find it: take that out"
                )
            if name == "__future__":
                return (
                    "it has a `from __future__` line, which has to stand before all other code, "
                    "the start too: take that line out"
                )
            if name.split(".")[0] != "recusal" and name.split(".")[0] not in library:
                return (
                    f"it imports {name}, which a start without the site module may not find: "
                    "take that import out"
                )
            given = [alias.name for alias in node.names] if isinstance(node, ast.ImportFrom) else []
            taken = [
                _taken(folder, beside, [*name.split("."), *more.split(".")])
                for more in (given or [""])
                if beside
            ]
            stands = next(filter(None, taken), None)
            if stands is not None:
                return (
                    f"it imports {name}, and {stands} stands beside it, which a start without the "
                    "site module does not read: put the code the gate needs of it into the gate "
                    f"file, then give {stands} another name or move it away"
                )
        if isinstance(node, ast.Name) and node.id in _NEEDS_SITE:
            return (
                f"it uses {node.id}, so a start without the site module may not run it: take "
                "that out"
            )
    return None


def _described(body: List[ast.stmt], host: str) -> bool:
    """Whether a file begins with the description ``init`` gives a gate."""
    said = _words(body[0]) if body else None
    return said is not None and said.startswith(_SCAFFOLDED[host])


def with_start(
    text: str,
    host: str,
    folder: Optional[str] = None,
    user: bool = False,
    path: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """A gate's text with today's start and everything else as it was, its line ends too:
    ``(new text, None)``, or ``(None, why)`` for a file that is not one to change, with what the
    person does about it. A new text always has a start that :func:`start_is_ours`. ``path``:
    where the gate file stands."""
    text, mark = _unmarked(text)
    if "\0" in text:
        return None, f"it holds a zero byte: take it out, or put back a copy of the file{_AGAIN}"
    if "\r" in text.replace("\r\n", ""):
        return None, f"its lines end in more ways than one: save it with one{_AGAIN}"
    try:
        parted = _parted(text)
    except ValueError as exc:
        return None, str(exc)
    own = text if parted is None else parted[0] + parted[2]
    try:
        body = ast.parse(own).body
    except (SyntaxError, ValueError, RecursionError):
        return None, f"it does not parse: mend it{_AGAIN}"
    if parted is None and not _described(body, host):
        return None, f"it is not a gate file `recusal init` wrote: {_new_file(host, user)}"
    why = _cannot_take(own, path)
    if why is not None:
        return None, why + _AGAIN
    if parted is None:
        lines = own.split("\n")
        described = body[0].end_lineno or 0
        before, after = "\n".join(lines[:described]) + "\n", "\n".join(lines[described:])
    else:
        before, after = parted[0], parted[2]
    start = start_text(host, own_folder() if folder is None else folder)
    if "\r\n" in own:
        start = start.replace("\n", "\r\n")
    new = before + start + after
    if not start_is_ours(new, host):
        return None, (
            "it has code above its start or beside its description, where only the description "
            f"stands: move that code below{_AGAIN}"
        )
    return mark + new, None


def read_gate(path: str) -> str:
    """A gate file's text with its line ends and its byte order mark as they are. The repair,
    ``init`` and ``doctor`` read it here."""
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def read_code(path: str) -> str:
    """The same without the byte order mark, as Python takes it."""
    return _unmarked(read_gate(path))[0]


def written_note(path: str, before: str) -> str:
    """What a repair says of a gate file it wrote; ``before`` is the text that was there."""
    lost = " What stood between its two marked lines is replaced." if has_start(before) else ""
    return f"wrote the start part of {path}; the rest of it is as it was.{lost}\n"


def unchanged_note(path: str, why: str, reads_site: bool) -> str:
    """What a repair says of a gate file it leaves as it is. ``reads_site``: the project's
    registered command starts Python with the site module."""
    stays = (
        " The project stays on the start that reads Python's site module, so a file of a project "
        "that is installed editable can run before the gate."
    )
    return f"left {path} untouched: {why}.{stays if reads_site else ''}\n"


def _new_file(host: str, user: bool) -> str:
    """The way to the new start for a gate file no repair can write it into."""
    repair = repair_command(host, user)
    init = repair.replace(" --repair-launcher", "")
    return f"move it aside, run `{init}` and then `{repair}`, and put your policy into the new file"


#: For a registered command that reads the site module and that no release wrote.
OWN_COMMAND = (
    "the registered command that does so is not one `recusal init` wrote, so it is yours to "
    "edit: start Python with `-I -S -u` in it"
)


# --- doctor ----------------------------------------------------------------------------------


def start_findings(
    text: str,
    host: str,
    without_site: Sequence[bool],
    user: bool = False,
    own: bool = False,
    path: Optional[str] = None,
) -> List[Finding]:
    """What ``doctor`` says of a gate's start: a repair where the repair ends it, and else the
    words the repair itself gives. ``without_site``: for each registered command, whether it
    starts the interpreter with ``-S``; empty where none was read. ``user``: a Codex gate for
    every project. ``own``: a command that reads the site module is the person's. ``path``: where
    the gate file stands."""
    try:
        started, whole = _parted(text) is not None, True
    except ValueError:
        started, whole = True, False
    # a gate with the start runs under either command, one without it under no `-S`
    least = all if started and whole else any
    no_site = least(without_site) if without_site else None
    why = with_start(text, host, user=user, path=path)[1]
    ours = start_is_ours(text, host)
    severity, keeps = "ERROR", "your policy stays"
    if started and not ours:
        keeps += ", and what stands between the two marked lines is replaced"
        wrong = (
            "the start part of the gate file is not the one this recusal writes: it was changed, "
            "or another release wrote it"
        )
    elif no_site and not started:
        wrong = (
            "the registered command starts Python without its site module, and the gate file has "
            "no start part that finds recusal, so "
        )
        if _by_init(text, host):
            wrong += "every call is refused"
        elif host == CODEX:
            wrong += "a call is refused where the gate needs any package"
        else:
            wrong += (
                "a call is refused where the gate needs any package, or does not end 0 when the "
                "launcher asks it for recusal, which it does before each call and without the event"
            )
    elif no_site is False:
        severity = "WARNING"
        wrong = (
            "the registered command starts Python with its site module, so a file of a project "
            "that is installed editable can run before the gate"
        )
    elif no_site and why is not None:
        severity = "WARNING"
        wrong = "the gate's own code may not run with the start it has"
    elif no_site:
        return [Finding.ok("gate_start", message="the gate starts without Python's site module")]
    else:
        return []
    repair = f"`{repair_command(host, user)}`"
    if why is not None:
        wrong += f" - {repair} leaves this gate file as it is: {why}"
    elif ours and own:
        wrong += f" - {OWN_COMMAND}"
    else:
        wrong += f" - run {repair}: {keeps}"
    return [Finding.fail("gate_start", severity=severity, message=wrong)]


def _by_init(text: str, host: str) -> bool:
    try:
        return _described(ast.parse(_unmarked(text)[0]).body, host)
    except (SyntaxError, ValueError, RecursionError):
        return False


def start_note(path: str, host: str, without_site: Sequence[bool], user: bool = False) -> str:
    """What ``init`` says of the gate it leaves: a line where ``doctor`` would find something
    about its start, or nothing."""
    try:
        findings = start_findings(read_gate(path), host, without_site, user, path=path)
    except (OSError, ValueError):
        return ""
    return "".join(f"NOTE: {f.message}\n" for f in findings if not f.passed)
