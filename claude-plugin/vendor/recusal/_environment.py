"""Whether a command swaps the environment the gate runs from: the folder that holds its Python
and its recusal.

``mv .venv old && mv other .venv`` changes every later answer and names no protected file. So a
command that moves the whole folder, copies over it, puts a link in its place or clears it to
make it anew is refused, for either host. Only the folder itself counts, whatever it is called:
installing into it, running from it, copying a file out of it and all that is done to another
environment go on.

The deny-list splits a line into its commands and gives each here by its words
(:func:`recusal.deny_list._words_lose`). A relative name is read from the folder the call runs in,
or the one a ``cd`` before it names. Only what ``&&`` joins to a ``cd`` is sure to run in the new
folder. Anywhere else, after ``;`` or a new line too, the ``cd`` may have failed, or been made in
brackets, in a pipeline or in the background, and the name counts from both folders. So it does
after ``! cd x &&``, which goes on where the ``cd`` failed. Not read: a folder named by a wildcard,
a variable or a link, and a folder above the environment that is moved with it."""

import os
import re
from contextvars import ContextVar
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

from ._control_cwd import gate_environments

#: an empty word of a line of bash's, told apart from one that is two quotes
EMPTY = "''\ue105"
#: more folders than this that a line's commands may run in are not kept
_MAX_FOLDERS = 16
#: ``(folder, word)`` to the whole path of the word read from there, or None
WholePath = Callable[[str, str], Optional[str]]
_Folders = Tuple[str, ...]

_MOVES = frozenset("mv move mi move-item ren rename rni rename-item".split())
_COPIES = frozenset("cp copy cpi copy-item ln rsync".split())
#: they take the source, then the destination, then the names of files
_COPIES_IN_ORDER = frozenset(("xcopy", "robocopy"))
_LINKS = frozenset(("ni", "new-item"))
#: PowerShell's own names: what follows them is read as PowerShell's in any shell
_POWERSHELL = frozenset("mi move-item rni rename-item cpi copy-item ni new-item".split())
#: cmd's programs, and those that write their options as cmd does (`/e`, `/mir`, `/r:0`)
_OF_CMD = frozenset("move ren rename copy xcopy robocopy mklink".split())
_CMD_OPTION = re.compile(r"//?[a-z?]{1,8}(?::.*)?", re.IGNORECASE)
_CHANGES_FOLDER = frozenset("cd chdir pushd set-location sl push-location".split())
_GOES_BACK = frozenset(("popd", "pop-location"))
_PYTHON = re.compile(r"py(?:thonw?)?[\d.]*")
#: a line without one of these is not split for this rule
_PROGRAM = re.compile(
    r"(?<![\w-])(?:"
    + "|".join(sorted(_MOVES | _COPIES | _COPIES_IN_ORDER | _LINKS | {"mklink"}))
    + r"|venv|virtualenv)(?![\w-])|-mv(?:irtual)?env\b"
)

#: PowerShell's parameters that take a value, each from its shortest form that is its own, and
#: what the value is here
_PARAMETERS = (
    ("-destination", 2, "to"),
    ("-literalpath", 2, "from"),
    ("-path", 3, "from"),
    ("-pspath", 3, "from"),
    ("-lp", 3, "from"),
    ("-newname", 3, "to"),
    ("-exclude", 4, "left"),
    ("-include", 4, "left"),
    ("-filter", 3, "left"),
    ("-credential", 5, "left"),
)
_PARAMETERS_OF_A_LINK = (
    ("-literalpath", 2, "from"),
    ("-path", 3, "from"),
    ("-name", 2, "name"),
    ("-itemtype", 2, "type"),
    ("-type", 3, "type"),
    ("-target", 3, "to"),
    ("-value", 2, "to"),
)
_LINK_TYPE = re.compile(r"[jsh][a-z]*", re.IGNORECASE)
_TO_A_FOLDER = re.compile(r"-[A-Za-su-z]*t(?P<folder>.*)|--target-directory", re.DOTALL)
_OPTIONS_OF_RSYNC = frozenset(
    "-e -f -B -T -M --rsh --exclude --include --filter --exclude-from --include-from "
    "--files-from --log-file --password-file --partial-dir --temp-dir --backup-dir "
    "--rsync-path --compare-dest --copy-dest --link-dest --max-size --min-size --bwlimit "
    "--timeout --chmod --suffix --out-format --port --address".split()
)
_OPTIONS_OF_A_MAKER = frozenset(
    "-p --python --prompt --cache-dir --config-file --index --default-index -i --index-url "
    "--extra-index-url -f --find-links --link-mode --exclude-newer --python-preference --color "
    "--allow-insecure-host --refresh-package --index-strategy --keyring-provider --project "
    "--directory".split()
)

#: a file tool's name that moves what it is given, and one that puts something in a place
_MOVING_TOOL = re.compile(r"(?i)(?<!re)move|rename|(?<![a-z])mv(?![a-z])")
_PLACING_TOOL = re.compile(r"(?i)copy|(?<![a-z])cp(?![a-z])")
_LINKING_TOOL = re.compile(r"(?i)(?<!un)link")
#: where a tool puts a link; its `target` is what the link is to, unless a `source` is
_LINK_KEYS = frozenset(("link", "link_path", "linkpath", "link_name", "linkname", "path"))


def environments() -> FrozenSet[str]:
    """The environments of the running gate, each as it is named and as the disk has it."""
    found = set()
    for folder in gate_environments():
        for path in (folder, os.path.realpath(folder)):
            found.add(os.path.normcase(os.path.abspath(path)))
    return frozenset(found)


class Reading:
    """One line being read for one shell. ``swaps`` says whether one of its commands swaps the
    environment."""

    def __init__(self, shell: str, whole_path: WholePath, folders: FrozenSet[str]) -> None:
        self.powershell = shell == "powershell"
        self.whole_path = whole_path
        self.folders = folders
        self.names = tuple({os.path.basename(folder).lower() for folder in self.folders})
        #: for each text, one inside another: the folders its next command may run in, and
        #: every folder one of its commands may; "": the call's
        self.runs_in: Dict[int, Tuple[_Folders, _Folders]] = {}
        #: more folders than are kept: a relative name counts by its last part alone
        self.anywhere = False
        self.alone = True  #: the command is no stage of a longer pipeline
        self.uv_clears = False  #: the line sets ``UV_VENV_CLEAR``
        self.swaps = False

    def named_in(self, text: str) -> bool:
        """Whether ``text``, in small letters, may name the environment beside a program that
        this rule is about. ``uv venv --clear`` names none."""
        return bool(
            self.folders
            and (any(name in text for name in self.names) or "clear" in text)
            and _PROGRAM.search(text)
        )

    def begin(self, depth: int) -> None:
        """A text ``depth`` texts deep begins: a ``cd`` in one before it is over."""
        for d in [d for d in self.runs_in if d >= depth]:
            del self.runs_in[d]

    def follows(self, depth: int, sign: str, alone: bool) -> None:
        """The next command of the text ``depth`` texts deep stands after ``sign``, `)` where
        brackets close. ``alone``: it is no stage of a longer pipeline."""
        self.begin(depth + 1)  # a text inside this one is over
        self.alone = alone
        if sign != "&&" and depth in self.runs_in:
            every = self.runs_in[depth][1]
            self.runs_in[depth] = (every, every)

    def _may_run_in(self) -> Tuple[_Folders, _Folders]:
        return self.runs_in[max(self.runs_in)] if self.runs_in else (("",), ("",))

    def _goes(self, depth: int, given: Optional[List[str]]) -> None:
        """A ``cd`` with these words; None: one that goes back to a folder it was in."""
        now, every = self._may_run_in()
        to = every if given is None else tuple(self._changed(at, given) for at in now)
        to = tuple(dict.fromkeys(to))
        every = tuple(dict.fromkeys(every + to))
        self.anywhere = self.anywhere or len(every) > _MAX_FOLDERS
        every = every[:_MAX_FOLDERS]
        self.runs_in[depth] = (to if self.alone else every, every)

    def is_whole(self, word: str) -> bool:
        if not word:
            return False
        paths = [self.whole_path(at, word) for at in self._may_run_in()[0]]
        if any(path is not None and os.path.normcase(path) in self.folders for path in paths):
            return True
        last = re.split(r"[\\/]+", word.rstrip("\\/"))[-1].lower()
        return self.anywhere and last in self.names

    def any_whole(self, words: Iterable[str]) -> bool:
        return any(self.is_whole(word) for word in words)

    def command(self, name: str, words: List[str], depth: int) -> None:
        """Reads one command: its program's name and its words, the program's the first."""
        if not self.folders or self.swaps:
            return
        given = [word for word in words[1:] if word]
        if name in _GOES_BACK:
            self._goes(depth, None)
        elif name in _CHANGES_FOLDER:
            self._goes(depth, given)
        elif name == "cmd":
            self._cmd(given, depth)
        elif name in ("uv", "virtualenv") or _PYTHON.fullmatch(name):
            self.swaps = self._clears(name, given)
        elif name in _MOVES or name in _COPIES or name in _COPIES_IN_ORDER:
            self.swaps = self._puts(name, given)
        elif name == "mklink":
            places, _ = self._parted(name, given)
            self.swaps = len(places) > 1 and self._link(places[0], places[1])
        elif name in _LINKS:
            self.swaps = self._links(name, given)

    def _changed(self, at: str, given: List[str]) -> str:
        """The folder a ``cd`` made in ``at`` goes to. Where that is not said in plain letters,
        the folder the call runs in."""
        to = [w for w in given if w.lower() != "/d" and (not w.startswith("-") or w == "-")]
        if to == [EMPTY]:
            return at  # `cd ""` stays where it is, and succeeds
        if len(to) != 1 or to[0] == "-" or re.search(r"[`*?]|(?<!^)[$%]", to[0]):
            return ""
        return self.whole_path(at, to[0]) or ""

    def _cmd(self, given: List[str], depth: int) -> None:
        """What ``cmd /c`` runs: the words after it, or one text that holds them."""
        at = next((k for k, w in enumerate(given) if re.fullmatch(r"(?i)//?[ck]", w)), None)
        if at is None:
            return
        rest = given[at + 1 :]
        commands, signs = [rest], [""]
        if len(rest) == 1:
            signs += re.findall(r"[&|]+", rest[0])
            commands = [
                [word.replace('"', "") for word in re.findall(r'(?:"[^"]*"|[^\s"])+', part)]
                for part in re.split(r"[&|]+", rest[0])
            ]
        for sign, words in zip(signs, commands):
            self.follows(depth + 1, sign, sign != "|")
            if words:
                name = re.split(r"[\\/]", words[0])[-1].lower()
                self.command(name[:-4] if name.endswith(".exe") else name, words, depth + 1)

    def _parted(self, name: str, given: List[str]) -> Tuple[List[List[str]], Dict[str, List[str]]]:
        """The words that are no option, a list with commas (``a, b``) as one, and what the
        options that take a value were given."""
        places: List[List[str]] = []
        told: Dict[str, List[str]] = {}
        to: Optional[List[str]] = None  # what the next word is added to
        ended = False
        for word in given:
            more = word.endswith(("\ue102", ","))
            word = word.replace("\ue102", "").replace("\ue103", "")
            word = word.rstrip(",") if more else word
            if to is None and not ended and word.startswith("-") and len(word) > 1:
                ended = word == "--"
                kind, value = self._option(name, word)
                if kind:
                    to = told.setdefault(kind, [])
                    if value:
                        to.append(value)
                        to = to if more else None
                continue
            if to is None and name in _OF_CMD and _CMD_OPTION.fullmatch(word):
                continue
            if to is None:
                to = []
                places.append(to)
            to.append(word)
            to = to if more else None
        return places, told

    def _option(self, name: str, word: str) -> Tuple[str, str]:
        """What the value of an option is here ("" where it takes none), and the value where it
        stands in the same word."""
        key, sign, value = word.partition("=")
        if name == "rsync":
            return ("left" if key in _OPTIONS_OF_RSYNC else ""), value
        if name == "uv" or name == "virtualenv" or _PYTHON.fullmatch(name):
            kind = "directory" if key == "--directory" else "left"
            return (kind if key in _OPTIONS_OF_A_MAKER else ""), value
        if self.powershell or name in _POWERSHELL:
            low, _, value = word.partition(":")
            low = low.lower()
            for full, shortest, kind in _PARAMETERS_OF_A_LINK if name in _LINKS else _PARAMETERS:
                if len(low) >= shortest and full.startswith(low):
                    return kind, value
        said = _TO_A_FOLDER.fullmatch(key)
        if not said or name in _POWERSHELL or (said["folder"] and self.powershell):
            return "", ""
        return "to", said["folder"] + sign + value if said["folder"] else value

    def _puts(self, name: str, given: List[str]) -> bool:
        """A move of the environment or onto it, or a copy, link or tree of files put over it."""
        places, told = self._parted(name, given)
        if "from" in told:
            places = [told["from"], *places]
        to = told.get("to")
        if to is None and len(places) < 2:
            return False  # nothing is moved or copied anywhere
        if name in _MOVES:
            return self.any_whole(word for part in [*places, to or []] for word in part)
        if name != "ln" and not self._whole_folders(name, given):
            return False  # files are put in it, as work with it does
        if name in _COPIES_IN_ORDER:
            moved = any(re.fullmatch(r"(?i)//?move?", word) for word in given)
            return self.any_whole(places[1] + (places[0] if moved else []))
        if to is None:
            *places, to = places
        if name == "ln":
            return self._link(to, [word for part in places for word in part])
        return self.any_whole(to)

    def _link(self, at: Iterable[str], to: Iterable[str]) -> bool:
        """A link made where the environment stands. One to it takes no place of it, and may
        reach here as one to itself: a reading of a line writes a link's name as what it is to."""
        return self.any_whole(at) and not self.any_whole(to)

    def _whole_folders(self, name: str, given: List[str]) -> bool:
        """Whether a copy takes folders with all they hold."""
        takes = r"-[A-Za-z]*[aRr][A-Za-z]*|--rec[a-z]*|--arc[a-z]*"
        if name in _COPIES_IN_ORDER:
            takes = r"(?i)//?(?:e|s|mir|move)"
        elif name in _POWERSHELL:
            takes = r"(?i)-r[a-z]*(?::.*)?"
        elif self.powershell and name != "rsync":  # its own `cp`, or the system's
            takes += r"|(?i:-r[a-z]*(?::.*)?)"
        return any(re.fullmatch(takes, word) for word in given)

    def _links(self, name: str, given: List[str]) -> bool:
        places, told = self._parted(name, given)
        if not any(_LINK_TYPE.fullmatch(kind) for kind in told.get("type", ())):
            return False
        at = told.get("from") or (places[0] if places else ["."])
        if "name" in told:
            at = [os.path.join(folder, part) for folder in at for part in told["name"]]
        return self._link(at, told.get("to", ()))

    def _clears(self, name: str, given: List[str]) -> bool:
        """``python -m venv --clear X``, ``uv venv --clear X``, which ``UV_VENV_CLEAR`` asks
        for too, and ``virtualenv --clear X``."""
        cleared = any(re.fullmatch(r"--cl(?:e(?:ar?)?)?", word) for word in given)
        if name == "uv":
            places, told = self._parted(name, given)
            cleared = cleared or "-c" in given or self.uv_clears
            if not places or places[0] != ["venv"] or not cleared:
                return False
            made = [word for part in places[1:] for word in part] or [".venv"]
            return self.any_whole(
                os.path.join(folder, word)
                for folder in told.get("directory", [""])
                for word in made
            )
        if name != "virtualenv":
            at = next((k for k, word in enumerate(given) if word.startswith("-m")), len(given))
            end = at + (2 if given[at : at + 1] == ["-m"] else 1)
            if "".join(given[at:end]) not in ("-mvenv", "-mvirtualenv"):
                return False
            given = given[end:]
        places, _ = self._parted(name, given)
        return cleared and self.any_whole(word for part in places for word in part)


_NOW: ContextVar[Optional[Reading]] = ContextVar("recusal_environment_reading", default=None)


def reading(shell: str, whole_path: WholePath, folders: FrozenSet[str]) -> Reading:
    """Begins the reading of a line for ``shell``: the commands given to :func:`command` are its
    own until the next one begins or :func:`ended`."""
    now = Reading(shell, whole_path, folders)
    _NOW.set(now)
    return now


def ended() -> None:
    _NOW.set(None)


def named_in(text: str) -> bool:
    now = _NOW.get()
    return now is not None and now.named_in(text)


def begin(depth: int, uv_clears: bool) -> None:
    now = _NOW.get()
    if now is not None:
        now.begin(depth)
        now.uv_clears = now.uv_clears or uv_clears


def again() -> None:
    """The line is read once more from its start."""
    now = _NOW.get()
    if now is not None:
        now.anywhere = False


def follows(depth: int, sign: str, alone: bool) -> None:
    now = _NOW.get()
    if now is not None:
        now.follows(depth, sign, alone)


def expands_braces() -> bool:
    """Whether a line is being read for this rule in a shell that expands ``{a,b}``."""
    now = _NOW.get()
    return now is not None and not now.powershell


def command(name: str, words: List[str], depth: int) -> None:
    now = _NOW.get()
    if now is not None:
        now.command(name, words, depth)


def moved_by_a_tool(
    tool: str,
    given: Dict[str, Any],
    destinations: FrozenSet[str],
    whole_path: WholePath,
    folders: FrozenSet[str],
) -> Optional[str]:
    """The name a file tool was given for the environment it would move, move onto, or put a copy
    or a link in the place of. ``destinations``: the keys that say where a thing is put."""
    keys = {str(key).lower() for key in given}
    if _LINKING_TOOL.search(tool):
        keys &= destinations if keys & {"source", "src"} else _LINK_KEYS
    elif _PLACING_TOOL.search(tool):
        keys &= destinations
    elif not _MOVING_TOOL.search(tool):
        return None
    for key, value in given.items():
        if str(key).lower() not in keys:
            continue
        for word in value if isinstance(value, list) else [value]:
            path = whole_path("", word) if isinstance(word, str) and word else None
            if path is not None and os.path.normcase(path) in folders:
                return str(word)
    return None
