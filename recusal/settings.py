"""The settings file, ``.recusal.json``: what a person may change about the default
deny-list, read the same way by every gate.

Two files can hold settings: one under the home folder, for every project, and one at the
root of a project. A project's file only tightens (``protect``); ``allow``, which loosens,
is read only from the home file, so a repository someone clones can never loosen the gate.

This release reads exactly this shape and nothing else (any other key, rule or value is an
error, and an error refuses every call, naming the file and the place in it, never its
contents)::

    {
      "version": 1,
      "allow": [
        {"rule": "destructive_command", "remove": ["build", "dist", "node_modules"]}
      ],
      "protect": ["infra/", ".github/workflows/"],
      "refuse": [{"program": "npm", "words": ["publish"]}]
    }

``remove`` names folders, from ``build``, ``dist`` and ``node_modules`` only, that a recursive
``rm`` may delete when the folder it names is that folder directly under the project root.
The exception waives the ``destructive_command`` refusal for that call and nothing else:
every other check still runs, a line that names anything else, or does anything else, is
refused as before, and a project's ``protect`` entry that covers the folder wins.

``protect`` names folders of the project, by their path from its root. A protected folder
and everything below it is matched by whole path components (``build/`` is not
``rebuild/``), compared without case. An entry is matched as written, so one holding a
wildcard or a brace list, a variable (``$PWD``, ``%TEMP%``) or a control character, or a
name with a blank at either end, is an error: it would protect no folder. On Windows, so
is a name no folder there can have or that is not a folder's own name: a device name
(``CON``, ``nul``), a name of dots only, ``<>"|``, a short name (``INFRA~1``). A call
that changes it is refused, naming the project entry: one of the host's own file tools writing a file in it, an ``apply_patch`` naming one, or a shell line that
writes, moves or removes anything and names a path in it (read from the folder the call runs
in and from each folder the line ``cd``s into); a line that moves or removes is also refused
where it names a folder holding a protected one. As the deny-list judges its own controls, a
line that writes anywhere and names a protected path is refused even where the protected
path is only read (``cp infra/a.tf src/``): a known over-refusal. A quoted or escaped name
holding a blank (``"my infra/"``) is read whole. A line that only creates (``touch``,
``mkdir``, ``md``, ``mkfifo``, ``mknod``) changes a protected folder too. A path is read
as the deny-list reads its own controls: the call's folder named as ``$PWD``, ``$(pwd)``
and the other names a shell gives it (:data:`_HERE_NAMED`: ``$( pwd -P )``, ``~+``,
``${PWD%/}``, ``%CD%``, ``$(Get-Location)``), the home folder's names, a bare ``cd``
moving there, a Git Bash or WSL drive (``/c/``), a long-path prefix (``\\\\?\\``),
PowerShell's ``FileSystem::`` and an option's value after a colon (``-Path:infra\\a.tf``),
a trailing dot or blank on a name, which Windows drops, and an NTFS stream after a name
(``infra::$INDEX_ALLOCATION``); and each folder a line ``cd``s into is read from the
folders it moved into before it. A call whose lines move into more than 64 folders, or
join more words with them than the deny-list joins, is refused, never read in part. A path
is not read through a wildcard, a brace list, a variable or a command's output other than
those (``${PWD%/*}``, ``$(git rev-parse --show-toplevel)``), a Windows short name
(``INFRA~1``), a value glued to a one-letter option (``curl -sSoinfra/a.tf``), or a
program's own folder option (``git -C``, ``make -C``, ``tar -C``, ``unzip -d``).

``refuse`` names commands the default deny-list lets through that a person wants refused,
in either file (it only tightens): a ``program`` and the ``words`` that, with it, make the
refused command, each a word or a few words split by one blank (``"push origin main"``).
The command is refused where the gate reads the program as a command word (by any path, and
through ``sudo``, ``env``, ``npx``, a shell's ``-c`` and others) and the
entry's words are all among the program's words that are no options, in any order (a
refuse entry only tightens, so ``git push origin feature main`` is refused by
``"push origin main"``); an option does not hide them (``npm --registry r publish``).
Words are compared without case. The refusal names the entry and the file it came from.

What the exception promises is about the path NAMED in the call, resolved from the folder
the call runs in: the gate reads no disk to decide it, so a folder that is a link
somewhere else is outside the promise.

An exception (``remove``, or the ``git`` entry's ``git clean``) is granted only where two
checks, made independently, both say so, and is withheld where either is unsure:

1. the deny-list's refusal names exactly the one operation the entry allows (its
   ``operations``: ``["rm -r"]`` or ``["git clean"]``), never another beside it, and its
   wording is never read; and
2. this module's own narrow reading of the line finds one plain command of that kind and
   nothing else: no second command, no word the shell would change, no option outside the
   entry's, and every target a folder the entry names directly under the project root
   (for ``git clean``, the folder it runs in inside the project, with no path argument).

A line either check cannot read plainly keeps its refusal. The deny-list does not hand over
the targets; the second check reads them itself, more narrowly than the first, so the two
must agree before anything is let through.

A settings file is read no further than ``MAX_SETTINGS_BYTES`` and no list in it may hold
more than ``MAX_ENTRIES`` entries; a file past either, or one that fails to read in any
other way, refuses every call.

The project root is never worked out from the call. A gate passes it in from where it was
installed (or the application that embeds the policy passes it); with no root, there is no
project file to read and no project-relative exception.
"""

import ast
import contextlib
import contextvars
import hashlib
import json
import os
import re
import shlex
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from ._gate_start import read_code, start_is_ours, without_start
from .evidence import Finding, compute_verdict

#: The name of the settings file, in the home folder and at a project's root.
SETTINGS_NAME = ".recusal.json"
#: the most a settings file may hold, read no further: a project's file arrives with the
#: repository opened, so its size and its entries are bounded before any is judged
MAX_SETTINGS_BYTES = 65536
#: the most entries one list of a settings file may hold (allow, protect, refuse, and
#: each entry's own list)
MAX_ENTRIES = 64
#: the control-identity fields a settings policy records, and no others
SETTINGS_IDENTITY_KEYS = frozenset({"settings_sha256", "settings_sources", "settings_entries"})

#: The folders the cleanup exception can name, and no others.
CLEANUP_FOLDERS = ("build", "dist", "node_modules")

#: What the home file's ``git`` entry can name, and nothing else.
GIT_ALLOWED = ("clean -fdx",)

_TOP_KEYS = {"version", "allow", "protect", "refuse"}
#: a program's name in a refuse entry: one word, no path, no blank
_PROGRAM_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
#: a word of a refuse entry: no blank, no quote, not an option
_REFUSE_WORD = re.compile(r"[^\s'\"-][^\s'\"]{0,63}")
_HOME_ONLY = {"allow"}
#: characters that make a shell line more than one plain command whose words are as written
_SHELL_SPECIAL = set(";&|<>$`(){}[]*?!~\"'\\#\n\r\t=%^")


class SettingsError(ValueError):
    """A settings file the gate cannot read as written. The message names the file and the
    place in it, and never repeats what the file holds."""


class Settings:
    """What the settings files in force say, read once.

    ``cleanup`` is the set of folders the home file's ``remove`` allows; ``protect`` maps each
    project ``protect`` entry, as written, to its path components; ``sources`` names the
    files read, and ``sha256`` is a digest over their bytes, so a record can name exactly the
    settings a decision used. ``refuse`` holds each refuse entry as its program, its phrases
    (each as its lowercased words), the file it came from and the entry as written.

    A snapshot that cannot change once built: every part is immutable and no attribute can
    be set or removed, so the digest always names the settings the policy applies."""

    __slots__ = ("refuse", "git_clean", "cleanup", "protect", "sources", "sha256")
    refuse: Tuple["_Refuse", ...]
    git_clean: bool
    cleanup: FrozenSet[str]
    protect: Tuple[Tuple[str, Tuple[str, ...]], ...]
    sources: Tuple[str, ...]
    sha256: str

    def __init__(
        self,
        cleanup: Sequence[str],
        protect: Sequence[Tuple[str, Tuple[str, ...]]],
        sources: Sequence[str],
        sha256: str,
        refuse: Sequence["_Refuse"] = (),
        git_clean: bool = False,
    ) -> None:
        put = object.__setattr__
        put(
            self,
            "refuse",
            tuple(
                _Refuse(
                    str(r.program),
                    tuple(tuple(str(w) for w in p) for p in r.phrases),
                    str(r.source),
                    str(r.label),
                )
                for r in refuse
            ),
        )
        put(self, "git_clean", bool(git_clean))
        put(self, "cleanup", frozenset(str(c) for c in cleanup))
        put(self, "protect", tuple((str(w), tuple(str(p) for p in ps)) for w, ps in protect))
        put(self, "sources", tuple(str(s) for s in sources))
        put(self, "sha256", str(sha256))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("settings are a snapshot read once; build a new policy to change them")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("settings are a snapshot read once; build a new policy to change them")


def _no_duplicates(path: str):
    def hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        seen: Dict[str, Any] = {}
        for key, value in pairs:
            if key in seen:
                raise SettingsError(f"{path}: an object holds the same key twice")
            seen[key] = value
        return seen

    return hook


def _parse(path: str, data: bytes, home: bool) -> Dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise SettingsError(f"{path}: not UTF-8 text") from None
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates(path))
    except SettingsError:
        raise
    except RecursionError:
        raise SettingsError(f"{path}: nested too deeply to read") from None
    except ValueError as e:
        line = getattr(e, "lineno", None)
        where = f" at line {line}" if line else ""
        raise SettingsError(f"{path}: not valid JSON{where}") from None
    if not isinstance(doc, dict):
        raise SettingsError(f"{path}: the file must hold one JSON object")
    for key in doc:
        if key not in _TOP_KEYS:
            raise SettingsError(f"{path}: a key that is not one of " + ", ".join(sorted(_TOP_KEYS)))
        if key in _HOME_ONLY and not home:
            raise SettingsError(
                f"{path}: {key!r} is read only from the settings file in the home folder; "
                "a project's file can only tighten the gate"
            )
    if doc.get("version") != 1 or type(doc.get("version")) is not int:
        raise SettingsError(f'{path}: "version" must be 1')
    return doc


def _cleanup_of(path: str, entries: Any) -> Tuple[List[str], bool]:
    """The folders the home file's ``remove`` entries name, and whether its own ``git``
    entry allows ``git clean -fdx``."""
    if not isinstance(entries, list):
        raise SettingsError(f'{path}: "allow" must be a list')
    _bounded(path, "allow", entries)
    folders: List[str] = []
    git_clean = False
    for n, entry in enumerate(entries):
        where = f"{path}: allow[{n}]"
        if not isinstance(entry, dict):
            raise SettingsError(f"{where}: each entry must be an object")
        kind = "git" if "git" in entry else "remove"
        if set(entry) != {"rule", kind}:
            raise SettingsError(
                f'{where}: holds "rule" and one of "remove" or "git", and nothing else'
            )
        if entry["rule"] != "destructive_command":
            raise SettingsError(f"{where}: no exception can name that rule")
        if kind == "git":
            # its own entry, its own consent: only `git clean -fdx` can be named
            if entry["git"] != list(GIT_ALLOWED):
                raise SettingsError(f"{where}.git: only {GIT_ALLOWED[0]!r} can be named")
            git_clean = True
            continue
        remove = entry["remove"]
        if not isinstance(remove, list) or not remove:
            raise SettingsError(f'{where}: "remove" must be a list of folders')
        _bounded(where, "remove", remove)
        for m, name in enumerate(remove):
            if name not in CLEANUP_FOLDERS:
                raise SettingsError(
                    f"{where}.remove[{m}]: only {', '.join(CLEANUP_FOLDERS)} can be named"
                )
            folders.append(name)
    return folders, git_clean


#: The folder a call runs in where its host names one (the ``cwd`` of a Claude Code event:
#: :func:`recusal.claude_code.run_pretooluse_hook`); unset, the process's folder.
_CALL_FOLDER: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar(
    "recusal_call_folder", default=None
)


@contextlib.contextmanager
def call_folder(folder: Optional[str]) -> Iterator[None]:
    """Judge the calls made in this block as made in ``folder``, an absolute path (None: the
    process's folder): the relative paths a call names are read from there by the protect
    entries and the cleanup grant. Nothing moves: the process's folder, and every path read
    from it (a relative audit log or manifest, the deny-list's own controls), stay as they
    are."""
    token = _CALL_FOLDER.set(folder)
    try:
        yield
    finally:
        _CALL_FOLDER.reset(token)


def _here() -> str:
    """The folder the call runs in: :func:`call_folder`'s, else the process's."""
    folder = _CALL_FOLDER.get()
    return os.getcwd() if folder is None else folder


def _parts(text: str) -> Tuple[str, ...]:
    return tuple(p for p in text.replace("\\", "/").split("/") if p not in ("", "."))


def _protect_of(path: str, entries: Any) -> List[Tuple[str, Tuple[str, ...]]]:
    if not isinstance(entries, list):
        raise SettingsError(f'{path}: "protect" must be a list')
    _bounded(path, "protect", entries)
    out: List[Tuple[str, Tuple[str, ...]]] = []
    for n, entry in enumerate(entries):
        where = f"{path}: protect[{n}]"
        if not isinstance(entry, str) or not entry.strip():
            raise SettingsError(f"{where}: each entry must be a folder path")
        if os.path.isabs(entry) or entry.startswith(("/", "\\", "~")) or ":" in entry:
            raise SettingsError(f"{where}: a path from the project root, not an absolute one")
        parts = _parts(entry)
        if not parts or ".." in parts:
            raise SettingsError(f"{where}: a folder inside the project")
        # an entry is matched as written, name by name: a pattern or a stray blank would
        # protect no folder, and a file that names one is refused, never read as protecting
        if _PATTERN_CHARACTERS.search(entry):
            raise SettingsError(f"{where}: a folder name as written, with no wildcard or brace")
        if any(p != p.strip() for p in parts):
            raise SettingsError(f"{where}: a folder name with no blank at either end")
        if _CONTROL_OR_VARIABLE.search(entry):
            raise SettingsError(f"{where}: a folder name as written, with no variable or control")
        if os.name == "nt" and (
            _NOT_WINDOWS.search(entry)
            or any(_DEVICE_NAME.fullmatch(p) or not p.strip(".") for p in parts)
        ):
            raise SettingsError(
                f"{where}: a folder name Windows can hold, and by that name only (no device "
                'name, short name, name of dots or <>"| in it)'
            )
        out.append((entry, parts))
    return out


#: What a shell or a glob reads as a pattern: in a protect entry, which is matched as
#: written, each would make it match no folder.
_PATTERN_CHARACTERS = re.compile(r"[*?\[\]{}]")
#: A control character (a NUL, a new line), which no folder name the gate reads holds, or a
#: variable a shell would put in its place (`$PWD`, `%TEMP%`): matched as written, either
#: makes an entry protect no folder.
_CONTROL_OR_VARIABLE = re.compile(r"[\x00-\x1f\x7f$]|%[^%]*%")
#: What a Windows folder name cannot hold (`<>"|`), and a short name (`INFRA~1`), which names
#: a folder that has a long name of its own, the one a call writes.
_NOT_WINDOWS = re.compile(r'[<>"|]|~\d')
#: A Windows device name, alone or with an extension: no folder can have it.
_DEVICE_NAME = re.compile(r"(?:con|prn|aux|nul|(?:com|lpt)[0-9\u00b9\u00b2\u00b3])(?:\..*)?", re.I)


class _Refuse(NamedTuple):
    """One refuse entry: the program, each phrase as its lowercased words, the file it came
    from, and the entry as the refusal names it."""

    program: str
    phrases: Tuple[Tuple[str, ...], ...]
    source: str
    label: str


def _refuse_of(path: str, entries: Any) -> List[_Refuse]:
    if not isinstance(entries, list):
        raise SettingsError(f'{path}: "refuse" must be a list')
    _bounded(path, "refuse", entries)
    out: List[_Refuse] = []
    for n, entry in enumerate(entries):
        where = f"{path}: refuse[{n}]"
        if not isinstance(entry, dict):
            raise SettingsError(f"{where}: each entry must be an object")
        if set(entry) != {"program", "words"}:
            raise SettingsError(f'{where}: holds "program" and "words", and nothing else')
        program, words = entry["program"], entry["words"]
        if not isinstance(program, str) or not _PROGRAM_NAME.fullmatch(program):
            raise SettingsError(f"{where}.program: one program's name, with no path or blank")
        if not isinstance(words, list) or not words:
            raise SettingsError(f"{where}.words: a list of words or phrases")
        _bounded(where, "words", words)
        phrases = []
        for m, phrase in enumerate(words):
            parts = phrase.split(" ") if isinstance(phrase, str) else []
            if not parts or len(parts) > 8 or not all(_REFUSE_WORD.fullmatch(p) for p in parts):
                raise SettingsError(
                    f"{where}.words[{m}]: words split by one blank, none an option or quoted"
                )
            phrases.append(tuple(p.lower() for p in parts))
        label = program + " " + " | ".join(" ".join(p) for p in phrases)
        out.append(_Refuse(program.lower(), tuple(phrases), path, label))
    return out


def _bounded(where: str, name: str, entries: List[Any]) -> None:
    if len(entries) > MAX_ENTRIES:
        raise SettingsError(f'{where}: "{name}" holds more than {MAX_ENTRIES} entries')


def _read(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_SETTINGS_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise SettingsError(f"{path}: cannot be read") from None
    if len(data) > MAX_SETTINGS_BYTES:
        raise SettingsError(f"{path}: larger than {MAX_SETTINGS_BYTES} bytes")
    return data


def _home_of(path: str, data: bytes) -> Tuple[List[str], bool, List["_Refuse"]]:
    """The home file's settings from its bytes, every check the gate makes: the size, the
    shape, each entry and each list's length. The gate's reader and the consent writer both
    judge a home file here, so the writer can never write what the reader refuses."""
    if len(data) > MAX_SETTINGS_BYTES:
        raise SettingsError(f"{path}: larger than {MAX_SETTINGS_BYTES} bytes")
    doc = _parse(path, data, True)
    folders, allows_git_clean = _cleanup_of(path, doc.get("allow", []))
    if "protect" in doc:
        raise SettingsError(
            f'{path}: "protect" names folders of one project; write it in that '
            "project's settings file"
        )
    return folders, allows_git_clean, _refuse_of(path, doc.get("refuse", []))


def load_settings(home: Optional[str], project_root: Optional[str]) -> Settings:
    """Read the settings in force: ``<home>/.recusal.json`` and, where a project root is
    known, ``<project_root>/.recusal.json``. A file that is absent adds nothing; a file that
    cannot be read as written raises :class:`SettingsError`."""
    cleanup: List[str] = []
    refuse: List[_Refuse] = []
    git_clean = False
    protect: List[Tuple[str, Tuple[str, ...]]] = []
    sources: List[str] = []
    digest = hashlib.sha256()
    for folder, is_home in ((home, True), (project_root, False)):
        if not folder:
            continue
        if not is_home and home and _same(os.path.abspath(folder), os.path.abspath(home)):
            continue  # a gate installed in the home folder: its file is read once, as home's
        path = os.path.join(folder, SETTINGS_NAME)
        data = _read(path)
        if data is None:
            continue
        if is_home:
            folders, allows_git_clean, refused = _home_of(path, data)
            cleanup.extend(folders)
            git_clean = git_clean or allows_git_clean
            refuse.extend(refused)
        else:
            doc = _parse(path, data, is_home)
            protect.extend(_protect_of(path, doc.get("protect", [])))
            refuse.extend(_refuse_of(path, doc.get("refuse", [])))
        sources.append(path)
        label = b"home" if is_home else b"project"
        digest.update(label + b"\0" + data + b"\0")
    return Settings(
        cleanup, protect, sources, digest.hexdigest() if sources else "", refuse, git_clean
    )


def grant_cleanup(home: Optional[str] = None) -> Tuple[str, List[str]]:
    """Write the routine-cleanup consent to the home settings file: the cleanup folders not
    yet allowed (``build``, ``dist``, ``node_modules``), for the operator running ``recusal
    init`` to give. Returns the file and the folders added (none when all were already
    allowed).

    The file is read once, and judged with every check the gate makes (:func:`_home_of`);
    one that cannot be read is left exactly as it is and :class:`SettingsError` raised.
    The folders are added to an ``allow`` entry that already names cleanup folders, or, if
    there is none, in a new entry. The exact bytes to be written are judged the same way
    before anything is written: where they would be refused (more entries or bytes than the
    limits allow) nothing is written and :class:`SettingsError` raised. Every entry already
    there is kept; the separate ``git clean`` consent is never written. The new file is
    written beside the old and moved into place: the replacement is atomic, so the file is
    always one whole version or the other. Just before the move the old file is read again,
    and where it is no longer the bytes that were read nothing is written. That check is
    best effort: an edit that lands between it and the move is replaced. Nothing here
    serializes two writers; run one ``init`` at a time."""
    from ._atomic import Changed, atomic_write

    folder = home if home is not None else os.path.expanduser("~")
    path = os.path.join(folder, SETTINGS_NAME)
    data = _read(path)  # the one snapshot everything below is derived from
    allowed: List[str] = _home_of(path, data)[0] if data is not None else []
    missing = [name for name in CLEANUP_FOLDERS if name not in allowed]
    if not missing:
        return path, []
    doc: Dict[str, Any] = json.loads(data.decode("utf-8")) if data is not None else {"version": 1}
    entries = doc.setdefault("allow", [])
    named = [e for e in entries if e.get("rule") == "destructive_command" and "remove" in e]
    if named:
        named[0]["remove"] = list(named[0]["remove"]) + missing
    else:
        entries.append({"rule": "destructive_command", "remove": missing})
    proposed = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
    try:
        _home_of(path, proposed)  # what is written must be what the gate reads
    except SettingsError as e:
        raise SettingsError(
            f"nothing written: the file with the cleanup added would be refused ({e})"
        ) from None
    try:
        # a new file is its owner's alone (0600 on POSIX), as through 0.22.2; one that
        # exists keeps its mode
        atomic_write(path, proposed, expected=data if data is not None else b"", new_mode=0o600)
    except Changed:
        raise SettingsError(
            f"{path}: changed while the cleanup was being added; nothing written"
        ) from None
    return path, missing


def _same(a: str, b: str) -> bool:
    return os.path.normcase(a) == os.path.normcase(b)


def _under(parts: Tuple[str, ...], prefix: Tuple[str, ...]) -> bool:
    """``parts`` is ``prefix`` or below it, comparing whole components."""
    return len(parts) >= len(prefix) and all(_same(a, b) for a, b in zip(parts, prefix))


def _relative(target: str, root: str) -> Optional[Tuple[str, ...]]:
    """The components of ``target`` below ``root``, or None if it is not under it."""
    t = _parts(os.path.normpath(target))
    r = _parts(os.path.normpath(root))
    # a drive letter is a component of its own here, compared as the platform compares names
    return t[len(r) :] if _under(t, r) else None


def _git_clean_flags(command: str) -> Optional[str]:
    """The flag letters of one plain ``git clean`` with no path and no option but ``-f``,
    ``-d`` and ``-x``, each at most once (``-ff`` also deletes nested repositories, and is
    not what the entry allows), in the order written; None for any other line. Only those
    three letters can come back, so what is recorded from it holds nothing else typed."""
    line = command.strip()
    if not line or any(c in _SHELL_SPECIAL for c in line):
        return None
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    if words[:2] != ["git", "clean"] or len(words) < 3:
        return None
    letters = ""
    for word in words[2:]:
        if not word.startswith("-") or word.startswith("--") or len(word) < 2:
            return None
        letters += word[1:]
    if set(letters) <= set("fdx") and len(letters) == len(set(letters)):
        return letters
    return None


def _is_git_clean(command: str) -> bool:
    """Whether the line is one plain ``git clean`` the git entry can allow."""
    return _git_clean_flags(command) is not None


def _rm_targets(command: str) -> Optional[List[str]]:
    """The folders one plain recursive ``rm`` names, or None when the line is anything else:
    more than one command, a word the shell would change, a flag other than ``-r``/``-f``
    and their long forms, or no target."""
    line = command.strip()
    if not line or any(c in _SHELL_SPECIAL for c in line):
        return None
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    if not words or words[0] != "rm":
        return None
    targets: List[str] = []
    recursive = False
    ended = False
    for word in words[1:]:
        if not ended and word == "--":
            ended = True
        elif not ended and word.startswith("--"):
            if word == "--recursive":
                recursive = True
            elif word != "--force":
                return None
        elif not ended and word.startswith("-") and len(word) > 1:
            flags = word[1:]
            if set(flags) - {"r", "R", "f"}:
                return None
            recursive = recursive or "r" in flags or "R" in flags
        else:
            targets.append(word)
    return targets if recursive and targets else None


def _refused_by(entry: _Refuse, raw: str) -> bool:
    """Whether the line ``raw`` runs ``entry``'s program with one of its phrases: read in
    every reading the deny-list reads a protected tool's program in (lowercased, without
    quotes and escapes, decoded, each line a command, assigned names read in), at each
    command word past the words that run another command."""
    from .deny_list import _bare_word, _command_readings, _command_words, _tool_readings

    program = re.compile(re.escape(entry.program) + r"(?:\.exe|\.cmd|\.bat|\.ps1)?")
    for text in _tool_readings(raw, _command_readings(raw)).texts:
        for _offset, words, k in _command_words(text):
            if not program.fullmatch(_bare_word(words[k][1])):
                continue
            # every word of a phrase among the program's words, in any order (an entry's word
            # is never an option, so options need no skipping): a refuse entry only tightens,
            # so `git push origin feature main` is refused by "push origin main"
            plain = {w.strip("'\"") for _at, w in words[k + 1 :]}
            if any(set(phrase) <= plain for phrase in entry.phrases):
                return True
    return False


#: verbs that take a folder away, with everything in it: a protected folder is changed by
#: one of these named on it, on something in it, or on a folder that holds it
_HOLDING_VERB = re.compile(
    r"(?<![\w.-])(?:rm|unlink|shred|mv|move|ren|rename|rmdir|rd|del|erase|remove-item|ri"
    r"|move-item|mi|rename-item|rni)(?:\.exe)?(?![\w.-])"
)
#: what splits a reading of a line into the words that may name a path
_PATH_SPLIT = re.compile(r"[\s;&|()<>`'\",=]+")


def _name(part: str) -> str:
    """One path component as it is compared: lowercased, with trailing dots and blanks
    dropped, which Windows drops from a name (`infra./a.tf` is written into `infra`), and
    with what follows a colon dropped, an NTFS stream of the name (`infra::$INDEX_ALLOCATION`
    is the folder `infra`, `infra:a.tf` a stream of it); as the deny-list's ``_norm_path``
    reads its own controls, this can only refuse more."""
    head = part.split(":", 1)[0] or part
    return (head.rstrip(" .") or head).lower()


def _relative_ci(target: str, root: str) -> Optional[Tuple[str, ...]]:
    """The compared components (:func:`_name`) of ``target`` below ``root``, or None.
    Compared without case everywhere, so a reading the deny-list lowercased still finds its
    folder (on a system that tells case apart, this can only refuse more)."""
    t = tuple(_name(p) for p in _parts(os.path.normpath(target)))
    r = tuple(_name(p) for p in _parts(os.path.normpath(root)))
    return t[len(r) :] if t[: len(r)] == r else None


#: The folder the call runs in as a shell names it (lowercased in the deny-list's
#: readings), read as `.`, which is that folder: `$PWD`, `${PWD}`, `${PWD%/}`, `${PWD:-.}`,
#: `$(pwd)`, `$( pwd -P )`, `` `pwd -L` ``, `$(realpath .)`, `$(cd . && pwd)`, `~+`, cmd's
#: `%CD%`, PowerShell's `$PWD.Path`, `$($PWD.Path)` and `$(Get-Location)`.
_HERE_NAMED = re.compile(
    r"(?:\$pwd(?:\.path)?|\$\{pwd(?:%/+|:?[-=][^}]*)?\}|~\+|%cd%"
    r"|\$\(\s*(?:pwd(?:\s+-[lp])?|realpath\s+\.|cd\s+\.\s*&&\s*pwd|get-location"
    r"|\$pwd(?:\.path)?)\s*\)|`\s*pwd(?:\s+-[lp])?\s*`)(?=[\\/\"'\s;&|)]|$)",
    re.I,
)
#: PowerShell's provider name before a path: `FileSystem::infra\a.tf` is `infra\a.tf`.
_PROVIDER = re.compile(r"^(?:microsoft\.powershell\.core\\)?filesystem::", re.I)


def _spelled(path: str) -> str:
    """``path`` as the system opens it: the call's folder for `$PWD` and `$(pwd)`, the home
    folder's names and a Git Bash or WSL drive (`/c/`) as Windows writes it (the deny-list's
    ``_native``), and no long-path prefix (`\\\\?\\`, `\\\\.\\`)."""
    from .deny_list import _LONG_PREFIX, _native

    path = _native(_HERE_NAMED.sub(".", _PROVIDER.sub("", path)))
    return path[4:] if _LONG_PREFIX.match(path) else path


def _path_words(text: str) -> List[str]:
    """The words of a shell reading that may name a path: split on blanks, quotes and shell
    punctuation, and also as the shell splits them, so a quoted or escaped name holding a
    blank (``"my infra/a.tf"``, ``my\\ infra/a.tf``) stays one word. Both splits are kept:
    a word one split misses the other gives, so this can only refuse more."""
    words = _PATH_SPLIT.split(text)
    # a line with an unbalanced quote is also read with that quote closed
    for closed in (text, text + '"', text + "'"):
        try:
            lexer = shlex.shlex(closed, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            words += list(lexer)
            break
        except ValueError:
            continue
    return words


def _option_values(words: List[str]) -> List[str]:
    """``words`` with the value of each option written with a colon added after it:
    PowerShell's `-Path:infra\a.tf` names `infra\a.tf`."""
    out: List[str] = []
    for word in words:
        out.append(word)
        if word.startswith("-") and ":" in word:
            out.append(word.split(":", 1)[1])
    return out


def _covers(
    rel: Tuple[str, ...], protect: Sequence[Tuple[str, Tuple[str, ...]]], holding: bool
) -> Optional[str]:
    """The protect entry ``rel`` is, or is in; with ``holding``, also one it holds.
    ``protect``: each entry as written and its components, lowercased."""
    for written, low in protect:
        if rel[: len(low)] == low or (holding and low[: len(rel)] == rel):
            return written
    return None


class _TooManyPaths(Exception):
    """A call holds more than the protect check reads: it is refused, never read in part.
    The message says what it holds."""


#: The most folders one call's lines may move into (`cd`, `pushd`) for the protect check:
#: each is read with every folder moved into before it, so past this the call is refused.
_MAX_FOLDERS = 64


def _protected_change(
    tool_name: str,
    tool_input: Dict[str, Any],
    root: str,
    protect: Sequence[Tuple[str, Tuple[str, ...]]],
) -> Optional[Tuple[str, str]]:
    """Whether a call changes a folder the project protects: the path it names and the entry,
    or None. A file tool writes the file it names; an ``apply_patch`` every file its patch
    names. A shell line that writes, moves or removes anything (the deny-list's own test for
    a write to a protected control) changes each path among its words, read from the folder
    the call runs in and from each folder it ``cd``s into; a line that moves or removes also
    changes a folder that holds a protected one. Words are read in every reading the
    deny-list reads, with assigned names read in.

    Raises :class:`_TooManyPaths` for a line longer than the deny-list reads
    (``_MAX_CMD_LEN``), for lines that move into more than ``_MAX_FOLDERS`` folders, or
    where the words a call's lines join with their folders number more than the deny-list
    joins (``_MAX_JOINED``, its ``too_many_names``): each is read against every entry, so
    the time to judge a call stays bounded."""
    from .codex import patch_files
    from .deny_list import (
        _CREATE_VERB,
        _MAX_CMD_LEN,
        _MAX_JOINED,
        _SELF_PROTECT_VERB,
        _WRITE_TOOLS,
        DEFAULT_COMMAND_KEYS,
        _cd_targets,
        _command_readings,
        _iter_command_values,
        _tool_readings,
    )

    here = _here()
    lowered = [(written, tuple(_name(p) for p in parts)) for written, parts in protect]
    named: List[Tuple[str, bool]] = []  # each path and whether a move or removal names it
    if tool_name in _WRITE_TOOLS:
        for key in ("file_path", "notebook_path"):
            value = tool_input.get(key)
            if isinstance(value, str) and value:
                named.append((_spelled(value), False))
    elif tool_name == "apply_patch":
        try:
            named += [
                (_spelled(path), False) for _op, path in patch_files(tool_input.get("command"))
            ]
        except ValueError:
            return None  # the deny-list refuses a patch it cannot read
    joined = folders = 0
    for line in _iter_command_values(tool_input, DEFAULT_COMMAND_KEYS):
        if len(line) > _MAX_CMD_LEN:
            raise _TooManyPaths(f"is longer than {_MAX_CMD_LEN} characters")
        readings = _tool_readings(line, _command_readings(line)).texts
        if not any(
            _SELF_PROTECT_VERB.search(text) or _CREATE_VERB.search(text) for text in readings
        ):
            continue
        holding = any(_HOLDING_VERB.search(text) for text in readings)
        # each folder the line moves into, read from the call's folder and, as the
        # deny-list reads its own, from the folders the line moved into before it
        # (`cd a && cd b` is in a/b)
        targets = _cd_targets(line)
        half = len(targets) // 2
        if half and targets[:half] == targets[half:]:
            targets = targets[:half]  # its two readings of the line agree: each `cd` once
        folders += len(targets)
        if folders > _MAX_FOLDERS:
            raise _TooManyPaths(f"moves into more than {_MAX_FOLDERS} folders")
        bases = [here]
        running = ""
        for target in targets:
            folder = os.path.expanduser(_spelled(target))
            running = folder if not running or os.path.isabs(folder) else running + "/" + folder
            bases += [os.path.join(here, folder), os.path.join(here, running)]
        bases = list(dict.fromkeys(os.path.normpath(base) for base in bases))
        words = list(
            dict.fromkeys(
                _spelled(word)
                for text in readings
                for word in _option_values(_path_words(_HERE_NAMED.sub(".", text)))
                if word and not word.startswith("-")
            )
        )
        joined += len(bases) * len(words)
        if joined > _MAX_JOINED:
            raise _TooManyPaths(
                f"joins more than {_MAX_JOINED} words with the folders it moves into"
            )
        named += [(os.path.join(base, word), holding) for word in words for base in bases]
    for path, holding in named:
        rel = _relative_ci(os.path.join(here, os.path.expanduser(path)), root)
        if rel is None:
            continue
        written = _covers(rel, lowered, holding)
        if written is not None:
            return os.path.relpath(path, here) if os.path.isabs(path) else path, written
    return None


class _Call:
    """What settings did for one call: the entries that matched, for the record."""

    def __init__(self) -> None:
        self.entries: List[str] = []


#: The values init fills into a gate it writes, as placeholders: where a template holds one
#: of these, an installed gate may hold any string there (its own folder or log path).
_ROOT_PLACEHOLDER = os.path.join(os.path.abspath(os.sep), "recusal-doctor-placeholder-root")
_AUDIT_PLACEHOLDER = os.path.join(os.path.abspath(os.sep), "recusal-doctor-placeholder.jsonl")
_PLACEHOLDERS = frozenset({_ROOT_PLACEHOLDER, _AUDIT_PLACEHOLDER})

#: How 0.21.0 wrote the lines 0.22 changed, in each deny-list gate; the rest is the same text
_CLAUDE_0_22 = (
    "import os\n\nfrom recusal.claude_code import run_pretooluse_hook\n"
    "from recusal.settings import settings_policy\n",
    "#\n# With the settings in .recusal.json applied: the one in your home folder, and the one\n"
    "# at this project's root, which is where this gate is installed\n"
    "# (<project>/.claude/hooks/recusal_gate.py), never a folder the call names.\n"
    "PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))\n"
    "policy = settings_policy(PROJECT_ROOT)\n",
)
_CLAUDE_0_21 = (
    "from recusal.claude_code import run_pretooluse_hook\n"
    "from recusal.deny_list import deny_list_policy\n",
    "policy = deny_list_policy()\n",
)
_CODEX_0_22 = (
    "    from recusal.deny_list import CODEX_READ_ONLY_TOOLS, DEFAULT_PROTECTED_PATHS\n"
    "    from recusal.settings import settings_policy\n"
    "    import os\n"
    "    policy = settings_policy(\n"
    "        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),\n",
)
_CODEX_0_21 = (
    "    from recusal.deny_list import (\n"
    "        CODEX_READ_ONLY_TOOLS,\n"
    "        DEFAULT_PROTECTED_PATHS,\n"
    "        deny_list_policy,\n"
    "    )\n"
    "    policy = deny_list_policy(\n",
)


def _as_written_by_0_21(source: str, now: Tuple[str, ...], then: Tuple[str, ...]) -> str:
    """A deny-list gate's text as 0.21.0 wrote it: no start part, each changed passage put
    back."""
    source = without_start(source)
    for new, old in zip(now, then):
        if source.count(new) != 1:
            raise ValueError("the 0.22 gate template changed; update its 0.21.0 passages")
        source = source.replace(new, old)
    return source


def gate_templates() -> List[Tuple[str, bool, str]]:
    """Every gate init writes, or wrote in 0.21.0, with placeholders for the values it fills
    in: each as its kind (``"settings"``, ``"deny-list"`` for 0.21.0's, ``"allowlist"``),
    whether it records to an audit log, and its source."""
    from .__main__ import gate_source as claude_gate
    from .codex import gate_source as codex_gate

    claude = claude_gate("deny-list")
    found = [
        ("settings", False, claude),
        ("allowlist", False, claude_gate("allowlist", _ROOT_PLACEHOLDER)),
        ("deny-list", False, _as_written_by_0_21(claude, _CLAUDE_0_22, _CLAUDE_0_21)),
    ]
    for audit in (None, _AUDIT_PLACEHOLDER):
        project = codex_gate("deny-list", audit_log=audit)
        found += [
            ("settings", audit is not None, project),
            ("settings", audit is not None, codex_gate("deny-list", audit_log=audit, scope="user")),
            ("allowlist", audit is not None, codex_gate("allowlist", _ROOT_PLACEHOLDER, audit)),
            (
                "deny-list",
                audit is not None,
                _as_written_by_0_21(project, _CODEX_0_22, _CODEX_0_21),
            ),
        ]
    return found


def _same_tree(gate: Any, template: Any) -> bool:
    """Whether an installed gate's syntax tree is the template's, field by field; where the
    template holds a placeholder string, the gate may hold any string."""
    if isinstance(template, ast.Constant) and template.value in _PLACEHOLDERS:
        return isinstance(gate, ast.Constant) and isinstance(gate.value, str)
    if type(gate) is not type(template):
        return False
    if isinstance(template, ast.AST):
        return all(
            _same_tree(getattr(gate, name, None), getattr(template, name, None))
            for name in template._fields
        )
    if isinstance(template, list):
        return len(gate) == len(template) and all(map(_same_tree, gate, template))
    return bool(gate == template)


def _what_settings_do(settings: Settings, project_root: Optional[str]) -> str:
    """What the settings in force do, entry by entry, for doctor: the cleanup each grant
    allows (none without a project root), the folders protected and the commands refused;
    where a cleanup and a protect entry both apply, the protect entry wins."""
    said: List[str] = []
    if settings.cleanup or settings.git_clean:
        allowed = [f"removing {name}" for name in sorted(settings.cleanup)]
        if settings.git_clean:
            allowed.append("git clean up to -fdx")
        if project_root:
            # an exception changes recusal's answer only: it defers, and the host's own
            # permission flow still decides whether the call runs
            said.append(
                "does not refuse "
                + ", ".join(allowed)
                + " at the project root (recusal defers; the host's own permission flow "
                "still decides)"
            )
        else:
            said.append("its cleanup grants (" + ", ".join(allowed) + ") apply to no folder here")
    if settings.protect:
        said.append("protects " + ", ".join(written for written, _parts in settings.protect))
    if settings.refuse:
        said.append("refuses " + ", ".join(entry.label for entry in settings.refuse))
    if (settings.cleanup or settings.git_clean) and settings.protect and project_root:
        said.append("a cleanup over a protected folder stays refused: protect wins")
    return "".join("; " + part for part in said)


def gate_shape(gate_source: str) -> Tuple[str, bool]:
    """What an installed gate is, recognised only as one of the templates init writes, or
    wrote in 0.21.0 (:func:`gate_templates`), compared as code: comments and layout do not
    matter, any other difference does. ``"settings"`` reads settings files; ``"deny-list"``
    is a gate written before 0.22, which does not; ``"allowlist"`` does not by design. Any
    other gate, an edited one included, is ``"custom"``: what it does is not established
    here, and doctor says so rather than guess. With it, whether the template records to an
    audit log (configured to record; an entry written shows only in the log itself)."""
    if start_is_ours(gate_source):
        gate_source = without_start(gate_source)  # a gate from before 0.23.3 has none
    try:
        tree = ast.parse(gate_source)
    except (SyntaxError, ValueError):
        return "custom", False
    for kind, audited, template in gate_templates():
        if _same_tree(tree, ast.parse(without_start(template))):
            return kind, audited
    return "custom", False


def gate_has_root(gate_source: str) -> Optional[bool]:
    """Whether a gate init writes that reads settings files has a project root, the folder above
    the one it is installed in: False for the Codex gate for every project, wherever its file
    stands. None for any other gate."""
    if gate_shape(gate_source)[0] != "settings":
        return None
    for node in ast.walk(ast.parse(without_start(gate_source))):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "settings_policy":
            return not (isinstance(node.args[0], ast.Constant) and node.args[0].value is None)
    return None


def cleanup_unused_by(gate_path: str, project_root: Optional[str]) -> Optional[str]:
    """Why the installed gate at ``gate_path`` would not use a cleanup exception, or None
    when it would: it must be a gate init writes that reads settings files
    (:func:`gate_shape`) and have a project root, because the exception names folders
    directly under one. ``project_root`` is the root the gate uses (None for a gate with
    none, such as a Codex gate installed for every project)."""
    try:
        source = read_code(gate_path)
    except (OSError, ValueError):
        return "the gate here could not be read"
    shape, _audited = gate_shape(source)
    if shape == "deny-list":
        return "the gate kept here was written before 0.22 and does not read settings files"
    if shape == "allowlist":
        return "an allowlist gate does not read settings files"
    if shape == "custom":
        return (
            "the gate here is not one init writes, so whether it reads settings files "
            "could not be verified"
        )
    if not project_root:
        return (
            "this gate has no project root (it is installed for every project), so a "
            "cleanup exception never applies to it"
        )
    return None


def kept_gate_warnings(
    gate_path: str, project_root: Optional[str], home: Optional[str] = None
) -> List[str]:
    """What ``init`` says when it keeps a gate that is already there: doctor's own settings
    findings for that gate, the ones that did not pass, so that a gate written before 0.22
    beside a settings file is named at the moment the person reruns init, not only when
    they think to run doctor. A gate that cannot be read gives none (doctor reports it)."""
    try:
        source = read_code(gate_path)
    except (OSError, ValueError):
        return []
    return [
        f"{f.check}: {f.message}"
        for f in doctor_settings_findings(source, project_root, home)
        if not f.passed
    ]


#: What doctor says of settings files where it could not establish which recusal the gate runs
#: with: the line on the recusal and the line on the files both say it with this.
NOT_CHECKED = "whether the gate applies them was not checked"


def doctor_settings_findings(
    gate_source: str,
    project_root: Optional[str],
    home: Optional[str] = None,
    *,
    in_force: bool = True,
) -> List[Finding]:
    """What ``doctor`` says about the settings files for an installed gate, read from the
    gate's code (:func:`gate_shape`): whether it reads them (a gate written before 0.22 does
    not, and init leaves it as it is; an allowlist gate does not by design; a custom gate
    cannot be verified), which files are in force and whether they can be read, the project
    root the gate uses or that it has none, and whether it is configured to record its
    decisions to an audit log (an exception is on a record only where one is kept).

    ``project_root`` is the root the gate uses (None for a gate with none), or the project a
    gate for every project was put into: that gate reads no project's file, and one that is
    there is named. ``home`` is the folder holding the user's settings file (the home folder by
    default). ``in_force``: whether the recusal the gate runs with is known to apply the files;
    where it is not, they are only said to be found."""
    home_folder = home if home is not None else os.path.expanduser("~")
    shape, audited = gate_shape(gate_source)
    unread: List[Finding] = []
    if project_root and gate_has_root(gate_source) is False:
        file, home_file = (os.path.join(f, SETTINGS_NAME) for f in (project_root, home_folder))
        if os.path.isfile(file) and not (
            os.path.isfile(home_file) and os.path.samefile(file, home_file)
        ):
            unread.append(
                Finding.fail(
                    "settings_unread",
                    severity="WARNING",
                    message=f"the gate here does not read {file}: it is the gate for every "
                    "project, which has no project root, so what that file says is not applied. "
                    "Move the gate aside and run init again to write one for this project",
                )
            )
        project_root = None
    present = [
        os.path.join(folder, SETTINGS_NAME)
        for folder in (home_folder, project_root)
        if folder and os.path.isfile(os.path.join(folder, SETTINGS_NAME))
    ]
    exists = f"{', '.join(present)} exists, but " if present else ""
    findings: List[Finding] = unread
    if shape == "allowlist":
        findings.append(
            Finding.ok(
                "settings_read",
                message=f"{exists}this is an allowlist gate: it allows only what it names "
                "and does not read settings files, by design",
            )
        )
        return findings
    if shape == "custom":
        message = (
            f"{exists}this gate is not one init writes, so whether it reads settings files "
            "could not be verified"
        )
        findings.append(
            Finding.fail("settings_read", severity="WARNING", message=message)
            if present
            else Finding.ok("settings_read", message=message)
        )
        return findings
    if shape == "deny-list":
        if present:
            findings.append(
                Finding.fail(
                    "settings_read",
                    severity="WARNING",
                    message=f"settings present but inactive: {exists}this gate was written "
                    "before 0.22 and does not read settings files: what they say is not "
                    "applied. Move the gate aside and run init again to write one that does",
                )
            )
        else:
            findings.append(
                Finding.ok(
                    "settings_read",
                    message="this gate does not read settings files (written before 0.22)",
                )
            )
        return findings
    try:
        settings = load_settings(home_folder, project_root)
    except SettingsError as e:
        findings.append(
            Finding.fail(
                "settings_file",
                severity="CRITICAL",
                message=f"the gate refuses every call: a settings file cannot be read ({e})",
            )
        )
        return findings
    where = (
        f"project root {project_root}"
        if project_root
        else "this gate has no project root; project settings are not applied"
    )
    files = ", ".join(settings.sources) if settings.sources else "no settings file"
    said = f"settings in force: {files}; "
    if not in_force:
        said = f"settings found: {files}; "
        if settings.sources:
            said += f"{NOT_CHECKED}. If it does: "
    findings.append(
        Finding.ok(
            "settings_file",
            message=f"{said}{where}{_what_settings_do(settings, project_root)}",
            sources=list(settings.sources),
            sha256=settings.sha256,
        )
    )
    findings.append(
        Finding.ok(
            "settings_record",
            message="the gate is configured to record its decisions, exceptions included, to "
            "an audit log (whether an entry was written shows only in the log itself)"
            if audited
            else "this gate keeps no audit log: a call a settings entry lets through is on no "
            "record",
        )
    )
    return findings


def settings_policy(
    project_root: Optional[str],
    *,
    home: Optional[str] = None,
    **deny_list_options: Any,
):
    """The default deny-list with the settings in force applied.

    ``project_root`` is the trusted root of the project, given by the gate from where it was
    installed or by the application that builds the policy, never taken from a call; None
    means no project root: no project file is read and no project-relative exception is
    granted. ``home`` is the folder holding the user's settings file (the home folder by
    default). Other keyword arguments go to :func:`recusal.deny_list.deny_list_policy`.

    The settings are read and checked once, when the policy is built, and the policy keeps
    that snapshot for its lifetime. Editing a file does not change a policy already built:
    removing an entry does NOT revoke what it allows in a policy that is running. To apply
    an edit, build a new policy and use it for new calls; a hook started for each call
    builds a new one every time. A file that cannot be read gives a policy that refuses
    every call, naming the file."""
    from .deny_list import deny_list_policy

    base = deny_list_policy(**deny_list_options)
    home_folder = home if home is not None else os.path.expanduser("~")
    root = os.path.abspath(project_root) if project_root else None
    try:
        settings: Optional[Settings] = load_settings(home_folder, root)
        broken: Optional[str] = None
    except SettingsError as e:
        settings, broken = None, str(e)
    except Exception as e:  # noqa: BLE001 - anything else reading them refuses, never crashes
        # a gate that crashed while it was built exits with an error the host may let pass;
        # the class alone is named, never the text, which could carry what the file holds
        settings, broken = None, f"the settings files could not be read ({type(e).__name__})"

    # what this policy did for the call in progress: one variable per policy built, so two
    # policies judging in the same thread or task never read each other's entries
    current: "contextvars.ContextVar[Optional[_Call]]" = contextvars.ContextVar(
        "recusal_settings_call", default=None
    )

    def judge(tool_name: str, tool_input: dict, call: _Call) -> List[Any]:
        if broken is not None or settings is None:
            return [
                Finding.fail(
                    "settings_error",
                    severity="CRITICAL",
                    message=f"refusing every call: the settings file cannot be read ({broken})",
                )
            ]
        findings = list(base(tool_name, tool_input))
        if settings.refuse and isinstance(tool_input, dict):
            from .deny_list import DEFAULT_COMMAND_KEYS, _iter_command_values

            lines = _iter_command_values(tool_input, DEFAULT_COMMAND_KEYS)
            for entry in settings.refuse:
                if any(_refused_by(entry, line) for line in lines):
                    call.entries.append(f"refuse {entry.label} ({entry.source})")
                    findings.append(
                        Finding.fail(
                            "settings_refuse",
                            severity="CRITICAL",
                            message=f'refusing `{entry.label}`: the "refuse" entry for '
                            f"`{entry.program}` in {entry.source}",
                        )
                    )
        if settings.protect and root is not None and isinstance(tool_input, dict):
            try:
                hit = _protected_change(tool_name, tool_input, root, settings.protect)
            except _TooManyPaths as e:
                source = os.path.join(root, SETTINGS_NAME)
                for written, _components in settings.protect:
                    call.entries.append(f"protect {written!r} ({source})")
                findings.append(
                    Finding.fail(
                        "settings_protect",
                        severity="CRITICAL",
                        message=f"refusing a command that {e}: the gate reads each word "
                        f"against the folders the project protects ({source}) before it "
                        "judges a call",
                    )
                )
                return findings
            if hit is not None:
                word, written = hit
                source = os.path.join(root, SETTINGS_NAME)
                call.entries.append(f"protect {written!r} ({source})")
                findings.append(
                    Finding.fail(
                        "settings_protect",
                        severity="CRITICAL",
                        message=f"refusing a change to `{word}`: the project protects "
                        f"{written!r} ({source})",
                        path=word,
                    )
                )
                # no exception applies to a call that changes a protected folder
                return findings
        if tool_name != "Bash" or not isinstance(tool_input, dict):
            return findings
        command = tool_input.get("command")
        if isinstance(command, str) and root is not None and _is_git_clean(command):
            return git_clean(findings, call, _git_clean_flags(command) or "")
        targets = _rm_targets(command) if isinstance(command, str) else None
        if targets is None or root is None:
            return findings
        here = _here()
        named = []
        for target in targets:
            # `..` is resolved by the system through whatever the folder before it is (a link
            # goes elsewhere), so a name that climbs is never read as the folder it spells
            if ".." in _parts(target):
                return findings
            rel = _relative(os.path.join(here, target), root)
            if rel is None:
                return findings
            named.append((target, rel))
        # a project protect entry over a target was refused above, before any exception
        if not settings.cleanup:
            return findings
        if not all(
            len(rel) == 1 and any(_same(rel[0], name) for name in settings.cleanup)
            for _target, rel in named
        ):
            return findings
        rm = [f for f in findings if f.check == "destructive_command"]
        if len(rm) != 1 or rm[0].context.get("operations") != ["rm -r"]:
            return findings
        return granted(
            findings,
            rm[0],
            call,
            "allow remove " + ", ".join(rel[0] for _t, rel in named) + f" ({settings.sources[0]})",
        )

    def granted(findings: List[Any], waived: Any, call: _Call, entry: str) -> List[Any]:
        """The findings with ``waived`` taken out, and ``entry`` on the call's record, where
        that lets the call through; where anything else still refuses it, the findings as
        they are: an entry that changed no decision is not recorded as one that did."""
        left = [f for f in findings if f is not waived]
        if not compute_verdict(left).passed:
            return findings
        call.entries.append(entry)
        return left

    def git_clean(findings: List[Any], call: _Call, flags: str) -> List[Any]:
        """``git clean`` deletes untracked files below the folder it runs in: allowed by the
        home file's own ``git`` entry, inside the project, where no project ``protect`` entry
        is in that folder or holds it."""
        assert settings is not None and root is not None
        here = _relative(_here(), root)
        if here is None:
            return findings
        held = [
            written
            for written, parts in settings.protect
            if _under(here, parts) or _under(parts, here)
        ]
        if held:
            source = os.path.join(root, SETTINGS_NAME)
            for written in held:
                call.entries.append(f"protect {written!r} ({source})")
            findings.append(
                Finding.fail(
                    "settings_protect",
                    severity="CRITICAL",
                    message=f"refusing `git clean` here: it deletes files in {held[0]!r}, "
                    f"which the project protects ({source})",
                )
            )
            return findings
        if not settings.git_clean:
            return findings
        found = [f for f in findings if f.check == "destructive_command"]
        if len(found) != 1 or found[0].context.get("operations") != ["git clean"]:
            return findings
        # the grant is a ceiling: the record keeps it and the invocation judged apart
        return granted(
            findings,
            found[0],
            call,
            f"allow git clean up to -fdx ({settings.sources[0]}); judged git clean -{flags}",
        )

    def policy(tool_name: str, tool_input: dict) -> List[Any]:
        call = _Call()
        current.set(call)
        return judge(tool_name, tool_input, call)

    def get_control_identity() -> Dict[str, Any]:
        identity: Dict[str, Any] = {}
        if settings is not None and settings.sources:
            identity["settings_sha256"] = settings.sha256
            identity["settings_sources"] = list(settings.sources)
        call = current.get()
        if call is not None and call.entries:
            identity["settings_entries"] = list(call.entries)
        return identity

    def reset_control_identity() -> None:
        current.set(None)

    policy.get_control_identity = get_control_identity  # type: ignore[attr-defined]
    policy.reset_control_identity = reset_control_identity  # type: ignore[attr-defined]
    policy.settings = settings  # type: ignore[attr-defined]
    # the only identity fields this policy records, so a composition can carry them beside
    # a manifest policy's digest
    policy.recusal_identity_keys = SETTINGS_IDENTITY_KEYS  # type: ignore[attr-defined]
    return policy
