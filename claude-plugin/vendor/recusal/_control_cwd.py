"""The guard both hooks run before any policy: a call made from inside a folder that controls
the gate.

A call run from inside ``.claude``, ``.codex`` or ``.git`` names the files there without the
folder (``echo x > settings.json``), so no policy that reads the call's text can see that it
reaches a control file. Codex lets the model choose each command's working folder and
reports it as the event's ``cwd``; Claude Code keeps the folder a ``cd`` moved its shell to,
and reports that. Each hook reads its own event and asks :func:`guard_finding` here, so the
two hosts share one classification of the folder and one reading of what may run there.

Inside such a folder only these pass the guard (the policy still judges them after):

- a tool in :data:`recusal.deny_list.DEFAULT_READ_ONLY_TOOLS`;
- a ``Bash`` line that is exactly one simple command, ``cd``, ``pwd``, ``ls``, ``cat``,
  ``head``, ``tail`` or ``grep``, named literally, with no chaining, redirection,
  substitution, here-doc, backgrounding or assignment (:func:`reads_only`);
- a ``PowerShell`` line that is exactly one ``cd`` or ``Set-Location`` with one literal path
  (:func:`moves_only`).

Everything else is refused, and the agent leaves the folder with ``cd ..``.
"""

import os
import re
import sys
from typing import Optional, Tuple

from .evidence import Finding

#: Folder names whose contents control the gate, the host or git: a call run from inside one
#: names its files without the folder, so no policy reading the call's text can see them.
_CONTROL_FOLDERS = frozenset({".codex", ".claude", ".git", "site-packages", "dist-packages"})

#: The commands a shell line run inside a control folder may be: each only reads or moves the
#: shell, whatever its arguments. Matched as the literal first word of the line.
READ_COMMANDS = frozenset({"cd", "pwd", "ls", "cat", "head", "tail", "grep"})

#: Characters that refuse a line wherever they are, quoted or not: a redirection, a here-doc
#: or here-string, a process substitution (``<``, ``>``), and a command substitution
#: (a backquote). Refusing them even inside quotes refuses some reads, never lets a write by.
_REFUSED_ANYWHERE = frozenset("<>`")

#: A ``$`` a line may hold: a variable (``$HOME``, ``$1``) or a quote (``$'...'``,
#: ``$"..."``). Any other (``$(``, ``$((``, ``$[``, ``${...}``) is refused.
_DOLLAR = re.compile(r"\$(?:\w|['\"])")

#: What ends a word or a command where it stands outside quotes in a word of the line.
_UNQUOTED_BREAKS = frozenset(" \t;|&(){}")

#: A PowerShell line that only moves: one ``cd`` or ``Set-Location`` and one literal path, a
#: single-quoted string or a word with nothing PowerShell expands, joins or reads as a
#: parameter.
_POWERSHELL_MOVE = re.compile(
    r"[ \t]*(?:cd|set-location)[ \t]+(?:'[^'\x00-\x1f]*'|(?!-)[^\s'\"`$;|&(){}@<>,#\[\]]+)[ \t]*",
    re.IGNORECASE,
)


def protected_cwd(cwd: str) -> Optional[str]:
    """Why a call run in ``cwd`` would reach the gate's own control files by a bare name, or
    None. Codex lets the model choose each command's working folder and reports it as the
    event's ``cwd`` (``core/src/tools/handlers/unified_exec.rs`` ``workdir``), and Claude
    Code reports the folder a ``cd`` left its shell in, so ``rm hooks.json`` run in
    ``.codex`` names no protected path at all. Read on the resolved folder (8.3 short names
    and links expanded): a control folder (``.codex``, ``.claude``, ``.git``,
    ``site-packages``, ``dist-packages``), the recusal package, Codex's own folder, or the
    virtual environment running the gate. Both hosts read Codex's own folder as protected:
    it holds Codex's hooks and configuration whichever host is running."""
    from .codex import codex_home

    try:
        real = os.path.realpath(cwd)
    except (OSError, ValueError):
        return f"its working folder {cwd!r} cannot be resolved"
    home = os.path.realpath(codex_home())
    worktrees = os.path.join(home, "worktrees")
    # the Codex app keeps each task's checkout in CODEX_HOME/worktrees: a project, read
    # from its own folder down
    inside = real
    if _within(real, worktrees) and real != worktrees:
        rest = os.path.relpath(real, worktrees).split(os.sep)
        inside = os.sep.join(rest[1:])
        home = ""
    parts = [p.lower() for p in re.split(r"[\\/]+", inside) if p]
    for part in parts:
        if part.rstrip(". ") in _CONTROL_FOLDERS:
            return f"it runs inside `{part}`"
    # the folder the running gate imported recusal from, whatever it holds or is named
    if _within(real, os.path.dirname(os.path.realpath(__file__))):
        return "it runs inside the recusal package the gate imports"
    folder = real
    below_top = False
    while True:
        # a folder named recusal is the package (the deny-list protects `recusal/` the same
        # way), unless it is a project's own top folder (a checkout of recusal itself), or a
        # plain folder (no `__init__.py`) that keeps a project below it: a CI runner checks
        # a repository named recusal out to `.../recusal/recusal`. The walk goes on to the
        # root, so a `.git` planted inside the package does not end it there
        top = any(os.path.exists(os.path.join(folder, mark)) for mark in (".git", "pyproject.toml"))
        if os.path.basename(folder).lower() == "recusal" and not top:
            plain = not os.path.exists(os.path.join(folder, "__init__.py"))
            if not (plain and below_top):
                return "it runs inside the recusal package the gate imports"
        below_top = below_top or top
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    if home and _within(real, home):
        return "it runs inside Codex's own folder"
    if any(_within(real, os.path.realpath(root)) for root in gate_environments()):
        return "it runs inside the gate's Python"
    return None


def gate_environments() -> Tuple[str, ...]:
    """The virtual environments the running gate stands in, as absolute paths: the folder
    ``sys.prefix`` names and the folder two above ``sys.executable``, each only where a
    ``pyvenv.cfg`` stands in it. Started with no site module (``-S``), Python before 3.14
    leaves ``sys.prefix`` at the base Python, and only the interpreter's own path still names
    the environment. That path is never resolved: an environment's interpreter may be a link
    to the base Python, and the environment is the folder the link is in. A filesystem root
    is never one."""
    named = [sys.prefix]
    if sys.executable:
        named.append(os.path.dirname(os.path.dirname(os.path.abspath(sys.executable))))
    found = []
    for folder in named:
        full = os.path.abspath(folder) if folder else ""
        if not full or os.path.dirname(full) == full:
            continue
        if os.path.isfile(os.path.join(full, "pyvenv.cfg")):
            found.append(full)
    return tuple(dict.fromkeys(found))


def _within(path: str, root: str) -> bool:
    path, root = os.path.normcase(path), os.path.normcase(root)
    if os.path.dirname(root) == root:  # a filesystem root holds everything
        return False
    return path == root or path.startswith(root.rstrip("\\/") + os.sep)


def _plain_word(word: str) -> bool:
    """Whether ``word``, as the deny-list's reader split it, is one word to bash too: every
    quote it opens closes, and nothing outside quotes ends it or starts another command."""
    from .deny_list import _quoted_at

    j = 0
    while j < len(word):
        c = word[j]
        quoted = _quoted_at(word, j) if c in "$'\"" else None
        if quoted is not None:
            j = quoted[1]
        elif c in "'\"":
            return False  # a quote nothing closes
        elif c == "\\":
            if j + 1 >= len(word):
                return False
            j += 2
        elif c in _UNQUOTED_BREAKS:
            return False
        else:
            j += 1
    return True


def reads_only(command: object) -> bool:
    """Whether a shell line is exactly one simple command from :data:`READ_COMMANDS`, named
    as the literal first word, with no chaining (``;``, ``&&``, ``||``, ``|``, a newline),
    redirection, command or process substitution, here-doc or here-string, backgrounding
    or assignment. Read with the deny-list's own command reader
    (:func:`recusal.deny_list._simple_commands`) and its word splitter
    (:func:`recusal.deny_list._shell_split`); a line the two do not read the same way, or
    that either cannot place, is refused. Arguments may hold wildcards and variables:
    these commands only read, whatever they are given."""
    from .deny_list import _MAX_CMD_LEN, _shell_split, _simple_commands

    if not isinstance(command, str) or not command.strip() or len(command) > _MAX_CMD_LEN:
        return False
    if any(c in _REFUSED_ANYWHERE or (ord(c) < 32 and c != "\t") or ord(c) == 127 for c in command):
        return False
    if any(not _DOLLAR.match(command, i) for i, c in enumerate(command) if c == "$"):
        return False
    commands = _simple_commands(command, True)
    if len(commands) != 1:
        return False
    words = commands[0]
    # nothing but blanks between the words: no separator, no `&`, no bracket
    at = 0
    for offset, word in words:
        if command[at:offset].strip(" \t"):
            return False
        at = offset + len(word)
    if command[at:].strip(" \t"):
        return False
    if [word for _, word in words] != _shell_split(command):
        return False
    if not all(_plain_word(word) for _, word in words):
        return False
    return words[0][1] in READ_COMMANDS


def moves_only(command: object) -> bool:
    """Whether a PowerShell line is exactly one ``cd`` or ``Set-Location`` with one literal
    path: the one PowerShell line the guard lets run inside a control folder. Only printable
    ASCII (and a tab) is read: PowerShell also takes the curly single quotes (U+2018 to
    U+201B) as a quote, so one can close a path a plain ``'`` opened, and it reads other
    characters past ASCII as dashes and blanks."""
    if not isinstance(command, str) or any(not " " <= c <= "~" and c != "\t" for c in command):
        return False
    return _POWERSHELL_MOVE.fullmatch(command) is not None


def guard_finding(check: str, tool_name: str, tool_input: dict, cwd: str) -> Optional[Finding]:
    """The refusal a hook makes before any policy, in every posture, for a call run in
    ``cwd`` when that folder controls the gate (:func:`protected_cwd`) and the call is not
    one the guard lets run there; None otherwise. ``check`` names the finding, as each host
    records it."""
    from .deny_list import DEFAULT_READ_ONLY_TOOLS

    if tool_name.lower() in DEFAULT_READ_ONLY_TOOLS:
        return None
    where = protected_cwd(cwd)
    if where is None:
        return None
    command = tool_input.get("command")
    if tool_name == "Bash" and reads_only(command):
        return None
    if tool_name == "PowerShell" and moves_only(command):
        return None
    if tool_name == "PowerShell":
        runs = "only one cd or Set-Location to a literal path runs there"
    else:
        runs = "only a read-only tool, or cd, pwd, ls, cat, head, tail or grep alone, runs there"
    return Finding.fail(
        check,
        severity="CRITICAL",
        message=f"refusing `{tool_name}`: {where}, where a bare file name reaches the gate's "
        f"own control files; {runs}. Run it from the project folder and name the path, or "
        "leave with `cd ..`",
    )
