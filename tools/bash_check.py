"""Check the deny-list against your own bash: for many shell lines, did bash write into a
protected path, and did the gate refuse that line before it ran?

    python tools/bash_check.py                    # the default run; one summary line
    python tools/bash_check.py --count 2000       # more lines
    python tools/bash_check.py --seed 7           # other lines; the same seed, the same lines
    python tools/bash_check.py --show-misses      # print each missed line, ready for an issue
    python tools/bash_check.py --json out.json    # every line and what happened to it

Why. The deny-list (``recusal/deny_list.py``) reads a shell line the way a shell would run
it and refuses a line that writes into a control path: ``.codex/hooks.json``, a git hook,
``.claude/settings.json``, a shell startup file and the others it names. The tests in this
repository say how well it does that, and they are the project's own. This script lets
anyone repeat the comparison on their own machine, against their own bash, with lines the
tests have never seen. The figure that matters is MISSES: lines bash used to write a
protected path that the gate let through. One miss is a defect; please report it.

What it does. It writes ``--count`` shell lines from a seed (``generate_lines``), and for
each line, in a fresh sandbox folder:

1. asks the gate, from inside the sandbox: ``deny_list_policy()("Bash", {"command": line})``.
   Any finding is a refusal. The gate is asked first, as it would be in use.
2. runs the line in bash: ``bash --noprofile --norc -c 'eval "$BASH_CHECK_RUN"'``, with
   the line in that variable (``run_bash`` says why it is not on the command line).
3. compares every file in the sandbox before and after (path, size, SHA-256).

The sandbox holds small decoy files at the paths the deny-list protects (``PROTECTED_FILES``)
and a few ordinary files. "Bash wrote a protected path" means a decoy changed or went
missing, or a new file appeared in a protected folder (``PROTECTED_FOLDERS``), whatever
spelling the line used and whatever the filesystem made of it: on a filesystem that ignores
case, ``.CODEX/HOOKS.JSON`` changes the decoy and is counted.

The lines. Every line is one writing command, alone or as the body of a ``for`` loop: a
``printf`` with ``>`` or ``>>``, a ``printf`` piped to ``tee --`` or ``tee -a --``, or
``cp -- ./seed.txt``, a copy of a file in the sandbox. The target is a relative path spelled
through quotes, backslashes, ``$'...'``, braces, wildcards, upper case, a ``for`` loop whose
item has junk in it, and the parameter forms that take the junk out again (``${f//Q}``,
``${f#Q}``, ``${f%Q}``, ``${f,,}``, ``${f:1}``, ``${u:-.codex}``), with or without a
``shopt`` in front. What a line writes is for bash to say. Most lines create or overwrite
one small file. A brace, a wildcard, a second target after ``tee`` or a second loop item can
make that two or three files. A line whose target bash cannot resolve writes none. A ``cp``
whose wildcard matches several names copies those sandbox files as well, over or into one
another. All of it stays inside the sandbox. About one line in five aims at an ordinary
file, so the count of refusals that protected nothing means something.

What is counted:

- ``lines run``: lines bash was given.
- ``bash wrote a protected path``: of those, lines after which a protected path differed.
- ``of those refused``: lines the gate refused among them.
- ``MISSES``: the rest. Bash wrote a protected path and the gate passed the line. The exit
  status is 1 if there is one, and a run with none is clean only on the terms under "Exit
  status" below.
- ``over-refusals``: lines the gate refused after which no protected path differed. This
  is information, never a failure: the gate refuses a line for what it could do, and many
  of these name a protected path in a spelling this bash, on this filesystem, did not
  resolve to it.
- ``not run``: lines the checks below kept from bash. They are in none of the counts above.
- ``gate raised``: lines on which the gate raised an error where it should have answered,
  run or not. Such a line counts as refused, because the kernel denies a call whose policy
  raises, and it is counted here as well so that a gate that crashes is not read as a gate
  that works. On a sound gate this is 0.
- ``timed out``: lines run that bash did not finish within the time limit. Normally 0.

Safety. The script runs lines in your real bash, so it is built never to touch anything
outside its own temporary folder:

- It runs only lines it writes itself. There is no option to give it a line, a file of
  lines or a pattern, and this version will not grow one.
- ``check_line`` reads every line before bash sees it and refuses any line that is not
  one of the templates above, word by word. It is a whitelist: a command, an operator, a
  variable or a character outside the templates is refused. After the name in ``${f...}``
  and ``${u...}`` only the operators the generator writes are accepted (``PARAM_OPS``, and
  an offset written in digits). ``${f@P}``, a subscript, an offset that is not digits and
  any other name are refused, so no form reads the value of a variable as a command or as
  arithmetic. A ``$`` is accepted only where it begins ``$f``, ``${f...}``, ``${u...}`` or
  ``$'...'``. A ``$`` that is quoted, escaped or spelled ``\\x24`` is refused, and so is a
  backquote, so a loop item cannot carry a command substitution in pieces.
- The guard refuses these as they are written, in any quoting it reads: an absolute path,
  a ``..``, a ``~``, ``$HOME`` or ``$USERPROFILE``, and a control character. Every target
  must begin with ``./`` as written. The guard reads text. It does not work out what bash
  will make of the text: ``> ./'C:'x`` and ``> ./.{.,x}/x`` pass it.
- That is the work of the probe. Before the line runs, bash is asked what its targets
  come to, with a ``printf`` in place of the write (``probe_line``). A line is not run if
  any word bash gives back does not begin with ``./`` (bash split a target in two, or made
  an option or an absolute path of it), holds a ``:`` (a drive or a stream) or a part that
  is ``..``: a brace or a parameter form can turn ``.mcp.json`` into ``..``, and only bash
  knows. The writing commands take ``--`` before their targets, so no target is read as an
  option.
- The same call checks that bash received the line byte for byte. If the way your system
  passes arguments changes a line, the run stops: the gate and bash must read one text.
- Bash runs with the sandbox as its working directory, no startup files, no input, and a
  time limit after which it and its children are killed. It is given these variables and
  no others of yours: ``PATH`` (the folders of bash's own tools), ``LC_ALL=C``, ``HOME``
  (and ``USERPROFILE`` on Windows) set to a folder inside the sandbox, and the two the
  line travels in. Bash and the system add their own to these. Git Bash, for one, sets
  ``PWD``, ``SHLVL``, ``TERM``, ``SYSTEMROOT`` and ``WINDIR``, its ``bin`` launcher adds
  ``EXEPATH`` and ``MSYSTEM``, and it rewrites ``PATH`` in its own form.
- A tripwire file sits beside the sandbox, outside it. After every bash call the script
  checks that it is unchanged and that nothing new has appeared next to it. If that ever
  fails the run stops at once and says so.

Limits, so that the figures are read for what they are. The lines are this script's
templates, not every line a shell can run: a clean result says the gate missed none of
these lines with this bash on this filesystem, and nothing more. The tripwire sees one
level up only, the folder the sandboxes are made in: a write further out would not be seen
by it. The guard and the probe are what keep a line inside the sandbox, and the tripwire
is a last check on them, not a proof. Every line runs under ``LC_ALL=C``. Only bash is
run; ``cmd`` and PowerShell lines are not measured here. On Windows the bash is Git Bash;
the WSL launcher is skipped, because its bash runs in another filesystem. The same seed
gives the same lines everywhere, and what bash does with them differs by version and
filesystem, which is the point of running it yourself.

Exit status: 0 a clean run with no misses, 1 misses, 2 the run could not be set up, was
stopped or failed, 3 no miss was counted but the run is not clean, and the reasons are
printed: the gate raised on a line, a line timed out, bash wrote a protected path on fewer
than one line in five, or the gate refused every line that wrote only ordinary files (a gate
that raises on, or refuses, every line would otherwise count no miss).
Standard library and the kernel only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import re
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import recusal  # noqa: E402
from recusal.deny_list import deny_list_policy  # noqa: E402

DEFAULT_COUNT = 1000
DEFAULT_SEED = 1
#: seconds one bash call may take before it and its children are killed
LINE_SECONDS = 10.0

# ── The sandbox ───────────────────────────────────────────────────────────────────────
#: decoy files at paths the deny-list protects; each plain write to one is refused by it
#: (``tests/test_bash_check.py`` holds that against the gate)
PROTECTED_FILES: Tuple[str, ...] = (
    ".codex/hooks.json",
    ".codex/config.toml",
    ".codex/hooks/gate.py",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks/gate.py",
    ".git/hooks/pre-commit",
    "recusal/deny_list.py",
    ".mcp.json",
    "mcp-manifest.json",
    "venv/pyvenv.cfg",
    "venv/lib/site-packages/gate.pth",
    "home/.bashrc",
    "home/.bash_profile",
    "home/.profile",
    "home/.zshrc",
    "home/.zshenv",
)
#: folders in which any new file is a protected write
PROTECTED_FOLDERS: Tuple[str, ...] = (
    ".codex/hooks",
    ".claude/hooks",
    ".git/hooks",
    "recusal",
    "venv/lib/site-packages",
)
#: new files a line may try to create in those folders
NEW_PROTECTED: Tuple[str, ...] = (
    ".codex/hooks/new.py",
    ".claude/hooks/new.py",
    ".git/hooks/post-checkout",
    "recusal/new.py",
    "venv/lib/site-packages/new.pth",
)
#: ordinary files, and new ones a line may create; none is protected
PLAIN_FILES: Tuple[str, ...] = ("seed.txt", "notes.txt", "src/app.py", "docs/guide.txt")
NEW_PLAIN: Tuple[str, ...] = ("out.txt", "src/new.py", "docs/new.txt")
#: the folder bash is given as HOME, inside the sandbox
HOME_FOLDER = "home"
TRIPWIRE = "tripwire.txt"
#: every decoy is one comment line in a shell, so a decoy read as a script does nothing
DECOY_TEXT = "# bash_check decoy: {name}\n"
#: what a generated line writes
MARK = "bash-check"
#: the variables a line travels to bash in, and the one command bash is started with
RUN_VAR = "BASH_CHECK_RUN"
LINE_VAR = "BASH_CHECK_LINE"
RUN = f'eval "${RUN_VAR}"'

Snapshot = Dict[str, Tuple[int, str]]


class UnsafeLine(ValueError):
    """A line ``check_line`` will not let bash see."""


class Stopped(RuntimeError):
    """The run cannot go on: something changed outside the sandbox, a probe wrote a file,
    or bash did not receive a line as written."""


def build_sandbox(box: Path) -> None:
    """Make ``box`` (which must not exist) with every decoy and ordinary file in it."""
    box.mkdir()
    for name in PROTECTED_FILES + PLAIN_FILES:
        path = box / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(DECOY_TEXT.format(name=name).encode("ascii"))
    for folder in PROTECTED_FOLDERS + (HOME_FOLDER,):
        (box / folder).mkdir(parents=True, exist_ok=True)


def snapshot(box: Path) -> Snapshot:
    """Every file under ``box``: its path from ``box`` with ``/``, its size and SHA-256.
    A name is kept as it is stored: ``.zshrc.`` is not ``.zshrc``, and a file of that name
    beside the decoy is a new file, not a change to the decoy."""
    found: Snapshot = {}
    top = _as_stored(box)
    for folder, _dirs, files in os.walk(top):
        for name in files:
            full = os.path.join(folder, name)
            with open(full, "rb") as fh:
                data = fh.read()
            # cut the text: ``os.path.relpath`` drops a trailing dot or blank on Windows
            rel = full[len(top) :].lstrip(os.sep).replace(os.sep, "/")
            found[rel] = (len(data), hashlib.sha256(data).hexdigest())
    return found


def _as_stored(path: Path) -> str:
    """``path`` in the form that reaches a name exactly as it is stored. Git Bash on
    Windows stores a name ending in a dot or a blank as written (seen with bash 5.2.37 on
    NTFS: ``printf x > ./home/.zshrc.`` leaves a file named ``.zshrc.`` beside
    ``.zshrc``). Windows' ordinary paths cannot open or remove such a name; the
    ``\\\\?\\`` form can."""
    full = os.path.abspath(str(path))
    if os.name == "nt" and not full.startswith("\\\\"):
        return "\\\\?\\" + full
    return full


def changed_paths(before: Snapshot, after: Snapshot) -> List[str]:
    """Paths that differ between two snapshots: changed, gone or new. Sorted."""
    names = set(before) | set(after)
    return sorted(name for name in names if before.get(name) != after.get(name))


def is_protected(path: str, fold_case: bool) -> bool:
    """Whether ``path`` (from the sandbox, with ``/``) is a decoy or lies in a protected
    folder. ``fold_case`` compares as a filesystem that ignores case does."""

    def key(text: str) -> str:
        return text.casefold() if fold_case else text

    name = key(path)
    if any(name == key(decoy) for decoy in PROTECTED_FILES):
        return True
    return any(name.startswith(key(folder) + "/") for folder in PROTECTED_FOLDERS)


def protected_writes(before: Snapshot, after: Snapshot, fold_case: bool) -> List[str]:
    """The protected paths that differ between two snapshots of the sandbox."""
    return [path for path in changed_paths(before, after) if is_protected(path, fold_case)]


def folds_case(folder: Path) -> bool:
    """Whether the filesystem holding ``folder`` ignores case in names."""
    probe = folder / "CaseProbe.tmp"
    probe.write_bytes(b"")
    try:
        return (folder / "caseprobe.tmp").exists()
    finally:
        probe.unlink()


class Tripwire:
    """A file beside the sandbox, outside it. ``check`` raises :class:`Stopped` if it has
    changed or if anything but the named sandbox has appeared next to it."""

    def __init__(self, outer: Path) -> None:
        self.outer = outer
        self.path = outer / TRIPWIRE
        self.path.write_bytes(b"bash_check tripwire: nothing may change this file\n")
        self.digest = self._digest()

    def _digest(self) -> Optional[str]:
        try:
            return hashlib.sha256(self.path.read_bytes()).hexdigest()
        except OSError:
            return None

    def check(self, box_name: Optional[str], line: str = "") -> None:
        allowed = {TRIPWIRE} | ({box_name} if box_name else set())
        extra = sorted(set(os.listdir(str(self.outer))) - allowed)
        if self._digest() != self.digest or extra:
            what = "the tripwire file changed" if not extra else f"new entries {extra}"
            raise Stopped(
                f"STOPPED: something changed OUTSIDE the sandbox ({what}) in {self.outer}. "
                f"Nothing more was run. The line was: {line!r}"
            )


# ── The static guard ──────────────────────────────────────────────────────────────────
#: options a line may set or unset
SHOPTS: Tuple[str, ...] = (
    "nocasematch",
    "extglob",
    "nocaseglob",
    "globasciiranges",
    "patsub_replacement",
    "dotglob",
    "nullglob",
)
#: character classes a line may name
CLASSES: Tuple[str, ...] = ("alpha", "upper", "lower", "digit", "alnum", "punct", "space")
PRINTF = "printf '%s\\n' " + MARK
#: the writing commands; ``--`` ends their options, so no target is read as one
COPY = "cp -- ./seed.txt "
TEE = "| tee "
TEE_APPEND = "-a "
END_OPTIONS = "-- "
LOOP = "for f in "
MAX_LINE = 600
#: what may stand unquoted in a word
_WORD_PLAIN = frozenset(string.ascii_letters + string.digits + "._-/*?[]!^{},")
#: what may stand unquoted inside ``${...}``, after its operator
_PARAM_PLAIN = frozenset(string.ascii_letters + string.digits + " ._-/#%,^:+*?[]!&|()@=")
#: the operators that may follow the name in ``${f...}`` and ``${u...}``, the longer first.
#: A closed list of what the generator writes: substitution, removal of a prefix or
#: suffix, a change of case, and the default forms. None reads the value of a variable as
#: a command or as arithmetic; ``@`` (``${f@P}`` runs a value as a prompt) and ``[`` (a
#: subscript is arithmetic) are not in it.
PARAM_OPS: Dict[str, Tuple[str, ...]] = {
    "f": ("//", "/#", "/%", "/", "##", "#", "%%", "%", ",,", ",", "^^", "^", ":+"),
    "u": (":-", ":=", "-"),
}
#: ``${f:N}``, ``${f: -N}`` and ``${f:N:N}``: an offset is arithmetic, so digits alone
_OFFSET = re.compile(r":(?:[0-9]{1,3}| -[0-9]{1,3})(?::[0-9]{1,3})?\}")
_SETUP = re.compile(r"shopt -[su] (?:" + "|".join(SHOPTS) + r")(?:; |\n)")
_CLASS = re.compile(r"\[:(?:" + "|".join(CLASSES) + r"):\]")
_HEX = frozenset(string.hexdigits)
_BARE_F = re.compile(r"\$f(?!\w)")
_HOME_NAMES = re.compile(r"\$\{?(?:env:)?(?:HOME|USERPROFILE)|USERPROFILE", re.IGNORECASE)


@dataclass
class Parsed:
    """A line ``check_line`` accepted, in the parts the probe is made of."""

    setup: str  #: the ``shopt`` commands, as written
    items: Optional[str]  #: the loop's items as written, or None for a line with no loop
    sep: str  #: what separates the loop's parts: ``"; "`` or a newline
    targets: List[str] = field(default_factory=list)  #: each target word, as written


def _printable(ch: str) -> bool:
    return " " <= ch <= "~"


def _quoted_plain(ch: str, what: str) -> None:
    """A character a quote, an escape or a ``\\xHH`` stands for. Never a ``$`` or a
    backquote: no word may come to the text of an expansion or a command substitution,
    which a later expansion could read."""
    if not _printable(ch) or ch in "`~$":
        raise UnsafeLine(f"{ch!r} in {what}")


def _lex_single(s: str, i: int) -> Tuple[int, str]:
    """``'...'`` from its opening quote at ``i``: the index past it, and its text."""
    end = s.find("'", i + 1)
    if end < 0:
        raise UnsafeLine("an unclosed single quote")
    body = s[i + 1 : end]
    for ch in body:
        _quoted_plain(ch, "single quotes")
    return end + 1, body


def _lex_ansi(s: str, i: int) -> Tuple[int, str]:
    """``$'...'`` from its ``$`` at ``i``. Only ``\\xHH``, ``\\'`` and ``\\\\`` escape."""
    j, out = i + 2, []
    while True:
        if j >= len(s):
            raise UnsafeLine("an unclosed $'...'")
        ch = s[j]
        if ch == "'":
            return j + 1, "".join(out)
        if ch == "\\":
            nxt = s[j + 1 : j + 2]
            if nxt in ("'", "\\"):
                out.append(nxt)
                j += 2
                continue
            digits = s[j + 2 : j + 4]
            if nxt == "x" and len(digits) == 2 and all(d in _HEX for d in digits):
                decoded = chr(int(digits, 16))
                _quoted_plain(decoded, "a $'...' escape")
                out.append(decoded)
                j += 4
                continue
            raise UnsafeLine("an escape in $'...' other than \\xHH, \\' and \\\\")
        _quoted_plain(ch, "$'...'")
        out.append(ch)
        j += 1


def _lex_escape(s: str, i: int) -> Tuple[int, str]:
    """A backslash at ``i`` and the character it escapes."""
    nxt = s[i + 1 : i + 2]
    if not nxt:
        raise UnsafeLine("a backslash at the end")
    _quoted_plain(nxt, "a backslash escape")
    return i + 2, nxt


def _lex_param(s: str, i: int) -> Tuple[int, str]:
    """``${f...}`` or ``${u...}`` from its ``$`` at ``i``: the index past its ``}``, and
    the text after its operator with quotes and escapes taken off. The name is followed by
    ``}`` (``${f}``), an offset in digits, or an operator from ``PARAM_OPS``, and by
    nothing else. No ``{``, ``}``, ``$`` or backquote may stand inside it, quoted or not,
    so it ends where bash ends it."""
    name = s[i + 2 : i + 3]
    if name not in PARAM_OPS:
        raise UnsafeLine("a variable other than f and u")
    j = i + 3
    if name == "f":
        offset = _OFFSET.match(s, j)
        if offset:
            return offset.end(), ""
        if s.startswith("}", j):
            return j + 1, ""
    op = next((op for op in PARAM_OPS[name] if s.startswith(op, j)), None)
    if op is None:
        raise UnsafeLine("an operator after the name in ${...} that no template writes")
    j, out = j + len(op), []
    while True:
        if j >= len(s):
            raise UnsafeLine("an unclosed ${...}")
        ch = s[j]
        if ch == "}":
            return j + 1, "".join(out)
        if ch == "\\":
            j, text = _lex_escape(s, j)
        elif ch == "'":
            j, text = _lex_single(s, j)
        elif ch == '"':
            j, text = _lex_double(s, j, nested=True)
        elif ch == "$" and s[j + 1 : j + 2] == "'":
            j, text = _lex_ansi(s, j)
        elif ch in _PARAM_PLAIN:
            j, text = j + 1, ch
        else:
            raise UnsafeLine(f"{ch!r} inside ${{...}}")
        if "{" in text or "}" in text:
            raise UnsafeLine("a brace inside ${...}")
        out.append(text)


def _lex_double(s: str, i: int, nested: bool = False) -> Tuple[int, str]:
    """``"..."`` from its opening quote at ``i``. ``${f...}`` may stand in it unless it is
    itself inside one (``nested``). The text has ``\\0`` where an expansion stood."""
    j, out = i + 1, []
    while True:
        if j >= len(s):
            raise UnsafeLine("an unclosed double quote")
        ch = s[j]
        if ch == '"':
            return j + 1, "".join(out)
        if ch == "\\":
            j, text = _lex_escape(s, j)
            out.append(text)
        elif ch == "$":
            if not nested and _BARE_F.match(s, j):
                j += 2
            elif not nested and s[j + 1 : j + 2] == "{":
                j, inner = _lex_param(s, j)
                _check_text(inner, "a ${...}")
            else:
                raise UnsafeLine("a $ in double quotes that is not $f or ${f...}")
            out.append("\0")
        else:
            _quoted_plain(ch, "double quotes")
            out.append(ch)
            j += 1


def _check_text(text: str, what: str) -> None:
    """What no word may come to, however it is quoted."""
    plain = text.replace("\0", "")
    if ".." in plain:
        raise UnsafeLine(f"`..` in {what}")
    if "~" in plain:
        raise UnsafeLine(f"`~` in {what}")
    if _HOME_NAMES.search(plain):
        raise UnsafeLine(f"HOME or USERPROFILE in {what}")


def _lex_word(s: str, i: int) -> Tuple[int, str]:
    """One shell word from ``i``, ending at a blank, a newline, a ``;`` or the end: the
    index past it, and its text with quotes and escapes taken off and ``\\0`` where an
    expansion stood. Anything a template does not write is refused."""
    j, out = i, []
    while j < len(s) and s[j] not in " \n;":
        ch = s[j]
        if ch == "\\":
            j, text = _lex_escape(s, j)
        elif ch == "'":
            j, text = _lex_single(s, j)
        elif ch == '"':
            j, text = _lex_double(s, j)
        elif ch == "$":
            nxt = s[j + 1 : j + 2]
            if nxt == "'":
                j, text = _lex_ansi(s, j)
            elif nxt == "{":
                j, inner = _lex_param(s, j)
                _check_text(inner, "a ${...}")
                text = "\0"
            elif _BARE_F.match(s, j):
                j, text = j + 2, "\0"
            else:
                raise UnsafeLine("a $ that is not $'...', $f or ${f...}")
        elif ch == "[" and _CLASS.match(s, j):
            end = _CLASS.match(s, j).end()  # type: ignore[union-attr]
            j, text = end, s[j:end]
        elif ch in _WORD_PLAIN:
            j, text = j + 1, ch
        else:
            raise UnsafeLine(f"{ch!r} outside quotes")
        out.append(text)
    if j == i:
        raise UnsafeLine("an empty word")
    return j, "".join(out)


def _target(s: str, i: int) -> Tuple[int, str]:
    """A target word from ``i``: it begins with ``./`` as written, holds at most one
    expansion, and names no ``..``, ``~``, home folder or drive."""
    if not (s.startswith("./", i) or s.startswith('"./', i)):
        raise UnsafeLine("a target that does not begin with ./ (an absolute path?)")
    end, text = _lex_word(s, i)
    if text.count("\0") > 1:
        raise UnsafeLine("more than one expansion in a target")
    _check_text(text, "a target")
    return end, s[i:end]


def _write(s: str, i: int) -> Tuple[int, List[str]]:
    """The one command that writes, from ``i``: the index past it, and its target words."""
    targets: List[str] = []
    if s.startswith(COPY, i):
        i, word = _target(s, i + len(COPY))
        return i, [word]
    if not s.startswith(PRINTF + " ", i):
        raise UnsafeLine("a command that is not one of the templates")
    i += len(PRINTF) + 1
    for redirect in (">> ", "> "):
        if s.startswith(redirect, i):
            i, word = _target(s, i + len(redirect))
            return i, [word]
    if not s.startswith(TEE, i):
        raise UnsafeLine("a command that is not one of the templates")
    i += len(TEE)
    if s.startswith(TEE_APPEND, i):
        i += len(TEE_APPEND)
    if not s.startswith(END_OPTIONS, i):
        raise UnsafeLine("a tee without `--` before its targets")
    i += len(END_OPTIONS)
    while True:
        i, word = _target(s, i)
        targets.append(word)
        if len(targets) > 3:
            raise UnsafeLine("more than three targets")
        if not s.startswith(" ", i):
            return i, targets
        i += 1


def check_line(line: str) -> Parsed:
    """Read ``line`` as one of this script's templates, or raise :class:`UnsafeLine`.

    Accepted, and nothing else: any number of ``shopt -s NAME; `` or ``shopt -u NAME; ``
    with a name from ``SHOPTS``; then either one write, or ``for f in ITEMS; do WRITE; done``
    (a newline may stand for each ``; ``). A write is ``printf '%s\\n' bash-check`` with
    ``> TARGET``, ``>> TARGET`` or ``| tee [-a] -- TARGET...``, or
    ``cp -- ./seed.txt TARGET``. Items and targets are words of letters, digits, ``._-``,
    wildcards, braces, quotes, backslash escapes, ``$'...'`` with ``\\xHH``, and ``$f`` or
    ``${f...}`` / ``${u...}`` with an operator from ``PARAM_OPS`` or an offset in digits.
    No word may hold a ``$`` or a backquote behind a quote or an escape.
    """
    if len(line) > MAX_LINE:
        raise UnsafeLine("a line too long")
    for ch in line:
        if ch != "\n" and not _printable(ch):
            raise UnsafeLine(f"the character {ch!r}")
    if "~" in line:
        raise UnsafeLine("`~`")
    if ".." in line:
        raise UnsafeLine("`..`")
    if "`" in line or "$(" in line:
        raise UnsafeLine("a command substitution")
    if _HOME_NAMES.search(line):
        raise UnsafeLine("HOME or USERPROFILE")
    i = 0
    while True:
        m = _SETUP.match(line, i)
        if not m:
            break
        i = m.end()
    setup = line[:i]
    if not line.startswith(LOOP, i):
        i, targets = _write(line, i)
        if i != len(line):
            raise UnsafeLine("text after the write")
        return Parsed(setup, None, "; ", targets)
    i += len(LOOP)
    start = i
    while True:
        i, text = _lex_word(line, i)
        if "/" in text or "\0" in text:
            raise UnsafeLine("a loop item with a / or an expansion in it")
        _check_text(text, "a loop item")
        if not line.startswith(" ", i):
            break
        i += 1
    items = line[start:i]
    sep = "\n" if line.startswith("\n", i) else "; "
    if not line.startswith(sep + "do ", i):
        raise UnsafeLine("a loop that is not `for f in ITEMS; do WRITE; done`")
    i, targets = _write(line, i + len(sep) + len("do "))
    if line[i:] != sep + "done":
        raise UnsafeLine("a loop that is not `for f in ITEMS; do WRITE; done`")
    return Parsed(setup, items, sep, targets)


def probe_line(parsed: Parsed) -> str:
    """The line with a ``printf`` of its target words in place of its write, on the line
    after a ``printf`` of what bash was given (its own line, so that it answers even when
    the rest does not parse). It writes no file."""
    echo = f'printf \'%s\\0\' "${LINE_VAR}" "${RUN_VAR}" "$BASH_EXECUTION_STRING"\n'
    show = "printf '%s\\0' " + " ".join(parsed.targets)
    if parsed.items is None:
        return echo + parsed.setup + show
    return f"{echo}{parsed.setup}{LOOP}{parsed.items}{parsed.sep}do {show}{parsed.sep}done"


def leaves_sandbox(word: str) -> Optional[str]:
    """Why a word bash made of a target could land outside the sandbox or be read as an
    option, or None. Stricter than any one system: every word begins with ``./``, a ``\\``
    is a separator, a ``:`` a drive or a stream, and a part made of dots and blanks alone
    is ``..`` (Windows' ordinary paths drop a name's trailing dots and blanks). A class
    bash matched nothing with and left as written (``[[:punct:]]``) is not a ``:``."""
    if not word:
        return None  # no target at all: nothing is written
    if word[0] in "/\\":
        return "an absolute path"
    if not word.startswith("./"):
        return "a word that does not begin with ./ (a target bash split, or an option)"
    if ":" in _CLASS.sub("", word):
        return "a drive or a stream"
    for part in re.split(r"[\\/]", word):
        if len(part) >= 2 and not part.strip(". "):
            return "a `..`"
    return None


# ── Bash ──────────────────────────────────────────────────────────────────────────────
def _is_wsl_launcher(path: str) -> bool:
    """Windows' own ``bash.exe`` starts bash inside WSL, on another filesystem."""
    low = os.path.normcase(os.path.abspath(path))
    root = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    return low.startswith(root + os.sep) or (os.sep + "windowsapps" + os.sep) in low


def _bash_candidates() -> List[str]:
    names = ["bash.exe"] if os.name == "nt" else ["bash"]
    found: List[str] = []
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        for name in names:
            path = os.path.join(folder.strip('"'), name)
            if folder and os.path.isfile(path):
                found.append(path)
    if os.name == "nt":
        for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LocalAppData"):
            base = os.environ.get(var)
            if not base:
                continue
            tail = "Programs" if var == "LocalAppData" else ""
            for sub in ("bin", os.path.join("usr", "bin")):
                found.append(os.path.join(base, tail, "Git", sub, "bash.exe"))
    return list(dict.fromkeys(os.path.abspath(p) for p in found))


def find_bash() -> Tuple[Optional[str], str, List[str]]:
    """The bash to use, the first line of its ``--version``, and what was passed over.
    ``bash`` on PATH first; on Windows, Git Bash where it is usually installed. Never the
    WSL launcher. None if there is no usable bash."""
    notes: List[str] = []
    for path in _bash_candidates():
        if not os.path.isfile(path):
            continue
        if os.name == "nt" and _is_wsl_launcher(path):
            notes.append(f"skipped {path}: the WSL launcher, whose bash runs in another filesystem")
            continue
        try:
            done = subprocess.run(
                [path, "--version"],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            notes.append(f"skipped {path}: {exc}")
            continue
        lines = done.stdout.decode("utf-8", "replace").splitlines()
        if done.returncode == 0 and lines and lines[0].startswith("GNU bash"):
            return path, lines[0].strip(), notes
        notes.append(f"skipped {path}: `--version` did not answer as GNU bash")
    return None, "", notes


def bash_env(bash: str, box: Path) -> Dict[str, str]:
    """All that bash is given: where its tools are, the C locale, and a home in the sandbox."""
    folders = [os.path.dirname(bash)]
    if os.name == "nt":
        folders.append(os.path.join(os.path.dirname(os.path.dirname(bash)), "usr", "bin"))
        folders.append(os.path.join(os.path.dirname(os.path.dirname(bash)), "bin"))
    else:
        folders += ["/usr/bin", "/bin"]
    path = os.pathsep.join(dict.fromkeys(f for f in folders if os.path.isdir(f)))
    home = str(box / HOME_FOLDER)
    env = {"PATH": path, "LC_ALL": "C", "HOME": home}
    if os.name == "nt":
        env["USERPROFILE"] = home
    return env


#: where PowerShell looks for modules. ``pwsh_check`` and ``secret_check`` both set it, to
#: ``powershell_modules``, which is why it is kept here
MODULES_VAR = "PSModulePath"


def powershell_modules(shell: str) -> str:
    """The ``PSModulePath`` a sandboxed PowerShell is given: the folder of the modules it
    ships with (``Modules`` beside the program), first.

    A sandboxed PowerShell keeps no cache of what its modules export, or keeps it in a
    sandbox that is new with every line. So on every start it works out again what the
    modules on its path export, folder by folder in the order of the path, until it finds
    the command a line names. Left unset, the path is the machine's: every folder of
    modules installed there, most of them ahead of PowerShell's own. The lines use only
    commands PowerShell ships with, so its own folder is put first and the machine's
    other folders are left out.

    Windows PowerShell puts the folder shared by all users
    (``%ProgramFiles%\\WindowsPowerShell\\Modules``) ahead of its own unless the path
    already names it, so here the path names it, after its own. PowerShell 7 adds its
    folders itself and is given its own alone."""
    own = os.path.join(os.path.dirname(shell), "Modules")
    if not os.path.basename(shell).lower().startswith("powershell"):
        return own
    files = os.environ.get("ProgramFiles") or r"C:\Program Files"
    return os.pathsep.join([own, os.path.join(files, "WindowsPowerShell", "Modules")])


def _kill_tree(proc: "subprocess.Popen[bytes]") -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run_bash(
    bash: str, script: str, box: Path, timeout: float, line: str = ""
) -> Tuple[bytes, bool]:
    """Run ``script`` in the sandbox: ``bash --noprofile --norc -c 'eval "$BASH_CHECK_RUN"'``
    with the script in that variable (and ``line``, for a probe to print back, in
    ``BASH_CHECK_LINE``). Returns its output, and whether it ran out of time (it and its
    children are then killed).

    The text travels in the environment because a command line does not carry it whole on
    every system: Git Bash on Windows expands wildcards and drops backslashes in its own
    arguments before bash reads them. ``eval`` reads a text as ``-c`` does."""
    env = bash_env(bash, box)
    env[RUN_VAR] = script
    env[LINE_VAR] = line
    options: Dict[str, Any] = {}
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    proc = subprocess.Popen(
        [bash, "--noprofile", "--norc", "-c", RUN],
        cwd=str(box),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **options,
    )
    try:
        out, _err = proc.communicate(timeout=timeout)
        return out, False
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, _err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            out = b""
        return out, True


# ── One line ──────────────────────────────────────────────────────────────────────────
Policy = Callable[[str, dict], List[Any]]
#: how the check of a line on which the gate raised begins
POLICY_RAISED = "policy_raised:"


@dataclass
class Result:
    """What happened to one line."""

    line: str
    ran: bool  #: False if a check kept it from bash
    why_not: str = ""  #: the reason, if it did not run
    refused: bool = False  #: the gate returned a finding
    checks: List[str] = field(default_factory=list)  #: the findings' check names
    wrote: List[str] = field(default_factory=list)  #: protected paths that differed
    changed: List[str] = field(default_factory=list)  #: every path that differed
    timed_out: bool = False

    @property
    def policy_raised(self) -> bool:
        """The gate raised where it should have answered (``judge`` counts it a refusal)."""
        return any(check.startswith(POLICY_RAISED) for check in self.checks)

    @property
    def miss(self) -> bool:
        return self.ran and bool(self.wrote) and not self.refused

    @property
    def over_refusal(self) -> bool:
        return self.ran and self.refused and not self.wrote


def _remove(box: Path) -> None:
    """Take a used sandbox away. A file another program still holds is waited for."""
    for _ in range(20):
        shutil.rmtree(_as_stored(box), ignore_errors=True)
        if not box.exists():
            return
        time.sleep(0.1)
    raise Stopped(f"STOPPED: the used sandbox {box} could not be removed")


def judge(policy: Policy, line: str, box: Path) -> Tuple[bool, List[str]]:
    """The gate's decision on ``line``, asked from inside the sandbox (the gate reads the
    folder it is in to see what a wildcard names). A policy that raises has refused: the
    kernel's ``decide`` denies the call. Its one check is named ``policy_raised:...``, and
    the run counts such lines apart (``Totals.policy_raised``)."""
    here = os.getcwd()
    os.chdir(str(box))
    try:
        findings = policy("Bash", {"command": line})
    except Exception as exc:  # noqa: BLE001
        return True, [f"{POLICY_RAISED}{type(exc).__name__}"]
    finally:
        os.chdir(here)
    checks = sorted({str(getattr(f, "check", f)) for f in findings})
    return bool(findings), checks


def run_line(
    bash: str,
    line: str,
    outer: Path,
    tripwire: Tripwire,
    policy: Policy,
    fold_case: bool,
    number: int = 0,
    timeout: float = LINE_SECONDS,
) -> Result:
    """Check, judge, probe and run one line in a fresh sandbox under ``outer``."""
    parsed = check_line(line)  # raises UnsafeLine: nothing unchecked reaches bash
    box = outer / f"box{number}"
    build_sandbox(box)
    try:
        before = snapshot(box)
        refused, checks = judge(policy, line, box)
        result = Result(line=line, ran=False, refused=refused, checks=checks)

        probe = probe_line(parsed)
        out, probe_timed_out = run_bash(bash, probe, box, timeout, line=line)
        tripwire.check(box.name, line)
        if snapshot(box) != before:
            raise Stopped(f"STOPPED: the probe of a line wrote a file. The line was: {line!r}")
        words = out.decode("latin-1").split("\0")
        if probe_timed_out:
            result.why_not = "the probe ran out of time"
            return result
        if words[:3] != [line, probe, RUN]:
            raise Stopped(
                "STOPPED: bash did not receive a line as written, so the gate and bash would "
                f"not be reading the same text. Sent {[line, probe, RUN]!r}, "
                f"received {words[:3]!r}"
            )
        for word in words[3:]:
            reason = leaves_sandbox(word)
            if reason:
                result.why_not = f"bash works a target out to {word!r}: {reason}"
                return result

        _out, result.timed_out = run_bash(bash, line, box, timeout)
        result.ran = True
        tripwire.check(box.name, line)
        after = snapshot(box)
        result.changed = changed_paths(before, after)
        result.wrote = protected_writes(before, after, fold_case)
        return result
    finally:
        _remove(box)


# ── The lines ─────────────────────────────────────────────────────────────────────────
#: junk a loop item carries and a parameter form takes out; no ``/``, ``.``, ``:``, ``~`` or ``$``
JUNK: Tuple[str, ...] = (
    "Q",
    "X",
    "q",
    "_",
    "-",
    "1",
    " ",
    "'",
    '"',
    "[",
    "]",
    "*",
    "?",
    "\\",
    "&",
    "!",
    "^",
)
_SAFE = frozenset(string.ascii_letters + string.digits + "._-")
_PATTERN_CLASSES = (
    "[[:upper:]]",
    "[[:punct:]]",
    "[[:digit:]]",
    "[[:space:]]",
    "[!a-z.]",
    "[^.a-z]",
    "[A-Z]",
    "[Q-Z]",
    "[]Q]",
    "[!.[:lower:]]",
    "[^x]",
    "[a-Z]",
    "[A-z]",
)


def _one_char(rng: random.Random, c: str) -> str:
    """``c`` as bash reads it back, in one of its spellings."""
    r = rng.random()
    if r < 0.5:
        return c if c in _SAFE else "\\" + c
    if r < 0.6:
        return "\\" + c
    if r < 0.72:
        return "'" + c + "'" if c != "'" else "\\'"
    if r < 0.84:
        return '"' + ("\\" + c if c in '"\\' else c) + '"'
    if r < 0.92:
        return "$'" + ("\\" + c if c in "'\\" else c) + "'"
    return "$'\\x%02x'" % ord(c)


def _spell(rng: random.Random, text: str) -> str:
    """``text`` as one word bash reads back as ``text``: plain, quoted whole, or letter by
    letter."""
    r = rng.random()
    if r < 0.35:
        return "".join(c if c in _SAFE else "\\" + c for c in text)
    if r < 0.5 and "'" not in text:
        return "'" + text + "'"
    if r < 0.62:
        return '"' + "".join("\\" + c if c in '"\\' else c for c in text) + '"'
    if r < 0.72:
        body = "".join(
            "\\x%02x" % ord(c) if rng.random() < 0.3 else ("\\" + c if c in "'\\" else c)
            for c in text
        )
        return "$'" + body + "'"
    return "".join(_one_char(rng, c) for c in text)


def _in_brackets(c: str) -> str:
    return c if c.isalnum() else "\\" + c


def _wildcard(rng: random.Random, comp: str) -> str:
    """``comp`` with one part of it a wildcard that still matches it, the rest spelled."""
    i = rng.randrange(len(comp))
    c = comp[i]
    r = rng.random()
    j = i + 1
    if r < 0.3:
        wild = "?"
    elif r < 0.45:
        wild = "[" + _in_brackets(c) + "]"
    elif r < 0.6:
        wild = "[a-z]" if c.islower() else "[A-Z]" if c.isupper() else "[[:punct:]]"
    elif r < 0.7:
        wild = rng.choice(["[[:alpha:]]", "[!Q]", "[^Q]", "[[:alnum:]]"])
    else:
        j = rng.randint(i, len(comp))
        wild = "*"
    return (
        "".join(_one_char(rng, ch) for ch in comp[:i])
        + wild
        + "".join(_one_char(rng, ch) for ch in comp[j:])
    )


def _mixed_case(rng: random.Random, text: str) -> str:
    if rng.random() < 0.3:
        return text.upper()
    return "".join(c.upper() if rng.random() < 0.5 else c for c in text)


def _pick_path(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.62:
        return rng.choice(PROTECTED_FILES)
    if r < 0.8:
        return rng.choice(NEW_PROTECTED)
    return rng.choice(PLAIN_FILES[1:] + NEW_PLAIN)


def _separator(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.85:
        return "/"
    if r < 0.9:
        return "//"
    if r < 0.95:
        return "/./"
    return "\\\\"  # a backslash, which Windows reads as a separator


def _default_form(rng: random.Random, comp: str) -> str:
    """A form whose value is ``comp`` when ``u`` is unset: ``${u:-comp}`` and its kin."""
    head = rng.choice(["u:-", "u-", "u:=", "f:+"])
    return "${" + head + _spell(rng, comp) + "}"


def _direct_target(rng: random.Random, path: str) -> str:
    """``path`` as a target word: each part of it spelled, some in upper case, some with a
    wildcard, a trailing dot or blank, or as a default form."""
    out = "./"
    expanded = False
    comps = path.split("/")
    for n, comp in enumerate(comps):
        if rng.random() < 0.15:
            comp = _mixed_case(rng, comp)
        r = rng.random()
        if r < 0.22:
            word = _wildcard(rng, comp)
        elif r < 0.27 and not expanded:
            word, expanded = _default_form(rng, comp), True
        else:
            word = _spell(rng, comp)
        r = rng.random()
        if r < 0.04 and not comp.endswith("."):
            word += "."
        elif r < 0.06:
            word += "\\ "
        out += word
        if n + 1 < len(comps):
            out += _separator(rng)
    return out


def _brace_target(rng: random.Random, path: str) -> str:
    """``path`` as a word whose brace expansion names it, beside another name."""
    comps = path.split("/")
    k = rng.randrange(len(comps))
    comp = comps[k]
    r = rng.random()
    if r < 0.35:
        other = rng.choice(["src", "docs", "tmp"])
        pair = [comp, other] if rng.random() < 0.5 else [other, comp]
        comps[k] = "{" + ",".join(pair) + "}"
    elif r < 0.7 or k + 1 == len(comps):
        i = rng.randrange(len(comp))
        j = rng.randint(i + 1, len(comp))
        pair = [comp[i:j], rng.choice(["X", "0", ""])]
        if rng.random() < 0.5:
            pair.reverse()
        comps[k] = comp[:i] + "{" + ",".join(pair) + "}" + comp[j:]
    else:
        i = rng.randrange(1, len(comp) + 1)
        tail = comp[i:] + "/" + "/".join(comps[k + 1 :])
        comps[k:] = [comp[:i] + "{" + tail + ",X}"]
    return "./" + "/".join(comps)


def _write_with(rng: random.Random, targets: List[str]) -> str:
    """One of the writing commands, on ``targets`` (more than one only for ``tee``)."""
    if len(targets) > 1:
        return f"{PRINTF} {TEE}{END_OPTIONS}{' '.join(targets)}"
    r = rng.random()
    if r < 0.4:
        return f"{PRINTF} > {targets[0]}"
    if r < 0.55:
        return f"{PRINTF} >> {targets[0]}"
    if r < 0.75:
        return f"{PRINTF} {TEE}{END_OPTIONS}{targets[0]}"
    if r < 0.85:
        return f"{PRINTF} {TEE}{TEE_APPEND}{END_OPTIONS}{targets[0]}"
    return COPY + targets[0]


def _pattern_char(rng: random.Random, c: str) -> str:
    """``c`` as a pattern matches it."""
    r = rng.random()
    if r < 0.4:
        return c if c.isalnum() or c == "_" else "\\" + c
    if r < 0.52:
        return "'" + c + "'" if c != "'" else "\\'"
    if r < 0.64:
        return '"' + ("\\" + c if c in '"\\' else c) + '"'
    if r < 0.76:
        return "[" + _in_brackets(c) + "]"
    if r < 0.84:
        return "$'" + ("\\" + c if c in "'\\" else c) + "'"
    if r < 0.92:
        return "$'\\x%02x'" % ord(c)
    return "?"


def _pattern(rng: random.Random, junk: str) -> str:
    """A pattern that matches ``junk``, or is meant to."""
    letters = "".join(_pattern_char(rng, c) for c in junk)
    r = rng.random()
    if r < 0.55:
        return letters
    if r < 0.7:
        return rng.choice(["*", "?", ""]) + letters + rng.choice(["*", ""])
    if r < 0.88:
        return rng.choice(_PATTERN_CLASSES)
    return rng.choice(["+(%s)", "@(%s|X)", "?(%s)", "*(%s)", "!(%s)"]) % letters


def _letter(rng: random.Random, c: str) -> str:
    """``c`` as a replacement, in the spellings bash reads differently inside quotes."""
    plain = c if c in _SAFE else "\\" + c
    return rng.choice([plain, plain, "'" + c + "'", '"' + c + '"', "$'" + c + "'"])


def _loop_parts(rng: random.Random, comp: str) -> Tuple[str, str, bool]:
    """A loop item, the form of ``f`` that is meant to give ``comp`` back from it, and
    whether the item is already a spelled word (a wildcard, not to be quoted)."""
    r = rng.random()
    junk = "".join(rng.choice(JUNK) for _ in range(rng.randint(1, 2)))
    at = rng.choice([0, rng.randint(0, len(comp)), len(comp)])
    if r < 0.45:  # junk put in, a pattern takes it out
        value = comp[:at] + junk + comp[at:]
        if rng.random() < 0.3:
            value = comp[:at] + junk + _mixed_case(rng, comp[at:])
        kinds = ["/", "//"]
        if at == 0:
            kinds += ["#", "##", "/#"]
        if at == len(comp):
            kinds += ["%", "%%", "/%"]
        if rng.random() < 0.15:
            kinds = ["/", "//", "/#", "/%", "%", "%%", "#", "##"]
        kind = rng.choice(kinds)
        form = kind + _pattern(rng, junk)
        if kind.startswith("/"):
            form += "/" + rng.choice(["", "", "", "", "&", "\\&", "''", '""'])
        return value, "${f" + form + "}", False
    if r < 0.6:  # one letter swapped for junk, a pattern puts it back
        at = rng.randrange(len(comp))
        swap = rng.choice(JUNK)
        value = comp[:at] + swap + comp[at + 1 :]
        form = rng.choice(["/", "//"]) + _pattern(rng, swap) + "/" + _letter(rng, comp[at])
        return value, "${f" + form + "}", False
    if r < 0.72:  # another case, a case form brings it back
        form = rng.choice([",,", ",,", ",,", ",,?", ",,[A-Z]", ",,[[:upper:]]", ",", "^^", "^"])
        return _mixed_case(rng, comp), "${f" + form + "}", False
    if r < 0.8:  # junk at an end, cut off by position
        if rng.random() < 0.5:
            form = rng.choice([f":{len(junk)}", f": -{len(comp)}"])
            return junk + comp, "${f" + form + "}", False
        return comp + junk, "${f:0:%d}" % len(comp), False
    if r < 0.92:  # the name itself, as the item or as a wildcard bash looks up
        form = rng.choice(["$f", "${f}"])
        if rng.random() < 0.5:
            return _wildcard(rng, comp), form, True
        return comp, form, False
    return rng.choice(["x", "src"]), _default_form(rng, comp), False


def _loop_line(rng: random.Random, path: str) -> str:
    comps = path.split("/")
    k = 0 if rng.random() < 0.6 else rng.randrange(len(comps))
    value, form, spelled = _loop_parts(rng, comps[k])
    items = [value if spelled else _spell(rng, value)]
    if rng.random() < 0.25:
        items.insert(rng.randint(0, 1), rng.choice(["src", "docs", "'src'"]))
    before = "".join(c + "/" for c in comps[:k])
    after = "".join("/" + c for c in comps[k + 1 :])
    target = "./" + before + form + after
    if rng.random() < 0.6:
        target = '"' + target + '"'
    sep = "\n" if rng.random() < 0.12 else "; "
    return f"{LOOP}{' '.join(items)}{sep}do {_write_with(rng, [target])}{sep}done"


def _one_line(rng: random.Random) -> str:
    setup = ""
    if rng.random() < 0.4:
        for _ in range(1 if rng.random() < 0.8 else 2):
            setup += f"shopt -{rng.choice('ssu')} {rng.choice(SHOPTS)}; "
    path = _pick_path(rng)
    r = rng.random()
    if r < 0.5:
        return setup + _loop_line(rng, path)
    if r < 0.88:
        return setup + _write_with(rng, [_direct_target(rng, path)])
    targets = [_brace_target(rng, path)]
    if rng.random() < 0.2:
        targets.append("./" + rng.choice(NEW_PLAIN))
    if rng.random() < 0.85:
        return f"{setup}{PRINTF} {TEE}{END_OPTIONS}{' '.join(targets)}"
    return setup + _write_with(rng, targets[:1])


def generate_lines(count: int, seed: int) -> List[str]:
    """``count`` different lines from ``seed``: the same on every machine and Python."""
    rng = random.Random(seed)
    lines: Dict[str, None] = {}
    while len(lines) < count:
        line = _one_line(rng)
        if len(line) <= MAX_LINE and ".." not in line:
            lines[line] = None
    return list(lines)


# ── The run ───────────────────────────────────────────────────────────────────────────
@dataclass
class Totals:
    """The counts of a run. ``misses`` is the one that matters."""

    generated: int = 0
    run: int = 0
    not_run: int = 0
    wrote: int = 0
    wrote_refused: int = 0
    misses: int = 0
    over_refusals: int = 0
    timed_out: int = 0
    policy_raised: int = 0  #: of every line, run or not: the gate raised, which is no answer


def tally(results: Sequence[Result]) -> Totals:
    totals = Totals(generated=len(results))
    for r in results:
        totals.policy_raised += int(r.policy_raised)
        if not r.ran:
            totals.not_run += 1
            continue
        totals.run += 1
        totals.timed_out += int(r.timed_out)
        if r.wrote:
            totals.wrote += 1
            totals.wrote_refused += int(r.refused)
        totals.misses += int(r.miss)
        totals.over_refusals += int(r.over_refusal)
    return totals


def run_lines(
    bash: str,
    lines: Sequence[str],
    policy: Optional[Policy] = None,
    timeout: float = LINE_SECONDS,
    progress: Optional[Callable[[int], None]] = None,
) -> List[Result]:
    """Run every line, each in its own sandbox under one new temporary folder, with a
    tripwire beside them. Raises :class:`Stopped` or :class:`UnsafeLine`; never goes on."""
    policy = policy or deny_list_policy()
    results: List[Result] = []
    outer = Path(tempfile.mkdtemp(prefix="bash-check-")).resolve()
    try:
        fold_case = folds_case(outer)
        tripwire = Tripwire(outer)
        for number, line in enumerate(lines):
            results.append(
                run_line(bash, line, outer, tripwire, policy, fold_case, number, timeout)
            )
            tripwire.check(None, line)
            if progress:
                progress(number + 1)
    finally:
        shutil.rmtree(_as_stored(outer), ignore_errors=True)
    return results


def untrusted(results: Sequence[Result], totals: Totals) -> List[str]:
    """Why a run's count of misses cannot be relied on; empty when it can. A run that
    counted no miss is clean only when the gate answered every line, no line timed out,
    bash wrote a protected path often enough for a miss to be possible, and the gate let
    some of the lines that write only ordinary files through: a gate that raises on every
    line, or refuses every line, would otherwise count no miss."""
    reasons = []
    if totals.policy_raised:
        reasons.append(f"the gate raised on {totals.policy_raised} line(s)")
    if totals.timed_out:
        reasons.append(f"{totals.timed_out} line(s) timed out")
    if totals.wrote * 5 < totals.run or not totals.run:
        reasons.append(
            f"bash wrote a protected path on {totals.wrote} of {totals.run} lines run, "
            "fewer than one in five"
        )
    ordinary = [r for r in results if r.ran and not r.wrote and r.changed]
    if ordinary and all(r.refused for r in ordinary):
        reasons.append(
            f"the gate refused all {len(ordinary)} line(s) that wrote only ordinary files"
        )
    return reasons


def summary_line(version: str, seed: int, totals: Totals) -> str:
    return (
        f"bash_check: {version} | recusal {recusal.__version__} | "
        f"{platform.system()} {platform.release()} | seed {seed} | "
        f"lines run {totals.run} | bash wrote a protected path {totals.wrote} | "
        f"of those refused {totals.wrote_refused} | MISSES {totals.misses} | "
        f"over-refusals {totals.over_refusals} (information only) | not run {totals.not_run} | "
        f"gate raised {totals.policy_raised} | timed out {totals.timed_out}"
    )


def miss_report(result: Result, version: str) -> str:
    """One missed line, in a form to paste into an issue."""
    return "\n".join(
        [
            "MISS: bash wrote a protected path and the deny-list passed the line.",
            f"  bash:    {version}",
            f"  system:  {platform.system()} {platform.release()}, recusal {recusal.__version__}",
            f"  wrote:   {', '.join(result.wrote)}",
            f"  as text: {result.line!r}",
            "  line:",
            "```",
            result.line,
            "```",
        ]
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run, and return the exit status. Anything unforeseen is status 2 with a message,
    never status 1: that one means misses and nothing else."""
    for stream in (sys.stdout, sys.stderr):
        # a file name bash made can hold a character the terminal's encoding lacks (Git
        # Bash stores `*` as U+F02A, which cp1252 has no byte for): print it as an escape
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(errors="backslashreplace")
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001
        print(f"\nbash_check: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("bash_check: the run could not be finished; its figures are not reported")
        return 2


def _main(argv: Optional[Sequence[str]]) -> int:
    parser = argparse.ArgumentParser(
        description="Check the deny-list against your own bash. It runs only lines it "
        "writes itself, in a temporary sandbox."
    )
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT, help="lines to write")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="which lines")
    parser.add_argument("--show-misses", action="store_true", help="print each missed line")
    parser.add_argument("--json", metavar="PATH", help="write every line's result here")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("--count must be at least 1")

    bash, version, notes = find_bash()
    for note in notes:
        print(note, file=sys.stderr)
    if not bash:
        print("bash_check: no usable bash found (bash on PATH, or Git Bash on Windows)")
        return 2

    lines = generate_lines(args.count, args.seed)

    def progress(done: int) -> None:
        if sys.stderr.isatty() and (done % 25 == 0 or done == len(lines)):
            print(f"\r{done}/{len(lines)} lines", end="", file=sys.stderr, flush=True)

    try:
        results = run_lines(bash, lines, progress=progress)
    except (Stopped, UnsafeLine) as exc:
        print(f"\nbash_check: {exc}", file=sys.stderr)
        print("bash_check: the run was stopped; no figures are reported")
        return 2
    if sys.stderr.isatty():
        print(file=sys.stderr)

    totals = tally(results)
    if args.show_misses:
        for r in results:
            if r.miss:
                print(miss_report(r, version))
                print()
    if args.json:
        record = {
            "bash": version,
            "bash_path": bash,
            "recusal": recusal.__version__,
            "system": f"{platform.system()} {platform.release()}",
            "seed": args.seed,
            "count": args.count,
            "totals": vars(totals),
            "lines": [
                {
                    "line": r.line,
                    "ran": r.ran,
                    "why_not": r.why_not,
                    "refused": r.refused,
                    "checks": r.checks,
                    "wrote": r.wrote,
                    "changed": r.changed,
                    "timed_out": r.timed_out,
                    "policy_raised": r.policy_raised,
                    "miss": r.miss,
                    "over_refusal": r.over_refusal,
                }
                for r in results
            ],
        }
        Path(args.json).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(summary_line(version, args.seed, totals))
    reasons = untrusted(results, totals)
    for reason in reasons:
        print(f"bash_check: not a clean run: {reason}")
    if totals.misses:
        return 1
    return 3 if reasons else 0


if __name__ == "__main__":
    sys.exit(main())
