"""A PowerShell line read for the paths it builds: what the deny-list judges beside the
line as written.

PowerShell makes a path from parts in ways no other shell does: ``'.co'+'dex'``, ``-f``,
``-join``, ``-replace``, ``Join-Path``, ``[IO.Path]::Combine``, a method of a string, a
variable set earlier on the line, a loop's item. Two readers read a line, each on its
own, and the deny-list judges what both give beside the line itself. Neither judges.

:func:`read_line` works values out and gives the line back with each value written where
its form stood. It reads single and double quoted strings and here-strings; backtick
escapes; ``+``, ``-f``, ``-join``, ``-replace`` (a regular expression of the kinds named
at :func:`_pattern`, case ignored as PowerShell ignores it), a list made with commas,
``@()`` and ``$()``; ``[char]`` of a number; ``.Replace()``, ``.ToLower()``,
``.ToUpper()``, ``.Substring()``, ``.Remove()``, ``.Insert()``, ``.Trim()``,
``.TrimStart()``, ``.TrimEnd()``; ``Join-Path``, ``[IO.Path]::Combine`` and
``[string]::Concat``, ``::Join``; a variable the line set (``$d = ...``); the item of
``foreach ($f in ...) { }`` and of ``... | ForEach-Object { }`` (``foreach``, ``%``;
``$_`` and ``$PSItem``), of ``ForEach-Object -InputObject``, of ``(...).ForEach({ })``
and of ``switch (...) { }``; a value a loop builds with ``+=``; and ``New-Item -Path X
-Name Y`` as ``X\\Y``. A form it cannot work out is left as written.

:func:`named` works nothing out. It takes the texts written in each command (in its
words, its brackets, the stages piped to it, the variables it uses wherever on the line
they were given a text, the block it stands in and what that block is handed) and, where
some of them, in any order and with any of the others left out, spell a name a policy
protects, writes that name after the command. A string that may be a script
(``Invoke-Expression``, ``-Command``, ``[scriptblock]::Create``, an encoded command) is
read as one. A listing (``Get-ChildItem``, ``Get-Item``) is the items listed, wherever it
is piped or held. So a line that builds a protected name in a way :func:`read_line` does
not work out, or works out wrongly, still names it.

Everything is bounded: one pass over the line for its brackets and quotes, a cap on
nesting, on values, on variables, on names written and on the work done, past which
:class:`TooMuch` is raised and the deny-list refuses the line.

Deterministic, standard library only.
"""

import base64
import binascii
import re
from typing import Callable, Dict, FrozenSet, List, NamedTuple, Optional, Tuple, Union

from ._credentials import TooSlowToJudge

#: the longest value worked out; a longer one refuses the line
MAX_VALUE = 4096
#: the most items a list may hold
MAX_ITEMS = 256
#: the most variables a line may set
MAX_VARIABLES = 64
#: the deepest brackets and quotes may nest
MAX_DEPTH = 64
#: the most steps the readings of one line may take, all its loops' copies together
MAX_STEPS = 100000
#: the most texts of an unread form that are joined, and the most words written after it
MAX_TEXTS = 16
#: the most parts a pattern of ``-replace`` may hold, `a{3}` three of them
MAX_ATOMS = 4096


class Unread(Exception):
    """A form whose value this module does not work out."""


class TooMuch(Exception):
    """A line past one of the caps: it is refused, never read in part."""


class TooDeep(TooMuch):
    """Past the depth of the stack, which is the asker's as much as the line's: another
    asker may have room for the same line."""


Value = Union[str, List[str]]


class Loop(NamedTuple):
    """The first loop of a line: where it stands, and the text to read in its place for
    each of its items."""

    start: int
    end: int
    copies: List[str]


class Reading(NamedTuple):
    """A line with no loop left to read: its text with each value written where its form
    stood, and whether anything was worked out."""

    text: str
    worked: bool


_VARIABLE = re.compile(r"\$(?:\{([^{}\n]+)\}|((?:[A-Za-z]+:)?\w+))")
_SCOPES = ("script:", "global:", "local:", "private:")
_ASSIGN = re.compile(
    r"(?:\[[\w.\[\]]+\][ \t]*)?\$(?:\{([^{}\n]+)\}|((?:[A-Za-z]+:)?\w+))"
    r"[ \t]*(\+?)=(?!=)[ \t]*"
)
_FOREACH = re.compile(r"foreach\s*\(\s*\$(\w+)\s+in\s+", re.IGNORECASE)
_EACH = re.compile(
    r"\s*\|\s*(?:foreach-object|foreach|%)\s*(?:-p[a-z]*(?::\s*|\s+))?(?=\{)", re.IGNORECASE
)
#: `ForEach-Object -InputObject ITEMS -Process { }`, `(ITEMS).ForEach({ })` and
#: `switch (ITEMS) { }`: a block run with `$_` set to each item
_EACH_INPUT = re.compile(r"(?:foreach-object|foreach|%)\s+-i[a-z]*(?::\s*|\s+)", re.IGNORECASE)
_EACH_BLOCK = re.compile(r"\s*(?:-p[a-z]*(?::\s*|\s+))?(?=\{)", re.IGNORECASE)
_EACH_METHOD = re.compile(r"\.foreach\(\s*(?=\{)", re.IGNORECASE)
_SWITCH = re.compile(r"switch\s*(?:-[a-z]+\s*)*(?=\()", re.IGNORECASE)
_METHOD = re.compile(r"\.([A-Za-z]+)\(")
_STATIC = re.compile(
    r"\[(?:system\.)?(io\.path|string|text\.encoding)\]::"
    r"(combine|join|new|concat|(?:ascii|utf8|default)\.getstring)\(",
    re.IGNORECASE,
)
_STRING_CAST = re.compile(r"\[string\]\s*", re.IGNORECASE)
_CHARS_CAST = re.compile(r"\[char\[\]\]\s*", re.IGNORECASE)
_CHAR_OF = re.compile(r"\[char\]\s*(?=[$(])", re.IGNORECASE)
#: a cast that leaves numbers the numbers they are (`[byte[]](46,99)`)
_NUMBERS_CAST = re.compile(r"\[(?:byte|int|int32)\[\]\]\s*", re.IGNORECASE)
#: `NUMBERS -as [char[]]`, and `NUMBERS | % { [char]$_ }` to the end of a bracket
_AS_CHARS = re.compile(r"-as\s*\[char\[\]\]", re.IGNORECASE)
_EACH_CHAR = re.compile(
    r"\|\s*(?:foreach-object|foreach|%)\s*\{\s*\[char\]\s*\(?\s*\$(?:_|psitem)\s*\)?\s*\}\s*",
    re.IGNORECASE,
)
_HEX = re.compile(r"0x([0-9a-f]{1,8})(?![\w.])", re.IGNORECASE)
#: `function NAME {`, `filter NAME {`: the name, with the block's brace next
_FUNCTION = re.compile(
    r"(?:function|filter)\s+(?:(?:script|global|local|private):)?([A-Za-z_][\w-]*)\s*(?=\{)",
    re.IGNORECASE,
)
#: the home folder as a variable holds it, where a value begins
_HOME_VALUE = re.compile(
    r"(?:\$home|\$\{home\}|\$env:(?:userprofile|home)|\$\{env:(?:userprofile|home)\})(?=[\\/]|$)",
    re.IGNORECASE,
)
_CONSTANT = re.compile(r"\$(?:true|false|null)", re.IGNORECASE)
_CHAR_CAST = re.compile(r"\[char\]\s*(?:0x([0-9a-f]{1,6})|(\d{1,7}))(?![\w.])", re.IGNORECASE)
_OPERATOR = re.compile(r"-([ic]?)(replace|join|f)(?![\w-])", re.IGNORECASE)
_PARAMETER = re.compile(r"-([A-Za-z][\w-]*)(:?)")
_NUMBER = re.compile(r"\d{1,9}(?![\w.])")
_COMMAND = re.compile(r"[A-Za-z][\w-]*(?:\.exe)?(?![\w.\\/:-])")
#: an item as ``-f`` reads it, its numbers and its form as long as they are written: used where
#: a format is worked out and nowhere else, since a text with a number in braces is seldom one
_FORMAT_GIVEN = re.compile(r"\{0*(\d+)(?:,(-?)0*(\d+))?(?::[^{}]*)?\}")
#: an item by the look of a text that may be a format, or may not
_FORMAT_ITEM = re.compile(r"\{(\d{1,3})(?:,(-?\d{1,3}))?(?::[^{}]{0,16})?\}")
_FORMAT_ITEMS = re.compile(r"\{\d{1,3}(?:,-?\d{1,3})?(?::[^{}]{0,16})?\}")
_WORD_END = " \t\r\n;|&(){}<>,"
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r"}
_ESCAPES.update({"t": "\t", "v": "\v"})
_UNICODE = re.compile(r"`u\{([0-9a-fA-F]{1,6})\}")
#: a value that can stand in a line as a bare word
_PLAIN = re.compile(r"[\w.\\/~*?\[\]:+=@%!-]+")

#: the commands whose first word is a folder and whose ``-Name`` is a file in it
_MAKERS = frozenset({"new-item", "ni"})
#: The methods of a file or a folder (.NET's ``FileInfo`` and ``DirectoryInfo``) that
#: write, move or remove it, in small letters: a closed list. A line that calls one of
#: them on what it lists or gets is read as a command that writes what it is given
#: (``gci -Force | % Delete``), and the deny-list takes each for a writer.
ITEM_WRITERS = (
    "delete", "copyto", "moveto", "create", "createtext", "appendtext", "openwrite", "open",
    "encrypt", "decrypt", "setaccesscontrol", "createsubdirectory", "createassymboliclink",
)  # fmt: skip
#: the commands that run a block, or a member by its name, for each item they are given
_EACH_NAMES = frozenset({"foreach-object", "foreach", "%"})
#: the commands that list a folder's files
_LISTERS = frozenset({"get-childitem", "gci", "ls", "dir"})
_JOIN_PATH = {"path": True, "childpath": True, "additionalchildpath": True, "resolve": False}
_NEW_ITEM = {"path": True, "name": True, "itemtype": True, "type": True, "value": True}
_NEW_ITEM.update({"credential": True, "force": False, "whatif": False, "confirm": False})
#: the commands that set a variable by its name, and their parameters
_VARIABLE_SETTERS = frozenset({"new-variable", "nv", "set-variable", "sv", "set"})
_SET_VARIABLE = {"name": True, "value": True, "scope": True, "option": True}
_SET_VARIABLE.update({"description": True, "visibility": True, "include": True})
_SET_VARIABLE.update({"exclude": True, "force": False, "passthru": False})
_SET_VARIABLE.update({"whatif": False, "confirm": False})
_VARIABLE_NAME = re.compile(r"(?:(?:script|global|local|private):)?(\w+)", re.IGNORECASE)
_GET_CHILDITEM = {"path": True, "literalpath": True, "filter": True, "include": True}
_GET_CHILDITEM.update({"exclude": True, "depth": True, "attributes": True, "recurse": False})
_GET_CHILDITEM.update({"force": False, "file": False, "directory": False, "name": False})
_GET_CHILDITEM.update({"hidden": False, "readonly": False, "system": False})
#: the short names PowerShell gives some of them: `-s` is `-Recurse`, not `-System`
_GET_CHILDITEM_ALIASES = {"s": "recurse", "d": "directory", "ad": "directory", "af": "file"}
_GET_CHILDITEM_ALIASES.update({"h": "hidden", "ah": "hidden", "ar": "readonly", "as": "system"})
_GET_CHILDITEM_ALIASES.update({"pspath": "literalpath", "lp": "literalpath"})
#: PowerShell itself: the word after its ``-Command`` is a script
_SHELLS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
#: its parameters that take no value: the word after one may be the script
_SWITCHES = frozenset(
    {"noprofile", "nop", "nologo", "nol", "noninteractive", "noni", "noexit", "noe", "sta", "mta"}
)
#: parameters every command takes with a value
_COMMON = {"erroraction": True, "warningaction": True, "informationaction": True}
_COMMON.update({"errorvariable": True, "outvariable": True, "pipelinevariable": True})
_COMMON.update({"ea": True, "wa": True, "ev": True, "ov": True, "pv": True, "outbuffer": True})


def _pairs(s: str) -> Dict[int, int]:
    """Where each ``(``, ``{``, quote and here-string of ``s`` closes, read once from the
    left as PowerShell reads quotes: nothing opens inside single quotes, ``$(`` opens
    inside double ones, a backtick escapes the next letter, ``#`` at the start of a word
    begins a comment. One that never closes has no entry. Raises :class:`TooMuch` past
    ``MAX_DEPTH``."""
    close: Dict[int, int] = {}
    stack: List[Tuple[str, int]] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if stack and stack[-1][0] == '"':
            if c == "`":
                i += 2
            elif c == '"' and s[i + 1 : i + 2] == '"':
                i += 2
            elif c == '"':
                close[stack.pop()[1]] = i
                i += 1
            elif c == "$" and s[i + 1 : i + 2] == "(":
                stack.append(("(", i + 1))
                i += 2
            else:
                i += 1
            continue
        if c == "`":
            i += 2
        elif (
            c == "@"
            and s[i + 1 : i + 2] in ("'", '"')
            and s[i + 2 : i + 4].lstrip("\r")[:1] == "\n"
        ):
            end = s.find("\n" + s[i + 1] + "@", i + 2)
            if end < 0:
                break
            close[i] = end + 2
            i = end + 3
        elif c == "'":
            j = i + 1
            while True:
                j = s.find("'", j)
                if j < 0 or s[j + 1 : j + 2] != "'":
                    break
                j += 2
            if j < 0:
                break
            close[i] = j
            i = j + 1
        elif c == '"' or c in "({":
            stack.append((c, i))
            i += 1
        elif c in ")}":
            if stack and stack[-1][0] == ("(" if c == ")" else "{"):
                close[stack.pop()[1]] = i
            i += 1
        elif c == "#" and (i == 0 or s[i - 1] in " \t\n;{("):
            end = s.find("\n", i)
            if end < 0:
                break
            i = end
        else:
            i += 1
        if len(stack) > MAX_DEPTH:
            raise TooMuch
    return close


def _text(value: Value) -> str:
    """A value as PowerShell writes it into a string: a list's items with a blank between."""
    return value if isinstance(value, str) else " ".join(value)


def _items(value: Value) -> List[str]:
    return [value] if isinstance(value, str) else list(value)


class _Chars(List[str]):
    """Letters made of numbers (``[char[]](46,99)``): given to a call they are one text."""


def _sized(value: Value) -> Value:
    if isinstance(value, str):
        if len(value) > MAX_VALUE:
            raise TooMuch
    elif len(value) > MAX_ITEMS or sum(len(v) for v in value) > MAX_VALUE:
        raise TooMuch
    return value


def spelled(value: Value) -> str:
    """``value`` as a word of a line: bare where it can be, else in quotes; a list with
    commas. A newline in it is written as a blank, so it ends no command."""
    if not isinstance(value, str):
        return ",".join(spelled(v) for v in value)
    value = value.replace("\r", " ").replace("\n", " ")
    if _PLAIN.fullmatch(value) and value[0] != "-":
        return value
    if "$" in value and '"' not in value and "`" not in value:
        # a variable left as it is written (`$PWD\.codex`) is still read as one
        return '"' + value + '"'
    if "'" not in value:
        return "'" + value + "'"
    if '"' not in value:
        return '"' + value + '"'
    return "'" + value.replace("'", "") + "'"


# -- `-replace`: a small matcher that cannot backtrack without end ----------------------
#: a test of one character
_Test = Callable[[str], bool]
_CLASSES: Dict[str, _Test] = {
    "d": lambda c: c.isdigit(),
    "w": lambda c: c.isalnum() or c == "_",
    "s": lambda c: c.isspace(),
}


#: how often a part of a pattern stands: `{3}`, `{3,}`, `{3,5}`
_COUNTED = re.compile(r"\{(\d+)(?:(,)(\d*))?\}")


class _Atom(NamedTuple):
    test: _Test
    least: int
    most: int  #: -1 for no limit
    lazy: bool


def _one(ch: str, fold: bool) -> _Test:
    if fold:
        low = ch.lower()
        return lambda c: c.lower() == low
    return lambda c: c == ch


def _between(lo: str, hi: str, fold: bool) -> _Test:
    if fold:
        return lambda c: lo <= c <= hi or lo <= c.lower() <= hi or lo <= c.upper() <= hi
    return lambda c: lo <= c <= hi


def _escaped(e: str, fold: bool) -> _Test:
    """What a backslash before ``e`` matches: ``\\d``, ``\\w``, ``\\s``, their opposites,
    or a letter that is no name of its own (``\\.``). ``\\b``, ``\\A``, ``\\1`` and
    ``\\p{...}`` are not read."""
    if e.lower() in _CLASSES:
        known = _CLASSES[e.lower()]
        return known if e.islower() else (lambda c: not known(c))
    if not e or e.isalnum():
        raise Unread
    return _one(e, fold)


def _not_newline(c: str) -> bool:
    return c != "\n"


def _set(body: str, fold: bool) -> _Test:
    """The test of a ``[...]`` set holding ``body``: letters, ranges, ``\\d``, ``\\w``,
    ``\\s`` and escaped letters, ``^`` first for its opposite."""
    negated = body.startswith("^")
    if negated:
        body = body[1:]
    tests: List[_Test] = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            tests.append(_escaped(body[i + 1 : i + 2], fold))
            i += 2
        elif body[i + 1 : i + 2] == "-" and i + 2 < len(body) and body[i + 2] != "\\":
            tests.append(_between(c, body[i + 2], fold))
            i += 3
        else:
            tests.append(_one(c, fold))
            i += 1

    def member(ch: str) -> bool:
        return any(t(ch) for t in tests) != negated

    return member


def _pattern(text: str, fold: bool) -> Tuple[bool, List[_Atom], bool]:
    """A regular expression of the kinds this module matches: letters, ``.``, ``\\d``
    ``\\w`` ``\\s`` and their opposites, an escaped letter, a ``[...]`` set, each with
    ``?``, ``*``, ``+`` or ``{m,n}`` (lazy with ``?`` after), ``^`` first and ``$`` last.
    A group, an alternative, a look-around or a back reference raises :class:`Unread`, and
    a pattern of more than :data:`MAX_ATOMS` parts, its counts written out,
    :class:`TooMuch`. Returns whether it is anchored at the start, its atoms, and whether
    at the end."""
    atoms: List[_Atom] = []
    i, n = 0, len(text)
    start = text.startswith("^")
    if start:
        i = 1
    end = False
    while i < n:
        c = text[i]
        if c == "$" and i == n - 1:
            end = True
            break
        if c in "()|^$*+?{":
            raise Unread
        test: _Test
        if c == "\\":
            test = _escaped(text[i + 1 : i + 2], fold)
            i += 2
        elif c == ".":
            test = _not_newline
            i += 1
        elif c == "[":
            j = i + 1
            while j < n and text[j] != "]":
                if text[j] == "[":
                    raise Unread  # a set in a set, or `[:alpha:]`
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise Unread
            test = _set(text[i + 1 : j], fold)
            i = j + 1
        else:
            test = _one(c, fold)
            i += 1
        least, most = 1, 1
        q = text[i : i + 1]
        if q == "?":
            least, most, i = 0, 1, i + 1
        elif q == "*":
            least, most, i = 0, -1, i + 1
        elif q == "+":
            least, most, i = 1, -1, i + 1
        elif q == "{":
            m = _COUNTED.match(text, i)
            if not m:
                raise Unread
            if max(len(m.group(1)), len(m.group(3) or "")) > 9:
                raise TooMuch  # before it is a number: one of so many digits is no count
            least = int(m.group(1))
            most = least if not m.group(2) else int(m.group(3)) if m.group(3) else -1
            if most != -1 and most < least:
                raise Unread
            i = m.end()
        lazy = text[i : i + 1] == "?"
        if lazy:
            i += 1
        if i < n and text[i] in "+*?{":
            raise Unread
        # a counted atom is that many atoms: every state is then one atom and one place
        if len(atoms) + max(least, most) > MAX_ATOMS:
            raise TooMuch  # before they are made
        for _ in range(least):
            atoms.append(_Atom(test, 1, 1, False))
        if most == -1:
            atoms.append(_Atom(test, 0, -1, lazy))
        else:
            for _ in range(most - least):
                atoms.append(_Atom(test, 0, 1, lazy))
    return start, atoms, end


def _match_end(
    atoms: List[_Atom], at_end: bool, s: str, i: int, failed: set, budget: List[int]
) -> int:
    """Where the match of ``atoms`` starting at ``s[i]`` ends, the one a backtracking
    matcher finds first, or -1. ``failed`` holds each (atom, place) known to lead nowhere,
    for every start in ``s``: with it each pair is tried once, so the work is at most the
    atoms times the letters. Each step is taken from ``budget``; :class:`TooMuch` when it
    runs out."""
    n, count = len(s), len(atoms)
    # each frame: the atom, the place, and which of its choices comes next
    stack: List[List[int]] = [[0, i, 0]]
    while stack:
        budget[0] -= 1
        if budget[0] < 0:
            raise TooMuch
        frame = stack[-1]
        k, p, choice = frame
        if k == count:
            if not at_end or p == n or (p == n - 1 and s[p] == "\n"):
                return p
            stack.pop()
            continue
        if choice == 0 and (k, p) in failed:
            stack.pop()
            continue
        atom = atoms[k]
        fits = p < n and atom.test(s[p])
        if atom.least == 1:  # exactly one
            moves = [(k + 1, p + 1)] if fits else []
        elif atom.most == 1:  # none or one
            moves = [(k + 1, p + 1), (k + 1, p)] if fits else [(k + 1, p)]
        else:  # any number: one more of it, or on to the next atom
            moves = [(k, p + 1), (k + 1, p)] if fits else [(k + 1, p)]
        if atom.lazy:
            moves.reverse()
        if choice >= len(moves):
            failed.add((k, p))
            stack.pop()
            continue
        frame[2] += 1
        stack.append([moves[choice][0], moves[choice][1], 0])
    return -1


def _replacement(text: str, matched: str) -> str:
    """What ``-replace`` writes for one match: ``$$`` a dollar, ``$&`` and ``$0`` the
    match. Any other ``$`` form is not read."""
    out: List[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "$" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "$":
                out.append("$")
            elif nxt in "&0" and not text[i + 2 : i + 3].isdigit():
                out.append(matched)
            else:
                raise Unread
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def replace_regex(
    value: str, pattern: str, new: str, fold: bool = True, budget: Optional[List[int]] = None
) -> str:
    """``value -replace pattern, new`` as PowerShell gives it, for the patterns
    :func:`_pattern` reads. ``budget``: the steps left to the line being read."""
    if len(value) > MAX_VALUE:
        raise TooMuch
    budget = [MAX_STEPS] if budget is None else budget
    start, atoms, at_end = _pattern(pattern, fold)
    failed: set = set()
    out: List[str] = []
    size = 0
    i, n = 0, len(value)
    while i <= n:
        budget[0] -= 1
        end = -1
        if i == 0 or not start:
            end = _match_end(atoms, at_end, value, i, failed, budget)
        if end < 0 or end == i:
            # no match here, or an empty one: the letter here is kept and the next is tried
            piece = (_replacement(new, "") if end == i else "") + value[i : i + 1]
            i += 1
        else:
            piece = _replacement(new, value[i:end])
            i = end
        out.append(piece)
        size += len(piece)
        if size > MAX_VALUE:
            raise TooMuch
    return "".join(out)


def format_text(form: str, items: List[str]) -> str:
    """``form -f items``: ``{0}``, ``{0,8}`` and ``{{``; a format after ``:`` does nothing
    to a string. Any other brace is not read. A width makes that many letters, so one past
    :data:`MAX_VALUE` raises :class:`TooMuch` before they are made."""
    out: List[str] = []
    size = 0
    i = 0
    while i < len(form):
        c = form[i]
        if form.startswith("{{", i) or form.startswith("}}", i):
            out.append(c)
            i += 2
            continue
        if c == "{":
            m = _FORMAT_GIVEN.match(form, i)
            if not m or len(m.group(1)) > 9 or int(m.group(1)) >= len(items):
                raise Unread
            item = items[int(m.group(1))]
            if m.group(3):
                if len(m.group(3)) > 9 or int(m.group(3)) > MAX_VALUE:
                    raise TooMuch
                width = int(m.group(3))
                item = item.ljust(width) if m.group(2) else item.rjust(width)
            out.append(item)
            i = m.end()
            size += len(item)
            if size > MAX_VALUE:
                raise TooMuch
            continue
        if c == "}":
            raise Unread
        out.append(c)
        i += 1
    return "".join(out)


def join_path(head: str, tail: str) -> str:
    """``Join-Path head tail``: one separator between them."""
    if not head:
        raise Unread
    return (head.rstrip("\\/") + "\\" + tail.lstrip("\\/")).replace("/", "\\")


def combine(parts: List[str]) -> str:
    """``[IO.Path]::Combine``: a part that begins at a root or a drive replaces the ones
    before it."""
    out = ""
    for part in parts:
        if not part:
            continue
        if not out or part[0] in "\\/" or part[1:2] == ":":
            out = part
        elif out[-1] in "\\/:":
            out += part
        else:
            out += "\\" + part
    return out


def _prefixed(name: str, known: Dict[str, bool]) -> Optional[str]:
    """The parameter ``name`` is short for, as PowerShell reads a prefix; None for none."""
    name = name.lower()
    if name in known:
        return name
    found = [k for k in known if k.startswith(name)]
    return found[0] if found else None


class _Line:
    """One reading of one line."""

    def __init__(
        self,
        text: str,
        budget: Optional[List[int]] = None,
    ) -> None:
        #: the steps left, shared by every reading of one line
        self.budget = [MAX_STEPS] if budget is None else budget
        self.budget[0] -= len(text)
        self.s = text
        self.n = len(text)
        self.close = _pairs(text)
        self.env: Dict[str, Value] = {}
        #: each function the line defines whose block is one value: the value
        self.functions: Dict[str, Value] = {}
        self.lenient = False  #: a variable not known is read as it is written
        self.worked = 0
        self.depth = 0
        self.out: List[str] = []
        self.at_command = True
        self.command: Optional[Tuple[str, List[Tuple[str, str]]]] = None
        self.more = False  #: the word being read follows a comma
        self.single = False  #: a comma ends the value being read (a call's arguments)
        #: values worked out inside a form that was then not read to its end: written
        #: beside it, they are texts the names of the line are spelled from
        self.partial: List[str] = []
        #: where a bracket read on inside closes: the command it is a word of
        self.after: Dict[int, Optional[Tuple[str, List[Tuple[str, str]]]]] = {}
        #: the commands, by their words, that hold a word not worked out
        self.unread: Dict[int, bool] = {}

    # -- small things --------------------------------------------------------------------
    def keep(self, value: Value) -> None:
        """A value worked out in a form that is not read on."""
        if self.lenient:
            return  # a variable read as it is written is no value
        for item in _items(value):
            if item and item not in self.partial:
                self.partial.append(item)
        if len(self.partial) > MAX_TEXTS:
            raise TooMuch

    def kept(self) -> str:
        """The values kept, as words to write before the form they were worked out in."""
        made, self.partial = self.partial, []
        if made:
            self.worked += 1
        return "".join(spelled(v) + " " for v in made)

    def step(self) -> None:
        self.budget[0] -= 1
        if self.budget[0] < 0:
            raise TooMuch

    def blanks(self, i: int, end: int) -> int:
        s = self.s
        while i < end and s[i] in " \t\r\n":
            i += 1
        return i

    def closing(self, i: int, end: int) -> int:
        e = self.close.get(i, -1)
        if e < 0 or e > end:
            raise Unread
        return e

    def name_of(self, m: "re.Match[str]") -> str:
        name = (m.group(1) or m.group(2)).lower()
        for scope in _SCOPES:
            if name.startswith(scope):
                name = name[len(scope) :]
        return "_" if name == "psitem" else name

    def variable(self, m: "re.Match[str]") -> Value:
        self.step()
        name = self.name_of(m)
        if name == "null":
            self.worked += 1  # `$null` adds nothing to a text: `'.co' + $null + 'dex'`
            return ""
        held = self.env.get(name)
        if held is None:
            if self.lenient:
                return m.group(0)
            raise Unread
        self.worked += 1
        return held

    def tick(self, i: int) -> Tuple[str, int]:
        """The letter a backtick at ``s[i]`` makes, and where it ends."""
        named = _UNICODE.match(self.s, i)
        if named:
            code = int(named.group(1), 16)
            return (chr(code) if code <= 0x10FFFF else ""), named.end()
        nxt = self.s[i + 1 : i + 2]
        return _ESCAPES.get(nxt, nxt), i + 2

    # -- strings -------------------------------------------------------------------------
    def expanded(self, i: int, end: int, ticks: bool = True) -> str:
        """``s[i:end]`` as PowerShell expands a double quoted string's text."""
        s, out = self.s, []
        while i < end:
            self.step()
            c = s[i]
            if c == "`" and ticks:
                made, i = self.tick(i)
                out.append(made)
            elif c == '"' and s[i + 1 : i + 2] == '"':
                out.append('"')
                i += 2
            elif c == "$" and s[i + 1 : i + 2] == "(":
                e = self.closing(i + 1, end)
                out.append(_text(self.inner(i + 2, e)))
                i = e + 1
            elif c == "$":
                m = _VARIABLE.match(s, i, end)
                if m:
                    out.append(_text(self.variable(m)))
                    i = m.end()
                else:
                    out.append(c)
                    i += 1
            else:
                out.append(c)
                i += 1
        return "".join(out)

    def here(self, i: int, end: int) -> Tuple[str, int]:
        """A here-string from its ``@``: its text, and where it ends."""
        e = self.closing(i, end)
        body = self.s.find("\n", i) + 1
        last = e - 2
        if self.s[last - 1 : last] == "\r":
            last -= 1
        self.worked += 1
        if self.s[i + 1] == "'":
            return self.s[body:last], e + 1
        return self.expanded(body, last, ticks=True), e + 1

    def quoted(self, i: int, end: int) -> Tuple[str, int]:
        """A quoted string from its quote: its text, and where it ends."""
        e = self.closing(i, end)
        if self.s[i] == "'":
            return self.s[i + 1 : e].replace("''", "'"), e + 1
        return self.expanded(i + 1, e), e + 1

    # -- expressions ---------------------------------------------------------------------
    def inner(self, i: int, end: int) -> Value:
        """What stands between two brackets: ``Join-Path``, or one expression."""
        i = self.blanks(i, end)
        m = _COMMAND.match(self.s, i, end)
        if m:
            name = m.group(0).lower()
            if name in self.functions and self.blanks(m.end(), end) == end:
                # a function of the line, called with nothing: its block's value
                self.worked += 1
                return self.functions[name]
            if name != "join-path":
                raise Unread
            return self.join_path_command(m.end(), end)
        single, self.single = self.single, False  # inside brackets a comma makes a list
        try:
            value, i = self.expression(i, end)
        finally:
            self.single = single
        each = _EACH_CHAR.match(self.s, self.blanks(i, end), end)
        if each and each.end() == end:
            self.worked += 1
            return self.letters(_items(value))  # `(46,99 | % { [char]$_ })`
        if self.blanks(i, end) != end:
            self.keep(value)
            raise Unread
        return value

    def expression(self, i: int, end: int) -> Tuple[Value, int]:
        """``-replace`` and ``-join`` between sums."""
        value, i = self.sum(i, end)
        while True:
            cast = _AS_CHARS.match(self.s, self.blanks(i, end), end)
            if cast:
                value, i = self.letters(value), cast.end()
                self.worked += 1
                continue
            m = _OPERATOR.match(self.s, self.blanks(i, end), end)
            if not m or m.group(2).lower() == "f":
                return value, i
            self.step()
            right, i = self.sum(m.end(), end)
            self.worked += 1
            if m.group(2).lower() == "join":
                value = _sized(_text(right).join(_items(value)))
                continue
            args = _items(right)
            if not 1 <= len(args) <= 2:
                raise Unread
            new = args[1] if len(args) == 2 else ""
            fold = m.group(1).lower() != "c"
            made = [replace_regex(v, args[0], new, fold, self.budget) for v in _items(value)]
            value = made[0] if isinstance(value, str) else made

    def sum(self, i: int, end: int) -> Tuple[Value, int]:
        value, i = self.formatted(i, end)
        while True:
            j = self.blanks(i, end)
            if j >= end or self.s[j] != "+":
                return value, i
            self.step()
            right, i = self.formatted(j + 1, end)
            self.worked += 1
            if isinstance(value, str):
                value = _sized(value + _text(right))
            else:
                value = _sized(value + _items(right))

    def formatted(self, i: int, end: int) -> Tuple[Value, int]:
        value, i = self.listed(i, end)
        while True:
            m = _OPERATOR.match(self.s, self.blanks(i, end), end)
            if not m or m.group(2).lower() != "f" or m.group(1):
                return value, i
            self.step()
            right, i = self.listed(m.end(), end)
            self.worked += 1
            value = _sized(format_text(_text(value), _items(right)))

    def listed(self, i: int, end: int) -> Tuple[Value, int]:
        value, i = self.unary(i, end)
        items: Optional[List[str]] = None
        while True:
            j = self.blanks(i, end)
            if j >= end or self.s[j] != "," or self.single:
                return (value if items is None else items), i
            self.step()
            right, i = self.unary(j + 1, end)
            items = (_items(value) if items is None else items) + [_text(right)]
            _sized(items)

    def unary(self, i: int, end: int) -> Tuple[Value, int]:
        """One value with what stands before it (``-join``, ``[string]``) and the methods
        called on it. Every value inside another is read through here, a bracket's and an
        operator's alike, so here is where the depth is counted."""
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise TooMuch
            i = self.blanks(i, end)
            m = _OPERATOR.match(self.s, i, end)
            if m and m.group(2).lower() == "join" and not m.group(1):
                value, i = self.unary(m.end(), end)
                self.worked += 1
                return "".join(_items(value)), i
            m = None if _STATIC.match(self.s, i, end) else _STRING_CAST.match(self.s, i, end)
            if m:
                value, i = self.unary(m.end(), end)
                return _text(value), i
            m = _NUMBERS_CAST.match(self.s, i, end)
            if m:
                value, i = self.unary(m.end(), end)
                if not all(item.isdigit() for item in _items(value)):
                    raise Unread
                return value, i
            m = _CHARS_CAST.match(self.s, i, end)
            if m:
                value, i = self.unary(m.end(), end)
                self.worked += 1
                return self.letters(value), i
            m = _CHAR_CAST.match(self.s, i, end)
            if m:
                code = int(m.group(1), 16) if m.group(1) else int(m.group(2))
                if not 0 < code <= 0xFFFF:
                    raise Unread
                self.worked += 1
                return self.methods(chr(code), m.end(), end)
            m = _CHAR_OF.match(self.s, i, end)
            if m:
                # `[char]$n`, `[char](40+6)`: of a number this module works out
                value, i = self.unary(m.end(), end)
                if not isinstance(value, str) or not value.isdigit():
                    raise Unread
                self.worked += 1
                return self.letters(value)[0], i
            value, i = self.primary(i, end)
            return self.methods(value, i, end)
        finally:
            self.depth -= 1

    def primary(self, i: int, end: int) -> Tuple[Value, int]:
        self.step()
        s = self.s
        if i >= end:
            raise Unread
        c = s[i]
        if c in "'\"":
            return self.quoted(i, end)
        if c == "@" and s[i + 1 : i + 2] in ("'", '"'):
            return self.here(i, end)
        if c in "@$" and s[i + 1 : i + 2] == "(":
            e = self.closing(i + 1, end)
            if self.blanks(i + 2, e) == e:
                return [], e + 1
            value = self.inner(i + 2, e)
            return (_items(value) if c == "@" else value), e + 1
        if c == "$":
            m = _VARIABLE.match(s, i, end)
            if not m:
                raise Unread
            return self.variable(m), m.end()
        if c == "(":
            e = self.closing(i, end)
            value = self.inner(i + 1, e)
            self.worked += 1
            return value, e + 1
        if c == "[":
            m = _STATIC.match(s, i, end)
            if not m:
                raise Unread
            e = self.closing(m.end() - 1, end)
            parts = self.arguments(m.end(), e)
            made = self.static(m.group(1).lower(), m.group(2).lower(), parts)
            self.worked += 1
            return self.methods(_sized(made), e + 1, end)
        m = _HEX.match(s, i, end)
        if m:
            return str(int(m.group(1), 16)), m.end()
        m = _NUMBER.match(s, i, end)
        if m:
            return m.group(0), m.end()
        raise Unread

    @staticmethod
    def letters(value: Value) -> Value:
        """``[char[]]`` of a value: each number is the letter with that code
        (``[char[]](46,99,111)`` is ``.``, ``c``, ``o``), and a text is its letters."""
        if isinstance(value, str) and not value.isdigit():
            return _Chars(value)
        made = _Chars()
        for item in _items(value):
            if not item.isdigit() or not 0 < int(item) <= 0xFFFF:
                raise Unread
            made.append(chr(int(item)))
        return made

    def static(self, kind: str, name: str, args: List[str]) -> str:
        """``[IO.Path]::Combine``, ``[IO.Path]::Join``, ``[string]::new`` (a letter, so
        many times), ``[string]::Concat`` and ``[string]::Join``."""
        if kind == "io.path" and name in ("combine", "join"):
            return combine(args)
        if kind == "string" and name == "concat":
            return "".join(args)
        if kind == "string" and name == "join" and args:
            return args[0].join(args[1:])
        if kind == "text.encoding" and len(args) == 1:
            # `[Text.Encoding]::ASCII.GetString([byte[]](46,99))`: the letters
            return "".join(self.letters(args[0].split()))
        if kind == "text.encoding":
            raise Unread
        if kind == "string" and name == "new" and len(args) == 1:
            return args[0]  # of letters (`[string]::new([char[]](46,99))`): the text
        if kind == "string" and name == "new" and len(args) == 2:
            if len(args[0]) == 1 and args[1].isdigit() and int(args[1]) <= MAX_VALUE:
                return args[0] * int(args[1])
        raise Unread

    def arguments(self, i: int, end: int) -> List[str]:
        """A call's arguments, each as text: the commas between them part them before
        anything else is read, so ``Combine('.co'+'dex', 'hooks.json')`` has two."""
        if self.blanks(i, end) == end:
            return []
        found: List[str] = []
        single, self.single = self.single, True
        try:
            while True:
                self.step()
                value, i = self.expression(i, end)
                found.append("".join(value) if isinstance(value, _Chars) else _text(value))
                i = self.blanks(i, end)
                if i == end:
                    return found
                if self.s[i] != "," or len(found) >= MAX_ITEMS:
                    raise Unread
                i += 1
        finally:
            self.single = single

    def methods(self, value: Value, i: int, end: int) -> Tuple[Value, int]:
        """The methods called on ``value`` from ``s[i]``; a property, an index or a method
        this module does not know is not read."""
        s = self.s
        while i < end and s[i] in ".[":
            m = _METHOD.match(s, i, end)
            if not m or not isinstance(value, str):
                self.keep(value)
                raise Unread
            self.step()
            e = self.closing(m.end() - 1, end)
            try:
                made = self.method(value, m.group(1).lower(), self.arguments(m.end(), e))
            except Unread:
                self.keep(value)
                raise
            value = _sized(made)
            self.worked += 1
            i = e + 1
        return value, i

    def method(self, value: str, name: str, args: List[str]) -> str:
        if name in ("tolower", "tolowerinvariant") and not args:
            return value.lower()
        if name in ("toupper", "toupperinvariant") and not args:
            return value.upper()
        if name == "tostring" and not args:
            return value
        if name in ("trim", "trimstart", "trimend"):
            chars = "".join(args) or None
            if name == "trim":
                return value.strip(chars)
            return value.lstrip(chars) if name == "trimstart" else value.rstrip(chars)
        if name == "replace" and len(args) == 2 and args[0]:
            return value.replace(args[0], args[1])
        if name == "substring" and 1 <= len(args) <= 2 and all(a.isdigit() for a in args):
            start = int(args[0])
            stop = start + int(args[1]) if len(args) == 2 else len(value)
            if start > len(value) or stop > len(value):
                raise Unread
            return value[start:stop]
        if name == "remove" and 1 <= len(args) <= 2 and all(a.isdigit() for a in args):
            start = int(args[0])
            stop = start + int(args[1]) if len(args) == 2 else len(value)
            if start > len(value) or stop > len(value):
                raise Unread
            return value[:start] + value[stop:]
        if name == "insert" and len(args) == 2 and args[0].isdigit():
            if int(args[0]) > len(value):
                raise Unread
            return value[: int(args[0])] + args[1] + value[int(args[0]) :]
        raise Unread

    # -- words of a command --------------------------------------------------------------
    def word_end(self, i: int, end: int) -> int:
        """Where the word at ``s[i]`` ends, read by its quotes and brackets alone."""
        s, start = self.s, i
        while i < end:
            c = s[i]
            if c == "`":
                i += 2
            elif c in "'\"" or (c == "@" and i in self.close):
                e = self.close.get(i, -1)
                if e < 0 or e >= end:
                    return end
                i = e + 1
            elif (c == "(" and (i == start or (i > start and s[i - 1] in "$@"))) or (
                c == "{" and i > start and s[i - 1] == "$"
            ):
                # a bracket that opens the word, `$(...)`, `@(...)` or `${name}`
                e = self.close.get(i, -1)
                if e < 0 or e >= end:
                    return end
                i = e + 1
            elif (c == "." and _METHOD.match(s, i, end)) or (
                c == "[" and i == start and _STATIC.match(s, i, end)
            ):
                # a method's or `[IO.Path]::Combine`'s brackets belong to the word
                opened = s.index("(", i)
                e = self.close.get(opened, -1)
                if e < 0 or e >= end:
                    return end
                i = e + 1
            elif c in _WORD_END:
                break
            else:
                i += 1
        return min(i, end)

    def word(self, i: int, end: int) -> Value:
        """The value of the word ``s[i:end]`` as PowerShell reads an argument: an
        expression where it begins as one, else its pieces joined."""
        s = self.s
        self.step()
        c = s[i]
        if c in "([" or (c in "'\"$@" and self.is_expression(i, end)):
            value, j = self.unary(i, end)
            if j != end:
                raise Unread
            return value
        out: List[str] = []
        while i < end:
            self.step()
            c = s[i]
            if c == "`":
                made, i = self.tick(i)
                out.append(made)
            elif c in "'\"":
                text, i = self.quoted(i, end)
                out.append(text)
            elif c == "$" and s[i + 1 : i + 2] == "(":
                e = self.closing(i + 1, end)
                out.append(_text(self.inner(i + 2, e)))
                i = e + 1
            elif c == "$" and _VARIABLE.match(s, i, end):
                m = _VARIABLE.match(s, i, end)
                assert m is not None
                value = self.variable(m)
                if not out and m.end() == end:
                    return value
                out.append(_text(value))
                i = m.end()
            else:
                out.append(c)
                i += 1
        return _sized("".join(out))

    def is_expression(self, i: int, end: int) -> bool:
        """Whether the word at ``s[i]`` is one value with methods called on it, or a
        here-string or a list: PowerShell reads those as expressions."""
        s = self.s
        if s[i] == "@":
            return True
        if s[i] == "$":
            if s[i + 1 : i + 2] == "(":
                j = self.close.get(i + 1, -1) + 1
            else:
                m = _VARIABLE.match(s, i, end)
                j = m.end() if m else 0
        else:
            j = self.close.get(i, -1) + 1
        return 0 < j < end and s[j] in ".[" and (s[i] == "$" or bool(_METHOD.match(s, j, end)))

    def join_path_command(self, i: int, end: int) -> Value:
        """``Join-Path`` with its words from ``s[i]``: a list of heads gives a list."""
        named, placed = self.parameters(self.words(i, end), _JOIN_PATH)
        heads = named.get("path") or (placed.pop(0) if placed else [])
        tails = named.get("childpath") or (placed.pop(0) if placed else [])
        more = [v for group in placed for v in group] + named.get("additionalchildpath", [])
        if not heads or len(tails) != 1:
            raise Unread
        self.worked += 1
        made = []
        for head in heads:
            path = join_path(head, tails[0])
            for part in more:
                path = join_path(path, part)
            made.append(path)
        return _sized(made[0] if len(made) == 1 else made)

    def words(self, i: int, end: int) -> List[Tuple[str, str]]:
        """The words of a command from ``s[i]`` to ``end``, each a parameter's name
        (``-``), a parameter bound with a colon (``:``), a value (``=``) or one more value
        of a list (``,``). A word that is not one of those (a pipe, a redirection) is not
        read."""
        s = self.s
        found: List[Tuple[str, str]] = []
        more = False
        while True:
            i = self.blanks(i, end)
            if i >= end:
                return found
            if s[i] == ",":
                more = True
                i += 1
                continue
            m = _PARAMETER.match(s, i, end)
            if m and (m.end() >= end or s[m.end()] in " \t\r\n" or m.group(2)):
                found.append((":" if m.group(2) else "-", m.group(1)))
                i = m.end()
                continue
            if s[i] in ";|&{}<>)":
                raise Unread
            e = self.word_end(i, end)
            if e == i:
                raise Unread
            for item in _items(self.word(i, e)):
                found.append(("," if more else "=", item))
                more = True
            more = False
            i = e

    def parameters(
        self, words: List[Tuple[str, str]], known: Dict[str, bool], strict: bool = True
    ) -> Tuple[Dict[str, List[str]], List[List[str]]]:
        """``words`` as a command binds them: each named parameter's values, and the
        values given by place, a list of them for each place. ``known``: each parameter's name and whether it takes a
        value. A name that is none of them is not read (``strict``), or is read as taking
        a value only when one is bound to it with a colon."""
        named: Dict[str, List[str]] = {}
        positional: List[List[str]] = []
        taking: Optional[str] = None
        last: List[str] = []
        for kind, text in words:
            if kind in "=,":
                if kind == "=":
                    if taking is None:
                        last = []
                        positional.append(last)
                    else:
                        last = named.setdefault(taking, [])
                    taking = None
                last.append(text)
                continue
            name = _prefixed(text, known)
            if name is None:
                if strict:
                    raise Unread
                taking = text.lower() if kind == ":" or _prefixed(text, _COMMON) else None
                continue
            taking = name if known[name] or kind == ":" else None
        return named, positional

    # -- the line --------------------------------------------------------------------------
    def statement_end(self, i: int) -> int:
        """Where the statement at ``s[i]`` ends: a ``;``, a newline, or a bracket that
        closes one opened before it."""
        s, n = self.s, self.n
        while i < n:
            c = s[i]
            if c in ";\n)}":
                return i
            if c == "`":
                i += 2
            elif i in self.close and c in "'\"({@":
                i = self.close[i] + 1
            else:
                i += 1
        return n

    def put(self, text: str) -> None:
        self.out.append(text)

    def close_command(self, piped: bool = False) -> None:
        """The command just read is over: what it makes or lists is written after it."""
        command, self.command = self.command, None
        if command is None:
            return
        name, words = command
        if name in _MAKERS:
            named, placed = self.parameters(words, _NEW_ITEM, strict=False)
            folders = [f for f in named.get("path", []) + sum(placed, []) if f]
            leaves = named.get("name", [])
            if len(leaves) * len(folders) > MAX_TEXTS:
                raise TooMuch
            for leaf in leaves:
                for folder in folders:
                    self.put(" " + spelled(join_path(folder, leaf)))
                    self.worked += 1
        unread = self.unread.pop(id(words), False)
        if name in _VARIABLE_SETTERS:
            self.set_variable(words, unread)

    def set_variable(self, words: List[Tuple[str, str]], unread: bool) -> None:
        """``New-Variable d X``, ``Set-Variable -Name d -Value X``: the name holds the
        value from here on, as after ``$d = X``; a value not worked out leaves the name
        unknown."""
        named, placed = self.parameters(words, _SET_VARIABLE, strict=False)
        names = named.get("name") or (placed.pop(0) if placed else [])
        value = named.get("value") or (placed.pop(0) if placed else [])
        m = _VARIABLE_NAME.fullmatch(names[0]) if len(names) == 1 else None
        if not m:
            return
        name = m.group(1).lower()
        if unread or not value:
            self.env.pop(name, None)
            return
        if name not in self.env and len(self.env) >= MAX_VARIABLES:
            raise TooMuch
        self.env[name] = _sized(value[0] if len(value) == 1 else list(value))

    def note(self, kind: str, text: str) -> None:
        """One more word of the command being read."""
        if self.command is not None:
            if len(self.command[1]) >= 4 * MAX_ITEMS:
                raise TooMuch
            if kind == "=" and self.more:
                kind = ","
            self.command[1].append((kind, text))
        self.more = False

    def run(self) -> Union[Loop, Reading]:
        s, n = self.s, self.n
        i = 0
        while i < n:
            self.step()
            c = s[i]
            if i in self.after and c == ")":
                # the end of a bracket read on inside: the command it is a word of goes on
                self.close_command()
                self.put(")")
                self.command = self.after.pop(i)
                i += 1
                self.at_command = False
            elif c in " \t\r":
                self.put(c)
                i += 1
            elif c in ";\n":
                self.close_command()
                self.put(c)
                i += 1
                self.at_command = True
            elif c in "|&":
                self.close_command()
                self.put(c)
                i += 1
                self.at_command = True
            elif c in "{}":
                self.close_command()
                self.put(c)
                i += 1
                self.at_command = True
            elif c == ")":
                self.close_command()
                self.put(c)
                i += 1
                self.at_command = False
            elif c in "<>,":
                self.more = c == ","
                self.put(c)
                i += 1
            elif c == "#" and (i == 0 or s[i - 1] in " \t\n;{("):
                end = s.find("\n", i)
                end = n if end < 0 else end
                self.put(s[i:end])
                i = end
            elif self.at_command:
                found = self.statement(i)
                if isinstance(found, Loop):
                    return found
                i = found
            elif self.script_begins(i):
                self.close_command()
                self.at_command = True
            else:
                i = self.argument(i)
        self.close_command()
        return Reading("".join(self.out), self.worked > 0)

    def statement(self, i: int) -> Union[Loop, int]:
        """What begins a command at ``s[i]``: a loop, a variable set, a value, or a
        command's name. Returns the loop, or where the reading goes on."""
        s, n = self.s, self.n
        self.at_command = False
        m = _FOREACH.match(s, i)
        if m:
            opened = s.find("(", i)
            closed = self.close.get(opened, -1)
            brace = self.blanks(closed + 1, n) if closed > 0 else n
            if brace < n and s[brace] == "{" and brace in self.close:
                name = m.group(1).lower()
                try:
                    value, j = self.expression(m.end(), closed)
                    if self.blanks(j, closed) != closed:
                        raise Unread
                except Unread:
                    self.env.pop(name, None)  # set to what this module does not know
                else:
                    done = self.gathered(i, brace, name, _items(value))
                    if done is not None:
                        return done
                    body = s[brace + 1 : self.close[brace]].strip()
                    copies = [f"${name} = {self.literal(v)}; {body}" for v in _items(value)]
                    return Loop(i, self.close[brace] + 1, copies or [""])
            # items not worked out: they are read on as the command they are
            self.put(s[i : m.end()])
            self.at_command = True
            return m.end()
        m = _FUNCTION.match(s, i)
        if m and m.end() in self.close:
            done = self.function(m)
            if done is not None:
                return done
        m = _ASSIGN.match(s, i)
        if m:
            return self.assignment(m)
        c = s[i]
        given = self.given_loop(i)
        if given is not None:
            return given
        if c in "'\"$(@[" or c.isdigit():
            before = self.worked
            try:
                value, j = self.expression(i, n)
            except Unread:
                return self.argument(i)
            each = _EACH.match(s, j)
            if each and each.end() in self.close:
                done = self.gathered(i, each.end(), "_", _items(value))
                if done is not None:
                    return done
                body = s[each.end() + 1 : self.close[each.end()]].strip()
                copies = [f"$_ = {self.literal(v)}; {body}" for v in _items(value)]
                return Loop(i, self.close[each.end()] + 1, copies or [""])
            if j < n and s[j] not in _WORD_END:
                return self.argument(i)  # more of a word than the value read
            self.put(spelled(value) if self.worked > before else s[i:j])
            return j
        j = i
        while j < n and s[j] not in _WORD_END and s[j] not in "'\"":
            j += 1
        if j == i:
            return self.argument(i)
        self.put(s[i:j])
        # a program by its path is the program (`C:\...\powershell.exe`)
        self.command = (re.split(r"[\\/]", s[i:j].lower())[-1], [])
        return j

    def function(self, m: "re.Match[str]") -> Optional[int]:
        """``function NAME { value }``: where the block is one value this module works
        out, a call of the name with nothing (``$(NAME)``, ``(NAME)``) is read as that
        value from here on. Returns where the reading goes on, or None for any other
        block: it is read on as the commands it holds, and the name is no value."""
        s = self.s
        name = m.group(1).lower()
        brace = m.end()
        stop = self.close[brace]
        self.functions.pop(name, None)
        partial, worked = self.partial, self.worked
        self.partial = []
        try:
            value = self.inner(brace + 1, stop)
        except Unread:
            self.worked = worked
            return None
        finally:
            self.partial = partial
        if len(self.functions) >= MAX_VARIABLES:
            raise TooMuch
        self.functions[name] = value
        self.put(s[m.start() : brace + 1] + " " + spelled(value) + " }")
        self.at_command = True
        return stop + 1

    def gathered(self, i: int, brace: int, item: str, items: List[str]) -> Optional[int]:
        """A loop at ``s[i]`` whose block (at ``s[brace]``) does one thing, add to a
        variable the line has set (``{ $d += $f }``): run here, item by item, so the
        variable holds what the loop built. Returns where the reading goes on, or None
        for any other loop (read as a copy of the line to an item)."""
        s = self.s
        stop = self.close[brace]
        m = _ASSIGN.match(s, self.blanks(brace + 1, stop))
        if not m or not m.group(3):
            return None
        last = self.statement_end(m.end())
        rest = self.blanks(last, stop)
        if rest < stop and s[rest] == ";":
            rest = self.blanks(rest + 1, stop)
        name = self.name_of(m)
        held = self.env.get(name)
        if rest != stop or held is None or name == item:
            return None
        was = self.env.get(item)
        try:
            for one in items:
                self.env[item] = one
                value = self.inner(m.end(), last)
                held = _sized(
                    held + _text(value) if isinstance(held, str) else held + _items(value)
                )
        except Unread:
            return None
        finally:
            self.partial = []
            if was is None:
                self.env.pop(item, None)
            else:
                self.env[item] = was
        self.env[name] = held
        self.put(s[i : stop + 1])
        self.at_command = True
        return stop + 1

    def given_loop(self, i: int) -> Optional[Loop]:
        """The loop at ``s[i]`` that hands its items to a block as ``$_`` without a pipe:
        ``ForEach-Object -InputObject ITEMS -Process { }``, ``(ITEMS).ForEach({ })`` or
        ``switch (ITEMS) { }`` (every clause of a switch is read, whatever it tests).
        None where there is none, or its items are not worked out."""
        s, n = self.s, self.n
        try:
            m = _EACH_INPUT.match(s, i)
            if m:
                value, j = self.expression(m.end(), n)
                block = _EACH_BLOCK.match(s, j)
                brace = block.end() if block else -1
                end = self.close.get(brace, -1) + 1
            elif s[i] == "(" and i in self.close:
                closed = self.close[i]
                method = _EACH_METHOD.match(s, closed + 1)
                if not method:
                    return None
                brace = method.end()
                value, j = self.expression(i + 1, closed)
                if self.blanks(j, closed) != closed:
                    return None
                # the bracket of `.ForEach(`, nine letters on
                end = self.close.get(closed + 9, -1) + 1
            else:
                switch = _SWITCH.match(s, i)
                if not switch or switch.end() not in self.close:
                    return None
                closed = self.close[switch.end()]
                brace = self.blanks(closed + 1, n)
                value, j = self.expression(switch.end() + 1, closed)
                if self.blanks(j, closed) != closed:
                    return None
                end = self.close.get(brace, -1) + 1
        except Unread:
            return None
        if brace < 0 or brace >= n or s[brace] != "{" or brace not in self.close or end <= 0:
            return None
        body = s[brace + 1 : self.close[brace]].strip()
        copies = [f"$_ = {self.literal(v)}; {body}" for v in _items(value)]
        return Loop(i, end, copies or [""])

    def script_begins(self, i: int) -> bool:
        """Whether the word at ``s[i]`` begins the script PowerShell itself is given: the
        first word after its name, after ``-Command`` or after a switch."""
        if self.command is None or self.command[0] not in _SHELLS:
            return False
        words = self.command[1]
        m = _PARAMETER.match(self.s, i)
        if m and (m.end() >= self.n or self.s[m.end()] in _WORD_END or m.group(2)):
            return False
        if not words:
            return True
        kind, text = words[-1]
        return kind == "-" and (text.lower() in _SWITCHES or "command".startswith(text.lower()))

    def literal(self, value: str) -> str:
        """``value`` as a single quoted string of a line this module reads again."""
        return "'" + value.replace("'", "''") + "'"

    def assignment(self, m: "re.Match[str]") -> int:
        """``$name = value``: the name holds the value from here on. A value not worked
        out leaves the name unknown, and what it was set from is read on."""
        s = self.s
        name = self.name_of(m)
        start, end = m.end(), self.statement_end(m.end())
        self.put(s[m.start() : start])
        held = self.env.get(name)
        self.partial = []
        value: Optional[Value]
        try:
            value = self.inner(start, end)
            if m.group(3):
                if held is None:
                    raise Unread
                value = _sized(
                    held + _text(value) if isinstance(held, str) else held + _items(value)
                )
        except Unread:
            value = None
        if value is None and not m.group(3):
            # once more with each variable this module does not know left as it is
            # written: `$d = Join-Path $PWD .codex` holds `$PWD\.codex`
            before = self.worked
            self.lenient = True
            try:
                value = self.inner(start, end)
            except Unread:
                value = None
            finally:
                self.lenient = False
            if self.worked == before:
                # nothing in it was worked out: kept only where it is the home folder or
                # a path under it (`$h = $HOME`, `$d = "$env:USERPROFILE\src"`), held as `~`
                held_as = value if isinstance(value, str) else ""
                home = _HOME_VALUE.match(held_as)
                value = "~" + held_as[home.end() :] if home else None
        if value is None:
            self.env.pop(name, None)
            self.put(self.kept())
            self.at_command = True
            return start
        if name not in self.env and len(self.env) >= MAX_VARIABLES:
            raise TooMuch
        self.env[name] = value
        self.put(spelled(value) if isinstance(value, list) else self.shown(value))
        return end

    def shown(self, value: str) -> str:
        """A value set to a variable, in quotes: the deny-list's own reading of a variable
        (``$D = 'x'``) then reads it too."""
        value = value.replace("\r", " ").replace("\n", " ")
        return "'" + value + "'" if "'" not in value else spelled(value)

    def call_in(self, i: int, end: int) -> Optional[int]:
        """Where the brackets of the call that ends the word ``s[i:end]`` open
        (`$f.CopyTo(` ... `)`), or None where the word does not end in a call's."""
        s = self.s
        if s[i] == "(" or s[end - 1] != ")":
            return None
        for opened in range(i + 1, end - 1):
            self.step()
            if s[opened] == "(" and self.close.get(opened) == end - 1:
                if s[opened - 1].isalnum() or s[opened - 1] == "_":
                    return opened
                return None
        return None

    def called_with(self, i: int, end: int) -> Optional[str]:
        """What the call whose brackets are ``s[i:end]`` is given, each argument worked
        out and written with commas between, or None where they are not arguments that
        can be read (they are then read on as any other word)."""
        if self.close.get(i) != end - 1:
            return None
        for lenient in (False, True):
            self.lenient = lenient
            try:
                given = self.arguments(i + 1, end - 1)
            except Unread:
                continue
            finally:
                self.lenient = False
            for item in given:
                self.note("=", item)
            # `$true`, `$false` and `$null` stay as they are written, bare: in quotes each
            # would be a text, and a text is a yes where a call asks yes or no
            return ",".join(item if _CONSTANT.fullmatch(item) else spelled(item) for item in given)
        return None

    def argument(self, i: int) -> int:
        """One word of a command at ``s[i]``: written as its value where one was worked
        out, else with the variables this module knows written in it, else as it stands
        (a bracket is then read on inside)."""
        s, n = self.s, self.n
        m = _PARAMETER.match(s, i)
        if m and (m.end() >= n or s[m.end()] in _WORD_END or m.group(2)):
            self.put(m.group(0))
            self.note(":" if m.group(2) else "-", m.group(1))
            return m.end()
        end = self.word_end(i, n)
        if end == i:
            self.put(s[i])
            return i + 1
        self.partial = []
        if s[i] == "(" and i and (s[i - 1].isalnum() or s[i - 1] in "_]"):
            # a call's brackets: the commas in them part its arguments before anything
            # else is read (`.CopyTo('.co'+'dex', $true)` is given two)
            given = self.called_with(i, end)
            if given is not None:
                if given:
                    # read without their quotes, and as words of their own: a path among
                    # them is judged as any path a command is given
                    self.worked += 1
                    given = " " + given + " "
                self.put("(" + given + ")")
                return end
        called = self.call_in(i, end)
        for lenient in (False, True):
            # then with each variable this module does not know left as it is written
            # (`Join-Path $PWD .codex` is `$PWD\.codex`)
            if lenient and called is not None:
                break  # a call not worked out: what it is given is read on its own, below
            before = self.worked
            self.lenient = lenient
            try:
                value = self.word(i, end)
            except Unread:
                continue
            finally:
                self.lenient = False
            if lenient and self.worked == before:
                break
            made = spelled(value) if self.worked > before else s[i:end]
            if made != s[i:end] and s[i] == "(" and i and (s[i - 1].isalnum() or s[i - 1] in "_]"):
                # a call's arguments (`[IO.Directory]::Delete($d, $true)`): a word of
                # their own, apart from the name of what is called
                made = " " + made
            self.put(made)
            for item in _items(value):
                self.note("=", item)
            return end
        if self.command is not None:
            self.unread[id(self.command[1])] = True
        if s[i] == "(" and self.close.get(i, -1) > i:
            # read on inside it; the command it is a word of goes on where it closes
            self.note("=", s[i : self.close[i] + 1])
            self.after[self.close[i]] = self.command
            self.command = None
            self.put(self.kept() + "(")
            self.at_command = True
            return i + 1
        if called is not None:
            # a call not worked out (`$f.CopyTo('.co'+'dex', $true)`): what it is given
            # is read on as a word of its own
            self.put(self.kept() + s[i:called])
            self.note("=", s[i:called])
            return called
        self.put(self.kept() + s[i:end])
        self.note("=", s[i:end])
        return end


def read_line(
    text: str,
    budget: Optional[List[int]] = None,
) -> Union[Loop, Reading]:
    """``text`` read as PowerShell: its first loop whose items are worked out, as the text
    to read in its place for each item (the item set to the loop's variable, then the
    body); or, with no such loop, the line with each value written where its form stood.
    ``budget``: one number, the steps this reading may take,
    counted down, so the copies of one line share ``MAX_STEPS``. Raises :class:`TooMuch`
    past a cap."""
    try:
        return _Line(text, budget).run()
    except RecursionError:
        raise TooDeep from None


def unbroken(text: str) -> str:
    """``text`` with each backtick before a line's end read as PowerShell reads it, as a
    blank: the line goes on. The length is kept."""
    return text.replace("`\r\n", "   ").replace("`\n", "  ")


# -- where a comment begins ----------------------------------------------------------------
#: how the statement in a bracket is read: nothing of it yet, a hash table's key, a command and
#: its arguments, a value and its operators, or a keyword, whose block ends it
_FIRST, _KEY, _ARGUMENTS, _VALUES, _KEYWORD = "first", "key", "arguments", "values", "keyword"
#: the keywords a statement of its own follows, and those that a block ends
_BEFORE = frozenset({"return", "throw", "exit", "break", "continue", "static"})
_WITH_BLOCK = frozenset(
    ("if elseif else while until do for foreach switch try catch finally trap").split()
    + ("function filter begin process end").split()
)
_BLANK, _LETTERS = re.compile(r"[^\S\n]+"), re.compile(r"\w+")
_ROUND, _NOT_HEX = re.compile(r"[()]"), re.compile(r"!0[xX]")
_LINE_END = re.compile(r"[\r\n]|\Z")
#: a bare `{` in a braced name is an error
_NAMED = re.compile(r"(?s)\$(?:\{(?:`.|[^`{}])*\}|[$^?]|(?:\w|:(?!:))+\??)|@\w+")
_IN_WORD = re.compile(r"[^\s`'\"$(){};|&,<#]+")
_STATEMENT = re.compile(r"[A-Za-z]+(?=[\s({;]|\Z)")
#: keywords a name follows, and that name
_WITH_NAME = re.compile(
    r"(?i)(?:class|enum|data)[^\S\n]+\w+(?:[^\S\n]*:[^\S\n]*[\w.]+)?"
    r"|(?:break|continue)[^\S\n]+(?!-)[^\s;|&(){}\[\]<#'\"`,@]+"
)
_OPTION_GIVEN = re.compile(r"-[A-Za-z_?][^\s`'\"$(){};|&,>:.\[]*:")
#: a backtick there escapes no quote: the text begins inside the word
_OPTION_TICK = re.compile(r"-[A-Za-z_?][^\s`'\"$(){};|&,<#.\[]*`(?=['\"])")
_OPERATOR_NAMED = re.compile(r"-[A-Za-z]+")
_UNARY = re.compile(r"(?i)-(?:b?not|[ic]?split|join)(?![A-Za-z_:.-]|\d+[a-wyz])")
_SETS = re.compile(r"(?:\?\?|[-+*/%])?=(?!=)")
_A_NUMBER = re.compile(
    r"(?i)(?:0x[0-9a-f]+|(?:\d+(?:\.\d+)*(?:\.(?!\.))?|\.\d+)(?:e[-+]?\d+)?)[dl]?(?:[kmgtp]b)?"
    r"(?![\w'\"$:\[@?])"
)
_A_TYPE = re.compile(
    r"\[[A-Za-z_][\w.+`,-]*(?:\[(?:[\w.,]|\[[\w.,]*\])*\])*\](?P<member>(?:::|\.)\w+)?"
)
_AN_ATTRIBUTE = re.compile(r"\[[A-Za-z_][\w.]*(?=\()")
_HERE = re.compile(r"@(['\"])[^\S\n]*\n")
_REDIRECT = re.compile(r"[1-6*]?>>?(?:&\d)?")
_TO_BLOCK = re.compile(r"\s*\{")
_AS_GIVEN = re.compile(r"--%[^\S\n](?:\"[^\"\n]*\"?|[^\n|\"])*")
#: what ends before a `$(`, a `${` or a text, where any other word would go on into it
_APART = re.compile(
    r"(?s)-[A-Za-z_?][^\s`'\"$(){};|&,<#.:]*(?:(?=\$\()|\$(?=\{))|@(?:(?=\$\()|\$\{(?:`.|[^`{}])*\})"
    r"|(?:-[A-Za-z_?][^\s`'\"$(){};|&,<#.:]*)?\.(?=['\"$])"
    r"|:[A-Za-z_]\w*(?=\$\()"
)
#: the same with a `<` or a `#` among an option's letters, where the signs are letters in a word
_APART_LETTERS = re.compile(r"-[A-Za-z_?][^\s`'\"$(){};|&,.:]*(?:(?=\$\()|\$(?=\{))")
#: the mark after a `:name` is a letter of that word
_LABEL_MARK = re.compile(r":[A-Za-z_]\w*['\"]")


class _Open:
    """A bracket or a text that stands open, or the line itself. ``mode``: how the statement in it
    is read, ``start`` at each new one, ``inside`` the next bracket. ``value``: whether the last
    thing in it was a value. ``word``: whether it opened inside a word, which then goes on after
    it."""

    __slots__ = ("kind", "word", "mode", "start", "inside", "value", "name")

    def __init__(self, kind: str, word: bool = False, mode: str = _FIRST) -> None:
        self.kind, self.word, self.value = kind, word, False
        self.mode = self.start = mode
        self.inside = _FIRST
        self.name = False  # whether the word being read is a command's own name


def uncommented(text: str, glued: bool, signs: Optional[List[Tuple[int, int]]] = None) -> str:
    """``text`` with each block comment that ends read as a blank, where PowerShell reads one: not
    in a quoted text, but for what its ``$( )`` runs, nor after the ``#`` of a line comment. Both
    signs begin a comment where a new word may begin and are letters inside a word. Against a
    variable, a number or a type they stand inside a word in a command's arguments, and not in an
    expression. ``glued``: ``<#`` begins a comment inside a word too. Read once from the left, with
    a list of what stands open, so no line is too deep for it. ``signs``: given where each line
    comment, name in braces, here-string's first line and ``<<`` that begins a word begins and
    ends, for :func:`plainer` and :func:`here_document`; it is written to and never read here."""
    out: List[str] = []
    kept = i = 0  # what is before `kept` is in `out`
    stack, closings = [_Open("")], _closings(text)
    word = member = False  # inside a word; after a value that may have a member (`.x`, `[0]`)
    more = target = ends = False  # after a comma; after a redirection; no `#>` is left
    while i < len(text):
        top, c = stack[-1], text[i]
        if top.kind in ('"', '@"'):
            shut = '"' if top.kind == '"' else '\n"@'
            named = _NAMED.match(text, i) if c == "$" else None
            if c == "`" or top.kind == '"' and text.startswith('""', i):
                i += 2
            elif text.startswith(shut, i):
                stack.pop()
                i += len(shut)
                word, member = top.word, not top.word
            elif text.startswith("$(", i):
                stack.append(_Open("("))
                i += 2
                word = member = False
            else:
                if signs is not None and named:
                    signs.append(named.span())
                i = named.end() if named else i + 1
            continue
        if c == "#" and not word:
            if signs is not None:
                signs.append((i, next(_LINE_END.finditer(text, i)).start()))
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if c == "<" and not ends and (glued or not word) and text.startswith("<#", i):
            end = text.find("#>", i + 2)
            ends = end < 0
            if not ends:
                out += [text[kept:i], " "]
                kept = i = end + 2
                word, member = False, member and not word
                continue
        blank = _BLANK.match(text, i)
        if blank or c == "\n" and (more or top.mode == _KEYWORD and _TO_BLOCK.match(text, i)):
            i = blank.end() if blank else i + 1
            word = member = False
            continue
        if c in "\n;|&":
            if c == "&" and top.mode == _FIRST:
                top.mode = _ARGUMENTS  # a call
            else:
                top.mode, top.value = top.start, False
            word = member = more = target = False
            i += 1
            continue
        more = False
        if member and (c in ".[" or text.startswith("::", i)) and not text.startswith("..", i):
            of_a_name = word and c == ":" and text[i - 1] == "}"
            word = member = False
            i += 2 if c == ":" else 1
            if c == "[":
                stack.append(_Open("[", mode=_VALUES))
                continue
            name = _LETTERS.match(text, i)
            if name:
                i, member = name.end(), not of_a_name
            word = of_a_name
            continue
        if word and c not in "`'\"$(){},":
            letters = _IN_WORD.match(text, i)
            i, member = letters.end() if letters else i + 1, False
        elif c == ",":
            word = member = top.value = False
            more = True
            if top.start == _KEY and top.kind == "(":
                top.mode = _KEY  # an attribute's next argument
            i += 1
        elif c in ">123456*" and _REDIRECT.match(text, i):
            i = _REDIRECT.match(text, i).end()  # type: ignore[union-attr]
            word, member, target = False, False, text[i - 2] != "&"
            if top.mode == _FIRST:
                top.mode = _ARGUMENTS
        elif c in ")}]":
            opener = {")": "(", "}": "{", "]": "["}[c]
            if c == ")":
                while len(stack) > 1 and stack[-1].kind[-1:] != "(":
                    stack.pop()
            word = target = member = False
            if len(stack) > 1 and stack[-1].kind[-1:] == opener:
                word = stack.pop().word
                member = not word
            top = stack[-1]
            top.value = True
            if c == "}" and top.mode == _KEYWORD:
                top.mode, top.value, member = top.start, False, False
            i += 1
        elif c in "({" or (c == "@" and not word and text[i + 1 : i + 2] in ("(", "{")):
            i += 1 if c != "@" else 2
            kind, mode = text[i - 1], _KEY if c == "@" and text[i - 1] == "{" else _FIRST
            if c == "(" and top.inside == _KEY or c == "{" and top.mode == _KEYWORD:
                mode, top.inside = top.inside, _FIRST
            if top.mode in (_FIRST, _KEY):
                top.mode = _VALUES
            stack.append(_Open(kind, mode=mode))
            word = member = target = False
        elif c == "$" and word and top.name and i + 1 in closings:
            i = closings[i + 1]
        elif c == "$" and text.startswith("$(", i):
            if top.mode in (_FIRST, _KEY):
                top.mode = _VALUES
            stack.append(_Open("(", word))
            i += 2
            word = member = target = False
        elif c in "'\"" or (c == "@" and not word and _HERE.match(text, i)):
            if top.mode in (_FIRST, _KEY):
                top.mode = _VALUES
            top.value, target = True, False
            here = _HERE.match(text, i) if c == "@" else None
            if signs is not None and here:
                signs.append(here.span())
            if text[i + bool(here)] == '"':
                stack.append(_Open('@"' if here else '"', word))
                i = here.end() - 1 if here else i + 1
                continue
            end = text.find("\n'@", i + 2) if here else text.find("'", i + 1)
            while not here and end >= 0 and text.startswith("''", end):
                end = text.find("'", end + 2)
            if end < 0:
                break  # never closed: the rest is its text
            i = end + (3 if here else 1)
            member = not word
        elif c == "`":
            broken = 2 if text.startswith("`\n", i) else 3 if text.startswith("`\r\n", i) else 0
            if not word:
                top.name = not broken and top.mode == _FIRST
            if top.name:
                top.mode = _ARGUMENTS
            word = not broken or word and broken == 2
            member = False
            i += broken or 2
        elif word:  # a `$` in it
            named = _NAMED.match(text, i)
            if signs is not None and named:
                signs.append(named.span())
            i, member = named.end() if named else i + 1, False
        else:
            begun = i
            i, word, member = _begun(text, i, top, target, glued)
            if signs is not None and (c == "$" or text.startswith("<<", begun)):
                signs.append((begun, i))
            target = False
    return "".join(out) + text[kept:]


#: what stands before a `#` where this module's own readers of quotes begin a line comment, as it
#: does at the start of the line
COMMENT_AFTER = " \t\n;{("
_ESCAPED = re.compile(r"(?s)`(.)")
#: a sign in a braced name that those readers take for a quote or for a comment's beginning. One
#: with a backtick before it they pass over
_MISTAKEN = re.compile(rf"(?s)`.|(?P<sign>['\"]|(?<=[{COMMENT_AFTER}])#)")
_NAME_SIGN = re.compile(r"`?['\"#]")
#: what `plainer` may find anything in: a quick look before the line is read
_MAY_BE_PLAINER = re.compile(
    rf"(?s)[^{COMMENT_AFTER}]#|\$\{{(?:`.|[^`{{}}])*?['\"#]|@['\"][^\S\r\n]"
)


#: a line up to a `<<` and the sign after it, as :func:`here_document` takes them
_ALONE = re.compile(r"(?s)(?:[^#]*[ \t])?<<[^#]?")


def here_document(text: str) -> bool:
    """Whether a ``<<`` begins a word of ``text`` outside texts and comments, however a ``<#`` inside
    a word is read (``glued`` of :func:`uncommented`): bash's here-document, and to PowerShell an
    error, for which it runs nothing of the text. Only one with a blank or a line's beginning
    before it, no ``#`` before it on its line nor right after it, in a text with no ``--%`` and
    no ``$(`` or backquote before the last: a ``<<`` near those may be one PowerShell accepts."""
    before = text[: max(0, text.rfind("<<"))]
    if "<<" not in text or "--%" in text or "$(" in before or "`" in before:
        return False
    for glued in (True, False):
        signs: List[Tuple[int, int]] = []
        uncommented(text, glued, signs)
        begins = [start for start, _ in signs if text[start] == "<"]
        if not any(_ALONE.fullmatch(text, text.rfind("\n", 0, i) + 1, i + 3) for i in begins):
            return False
    return True


def plainer(text: str, glued: bool) -> str:
    """``text`` with the three things that this module's readers of quotes take otherwise than
    PowerShell does spelled as they read rightly, and nothing else changed. The line means the same:

    - a line comment they do not begin, against a text or a bracket (``echo "a"# 5" wide``): blanks;
    - a name in braces with a quote in it, or with a ``#`` they take for a comment (``${a'b}``,
      ``${#}``): a letter for each such sign, the same wherever the line has that name, and never
      one that makes a name the line may already have;
    - blanks after a here-string's first quote: taken out.

    Where they stand is found by :func:`uncommented`, whose ``glued`` this is."""
    if not _MAY_BE_PLAINER.search(text):
        return text
    signs: List[Tuple[int, int]] = []
    uncommented(text, glued, signs)
    put: List[Tuple[int, int, str]] = []
    names: List[Tuple[int, int, str]] = []
    letters: Dict[str, str] = {}
    for start, end in signs:
        if text[start] == "#":
            if start and text[start - 1] not in COMMENT_AFTER:
                put.append((start, end, " " * (end - start)))
        elif text[start] == "@":
            if text[start + 2 : end].strip("\r\n"):
                put.append((start + 2, end, "\r\n" if text[end - 2] == "\r" else "\n"))
        elif text.startswith("${", start) and text[end - 1] == "}":
            name = _ESCAPED.sub(r"\1", text[start + 2 : end - 1]).lower()
            names.append((start + 2, end - 1, name))
            if any(m["sign"] for m in _MISTAKEN.finditer(text, start + 1, end - 1)):
                letters[name] = ""
    taken = (text + "\n" + _ESCAPED.sub(r"\1", text)).lower()
    for name in letters:
        count, made, letter = 0, "", ""
        while not made or made in taken:
            letter = "qxzjkwvyhgfbpmudcnsrlotiae"[count % 26] * (count // 26 + 1)
            made, count = _NAME_SIGN.sub(letter, name), count + 1
        letters[name], taken = letter, f"{taken}\n{made}"
    for start, end, name in names:
        if name in letters:
            put.append((start, end, _NAME_SIGN.sub(letters[name], text[start:end])))
    out: List[str] = []
    kept = 0
    for start, end, plain in sorted(put):
        out += [text[kept:start], plain]
        kept = end
    return "".join(out) + text[kept:]


def _closings(text: str) -> Dict[int, int]:
    """Where each round bracket of ``text`` that closes has closed, the brackets counted alone: in
    a command's own name PowerShell reads no quote and no comment in them."""
    closed: Dict[int, int] = {}
    opened: List[int] = []
    for m in _ROUND.finditer(text):
        if m[0] == "(":
            opened.append(m.start())
        elif opened:
            closed[opened.pop()] = m.end()
    return closed


def _begun(text: str, i: int, top: _Open, target: bool, glued: bool) -> Tuple[int, bool, bool]:
    """The word, value or operator that begins at ``i`` for :func:`uncommented`: how far it is
    read, whether that is inside a word, and whether a member may follow."""
    c, first = text[i], top.mode in (_FIRST, _KEY)
    arguments = top.mode in (_ARGUMENTS, _KEYWORD)
    top.name = False
    m = _NAMED.match(text, i)
    if m:
        top.mode, top.value = _VALUES if first else top.mode, True
        return m.end(), arguments or target, True
    m = _OPTION_GIVEN.match(text, i) or (None if target else _APART.match(text, i))
    if not (m or glued or target):
        m = _APART_LETTERS.match(text, i)
    operator = not target and top.mode == _VALUES and top.value
    if m and not operator and (arguments or not _UNARY.match(text, i)):
        top.mode = _ARGUMENTS if first else top.mode
        return m.end(), False, False
    m = None if target else _OPTION_TICK.match(text, i) or _LABEL_MARK.match(text, i)
    if m and (arguments or first):
        top.mode = _ARGUMENTS if first else top.mode
        return m.end(), True, False
    of_a_type = _A_TYPE.match(text, i)
    if of_a_type and top.mode == _KEYWORD:
        return of_a_type.end(), False, False  # `catch [X]`
    if target or arguments:
        m = None if target else _AS_GIVEN.match(text, i)
        return (m.end(), False, False) if m else (i + 1, True, False)
    m = of_a_type or _A_NUMBER.match(text, i) or _AN_ATTRIBUTE.match(text, i)
    if m:
        if c == "[" and not of_a_type:
            top.inside = _KEY
        top.mode, top.value = _VALUES, True
        return m.end(), False, bool(of_a_type and of_a_type["member"])
    if top.mode == _KEY and (c.isalnum() or c == "_"):
        m = _LETTERS.match(text, i)
        top.mode, top.value = _VALUES, True
        return m.end() if m else i + 1, False, False
    if top.value:
        if text.startswith(("--", "++"), i):
            return i + 2, False, False  # `$x--`, still a value
        m = _SETS.match(text, i)
        if m:
            top.mode, top.value = _FIRST, False
            return m.end(), False, False
        m = _OPERATOR_NAMED.match(text, i)
        if m or c in "-+*/%!.?:" and not (c in ".:" and text[i + 1 : i + 2].isalnum()):
            top.value = False
            return m.end() if m else i + 1 + text.startswith(("..", "::"), i), False, False
        if text[i : i + 2].lower() == "in" and text[i + 2 : i + 3].isspace():
            top.mode, top.value = _FIRST, False  # `foreach ($x in ...)`
            return i + 2, False, False
    m = _STATEMENT.match(text, i) if first else None
    named = m.group().lower() if m else ""
    m = _WITH_NAME.match(text, i) if named else None
    if m:
        top.mode, top.inside = _KEYWORD, _KEY if named == "enum" else _FIRST
        return m.end(), False, False
    if named in _BEFORE:
        blank = _BLANK.match(text, i + len(named))
        m = _STATEMENT.match(text, blank.end()) if blank else None
        if m and m.group().lower() in _BEFORE | _WITH_BLOCK:
            top.mode, top.name = _ARGUMENTS, True  # `return if`: the second is a command's name
            return m.end(), True, False
        return i + len(named), False, False
    if named in _WITH_BLOCK:
        top.mode, top.inside = _KEYWORD, _ARGUMENTS if named == "switch" else _FIRST
        return i + len(named), True, False
    m = _UNARY.match(text, i)
    if _NOT_HEX.match(text, i):
        pass  # one word
    elif m or c in "-+!" and not text[i + 1 : i + 2].isalpha() and text[i + 1 : i + 2] != "=":
        top.mode, top.value = _VALUES, False
        return m.end() if m else i + 1, False, False
    top.mode, top.name = _ARGUMENTS, first
    return i + 1, c != "." or (text[i + 1 : i + 2] or " ") not in " \t\r'\"$({", False


# -- one spelling for what PowerShell lets a line spell many ways --------------------------
#: a type in its brackets, with the blanks and the assembly PowerShell lets it carry:
#: `[ IO.File ]`, `[System.IO.File, mscorlib]`
_TYPE = re.compile(r"\[\s*([A-Za-z_][\w.]*)\s*(?:,[^\[\]\n]{0,256})?\]")
#: a type made from its name: `[type]'IO.File'`, `'IO.File' -as [type]`, `::GetType('IO.File')`
_TYPE_CAST = re.compile(
    r"\[type\]\s*\(?\s*(['\"])([A-Za-z_][\w.]*)(?:,[^'\"\n]{0,256})?\1\s*\)?", re.I
)
_TYPE_AS = re.compile(r"(['\"])([A-Za-z_][\w.]*)(?:,[^'\"\n]{0,256})?\1\s*-as\s*\[type\]", re.I)
_TYPE_GOT = re.compile(
    r"(?:::|\.)gettype\(\s*(['\"])([A-Za-z_][\w.]*)(?:,[^'\"\n]{0,256})?\1[^()\n]{0,64}\)", re.I
)
#: a type alone in brackets, and the blanks round the `::` after one
_TYPE_HELD = re.compile(r"\(\s*(\[[A-Za-z_][\w.]*\])\s*\)(?=\s*::)")
_TYPE_CALL = re.compile(r"(?<=\])\s*::\s*")
#: a variable set to a type and nothing more: `$f = [IO.File]`
_TYPE_SET = re.compile(r"\$(\w+)\s*=\s*(\[[A-Za-z_][\w.]*\])\s*(?=[;\n]|$)")
#: The file and folder types by their last name alone, as `using namespace System.IO` (or
#: any other namespace of theirs) lets a line write them, with the name the deny-list
#: knows each by. Without the `using` the bare name is no type at all, so nothing else is
#: read as one.
BARE_TYPES = {
    "file": "IO.File",
    "directory": "IO.Directory",
    "fileinfo": "IO.FileInfo",
    "directoryinfo": "IO.DirectoryInfo",
    "streamwriter": "IO.StreamWriter",
    "filestream": "IO.FileStream",
    "zipfile": "IO.Compression.ZipFile",
    "zipfileextensions": "IO.Compression.ZipFileExtensions",
    "filesystem": "VisualBasic.FileSystem",
}
#: .NET's working folder set in the other ways it can be: by its setter, and added to
_SET_CD = re.compile(r"(?<=::)set_currentdirectory\s*\(", re.I)
_ADD_CD = re.compile(r"(?<=::)currentdirectory\s*\+=\s*(['\"]?)([\\/]*)", re.I)
#: a hashtable written on the line and set to a variable, and one of its entries
_TABLE = re.compile(r"\$(\w+)\s*=\s*@\{([^{}]*)\}")
_LONG_TABLE = re.compile(r"(\$\w+\s*=\s*@)\{[^{}]{2049,}\}")
_ENTRY = re.compile(r"\s*(['\"]?)([A-Za-z_]\w*)\1\s*=\s*(.*)$", re.S)
_SWITCH_VALUE = re.compile(r"\$true|\$false|\d+", re.I)


def canonical(text: str) -> str:
    """``text`` with each of these written the one way the deny-list and this module's
    own readers know, to be read beside the line as written:

    - a type's brackets without blanks or an assembly, and nothing between them and the
      `::` of a call (`[ IO.File ]`, `[System.IO.File, mscorlib]  ::Delete`);
    - a type made from its name (`[type]'IO.File'`, `'IO.File' -as [type]`,
      `[type]::GetType('System.IO.File')`) or held alone in brackets, as the type;
    - a file or folder type by its last name (`[File]`, after `using namespace System.IO`)
      by the name it is known by (``BARE_TYPES``);
    - a variable set to a type and nothing more, where a call is made on it
      (`$f = [IO.File]; $f::Delete(...)`), as the type;
    - .NET's working folder set by `set_CurrentDirectory(...)` or `+=`, as set with `=`;
    - a hashtable written on the line, where a command is given it whole (`ri @h`), as
      the parameters it holds (`$h = @{Path = '.git'; Recurse = 1}` gives
      `-Path '.git' -Recurse:1`)."""
    out = _TYPE_CAST.sub(lambda m: "[" + m.group(2) + "]", text)
    out = _TYPE_AS.sub(lambda m: "[" + m.group(2) + "]", out)
    out = _TYPE_GOT.sub(lambda m: "::[" + m.group(2) + "]", out)

    def typed(m: "re.Match[str]") -> str:
        name = m.group(1)
        return "[" + BARE_TYPES.get(name.lower(), name) + "]"

    out = _TYPE.sub(typed, out)
    out = _TYPE_HELD.sub(lambda m: m.group(1), out)
    out = _TYPE_CALL.sub("::", out)
    for m in list(_TYPE_SET.finditer(out))[:MAX_VARIABLES]:
        held = re.compile(r"\$" + re.escape(m.group(1)) + r"\s*(?=::)", re.I)
        out = held.sub(lambda _, kind=m.group(2): kind, out)  # type: ignore[misc]
    out = _SET_CD.sub("CurrentDirectory = (", out)
    out = _ADD_CD.sub(
        lambda m: "CurrentDirectory = " + m.group(1) + (".\\" if m.group(2) else ""), out
    )
    # every table, and every entry of one: as many as the line holds. One given to many
    # commands is written for each, so the length is looked at after each table
    for m in list(_TABLE.finditer(out)):
        given = []
        for entry in re.split(r"[;\n]", m.group(2)):
            pair = _ENTRY.match(entry)
            if pair:
                value = pair.group(3).rstrip()
                sep = ":" if _SWITCH_VALUE.fullmatch(value) else " "
                given.append("-" + pair.group(2) + sep + value)
        splat = re.compile(r"(?<![\w$@'\"])@" + re.escape(m.group(1)) + r"(?![\w.:{(])", re.I)
        out = splat.sub(lambda _, words=" ".join(given): words, out)  # type: ignore[misc]
        if len(out) > 4 * MAX_VALUE:
            raise TooMuch
    if len(out) > MAX_VALUE:
        # a long table stands in the line twice by now, and makes it longer than a line may
        # be: it is read where it is given, and left out where it is set
        out = _LONG_TABLE.sub(r"\1{}", out)
    if len(out) > 4 * MAX_VALUE:
        raise TooMuch
    return out


# -- the names a line's texts spell ------------------------------------------------------
#: how deep a script in a string in a script is read; a deeper one refuses the line
MAX_NESTED = 8
#: the most names written into one line; more refuse it
MAX_NAMES = 64

#: the commands that give the items they are given, as they are named
_GETTERS = frozenset({"get-item", "gi", "resolve-path", "rvpa", "convert-path", "cvpa"})
#: the commands that set a variable by its name
_SETTERS = frozenset({"new-variable", "nv", "set-variable", "sv", "set"})
#: the commands that read a variable by its name
_READERS = frozenset({"get-variable", "gv"})
#: the commands that change the folder a line's relative paths are read from
_MOVERS = frozenset(
    {"cd", "chdir", "sl", "set-location", "pushd", "push-location", "popd", "pop-location"}
)
#: the commands that give the folder the line runs in, and what .NET and PowerShell call it
_WHERE = frozenset({"pwd", "gl", "get-location"})
_WHERE_NAMED = ("currentdirectory", "currentlocation")
#: a path's last part, after the folders it is under
_LAST_PART = re.compile(r"(?s)(.*?)([\\/]?)([^\\/]*)$")
#: the variables that hold the home folder: each is read as `~`, where a path begins
_HOME_NAMED = frozenset({"home", "env:userprofile", "env:home"})
#: .NET's own listings of a folder: `[IO.Directory]::GetFiles(X)`, `(Get-Item X).GetDirectories()`
_NET_LISTER = re.compile(
    r"(?:::|\.)(?:get|enumerate)(?:files|directories|filesystementries|filesysteminfos)$",
    re.IGNORECASE,
)
#: `$PWD.Path`: the folder still
_PWD_PATH = re.compile(r"\.(?:provider)?path(?![\w.(])", re.IGNORECASE)
#: how a path names the file system it is on (`FileSystem::.codex`)
_PROVIDER = re.compile(r"(?:microsoft\.powershell\.core\\)?filesystem::", re.IGNORECASE)
#: the commands and keywords that only read what they are given: a listing piped or
#: looped into one of them is no name of something it writes. Any other command, and one
#: started by a variable, may write what it is given
_ONLY_READ = frozenset(
    {
        "select-object", "select", "where-object", "where", "?", "sort-object", "sort",
        "measure-object", "measure", "format-table", "ft", "format-list", "fl", "format-wide",
        "fw", "get-content", "gc", "cat", "type", "write-host", "write-output", "echo", "write",
        "out-null", "out-string", "out-host", "oh", "group-object", "group", "get-member", "gm",
        "foreach-object", "foreach", "%", "get-item", "gi", "get-childitem", "gci", "ls", "dir",
        "test-path", "resolve-path", "rvpa", "convert-path", "cvpa", "select-string", "sls",
        "get-filehash", "convertto-json", "split-path", "join-path", "if", "elseif", "else",
        "switch", "while", "for", "do", "try", "catch", "finally", "return",
    }
)  # fmt: skip
#: what begins a block that runs where it is called, with what it is called with
_DEFINERS = frozenset({"function", "filter"})
#: the variables that hold what a block is given
_GIVEN = frozenset({"_", "psitem", "input", "args", "this"})
#: variables PowerShell sets itself: none is a block's parameter
_AUTOMATIC = frozenset(
    {
        "pwd", "home", "null", "true", "false", "psscriptroot", "pscommandpath", "myinvocation",
        "error", "lastexitcode", "host", "pid", "profile", "psversiontable", "pshome",
        "executioncontext", "ofs", "shellid", "matches", "psboundparameters", "pscmdlet",
    }
)  # fmt: skip
_BRACKETS = re.compile(r"\[[\w.\[\], ]*\]")
_SCRIPT = re.compile(r"[\s(;|]")
#: where a name read out of a longer text ends
_CUT = frozenset(_WORD_END + "'\"`$")
_BARE_END = frozenset(" \t\r\n;|&(){}'\"`$,=+<>[")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_BASE64_WORD = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}(?![^\s;|&)}])")
_SPLAT = re.compile(r"@(?:\{([^{}\n]+)\}|(\w+))")
_FOREACH_ITEM = re.compile(r"\s*\$(\w+)\s+in\s", re.IGNORECASE)
_SHELLS_BARE = frozenset({"powershell", "pwsh"})
#: what may run a string as a script: a line that holds one of these has its strings read
#: as scripts whose words are parts of paths; a line that holds none has them read as
#: what they may only be, prose (`git commit -m "touch .git hooks"`)
_RUNS = re.compile(
    r"(?<![\w-])(?:iex|invoke-expression|invoke-command|icm|powershell|pwsh|cmd|start-process"
    r"|saps|start|start-job|sajb)(?:\.exe)?(?![\w-])|scriptblock|invokescript|addscript"
    r"|\.invoke\(|(?<![&>\d])&\s*[$('\"@]|(?:^|[;|{(\s])\.\s*[($'\"]",
    re.IGNORECASE,
)


class _Bag:
    """The texts one command holds, and where more of them come from: the variables it
    reads, and the commands whose texts reach it (the brackets in it, the stage piped
    into it, the command a block it stands in is given by)."""

    __slots__ = ("texts", "refs", "bags", "sources")

    def __init__(self) -> None:
        self.texts: List[str] = []
        #: each variable read, with the command a block's own variable would be given by
        self.refs: List[Tuple[str, Optional["_Bag"]]] = []
        self.bags: List["_Bag"] = []
        #: what a command that lists or gets items names: see :meth:`_Names.sources_of`
        self.sources: List[Tuple[int, str, str, str, bool, bool, bool]] = []


class _Command(_Bag):
    """One command of a line: a stage of a pipeline, or what stands between two brackets."""

    __slots__ = (
        "name", "words", "at", "parts", "plain", "open", "first", "more", "given", "value",
        "inner", "called", "here", "lists", "piped", "after",
    )  # fmt: skip

    def __init__(self) -> None:
        super().__init__()
        self.name: Optional[str] = None
        #: each word: a parameter (``-``, ``:`` with a colon), a plain text (``=``; ``,``
        #: after a comma) or a word that is more than one text (``?``)
        self.words: List[Tuple[str, str]] = []
        self.at = -1  #: where names are written: its end, or where a comment begins
        self.parts: List[str] = []
        self.plain = True
        self.open = False
        self.first: Optional[str] = None  #: the variable it begins with
        self.more = False  #: the word being read follows a comma
        self.given: Optional[_Bag] = None  #: the command the block it stands in is given by
        self.value = True  #: nothing in it calls anything: no `&`, no bracket, no block
        self.inner = False  #: it stands in brackets: an expression, its texts its parts
        self.called = False  #: its first word is a bare word: a command's name, no part
        #: it reads the folder the line runs in (`$PWD`, `(Get-Location)`, `(Get-Item .)`,
        #: `[Environment]::CurrentDirectory`): a folder it lists that is not worked out
        #: may be that one
        self.here = False
        self.lists = False  #: it calls one of .NET's listings of a folder (`_NET_LISTER`)
        self.piped: Optional["_Command"] = None  #: the stage piped into it
        self.after = ""  #: the sign it, or the pipeline it is a stage of, stands after


class _Script:
    """One text read as a line: its commands, and the strings in it read as lines."""

    __slots__ = ("s", "close", "commands", "strings", "depth", "sign")

    def __init__(self, s: str, depth: int) -> None:
        self.s = s
        self.depth = depth  #: 0 for the line itself, one more for each string it is in
        self.close = _pairs(s)
        self.commands: List[_Command] = []
        self.sign = ""  #: the last sign read that ends a pipeline
        self.strings: List[Tuple[int, int, List["_Script"]]] = []


class _Index:
    """Every start, middle and end of each protected name, to look a text up in."""

    def __init__(self, needles: Tuple[str, ...]) -> None:
        self.needles = needles
        self.longest = max((len(n) for n in needles), default=0)
        self.heads: Dict[str, List[Tuple[int, int]]] = {}
        self.mids: Dict[str, List[Tuple[int, int]]] = {}
        self.tails: Dict[str, List[Tuple[int, int]]] = {}
        for x, n in enumerate(needles):
            for k in range(1, len(n)):
                self.heads.setdefault(n[:k], []).append((x, k))
                self.tails.setdefault(n[k:], []).append((x, k))
                for b in range(k + 1, len(n) + 1):
                    self.mids.setdefault(n[k:b], []).append((x, k))


_INDEXES: Dict[Tuple[str, ...], _Index] = {}


def _index(needles: Tuple[str, ...]) -> _Index:
    found = _INDEXES.get(needles)
    if found is None:
        if len(_INDEXES) > 16:
            _INDEXES.clear()
        # given as it was made, never read back: a call in another thread may empty the table
        found = _INDEXES[needles] = _Index(needles)
    return found


def _folders(needles: Tuple[str, ...]) -> Tuple[str, ...]:
    """Each run of whole parts of each protected name (``.git``, ``hooks``, ``.git/hooks``):
    what a line may move into on its way to the name."""
    runs: Dict[str, None] = {}
    for needle in needles:
        parts = [part for part in needle.split("/") if part]
        for a in range(len(parts)):
            for b in range(a + 1, len(parts) + 1):
                runs["/".join(parts[a:b])] = None
    return tuple(runs)


#: a text's part in a protected name: the name, the letters of it the text covers (from,
#: to), and the text as it is written into the name
_Use = Tuple[int, int, int, str]


class _Names:
    """One line read for the protected names its texts spell.

    Nothing is worked out here. Each command's texts are gathered: its own, those of the
    brackets in it, those piped into it, those of every variable it reads (all the texts
    the variable is set from anywhere on the line, in a loop or not) and, in a block, those
    of the command the block is given by. Where some of those texts, in any order and with
    any others left out, spell a protected name (``'.co'``, ``'dex\\hooks.json'``; a
    separator may stand between two of them), the name is written after the command. The
    deny-list then judges the command with the name in it, as if it had been written
    there. A string that may be a script is read as a line of its own, and written back
    with its names in it."""

    def __init__(
        self,
        needles: Tuple[str, ...],
        listed: Optional[Callable[..., List[str]]],
        evaluated: Optional[Callable[[str], List[str]]],
        budget: List[int],
    ) -> None:
        self.index = _index(needles)
        #: the same for a command that moves to a folder: any part of a name on the way
        self.folders = _index(_folders(needles))
        self.folder_uses: Dict[str, List[_Use]] = {}
        self.listed = listed
        self.evaluated = evaluated
        self.budget = budget
        self.vars: Dict[str, List[_Bag]] = {}
        self.all = _Bag()  #: every command of the line
        self.moved = False  #: the line changes folder: a listing is then left to its reader
        self.uses: Dict[str, List[_Use]] = {}
        #: the name each text would call a function by (`function:` and the text, lowered)
        self.function_keys: Dict[str, str] = {}
        #: the names each set of texts spells (:meth:`spelled_by`), and the steps it took
        self.spelled: Dict[
            Tuple[int, int, Tuple[str, ...], Tuple[str, ...], bool, bool], Tuple[List[str], int]
        ] = {}
        #: each command's walk (:meth:`gathered`), taken once the line is read
        self.walks: Dict[
            int,
            Tuple[
                Dict[str, None],
                List[Tuple[int, str, str, str, bool, bool, bool]],
                FrozenSet[int],
            ],
        ] = {}
        self.written = 0
        self.runs = False  #: the line holds what may run a string as a script (`_RUNS`)
        self.decoded: Dict[int, List[_Script]] = {}  #: a command's encoded scripts
        #: each string read as a script, as written with its names: a line of its own
        self.scripts: Dict[str, None] = {}
        #: some command of the line lists or gets items: set by :func:`named` once the
        #: line is read, and until then taken to be so
        self.items_named = True

    def named_by(self, needles: Tuple[str, ...]) -> None:
        """Write for ``needles`` from here on, as if none had been written for: these are
        read and set where names are written, never where the line is read."""
        self.index, self.folders = _index(needles), _index(_folders(needles))
        self.uses, self.folder_uses, self.spelled = {}, {}, {}
        self.written, self.scripts = 0, {}

    def step(self, count: int = 1) -> None:
        self.budget[0] -= count
        if self.budget[0] < 0:
            raise TooMuch

    # -- reading ---------------------------------------------------------------------------
    def script(self, text: str, context: Optional[_Bag], depth: int, up: Optional[_Bag]) -> _Script:
        if depth > MAX_NESTED:
            raise TooMuch
        self.step(len(text))
        sc = _Script(text, depth)
        self.statements(sc, 0, len(text), context, [], up, depth)
        return sc

    def command(
        self,
        sc: _Script,
        cmd: Optional[_Command],
        prev: Optional[_Command],
        context: Optional[_Bag],
        up: Optional[_Bag],
    ) -> _Command:
        if cmd is not None:
            return cmd
        cmd = _Command()
        cmd.given = up if up is not None else context
        cmd.inner = up is not None
        if prev is not None:
            cmd.bags.append(prev)
            cmd.piped = prev
        cmd.after = sc.sign
        sc.commands.append(cmd)
        self.all.bags.append(cmd)
        return cmd

    def script_begins(self, cmd: _Command, two: str) -> bool:
        """Whether the word that begins with ``two`` is the script ``cmd``, PowerShell
        itself, is given: its first word, or the one after ``-Command`` or a switch."""
        if two[0] == "-" and two[1:].isalpha():
            return False
        kind, text = cmd.words[-1]
        if cmd.name == "cmd":
            return len(cmd.words) > 1 and text.lower() in ("/c", "/k")
        if len(cmd.words) == 1:
            return True
        return kind == "-" and (text.lower() in _SWITCHES or "command".startswith(text.lower()))

    def flush(self, cmd: Optional[_Command]) -> None:
        """The word being read is over."""
        if cmd is None or not cmd.open:
            return
        text = "".join(cmd.parts)
        if cmd.name is None:
            # a program by its path is the program (`C:\...\powershell.exe`)
            name = re.split(r"[\\/]", text.lower())[-1] if cmd.plain else ""
            cmd.name = name[:-4] if name.endswith(".exe") else name
        kind = "?" if not cmd.plain else "," if cmd.more else "="
        cmd.words.append((kind, text if cmd.plain else ""))
        if len(cmd.words) > 4 * MAX_ITEMS:
            raise TooMuch
        cmd.parts, cmd.plain, cmd.open, cmd.more = [], True, False, False

    def holds(self, cmd: _Command, text: str) -> None:
        """``text`` is one of the texts of ``cmd``."""
        cmd.texts.append(text)
        if "{" in text and _FORMAT_ITEM.search(text):
            # what stands round a format's items (`'{0}\hooks.json' -f $d`) is text too
            cmd.texts.extend(piece for piece in _FORMAT_ITEMS.split(text) if piece)

    def text(self, cmd: _Command, text: str) -> None:
        self.holds(cmd, text)
        cmd.parts.append(text)
        cmd.open = True
        if text[:9].lower() == "variable:":
            cmd.refs.append((text[9:].lower(), None))

    def finish(
        self,
        sc: _Script,
        cmd: Optional[_Command],
        at: int,
        targets: List[str],
        feeds: List[str],
        up: Optional[_Bag],
        context: Optional[_Bag],
        depth: int,
    ) -> None:
        """The command is over at ``sc.s[at]``: what it sets, lists or runs is noted."""
        if cmd is None:
            return
        self.flush(cmd)
        if cmd.at < 0:
            cmd.at = at
        if up is not None:
            up.bags.append(cmd)
        for name in targets + feeds:
            self.vars.setdefault(name, []).append(cmd)
        name, words = cmd.name or "", cmd.words
        plain = [text for kind, text in words[1:] if kind in "=,"]
        if (
            name in _WHERE
            or (name in _GETTERS and plain and all(t.rstrip("\\/") == "." for t in plain))
            or words == [("=", ".")]
        ):
            cmd.here = True  # `$PWD` and `"$PWD"` are read as `.`
        if name == "join-path" and any(text.strip("\\/.") for text in plain):
            cmd.here = False  # a folder under it (`Join-Path (pwd) src`): not the folder
        if cmd.here and isinstance(up, _Command):
            up.here = True
        if name in _MOVERS:
            self.moved = True
        elif name in _SETTERS:
            for text in plain:
                self.vars.setdefault(text.lower(), []).append(cmd)
        elif name in _READERS:
            cmd.refs.extend((text.lower(), None) for text in plain)
        elif name in _GETTERS:
            cmd.sources.extend((id(cmd), "item", text, "", True, True, True) for text in plain)
            if any(k in "-:" and len(t) > 1 and "force".startswith(t.lower()) for k, t in words):
                # `-Force` gets the hidden items too: where a dot hides a name, a wildcard
                # that begins a name (`*`, `src\?odex`) is one that begins with a dot too
                for text in plain:
                    head, sep, last = _LAST_PART.match(text).groups()  # type: ignore[union-attr]
                    if last[:1] in ("*", "?"):
                        dotted = head + sep + "." + last
                        cmd.sources.append((id(cmd), "item", dotted, "", True, True, True))
        elif name in _LISTERS:
            self.listing(cmd)
        if cmd.lists:
            # .NET's listing of a folder: each text in its brackets may be the folder, and
            # so may the one the line runs in where it reads that; at any depth, as the
            # call may ask
            inside = [
                text
                for bag in cmd.bags
                if isinstance(bag, _Command) and bag.inner
                for kind, text in bag.words
                if kind in "=," and text
            ]
            for folder in dict.fromkeys(inside[:MAX_ITEMS] + (["."] if cmd.here else [])):
                cmd.sources.append((id(cmd), "tree", folder, "*", True, True, True))
        for k, (kind, text) in enumerate(words[:-1]):
            if kind not in "-:" or words[k + 1][0] != "=":
                continue
            low, value = text.lower(), words[k + 1][1]
            if (
                low in ("ov", "pv")
                or (len(low) > 3 and "outvariable".startswith(low))
                or (len(low) > 1 and "pipelinevariable".startswith(low))
                or (name in ("tee-object", "tee") and "variable".startswith(low))
            ):
                # the command's own output, kept under a name
                self.vars.setdefault(value.lstrip("+").lower(), []).append(cmd)
            elif (
                name in _SHELLS_BARE
                and low[:1] == "e"
                and ("encodedcommand".startswith(low) or low == "ec")
            ):
                self.encoded(value, cmd, context, depth)

    def encoded(self, word: str, cmd: _Command, context: Optional[_Bag], depth: int) -> None:
        """``powershell -EncodedCommand``'s word: the script it holds is read, and what its
        commands name is written after this one."""
        if not _BASE64.fullmatch(word):
            return
        try:
            text = base64.b64decode(word, validate=True).decode("utf-16-le")
        except (binascii.Error, ValueError):
            return
        for alt in [text] + (self.evaluated(text) if self.evaluated else []):
            self.decoded.setdefault(id(cmd), []).append(self.script(alt, context, depth + 1, cmd))

    def listing(self, cmd: _Command) -> None:
        """What ``Get-ChildItem`` lists: each folder it is given (the one the line runs
        in when none), the pattern its names must match, and whether files, folders and
        hidden ones are listed. A parameter that is not known, or a folder or pattern that
        is more than one text, lists everything it may."""
        folders: List[str] = []
        patterns: List[str] = []
        files = dirs = True
        hidden = False
        placed = 0
        taking: Optional[str] = None
        slot = ""
        unknown = False
        nowhere = False  #: a folder it is given is not worked out
        deep = False  #: the folders under each folder are listed too
        loose = False  #: a word that may be no folder was read as one
        for kind, text in cmd.words[1:]:
            if kind in "-:":
                short = _GET_CHILDITEM_ALIASES.get(text.lower())
                name = short or _prefixed(text, _GET_CHILDITEM)
                taking = None
                if name is None:
                    if not _prefixed(text, _COMMON):
                        hidden = True  # `-fo`, or a parameter not known: nothing is left out
                    taking = "" if kind == ":" or _prefixed(text, _COMMON) else None
                elif _GET_CHILDITEM[name] or kind == ":":
                    taking = name
                elif name == "file" and (short or text.lower() == "file"):
                    dirs = False
                elif name == "directory" and (short or text.lower() == "directory"):
                    files = False
                if name in ("force", "hidden", "system"):
                    hidden = True  # also with a value after a colon: `-Force:$true`
                if taking == "attributes":
                    hidden = True
                if name in ("recurse", "depth"):
                    deep = True
                continue
            if kind != ",":
                if taking is None and slot == "attributes":
                    # `-Attributes D+H`: what follows its first word may be more of it,
                    # and no folder, so the folder the line runs in is listed too
                    loose = True
                if taking is None:
                    placed += 1
                    taking = "path" if placed == 1 else "filter" if placed == 2 else ""
                slot, taking = taking, None
            if kind == "?":
                unknown = unknown or slot in ("path", "literalpath", "filter", "include")
                nowhere = nowhere or slot in ("path", "literalpath")
            elif slot in ("path", "literalpath"):
                # an empty folder name, or a provider's name alone, is the folder the line
                # runs in: `gci ''` lists it, as `gci .` does (a provider's name alone and
                # `-LiteralPath ''` fail in Windows PowerShell 5.1 and are read so too)
                folders.append((_PROVIDER.sub("", text, 1) if "::" in text else text) or ".")
            elif slot in ("filter", "include"):
                patterns.append(text)
        if nowhere and (
            cmd.here
            or any(getattr(b, "here", False) for ref, _ in cmd.refs for b in self.vars.get(ref, ()))
        ):
            folders.append(".")  # not worked out, and read from the folder the line runs in
        if nowhere or not folders:
            # a folder it is given by a command that gets it: in its brackets
            # (`gci (Resolve-Path ..)`), held (`$p = gi ~; gci $p`), or piped in where
            # the listing names none itself (`gi .. | gci`)
            given: List[_Bag] = list(cmd.bags) if nowhere else [cmd.piped or _Bag()]
            given += [b for ref, _ in cmd.refs for b in self.vars.get(ref, ()) if nowhere]
            for bag in given:
                if not isinstance(bag, _Command):
                    continue
                got = []
                if (bag.name or "") in _GETTERS:
                    got = [text for kind, text in bag.words[1:] if kind in "=,"]
                elif not bag.called and len(bag.words) == 1 and bag.words[0][0] == "=":
                    got = [bag.words[0][1]]  # a text alone: `'..' | gci`
                folders.extend(t for t in got if t.rstrip("\\/") not in ("", "."))
            if folders and not nowhere:
                folders.append(".")  # and the folder the line runs in, as with none piped in
        if loose and folders:
            folders.append(".")
        if unknown:
            patterns = []
            if not folders:
                return  # a folder this module cannot name
        if not files and not dirs:
            files = dirs = True
        for folder in folders or ["."]:
            for pattern in patterns or ["*"]:
                kind = "tree" if deep else "list"
                cmd.sources.append((id(cmd), kind, folder, pattern, files, dirs, hidden))
        if len(cmd.sources) > MAX_ITEMS:
            raise TooMuch

    def statements(
        self,
        sc: _Script,
        i: int,
        end: int,
        context: Optional[_Bag],
        feeds: List[str],
        up: Optional[_Bag],
        depth: int,
    ) -> None:
        """The commands of ``sc.s[i:end]``. ``context``: the command a block here is given
        by. ``feeds``: the variables everything here is set to. ``up``: the command these
        stand in the brackets of."""
        s, close = sc.s, sc.close
        cmd: Optional[_Command] = None
        prev: Optional[_Command] = None
        targets: List[str] = []
        lead: Optional[List[str]] = []  #: the variables read with nothing else before them
        while i < end:
            self.step()
            c = s[i]
            two = s[i : i + 2]
            if (
                cmd is not None
                and not cmd.open
                and (cmd.name in _SHELLS_BARE or cmd.name == "cmd")
                and c not in " \t\r\n;|&#)}"
                and self.script_begins(cmd, two)
            ):
                # what PowerShell itself is given is a script: commands of their own
                self.finish(sc, cmd, i, targets, feeds, up, context, depth)
                cmd, prev, targets, lead = None, None, [], []
            if c in " \t\r":
                self.flush(cmd)
                i += 1
            elif c == "`":
                cmd = self.command(sc, cmd, prev, context, up)
                made = _ESCAPES.get(s[i + 1 : i + 2], s[i + 1 : i + 2])
                if made:
                    self.text(cmd, made)
                lead = None
                i += 2
            elif c in ";\n" or two in ("||", "&&"):
                self.finish(sc, cmd, i, targets, feeds, up, context, depth)
                cmd, prev, targets, lead = None, None, [], []
                sc.sign = two if two in ("||", "&&") else c
                i += len(sc.sign)
            elif c == "|":
                self.finish(sc, cmd, i, targets, feeds, up, context, depth)
                cmd, prev, lead = None, cmd or prev, None
                i += 1
            elif c == "&":
                cmd = self.command(sc, cmd, prev, context, up)
                self.flush(cmd)
                cmd.value = False
                i += 1
            elif c == "#" and (cmd is None or not cmd.open) and (i == 0 or s[i - 1] in " \t\n;{("):
                if cmd is not None and cmd.at < 0:
                    cmd.at = i
                j = s.find("\n", i, end)
                i = end if j < 0 else j
            elif c in "'\"" or (c == "@" and two[1:] in ("'", '"') and i in close):
                e = close.get(i, -1)
                cmd = self.command(sc, cmd, prev, context, up)
                lead = None
                if e < 0 or e >= end:
                    self.text(cmd, s[i + 1 : end])  # never closed: the rest is its text
                    i = end
                else:
                    self.string(sc, i, e, cmd, context, feeds + targets, depth)
                    i = e + 1
            elif c == "(" or two in ("$(", "@(", "@{"):
                opened = i if c == "(" else i + 1
                e = close.get(opened, -1)
                if e < 0 or e > end:
                    i = opened + 1
                    continue
                cmd = self.command(sc, cmd, prev, context, up)
                if c == "(":
                    self.flush(cmd)  # the word before a bracket is a word of its own
                cmd.plain, cmd.open, cmd.value = False, True, False
                lead = None
                into = feeds + targets
                start = opened + 1
                if cmd.name == "foreach" and len(cmd.words) == 1 and c == "(":
                    m = _FOREACH_ITEM.match(s, start, e)
                    if m:
                        # `foreach ($f in ...)`: `$f` is set to each of what follows
                        into = into + [m.group(1).lower()]
                        start = m.end()
                self.statements(sc, start, e, context, into, cmd, depth)
                i = e + 1
            elif c == "{":
                e = close.get(i, -1)
                if e < 0 or e > end:
                    i += 1
                    continue
                cmd = self.command(sc, cmd, prev, context, up)
                self.flush(cmd)
                cmd.value = False
                lead = None
                # a block is given what its command holds; one kept for later (a function,
                # a block set to a variable) may be given anything on the line
                kept = targets or (cmd.name or "") in _DEFINERS
                into = feeds + targets
                if (cmd.name or "") in _DEFINERS and len(cmd.words) > 1 and cmd.words[1][1]:
                    # a function's block: what it holds reaches each command that names
                    # the function (:meth:`gathered`)
                    defined = cmd.words[1][1].lower()
                    for scope in _SCOPES:
                        if defined.startswith(scope):
                            defined = defined[len(scope) :]
                    into = into + ["function:" + defined]
                self.statements(sc, i + 1, e, self.all if kept else cmd, into, None, depth)
                i = e + 1
            elif c == "$" or (c == "@" and (two[1:].isalpha() or two[1:] == "_")):
                m = _VARIABLE.match(s, i, end) if c == "$" else _SPLAT.match(s, i, end)
                cmd = self.command(sc, cmd, prev, context, up)
                if not m:
                    self.text(cmd, c)
                    lead = None
                    i += 1
                    continue
                name = (m.group(1) or m.group(2)).lower()
                for scope in _SCOPES:
                    if name.startswith(scope):
                        name = name[len(scope) :]
                cmd.refs.append((name, context))
                if not cmd.open and not cmd.words and cmd.first is None and not cmd.texts:
                    cmd.first = name
                i = m.end()
                if name == "executioncontext" or (name == "pwd" and cmd.open):
                    cmd.here = True
                if name == "pwd" and not cmd.open:
                    cmd.parts.append(".")  # the folder the line runs in
                    path = _PWD_PATH.match(s, i, end)
                    if path:
                        i = path.end()  # `$PWD.Path`
                elif name in _HOME_NAMED and not cmd.open:
                    cmd.parts.append("~")  # the home folder: `$HOME\.codex` is `~\.codex`
                else:
                    cmd.plain = False
                cmd.open = True
                if lead is not None:
                    lead.append(name)
            elif c == "=":
                if lead:
                    targets = targets + lead
                elif cmd is not None and cmd.first is not None and not targets:
                    targets = [cmd.first]  # `$a.b = ...`, `$a['b'] = ...`
                self.flush(cmd)
                if targets and cmd is not None:
                    cmd.name, cmd.words = None, []  # what is set begins a command of its own
                lead = [] if targets else None
                i += 1
            elif c in ",+<>)}":
                self.flush(cmd)
                if c == "," and cmd is not None:
                    cmd.more = True
                i += 1
            elif c == "[" and _BRACKETS.match(s, i, end):
                # a type or an index: no text of a name
                m = _BRACKETS.match(s, i, end)
                assert m is not None
                if cmd is not None:
                    cmd.plain = False
                i = m.end()
            else:
                j = i
                while j < end and s[j] not in _BARE_END:
                    j += 1
                j = max(j, i + 1)
                whole = _BASE64_WORD.match(s, i, end)
                if whole is not None:
                    j = max(j, whole.end())  # an encoded command: one word, `+` and `=` too
                word = s[i:j]
                cmd = self.command(sc, cmd, prev, context, up)
                if not cmd.open and word[0] == "-" and word[1:2].isalpha():
                    if cmd.name is None:
                        cmd.name = ""
                    name, colon, rest = word[1:].partition(":")
                    cmd.words.append((":" if colon else "-", name))
                    if rest:
                        self.text(cmd, rest)
                    lead = None
                elif word not in ("[", "]"):
                    if not (lead and word.startswith(".")):
                        lead = None  # `$a.b = ...` still sets `$a`
                    if cmd.name is None and not cmd.open and not cmd.texts and not cmd.refs:
                        cmd.called = True
                    if any(named in word.lower() for named in _WHERE_NAMED):
                        cmd.here = True
                    if _NET_LISTER.search(word):
                        cmd.lists = True
                    self.text(cmd, word)
                i = j
        self.finish(sc, cmd, end, targets, feeds, up, context, depth)

    def string(
        self,
        sc: _Script,
        i: int,
        e: int,
        cmd: _Command,
        context: Optional[_Bag],
        feeds: List[str],
        depth: int,
    ) -> None:
        """The quoted string or here-string ``sc.s[i:e + 1]``: its texts are the command's,
        and where it may be a script it is read as a line of its own."""
        s = sc.s
        here = s[i] == "@"
        quote = s[i + 1] if here else s[i]
        a, b = i + 1, e
        if here:
            a = s.find("\n", i) + 1
            b = e - 2
            if s[b - 1 : b] == "\r":
                b -= 1
        cmd.open = True
        if quote == "'":
            content = s[a:b] if here else s[a:b].replace("''", "'")
            self.holds(cmd, content)
            cmd.parts.append(content)
        else:
            raw: List[str] = []
            seg: List[str] = []
            k = a
            while k < b:
                self.step()
                c = s[k]
                if c == "`":
                    named = _UNICODE.match(s, k)
                    if named:
                        code = int(named.group(1), 16)
                        seg.append(chr(code) if code <= 0x10FFFF else "")
                        k = named.end()
                    else:
                        seg.append(_ESCAPES.get(s[k + 1 : k + 2], s[k + 1 : k + 2]))
                        k += 2
                    continue
                if c == '"' and s[k + 1 : k + 2] == '"' and not here:
                    seg.append('"')
                    k += 2
                    continue
                m = _VARIABLE.match(s, k, b) if c == "$" else None
                opened = sc.close.get(k + 1, -1) if s[k : k + 2] == "$(" else -1
                if not m and not 0 < opened <= b:
                    seg.append(c)
                    k += 1
                    continue
                if seg:
                    self.holds(cmd, "".join(seg))
                    raw.append("".join(seg))
                    seg = []
                if m:
                    name = (m.group(1) or m.group(2)).lower()
                    for scope in _SCOPES:
                        if name.startswith(scope):
                            name = name[len(scope) :]
                    cmd.refs.append((name, context))
                    if name == "pwd":
                        # the folder the line runs in: `"$PWD\src"` is `.\src`
                        raw.append(".")
                    elif name in _HOME_NAMED and not raw:
                        raw.append("~")  # `"$HOME\.codex"` is `~\.codex`
                    else:
                        cmd.plain = False
                        raw.append(m.group(0))
                    k = m.end()
                else:
                    cmd.plain = False
                    self.statements(sc, k + 2, opened, context, feeds, cmd, depth)
                    raw.append(s[k : opened + 1])
                    k = opened + 1
            if seg:
                self.holds(cmd, "".join(seg))
                raw.append("".join(seg))
            if cmd.plain:
                cmd.parts.append("".join(raw))
            content = "".join(raw)
        if len(content) > 2 and _SCRIPT.search(content.strip()):
            alts = [content] + (self.evaluated(content) if self.evaluated else [])
            subs = [self.script(alt, cmd, depth + 1, None) for alt in alts]
            sc.strings.append((i, e + 1, subs))

    # -- what the texts spell ----------------------------------------------------------------
    def gathered(
        self, bag: _Bag
    ) -> Tuple[Dict[str, None], List[Tuple[int, str, str, str, bool, bool, bool]]]:
        """Every text that reaches ``bag``, and every listing.

        The walk is taken once from each command and kept: on a long pipe each stage's
        walk would otherwise pass every stage before it again. A stage that leads to one
        other only (no function it calls, no variable that adds more) is its own texts and
        listings followed by that one's, where that one's walk does not come back to it.
        The steps counted are the walk's own, one to each command it reaches, as walked."""
        texts, sources, reached = self.walked(bag)
        self.budget[0] -= len(reached)
        if self.budget[0] < 0:
            self.budget[0] = -1  # as a walk counted step by step leaves it
            raise TooMuch
        return dict(texts), list(sources)

    def walked(
        self, bag: _Bag
    ) -> Tuple[Dict[str, None], List[Tuple[int, str, str, str, bool, bool, bool]], FrozenSet[int]]:
        """:meth:`gathered`'s texts and listings, with what the walk reached, kept."""
        kept = self.walks
        chain: List[_Bag] = []
        b = bag
        while id(b) not in kept and self.leads_on(b):
            chain.append(b)
            b = b.bags[0]
        if id(b) not in kept:
            kept[id(b)] = self.walk(b)
        for b in reversed(chain):
            texts, sources, reached = kept[id(b.bags[0])]
            if id(b) in reached:
                kept[id(b)] = self.walk(b)  # the walk comes back to it: walked whole
                continue
            joined = dict.fromkeys(b.texts)
            for t in texts:
                joined.setdefault(t)
            kept[id(b)] = (joined, list(b.sources) + sources, reached | {id(b)})
        return kept[id(bag)]

    def leads_on(self, b: _Bag) -> bool:
        """Whether a walk from ``b`` goes on to one other command only: its one bag, with
        no function its texts call and no variable it reads adding more."""
        if len(b.bags) != 1 or b.bags[0] is b:
            return False
        variables, keys = self.vars, self.function_keys
        for t in b.texts:
            called = keys.get(t)
            if called is None:
                called = keys[t] = "function:" + t.lower()
            if called in variables:
                return False
        for name, context in b.refs:
            if name in variables and name not in _GIVEN:
                return False
            if name not in _AUTOMATIC and name[:4] != "env:" and context is not None:
                return False
        return True

    def walk(
        self, bag: _Bag
    ) -> Tuple[Dict[str, None], List[Tuple[int, str, str, str, bool, bool, bool]], FrozenSet[int]]:
        """The texts and listings that reach ``bag``, walked whole, and what it reached."""
        texts: Dict[str, None] = {}
        sources: List[Tuple[int, str, str, str, bool, bool, bool]] = []
        seen = {id(bag)}
        names = set()
        stack = [bag]
        variables, keys = self.vars, self.function_keys
        while stack:
            b = stack.pop()
            more = list(b.bags)
            for t in b.texts:
                texts[t] = None
                called = keys.get(t)
                if called is None:
                    called = keys[t] = "function:" + t.lower()
                if called in variables and called not in names:
                    # a function of the line, named: what its block holds
                    names.add(called)
                    more.extend(variables[called])
            sources.extend(b.sources)
            for name, context in b.refs:
                if name in variables and name not in _GIVEN:
                    if name not in names:
                        names.add(name)
                        more.extend(variables[name])
                elif name not in _AUTOMATIC and name[:4] != "env:":
                    # a block's own variable: what the block is given, and the blocks
                    # around it
                    while context is not None and id(context) not in seen:
                        more.append(context)
                        context = getattr(context, "given", None)
            for other in more:
                if id(other) not in seen:
                    seen.add(id(other))
                    stack.append(other)
        return texts, sources, frozenset(seen)

    def uses_of(self, text: str) -> List[_Use]:
        """Each part ``text`` can have in a protected name."""
        if text in self.uses:
            return self.uses[text]
        index = self.index
        found: Dict[_Use, None] = {}
        for v in dict.fromkeys((text, text.strip("\\/"), text.lstrip("\\/"), text.rstrip("\\/"))):
            if not v:
                continue
            n = v.lower().replace("\\", "/")
            size = len(n)
            self.step(2 * min(size, index.longest) + len(index.needles))
            # a place in ``n`` as a place in ``v``: one letter may lower to two (U+0130 to
            # `i` and a combining dot), so where the lengths differ each letter of ``n`` is
            # traced to the letter of ``v`` it comes from; ``begin`` a part's first letter,
            # ``end`` one past its last
            if size == len(v):
                begin = end = None
            else:
                begin = [i for i, c in enumerate(v) for _ in c.lower()] + [len(v)]
                end = [0] + [b + 1 for b in begin[:-1]]
            last = len(v)
            for x, needle in enumerate(index.needles):
                at = n.find(needle)
                if at >= 0:
                    start, stop = at, at + len(needle)
                    if begin is not None and end is not None:
                        start, stop = begin[start], end[stop]
                    while start > 0 and v[start - 1] not in _CUT:
                        start -= 1
                    while stop < last and v[stop] not in _CUT:
                        stop += 1
                    found[(x, 0, len(needle), v[start:stop])] = None
            for m in range(1, min(size, index.longest) + 1):
                for x, k in index.heads.get(n[size - m :], ()):
                    start = size - m if begin is None else begin[size - m]
                    while start > 0 and v[start - 1] not in _CUT:
                        start -= 1
                    found[(x, 0, k, v[start:])] = None
                for x, k in index.tails.get(n[:m], ()):
                    stop = m if end is None else end[m]
                    while stop < last and v[stop] not in _CUT:
                        stop += 1
                    found[(x, k, len(index.needles[x]), v[:stop])] = None
            if size <= index.longest:
                for x, k in index.mids.get(n, ()):
                    found[(x, k, k + size, v)] = None
        self.uses[text] = list(found)
        return self.uses[text]

    def spelled_by(
        self, texts: Dict[str, None], own: List[str], apart: bool, under: bool = False
    ) -> List[str]:
        """:meth:`spelled_out`, worked out once for the same texts: many commands of a long
        line are given the same ones (`cd a; cd a; ...`). The steps counted are the same:
        each text's parts are looked up as they would be (counted where a text is new to
        the line), and the search over them is counted again as it was the first time."""
        # and the names they are read for: a command that moves to a folder is read for any
        # part of a name on the way (`self.folders`), so `cd .ssh` and `cd$x .ssh`, the same
        # texts, are read against two indexes; and with the parts looked up kept apart for
        # each (`self.folder_uses`), counted again in each even where the two indexes are
        # one (a protected name of one part, `hooks.json`)
        key = (id(self.index), id(self.uses), tuple(texts), tuple(own), apart, under)
        kept = self.spelled.get(key)
        if kept is None:
            for text in texts:
                self.uses_of(text)
            for text in own:
                self.uses_of(text)
            before = self.budget[0]
            made = self.spelled_out(texts, own, apart, under)
            kept = self.spelled[key] = (made, before - self.budget[0])
        else:
            self.budget[0] -= kept[1]
            if self.budget[0] < 0:
                self.budget[0] = -1  # as a search counted step by step leaves it
                raise TooMuch
        return list(kept[0])

    def spelled_out(
        self, texts: Dict[str, None], own: List[str], apart: bool, under: bool = False
    ) -> List[str]:
        """The protected names ``texts`` spell, each once, as it would be written. A name
        one of the command's ``own`` texts already holds whole is written there.
        ``apart``: a separator may stand between two texts (the words of a command; in a
        string read as a script, where words may be prose, only texts that join do).
        ``under``: a protected folder named whole is named with a separator after it (the
        texts stand in brackets, where another of them may be put under the folder)."""
        #: each part a text can be, with the text it is read out of
        by_name: Dict[int, List[Tuple[_Use, str]]] = {}
        for text in texts:
            for use in self.uses_of(text):
                by_name.setdefault(use[0], []).append((use, text))
        held = set()
        for text in own:
            for use in self.uses_of(text):
                if use[1] == 0 and use[2] == len(self.index.needles[use[0]]):
                    held.add(use[0])
        made: List[str] = []
        for x, uses in by_name.items():
            if x in held:
                continue
            needle = self.index.needles[x]
            size = len(needle)
            whole = [u for u, _ in uses if u[1] == 0 and u[2] == size]
            if whole:
                made.append(whole[0][3])
                continue
            starts: Dict[int, List[Tuple[_Use, str]]] = {}
            for u, text in uses:
                starts.setdefault(u[1], []).append((u, text))
            # each place in the name reached, with the texts that reach it
            # the fewest texts first, and of those the longest
            for group in starts.values():
                group.sort(key=lambda found: found[0][1] - found[0][2])
            # a way to a place in the name: the place, the parts so far, where the last
            # of them began, and the texts cut to give a part
            todo: List[Tuple[int, List[str], int, Tuple[str, ...]]] = []
            for u, text in starts.get(0, ()):
                cut = self.cut_after(u, text, [], ())
                if cut is not None:
                    todo.append((u[2], [u[3]], 0, cut))
            seen = set()
            done: Optional[Tuple[List[str], int]] = None
            k = 0
            while k < len(todo):
                self.step()
                at, parts, begin, used = todo[k]
                k += 1
                if (at, used) in seen:
                    continue
                seen.add((at, used))
                if at == size:
                    done = parts, begin
                    break
                for u, text in starts.get(at, ()):
                    cut = self.cut_after(u, text, parts, used)
                    if cut is not None:
                        todo.append((u[2], parts + [u[3]], at, cut))
                if apart and needle[at : at + 1] == "/" and at + 1 < size:
                    # a separator between two texts: `Join-Path`, `-Path X -Name Y`
                    for u, text in starts.get(at + 1, ()):
                        cut = self.cut_after(u, text, parts, used)
                        if cut is not None:
                            todo.append((u[2], parts + ["\\", u[3]], at + 1, cut))
                elif apart and at + 1 == size and needle[at] == "/" and (len(parts) > 1 or under):
                    # a protected folder's name, made of more than one text or standing
                    # in brackets with other texts: one of them may be put under it
                    todo.append((size, parts + ["\\"], at, used))
            if done is not None:
                # the name as far as it goes, and with what its last text goes on to
                # (`hooks.json` after `.codex\`): a text may end the name with its first
                # letters only
                parts, begin = done
                made.append("".join(parts[:-1]) + needle[begin:].replace("/", "\\"))
                made.append("".join(parts))
        return list(dict.fromkeys(made))

    @staticmethod
    def cut_after(
        u: _Use, text: str, parts: List[str], used: Tuple[str, ...]
    ) -> Optional[Tuple[str, ...]]:
        """The texts cut to give a part once the part ``u`` of ``text`` follows
        ``parts``, or None where it may not follow. One text is one part: a text that
        goes on past the name is not its start too, and a text cut to give one part
        (``'hooks.json lives in .codex'``, prose) gives no other. A text that is a part
        whole may be one again (``Join-Path $d $d``)."""
        exact = len(u[3]) == u[2] - u[1]
        if exact and u[3] == text.strip("\\/"):
            return used
        if text in used or (not exact and u[3] in parts):
            return None
        return tuple(sorted(used + (text,)))

    @staticmethod
    def member(cmd: _Command) -> bool:
        """Whether ``cmd`` is `ForEach-Object` given a member's name that may write each
        item: one of ``ITEM_WRITERS`` (`% Delete`, `% -ArgumentList $true -MemberName
        Delete`, `% Delete.Invoke`), or a name that is no word of the line (`% $m`)."""
        if (cmd.name or "") not in _EACH_NAMES:
            return False
        return any(
            (kind in "=," and text.lower().split(".")[0] in ITEM_WRITERS)
            or (kind == "?" and cmd.value)
            for kind, text in cmd.words[1:]
        )

    def names_of(self, cmd: _Command, apart: bool) -> List[str]:
        """What is written after ``cmd``: the protected names its texts spell, and the
        items listed into it."""
        if not self.index.needles and not self.items_named:
            # no name is protected and no command lists or gets an item: nothing can be
            # written, so the texts that reach the command are not gathered (on a long
            # pipe that walk is the cost of the line)
            return []
        texts, sources = self.gathered(cmd)
        given: List[str] = []
        member = self.member(cmd)
        if ((cmd.name or "") in _ONLY_READ and not member) or (cmd.first is not None and cmd.value):
            sources = []  # a variable and its properties alone (`$_.Name`) write nothing
        for origin, kind, path, pattern, files, dirs, hidden in dict.fromkeys(sources):
            if origin == id(cmd):
                continue
            wild = any(c in path for c in "*?[")
            if kind == "item":
                if path not in cmd.texts:
                    given.append(path)
            elif kind == "tree" or self.listed is None or self.moved or wild:
                # left to the deny-list's own reading of a wildcard, under each folder
                # the line moves to; with `-Recurse`, at any depth
                given.append(join_path(path, pattern))
                if pattern[:1] in "*?":
                    given.append(join_path(path, "." + pattern))
                if kind == "tree":
                    given.append(join_path(path, "**\\" + pattern))
                    if hidden:
                        # and in each hidden folder there, where a dot hides a name and
                        # a wildcard skips it: `-Force -Recurse` lists `.codex\hooks.json`
                        given.append(join_path(path, ".*\\" + pattern))
                    if self.listed is not None and not self.moved and not wild:
                        # and the protected items under the folder at any depth, which a
                        # wildcard does not reach inside a folder whose name begins with
                        # a dot (`.git\hooks\pre-commit`)
                        given.extend(self.listed(path, pattern, files, dirs, hidden, True))
                    elif hidden:
                        given.append(join_path(path, ".*\\**\\" + pattern))
                if path not in cmd.texts and path != ".":
                    given.append(path)  # `Get-ChildItem .codex\* -Include hooks.json`
            else:
                given.extend(self.listed(path, pattern, files, dirs, hidden))
        # an item it is given is a text too: `gci . -Filter .cod* | % { ac (Join-Path $_
        # hooks.json) x }` spells a name with it
        for name in given:
            texts[name] = None
        if (cmd.name or "") in _MOVERS:
            # a folder moved into is named by any part of a protected name: the write
            # that follows names the rest (`cd $d; Set-Content hooks.json x`)
            kept = self.index, self.uses
            self.index, self.uses = self.folders, self.folder_uses
            try:
                names = given + self.spelled_by(texts, cmd.texts + given, apart)
            finally:
                self.index, self.uses = kept
        else:
            # brackets that hold two parts or more, a command's name not counted
            under = cmd.inner and len(cmd.texts) + len(cmd.refs) - cmd.called > 1
            names = given + self.spelled_by(texts, cmd.texts + given, apart, under)
        names = list(dict.fromkeys(spelled(n) for n in names if n))
        self.written += len(names)
        if self.written > MAX_NAMES:
            raise TooMuch
        return names

    def render(self, sc: _Script) -> str:
        """``sc``'s text with each command's names written after it, and each string that
        was read as a line written with its own."""
        edits: List[Tuple[int, int, str]] = []
        for a, b, subs in sc.strings:
            made = [self.render(sub) for sub in subs]
            self.scripts.update(dict.fromkeys(made))
            if made[0] != subs[0].s or len(subs) > 1:
                lines = dict.fromkeys(m.replace("\r", " ").replace("\n", "; ") for m in made)
                edits.append((a, b, "'" + "; ".join(lines).replace("'", "''") + "'"))
        rewritten = [(a, b) for a, b, _ in edits]
        for cmd in sc.commands:
            if any(a < cmd.at < b for a, b in rewritten):
                continue  # a `$(...)` in a string written anew: read there, as its script
            names = self.names_of(cmd, sc.depth == 0 or self.runs)
            after = " " + " ".join(names) + " " if names else ""
            if names and self.member(cmd):
                # the items a member is named for are what the command is given, not the
                # member's arguments (`% Delete $true`): written as its `-InputObject`
                after = " -InputObject" + after
            scripts = [self.render(sub) for sub in self.decoded.get(id(cmd), ())]
            self.scripts.update(dict.fromkeys(scripts))
            if names or any(m != sub.s for m, sub in zip(scripts, self.decoded.get(id(cmd), ()))):
                # an encoded script that names something protected is written out, so
                # what it does to that name is judged with it
                for shown in dict.fromkeys(scripts):
                    line = shown.replace("\r", " ").replace("\n", "; ")
                    after = (after or " ") + "'" + line.replace("'", "''") + "' "
            if after:
                edits.append((cmd.at, cmd.at, after))
        out = sc.s
        for a, b, text in sorted(edits, key=lambda e: e[0], reverse=True):
            out = out[:a] + text + out[b:]
        if len(out) > 4 * MAX_VALUE:
            raise TooMuch
        return out


class Bare:
    """A line's readings where no name is protected, written from the reading of the line
    that looks for names: reading it is most of the work, and nothing read depends on the
    names (:meth:`_Names.named_by`)."""

    def __init__(self) -> None:
        self.texts: List[str] = []
        self.scripts: List[str] = []
        #: how many steps more these readings take than those with the names, made alone
        self.steps = 0
        #: they are not known to be what they are when made alone: too many steps, or an
        #: error that is raised where they are
        self.refused = False

    def take(self, reader: _Names, top: _Script, needles: Tuple[str, ...]) -> None:
        """The line ``reader`` has read, written with no name; ``reader`` is left to write
        it with ``needles``, with as many steps as it had."""
        if self.refused:
            return
        left = reader.budget[0]
        reader.named_by(())
        try:
            self.texts += [top.s, reader.render(top)]
            if reader.runs:
                self.scripts.extend(reader.scripts)
            self.steps += left - reader.budget[0]
        except TooSlowToJudge:
            raise  # the call is past its time: refused for that, never read on
        except Exception:  # noqa: BLE001 - raised again where these readings are made alone
            self.refused = True
        finally:
            # whatever stopped it, nothing of it is seen by what is written next
            reader.budget[0] = left
            reader.named_by(needles)


def _names_items(reader: _Names) -> bool:
    """Whether a command of the line ``reader`` has read lists or gets items. Every
    command is read by then (each is kept in ``reader.all``)."""
    return any(cmd.sources for cmd in reader.all.bags)


def named(
    text: str,
    needles: Tuple[str, ...],
    listed: Optional[Callable[..., List[str]]] = None,
    evaluated: Optional[Callable[[str], List[str]]] = None,
    budget: Optional[List[int]] = None,
    scripts: Optional[List[str]] = None,
    bare: Optional[Bare] = None,
) -> Optional[str]:
    """``text`` with the protected names its commands' texts spell written after each
    command (:class:`_Names`), or None where they spell none. ``needles``: the protected
    names, in small letters with ``/`` between their parts. ``listed``: the items of a
    folder that a policy protects, for ``Get-ChildItem`` (the folder, the pattern, whether
    files, folders and hidden ones are listed); without it a listing is written as a
    wildcard. ``evaluated``: the other readings of a string that may be a script.
    ``budget``: the steps left to the line. Raises :class:`TooMuch` past a cap: a script
    nested deeper than ``MAX_NESTED``, more than ``MAX_NAMES`` names, the steps.
    ``scripts``: a list that is given each string of the line read as a script, where the
    line holds what may run one (``Invoke-Expression``, ``powershell -Command``, a call
    operator): a line of its own, to be judged as one (it may move to a folder and write
    there). ``bare``: given what this is for no protected name, from the same reading of
    the line."""
    reader = _Names(needles, listed, evaluated, [MAX_STEPS] if budget is None else budget)
    reader.runs = _RUNS.search(text) is not None
    try:
        top = reader.script(text, None, 0, None)
        reader.items_named = _names_items(reader)
        if bare is not None:
            bare.take(reader, top, needles)
        left = reader.budget[0]
        out = reader.render(top)
        if bare is not None:
            bare.steps -= left - reader.budget[0]
    except RecursionError:
        raise TooDeep from None
    if scripts is not None and reader.runs:
        scripts.extend(reader.scripts)
    return None if out == text else out
