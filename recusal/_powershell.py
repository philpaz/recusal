"""A PowerShell line read for the paths it builds: what the deny-list judges beside the
line as written.

PowerShell makes a path from parts in ways no other shell does: ``'.co'+'dex'``, ``-f``,
``-join``, ``-replace``, ``Join-Path``, ``[IO.Path]::Combine``, a method of a string, a
variable set earlier on the line, a loop's item. :func:`read_line` works those out and
gives the line back with each value written where its form stood, so the deny-list's own
rules (a protected path named in a line that writes, a folder moved into and a file
written there) judge the path PowerShell would use. It reads; it never judges.

What is worked out: single and double quoted strings and here-strings; backtick escapes;
``+``, ``-f``, ``-join``, ``-replace`` (a regular expression of the kinds named at
:func:`_pattern`, case ignored as PowerShell ignores it), a list made with commas, ``@()``
and ``$()``; ``.Replace()``, ``.ToLower()``, ``.ToUpper()``, ``.Substring()``, ``.Trim()``,
``.TrimStart()``, ``.TrimEnd()``; ``Join-Path`` and ``[IO.Path]::Combine``; a variable the
line set (``$d = ...``); the item of ``foreach ($f in ...) { }`` and of ``... |
ForEach-Object { }`` (``foreach``, ``%``; ``$_`` and ``$PSItem``); ``New-Item -Path X
-Name Y`` as ``X\\Y``; and ``Get-ChildItem X`` piped to a command that writes or removes
what it is given, as the files in ``X``.

A form it cannot work out is left as written, and the texts it holds are written after
it, joined as a path would join them: a line that builds a protected name in a way this
module does not read still names it. Everything is bounded: one pass over the line for
its brackets and quotes, a cap on nesting, on values, on variables and on the work done,
past which :class:`TooMuch` is raised and the deny-list refuses the line.

Deterministic, standard library only.
"""

import re
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple, Union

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


class Unread(Exception):
    """A form whose value this module does not work out."""


class TooMuch(Exception):
    """A line past one of the caps: it is refused, never read in part."""


Value = Union[str, List[str]]


class Guess(NamedTuple):
    """What a variable may hold when its value was not worked out: the texts of the form
    it was set from, joined."""

    texts: Tuple[str, ...]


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


_VARIABLE = re.compile(r"\$(?:\{([^{}\n]{1,80})\}|((?:[A-Za-z]{1,16}:)?\w{1,64}))")
_SCOPES = ("script:", "global:", "local:", "private:")
_ASSIGN = re.compile(
    r"(?:\[[\w.\[\]]{1,64}\]\s{0,8})?\$(?:\{([^{}\n]{1,80})\}|((?:[A-Za-z]{1,16}:)?\w{1,64}))"
    r"[ \t]{0,8}(\+?)=(?!=)[ \t]{0,8}"
)
_FOREACH = re.compile(r"foreach\s{0,8}\(\s{0,8}\$(\w{1,64})\s{1,8}in\s{1,8}", re.IGNORECASE)
_EACH = re.compile(
    r"\s{0,8}\|\s{0,8}(?:foreach-object|foreach|%)\s{0,8}(?:-process\s{0,8})?(?=\{)", re.IGNORECASE
)
_METHOD = re.compile(r"\.([A-Za-z]{1,32})\(")
_PROPERTY = re.compile(r"\.[A-Za-z]\w{0,63}(?![\w(])")
#: the commands that run a block once for each thing piped to them
_EACHERS = frozenset({"%", "foreach", "foreach-object"})
#: how many guesses of a variable's value are read
MAX_GUESSES = 4
_STATIC = re.compile(r"\[(?:system\.)?io\.path\]::(combine|join)\(", re.IGNORECASE)
_STRING_CAST = re.compile(r"\[string\]\s{0,8}", re.IGNORECASE)
_OPERATOR = re.compile(r"-([ic]?)(replace|join|f)(?![\w-])", re.IGNORECASE)
_PARAMETER = re.compile(r"-([A-Za-z][\w-]{0,63})(:?)")
_NUMBER = re.compile(r"\d{1,9}(?![\w.])")
_COMMAND = re.compile(r"[A-Za-z][\w-]{0,63}(?:\.exe)?(?![\w.\\/:-])")
_FORMAT_ITEM = re.compile(r"\{(\d{1,3})(?:,(-?\d{1,3}))?(?::[^{}]{0,16})?\}")
_WORD_END = " \t\r\n;|&(){}<>,"
_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n", "r": "\r"}
_ESCAPES.update({"t": "\t", "v": "\v"})
_UNICODE = re.compile(r"`u\{([0-9a-fA-F]{1,6})\}")
#: a value that can stand in a line as a bare word
_PLAIN = re.compile(r"[\w.\\/~*?\[\]:+=@%!-]+")

#: the commands whose first word is a folder and whose ``-Name`` is a file in it
_MAKERS = frozenset({"new-item", "ni"})
#: the commands that list a folder's files
_LISTERS = frozenset({"get-childitem", "gci", "ls", "dir"})
#: the commands that write, clear, remove, move or rename each file piped to them
_PIPED_WRITERS = frozenset(
    {
        "set-content", "add-content", "clear-content", "sc", "ac", "clc", "remove-item", "ri",
        "rm", "del", "erase", "rd", "rmdir", "move-item", "mi", "mv", "move", "rename-item",
        "rni", "ren", "set-itemproperty", "sp", "clear-item", "cli", "set-acl",
    }
)  # fmt: skip
_JOIN_PATH = {"path": True, "childpath": True, "additionalchildpath": True, "resolve": False}
_NEW_ITEM = {"path": True, "name": True, "itemtype": True, "type": True, "value": True}
_NEW_ITEM.update({"credential": True, "force": False, "whatif": False, "confirm": False})
_GET_CHILDITEM = {"path": True, "literalpath": True, "filter": True, "include": True}
_GET_CHILDITEM.update({"exclude": True, "depth": True, "attributes": True, "recurse": False})
_GET_CHILDITEM.update({"force": False, "file": False, "directory": False, "name": False})
_GET_CHILDITEM.update({"hidden": False, "readonly": False, "system": False})
#: PowerShell itself: the word after its ``-Command`` is a script
_SHELLS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
#: the commands whose first word is a script
_RUNNERS = frozenset({"invoke-expression", "iex"})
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
    A group, an alternative, a look-around or a back reference raises :class:`Unread`.
    Returns whether it is anchored at the start, its atoms, and whether at the end."""
    if len(text) > 256:
        raise Unread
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
            m = re.compile(r"\{(\d{1,2})(?:(,)(\d{0,2}))?\}").match(text, i)
            if not m:
                raise Unread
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
        for _ in range(least):
            atoms.append(_Atom(test, 1, 1, False))
        if most == -1:
            atoms.append(_Atom(test, 0, -1, lazy))
        else:
            for _ in range(most - least):
                atoms.append(_Atom(test, 0, 1, lazy))
        if len(atoms) > 256:
            raise Unread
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
            if not at_end or p == n:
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
    to a string. Any other brace is not read."""
    out: List[str] = []
    i = 0
    while i < len(form):
        c = form[i]
        if form.startswith("{{", i) or form.startswith("}}", i):
            out.append(c)
            i += 2
            continue
        if c == "{":
            m = _FORMAT_ITEM.match(form, i)
            if not m or int(m.group(1)) >= len(items):
                raise Unread
            item = items[int(m.group(1))]
            if m.group(2):
                width = int(m.group(2))
                item = item.ljust(-width) if width < 0 else item.rjust(width)
            out.append(item)
            i = m.end()
            if sum(len(o) for o in out) > MAX_VALUE:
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
        named: Optional[Callable[[str], bool]] = None,
        budget: Optional[List[int]] = None,
        nested: int = 0,
    ) -> None:
        self.named = named
        #: the steps left, shared by every reading of one line
        self.budget = [MAX_STEPS] if budget is None else budget
        self.budget[0] -= len(text)
        self.s = text
        self.n = len(text)
        self.close = _pairs(text)
        self.env: Dict[str, Union[str, List[str], Guess]] = {}
        self.guess: Optional[int] = None  #: which guess a guessed variable reads as
        self.lenient = False  #: a variable not known is read as it is written
        self.worked = 0
        self.depth = 0
        self.out: List[str] = []
        self.at_command = True
        self.command: Optional[Tuple[str, List[Tuple[str, str]]]] = None
        self.listing: Optional[Tuple[int, List[str]]] = None
        self.level = 0
        self.more = False  #: the word being read follows a comma
        self.script = False  #: the word being read is a script PowerShell runs
        self.nested = nested
        #: values worked out inside a form that was then not read to its end
        self.partial: List[str] = []
        #: where an unread form closes: what to write after it, and the command it is in
        self.after: Dict[int, Tuple[List[str], Optional[Tuple[str, List[Tuple[str, str]]]]]] = {}

    # -- small things --------------------------------------------------------------------
    def keep(self, value: Value) -> None:
        """A value worked out in a form that is not read on: what the form may name."""
        if self.lenient:
            return  # a variable read as it is written is no value
        for item in _items(value):
            if item and len(self.partial) < MAX_TEXTS:
                self.partial.append(item)

    def kept(self, but: List[str]) -> List[str]:
        """The values kept that ``named`` keeps and ``but`` does not hold, spelled."""
        made = [
            spelled(v)
            for v in dict.fromkeys(self.partial)
            if len(v) <= 1024 and (self.named is None or self.named(v))
        ]
        return [m for m in made if m not in but]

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
        held = self.env.get(self.name_of(m))
        if isinstance(held, Guess):
            if self.guess is not None:
                self.worked += 1
                return held.texts[min(self.guess, len(held.texts) - 1)]
            held = None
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
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise TooMuch
            i = self.blanks(i, end)
            m = _COMMAND.match(self.s, i, end)
            if m:
                if m.group(0).lower() != "join-path":
                    raise Unread
                return self.join_path_command(m.end(), end)
            value, i = self.expression(i, end)
            if self.blanks(i, end) != end:
                self.keep(value)
                raise Unread
            return value
        finally:
            self.depth -= 1

    def expression(self, i: int, end: int) -> Tuple[Value, int]:
        """``-replace`` and ``-join`` between sums."""
        value, i = self.sum(i, end)
        while True:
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
            if j >= end or self.s[j] != ",":
                return (value if items is None else items), i
            self.step()
            right, i = self.unary(j + 1, end)
            items = (_items(value) if items is None else items) + [_text(right)]
            _sized(items)

    def unary(self, i: int, end: int) -> Tuple[Value, int]:
        i = self.blanks(i, end)
        m = _OPERATOR.match(self.s, i, end)
        if m and m.group(2).lower() == "join" and not m.group(1):
            value, i = self.unary(m.end(), end)
            self.worked += 1
            return "".join(_items(value)), i
        m = _STRING_CAST.match(self.s, i, end)
        if m:
            value, i = self.unary(m.end(), end)
            return _text(value), i
        value, i = self.primary(i, end)
        return self.methods(value, i, end)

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
            self.worked += 1
            return _sized(combine(parts)), e + 1
        m = _NUMBER.match(s, i, end)
        if m:
            return m.group(0), m.end()
        raise Unread

    def arguments(self, i: int, end: int) -> List[str]:
        """A call's arguments, each as text."""
        if self.blanks(i, end) == end:
            return []
        value, i = self.expression(i, end)
        if self.blanks(i, end) != end:
            raise Unread
        return _items(value)

    def methods(self, value: Value, i: int, end: int) -> Tuple[Value, int]:
        """The methods called on ``value`` from ``s[i]``; a property, an index or a method
        this module does not know is not read."""
        s = self.s
        while i < end and s[i] in ".[":
            m = _METHOD.match(s, i, end)
            if not m and self.guess is not None:
                # a guessed value's property (`$_.FullName`) is read as the value
                named = _PROPERTY.match(s, i, end)
                if named:
                    i = named.end()
                    continue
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

    # -- an unread form's texts ------------------------------------------------------------
    def texts(self, i: int, end: int) -> List[str]:
        """The texts of ``s[i:end]`` in order: each quoted string, each variable, each
        bare word that is no command's name, no parameter and no operator."""
        s = self.s
        found: List[str] = []
        first = True
        self.lenient = True
        try:
            while i < end and len(found) < MAX_TEXTS:
                self.step()
                c = s[i]
                if c in " \t\r\n,+)}=":
                    i += 1
                elif c in "(|;{&":
                    first = True
                    i += 1
                elif c in "'\"" or (c == "@" and i in self.close):
                    e = self.close.get(i, -1)
                    if e < 0 or e >= end:
                        break
                    try:
                        found.append(self.here(i, end)[0] if c == "@" else self.quoted(i, end)[0])
                    except Unread:
                        pass
                    i, first = e + 1, False
                elif c == "[":
                    j = s.find("]", i, end)
                    i = end if j < 0 else j + 1
                    m = re.compile(r"::\w{1,64}").match(s, i, end)
                    i = m.end() if m else i
                elif c == "-" or (c == "." and i > 0 and s[i - 1] in ")]}'\""):
                    # a parameter, an operator, or a method or property of what closed
                    while i < end and s[i] not in " \t\r\n(:,;|)":
                        i += 1
                    i += 1 if i < end and s[i] == ":" else 0
                else:
                    e = self.word_end(i, end)
                    if e == i:
                        i += 1
                        continue
                    if not first or c == "$":
                        try:
                            found.append(_text(self.word(i, e)))
                        except Unread:
                            found.append(s[i:e])
                    i, first = e, False
        finally:
            self.lenient = False
        return [t for t in found if t]

    def joined(self, i: int, end: int, every: bool = False) -> List[str]:
        """The names the texts of an unread form may make: joined as they stand, and
        joined as the parts of a path; those ``named`` keeps (the deny-list's: a text
        that holds a protected name or a part of one), so a line of many brackets that
        name nothing grows by nothing (``every``: all of them, for a loop's items)."""
        texts = self.texts(i, end)
        if not any(not t.startswith("$") for t in texts):
            return []
        made = ["".join(texts), "/".join(t.strip("\\/") for t in texts if t.strip("\\/"))]
        return [
            m
            for m in dict.fromkeys(made)
            if m and len(m) <= 1024 and (every or self.named is None or self.named(m))
        ]

    def guessed(self, i: int, end: int) -> List[str]:
        """The word ``s[i:end]`` read with each guess of the variables it holds."""
        made: List[str] = []
        for k in range(MAX_GUESSES):
            self.guess = k
            before = self.worked
            try:
                value = self.word(i, end)
                if self.worked > before:
                    made.append(spelled(value))
            except Unread:
                pass
            finally:
                self.guess = None
        return list(dict.fromkeys(made))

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
        self.script = False
        if command is None:
            return
        name, words = command
        if name in _MAKERS:
            named, placed = self.parameters(words, _NEW_ITEM, strict=False)
            folders = [f for f in named.get("path", []) + sum(placed, []) if f]
            for leaf in named.get("name", [])[:MAX_TEXTS]:
                for folder in folders[:MAX_TEXTS]:
                    self.put(" " + spelled(join_path(folder, leaf)))
                    self.worked += 1
        elif name in _LISTERS:
            named, placed = self.parameters(words, _GET_CHILDITEM, strict=False)
            folders = named.get("path", []) + named.get("literalpath", [])
            if not folders:
                folders = placed.pop(0) if placed else ["."]
            kinds = named.get("filter", []) + named.get("include", []) + sum(placed, [])
            deep = any(k in "-:" and _prefixed(t, _GET_CHILDITEM) == "recurse" for k, t in words)
            listed: List[str] = []
            for folder in [f for f in folders if f][:MAX_TEXTS]:
                for kind in kinds[:MAX_TEXTS] or ["*", ".*"]:
                    listed.append(join_path(folder, kind))
                    if deep:
                        listed.append(join_path(folder, "**\\" + kind))
            if piped and listed:
                self.listing = (self.level, listed)
        elif name in _PIPED_WRITERS and self.listing and self.listing[0] == self.level:
            for path in self.listing[1][: 4 * MAX_TEXTS]:
                self.put(" " + spelled(path))
            self.worked += 1

    def note(self, kind: str, text: str) -> None:
        """One more word of the command being read."""
        if self.command is not None and len(self.command[1]) < 4 * MAX_ITEMS:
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
                # the end of a form that was not worked out: what it may name comes after
                # it, and the command it is a word of is read on
                self.close_command()
                self.put(")")
                names, self.command = self.after.pop(i)
                for text in names:
                    self.put(" " + text)
                    self.worked += 1
                i += 1
                if names and i < n and s[i] not in " \t\r\n;|":
                    self.put(" ")  # what follows the bracket is no part of the last name
                self.at_command = False
            elif c in " \t\r":
                self.put(c)
                i += 1
            elif c in ";\n":
                self.close_command()
                self.listing = None
                self.put(c)
                i += 1
                self.at_command = True
            elif c in "|&":
                self.close_command(piped=c == "|" and s[i + 1 : i + 2] != "|")
                self.put(c)
                i += 1
                self.at_command = True
            elif c in "{}":
                if (
                    c == "{"
                    and self.command is not None
                    and self.command[0] in _EACHERS
                    and self.listing
                    and self.listing[0] == self.level
                ):
                    # the block runs for each thing listed: `$_` is one of them
                    self.env["_"] = Guess(tuple(self.listing[1][:MAX_GUESSES]))
                self.close_command()
                self.level += 1 if c == "{" else -1
                if self.listing and self.listing[0] > self.level:
                    self.listing = None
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
            elif self.at_command or self.script:
                found = self.script_word(i) if self.script else self.statement(i)
                if isinstance(found, Loop):
                    return found
                i = found
            else:
                i = self.argument(i)
        self.close_command()
        return Reading("".join(self.out), self.worked > 0)

    def script_word(self, i: int) -> Union[Loop, int]:
        """The word after ``powershell -Command`` or ``Invoke-Expression``: PowerShell runs
        it as a line of its own. Quoted, its text is read as a line: a loop in it is the
        loop of this line, and what it comes to is written after it. Unquoted, or quoted
        with nothing in it to work out (the first item of a list), the rest of the line is
        that script and is read on as one."""
        s, n = self.s, self.n
        self.script = False
        closed = self.close.get(i, -1)
        whole = s[i] in "'\"" and closed > 0 and self.word_end(i, n) == closed + 1
        if whole and self.nested < 3:
            self.lenient = True
            try:
                text = self.quoted(i, n)[0]
            except Unread:
                text = ""
            finally:
                self.lenient = False
            inner = _Line(text, self.named, self.budget, self.nested + 1)
            inner.env = dict(self.env)
            found = inner.run()
            if isinstance(found, Loop):
                around = text[: found.start], text[found.end :]
                return Loop(
                    i, closed + 1, [self.literal(around[0] + c + around[1]) for c in found.copies]
                )
            if found.worked:
                self.put(s[i : closed + 1] + " " + found.text.replace("\n", "; "))
                self.worked += 1
                return closed + 1
        self.at_command = True
        return self.statement(i)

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
                    # set to what this module does not know: a guess, from its texts,
                    # each as a folder's files (`Get-ChildItem .codex`) and as itself
                    texts = self.joined(m.end(), closed, every=True)[: MAX_GUESSES // 2]
                    if texts:
                        self.env[name] = Guess(tuple([join_path(t, "*") for t in texts] + texts))
                    else:
                        self.env.pop(name, None)
                else:
                    body = s[brace + 1 : self.close[brace]].strip()
                    copies = [f"${name} = {self.literal(v)}; {body}" for v in _items(value)]
                    return Loop(i, self.close[brace] + 1, copies or [""])
            # items not worked out: they are read on as the command they are
            self.put(s[i : m.end()])
            self.at_command = True
            return m.end()
        m = _ASSIGN.match(s, i)
        if m:
            return self.assignment(m)
        c = s[i]
        if c in "'\"$(@[" or c.isdigit():
            before = self.worked
            try:
                value, j = self.expression(i, n)
            except Unread:
                return self.argument(i, lone=True)
            each = _EACH.match(s, j)
            if each and each.end() in self.close:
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
        self.script = self.command[0] in _RUNNERS
        return j

    def literal(self, value: str) -> str:
        """``value`` as a single quoted string of a line this module reads again."""
        return "'" + value.replace("'", "''") + "'"

    def assignment(self, m: "re.Match[str]") -> int:
        """``$name = value``: the name holds the value from here on. A value not worked
        out leaves the name holding the texts it was set from, as a guess."""
        s = self.s
        name = self.name_of(m)
        start, end = m.end(), self.statement_end(m.end())
        self.put(s[m.start() : start])
        held = self.env.get(name)
        self.partial = []
        try:
            value = self.inner(start, end)
            if m.group(3):
                if held is None or isinstance(held, Guess):
                    raise Unread
                value = _sized(
                    held + _text(value) if isinstance(held, str) else held + _items(value)
                )
        except Unread:
            texts = [v.strip("'\"") for v in self.kept([])] + self.joined(start, end)
            if texts:
                self.env[name] = Guess(tuple(texts))
            else:
                self.env.pop(name, None)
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

    def argument(self, i: int, lone: bool = False) -> int:
        """One word of a command at ``s[i]``: written as its value where one was worked
        out, else as it stands, with what it may name after it. ``lone``: the word is a
        value that stands where a command would; what it may name is written only where
        it is piped on."""
        s, n = self.s, self.n
        m = _PARAMETER.match(s, i)
        if m and (m.end() >= n or s[m.end()] in _WORD_END or m.group(2)):
            self.put(m.group(0))
            self.note(":" if m.group(2) else "-", m.group(1))
            if self.command is not None and self.command[0] in _SHELLS:
                # the word after `-Command` is a script; after another option it is not
                self.script = "command".startswith(m.group(1).lower())
            return m.end()
        end = self.word_end(i, n)
        if end == i:
            self.put(s[i])
            return i + 1
        before = self.worked
        self.partial = []
        try:
            value = self.word(i, end)
        except Unread:
            pass
        else:
            self.put(spelled(value) if self.worked > before else s[i:end])
            for item in _items(value):
                self.note("=", item)
            return end
        partial = self.partial
        if s[i] == "(" and self.close.get(i, -1) > i:
            # read on inside it; what it may name is written after it closes
            closed = self.close[i]
            names = self.guessed(i, closed + 1) or [spelled(t) for t in self.joined(i + 1, closed)]
            self.partial = partial
            names = self.kept(names) + names
            for name in names[:1]:
                self.note("=", name.strip("'\""))
            self.after[closed] = (names[:MAX_TEXTS], self.command)
            self.command = None
            self.put("(")
            self.at_command = True
            return i + 1
        self.lenient = True
        try:
            before = self.worked
            text = _text(self.word(i, end))
            self.put(spelled(text) if self.worked > before else s[i:end])
        except Unread:
            text = s[i:end]
            self.put(text)
        finally:
            self.lenient = False
        guesses = self.guessed(i, end)
        self.partial = partial
        guesses = self.kept(guesses) + guesses
        if lone and s[self.blanks(end, n) : self.blanks(end, n) + 1] != "|":
            guesses = []
        if guesses:
            self.worked += 1
        for guess in guesses[:MAX_TEXTS]:
            self.put(" " + guess)
        self.note("=", guesses[0].strip("'\"") if guesses else text)
        return end


def read_line(
    text: str,
    named: Optional[Callable[[str], bool]] = None,
    budget: Optional[List[int]] = None,
) -> Union[Loop, Reading]:
    """``text`` read as PowerShell: its first loop whose items are worked out, as the text
    to read in its place for each item (the item set to the loop's variable, then the
    body); or, with no such loop, the line with each value written where its form stood.
    ``named``: which joined texts of a form that was not worked out are written after it
    (all of them when None). ``budget``: one number, the steps this reading may take,
    counted down, so the copies of one line share ``MAX_STEPS``. Raises :class:`TooMuch`
    past a cap."""
    try:
        return _Line(text, named, budget).run()
    except RecursionError:
        raise TooMuch from None
