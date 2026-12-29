"""Does a shell command leave a program running that reads what to do from its input?

Codex CLI runs a shell command in a session that can stay open, and sends it more input with
``write_stdin``, a tool no ``PreToolUse`` hook sees (``core/src/tools/handlers/unified_exec/``
at ``rust-v0.174.0``). A bare ``bash`` or ``python3`` started that way would run every later
line unchecked. :func:`starts_interactive` names such a program, so the Codex hook can refuse
starting it. The hook is not told whether the call asked Codex for a terminal, so the reading
is the same either way.

It reads the command's text, so it is a best effort with a known edge: a program it does not
know, or a command built at run time, can still leave a session open. It is built to refuse
the common ways an agent opens a session (a shell, an interpreter, a database or remote
prompt, an editor or pager, a terminal multiplexer, a container with its input open) and to
leave alone the commands an agent runs all day (``python script.py``, ``bash -c '...'``,
``python3 - <<'EOF'``, ``psql -f x.sql``, ``ssh host ls``, ``docker run -i img echo hi``).
"""

import posixpath
import re
import shlex
from typing import Dict, FrozenSet, List, Optional, Tuple

#: How deep commands inside commands are read (``bash -c "sh -c 'python'"``).
_MAX_DEPTH = 6
#: What a command nested deeper than that is reported as: unread, so refused.
TOO_DEEP = "a command nested too deeply to read"

# --- program families ---------------------------------------------------------------------

#: Shells: given code by an option cluster holding ``c`` (``-c``, ``-lc``, ``-ec``).
_SHELL = re.compile(r"(?:(?:ba|z|da|k|c|tc|fi|a|mk|ya|r)?sh|nu|xonsh|elvish|ion|oil|osh)")
#: Python and its prompts.
_PYTHON = re.compile(r"(?:python|pypy)(?:[0-9][0-9.]*)?(?:w|-dbg|d|m)?|py|(?:i|pt|b)python[0-9.]*")
_OTHER = frozenset(
    {
        "irb",
        "pry",
        "r",
        "julia",
        "ghci",
        "iex",
        "erl",
        "scala",
        "clojure",
        "clj",
        "tclsh",
        "wish",
        "gdb",
        "lldb",
        "pdb",
        "jshell",
        "groovysh",
        "expect",
        "ocaml",
        "utop",
        "guile",
        "racket",
        "sbcl",
        "clisp",
        "swipl",
        "gforth",
        "bc",
        "dc",
        "octave",
        "maxima",
        "sage",
        "kotlinc",
        "rscript",
    }
)
#: Programs whose plain arguments say where to connect, not what to run: a prompt or remote
#: shell opens unless the command gives them more (``ssh host ls``, ``psql db -c ...``).
_CONNECT = frozenset(
    {
        "ssh",
        "telnet",
        "ftp",
        "sftp",
        "psql",
        "mysql",
        "mariadb",
        "mongo",
        "mongosh",
        "sqlite3",
        "sqlcmd",
        "nc",
        "ncat",
        "socat",
    }
)
#: Prompts that open only with no plain argument at all (``redis-cli ping`` runs and ends).
_BARE_PROMPTS = frozenset({"redis-cli", "valkey-cli", "wsl", "clickhouse-client", "duckdb"})
#: Editors and pagers: each runs a command typed into it (``:!sh``, ``!sh``).
_EDITORS = frozenset(
    {
        "vi",
        "vim",
        "nvim",
        "view",
        "vimdiff",
        "ex",
        "ed",
        "nano",
        "pico",
        "emacs",
        "less",
        "more",
        "most",
        "man",
        "info",
        "mc",
        "ranger",
    }
)
#: Pagers and screen editors: they read their keys from the terminal whatever their input
#: is. (`ed` and `ex` read their commands from it, as a script.)
_SCREEN_PROGRAMS = _EDITORS - {"ed", "ex"}
#: A pager named again for a program that pages its output (Codex sets ``PAGER=cat`` and
#: ``GIT_PAGER=cat``): ``GIT_PAGER=less git log``, ``git -c core.pager=less log``.
_PAGER_VARIABLE = re.compile(r"(?:[A-Za-z]+_)?PAGER", re.IGNORECASE)
_PWSH_PAGER = re.compile(r"\$env:(?:[a-z]+_)?pager\s*=\s*['\"]?([^'\"\s;|&]+)", re.IGNORECASE)


def _pager(value: str) -> Optional[str]:
    """The pager a ``PAGER`` value names, when it is one that reads the terminal."""
    first = value.strip().split()[:1]
    name = _name(first[0]) if first else ""
    return name if name in _SCREEN_PROGRAMS else None


def _pager_set(name: str, rest: List[str]) -> Optional[str]:
    """A pager named by a setter (``export PAGER=less``, fish's ``set -x PAGER less``) or by
    git (``git -c core.pager=less``, ``git config core.pager less``)."""
    if name in ("export", "declare", "typeset", "set", "setenv", "readonly", "local", "env"):
        for k, word in enumerate(rest):
            key, eq, value = word.partition("=")
            if eq and _PAGER_VARIABLE.fullmatch(key) and _pager(value):
                return _pager(value)
            if not eq and _PAGER_VARIABLE.fullmatch(word) and k + 1 < len(rest):
                if _pager(rest[k + 1]):
                    return _pager(rest[k + 1])
    if name == "git":
        for k, word in enumerate(rest):
            low = word.lower()
            if low.startswith(("core.pager=", "-ccore.pager=")) and _pager(word.split("=", 1)[1]):
                return _pager(word.split("=", 1)[1])
            if low == "core.pager" and k + 1 < len(rest) and _pager(rest[k + 1]):
                return _pager(rest[k + 1])  # git config [--global] core.pager less
    return None


#: Programs that hold a terminal open and run a shell in it.
_MULTIPLEXERS = frozenset({"tmux", "screen", "zellij", "byobu"})
#: Container and cluster tools.
_CONTAINERS = frozenset({"docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus"})

#: Options that take the next word as their value, per program (an option's value is not a
#: script or a host). Long options written ``--opt=value`` carry their own value.
_VALUE: Dict[str, FrozenSet[str]] = {
    "shell": frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}),
    "python": frozenset({"-W", "-X", "-Q"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--input-type", "--title"}),
    "ssh": frozenset("-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w".split()),
    "psql": frozenset({"-U", "-h", "-p", "-d", "-v", "--set", "-P", "-T", "-L", "-o"}),
    "mysql": frozenset({"-u", "-h", "-P", "-D", "-S", "--user", "--host", "--port"}),
    "mariadb": frozenset({"-u", "-h", "-P", "-D", "-S", "--user", "--host", "--port"}),
    "redis-cli": frozenset({"-h", "-p", "-a", "-n", "-u", "-s", "--user", "--pass"}),
    "sqlcmd": frozenset({"-S", "-U", "-P", "-d", "-o"}),
    "wsl": frozenset({"-d", "--distribution", "-u", "--user", "--cd"}),
    "php": frozenset({"-d", "-c", "-z"}),
    "lua": frozenset({"-l"}),
    "pwsh": frozenset(
        {"-executionpolicy", "-ep", "-workingdirectory", "-wd", "-configurationname", "-version"}
    ),
}
#: Options that hand the program its code, so it does not read code from input.
_CODE: Dict[str, FrozenSet[str]] = {
    "python": frozenset({"-c", "-m"}),
    "node": frozenset({"-e", "-p", "--eval", "--print"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
    "php": frozenset({"-r", "-f"}),
    "lua": frozenset({"-e"}),
    "pwsh": frozenset({"-file", "-f", "-encodedcommand", "-ec", "-e"}),
    "psql": frozenset({"-c", "--command", "-f", "--file", "-l", "--list"}),
    "mysql": frozenset({"-e", "--execute"}),
    "mariadb": frozenset({"-e", "--execute"}),
    "mongo": frozenset({"--eval", "-f", "--file"}),
    "mongosh": frozenset({"--eval", "-f", "--file"}),
    "sftp": frozenset({"-b"}),
    "sqlcmd": frozenset({"-Q", "-i"}),
    "wsl": frozenset({"-e", "--exec", "--", "-l", "--list", "--shutdown", "--status"}),
    "default": frozenset({"-c", "-e", "-p", "--eval", "--print", "-x", "--execute"}),
}
#: Options that keep the program reading input after it starts.
_STAY: Dict[str, FrozenSet[str]] = {
    "shell": frozenset({"-i", "-s", "--interactive"}),
    "python": frozenset({"-i"}),
    "node": frozenset({"-i", "--interactive"}),
    "perl": frozenset({"-d"}),
    "php": frozenset({"-a"}),
    "lua": frozenset({"-i"}),
    "pwsh": frozenset({"-noexit"}),
    "cmd": frozenset({"/k"}),
    "default": frozenset({"-i", "--interactive"}),
}
#: Options that print something and exit. Case kept: ``python -v`` is verbose, ``-V`` the version.
_INFO = frozenset(
    {"--version", "-V", "-version", "-Version", "--help", "-h", "-help", "-Help", "/?", "-?"}
)
#: Short version options of one family (``python -v`` is verbose, ``ruby -v`` reads a script).
_VERSION = {
    "node": frozenset({"-v"}),
    "perl": frozenset({"-v"}),
    "php": frozenset({"-v"}),
    "pwsh": frozenset({"-v"}),
    "python": frozenset({"-VV"}),
}
#: ``python -m`` modules that are prompts themselves: a debugger runs what is typed at it.
_PROMPT_MODULES = frozenset(
    {"code", "asyncio", "idlelib", "IPython", "ptpython", "bpython", "pdb", "ipdb", "pudb"}
)
#: Subcommands that start a prompt.
_PROMPT_SUBCOMMANDS = frozenset({"repl", "shell", "console", "inspect"})

#: Wrappers that run the program after them, with the options that take a value and the
#: number of plain words they consume before the program.
_WRAPPERS: Dict[str, Tuple[FrozenSet[str], int]] = {
    "exec": (frozenset({"-a"}), 0),
    "env": (frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}), 0),
    "nohup": (frozenset(), 0),
    "call": (frozenset(), 0),  # cmd's `call py`
    "builtin": (frozenset(), 0),
    "time": (frozenset({"-f", "-o"}), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "ionice": (frozenset({"-c", "-n", "-p", "--class", "--classdata"}), 0),
    "stdbuf": (frozenset({"-i", "-o", "-e"}), 0),
    "setsid": (frozenset(), 0),
    "unbuffer": (frozenset(), 0),
    "chrt": (frozenset(), 1),
    "taskset": (frozenset(), 1),
    "timeout": (frozenset({"-s", "--signal", "-k", "--kill-after"}), 1),
    "busybox": (frozenset(), 0),
    "winpty": (frozenset(), 0),
    "start": (frozenset(), 0),
    "sudo": (frozenset({"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "runas": (frozenset(), 0),
    "uvx": (frozenset({"--from", "--with", "-w", "--python", "-p"}), 0),
    "npx": (frozenset({"-p", "--package"}), 0),
    "bunx": (frozenset(), 0),
    "pnpx": (frozenset(), 0),
}
#: Tools that run a program after a subcommand (``uv run python``, ``poetry run python``),
#: with the options that take a value, the subcommands that run a program, and those that
#: open a shell themselves.
_RUNNERS: Dict[str, Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]] = {
    "uv": (
        frozenset(
            {"--with", "-w", "--python", "-p", "--project", "--directory", "--env-file"}
            | {"--package", "--extra", "--group", "--index", "--from"}
        ),
        frozenset({"run"}),
        frozenset(),
    ),
    "pipx": (frozenset({"--spec", "--python"}), frozenset({"run"}), frozenset()),
    "poetry": (
        frozenset({"-C", "--directory", "-P", "--project"}),
        frozenset({"run"}),
        frozenset({"shell"}),
    ),
    "pipenv": (frozenset(), frozenset({"run"}), frozenset({"shell"})),
    "pdm": (frozenset({"-p", "--project"}), frozenset({"run"}), frozenset()),
    "hatch": (frozenset({"-e", "--env"}), frozenset({"run"}), frozenset({"shell"})),
    "rye": (frozenset(), frozenset({"run"}), frozenset({"shell"})),
    "pixi": (frozenset({"-e", "--environment"}), frozenset({"run"}), frozenset({"shell"})),
    "conda": (
        frozenset({"-n", "--name", "-p", "--prefix", "--cwd"}),
        frozenset({"run"}),
        frozenset(),
    ),
    "mamba": (
        frozenset({"-n", "--name", "-p", "--prefix", "--cwd"}),
        frozenset({"run"}),
        frozenset(),
    ),
    "micromamba": (frozenset({"-n", "--name", "-p", "--prefix"}), frozenset({"run"}), frozenset()),
    "npm": (frozenset({"-p", "--package"}), frozenset({"exec"}), frozenset()),
    "pnpm": (frozenset(), frozenset({"exec", "dlx"}), frozenset()),
    "yarn": (frozenset(), frozenset({"exec", "dlx"}), frozenset()),
    "bundle": (frozenset(), frozenset({"exec"}), frozenset()),
    "nix": (frozenset(), frozenset(), frozenset({"develop", "shell"})),
    "vagrant": (frozenset(), frozenset(), frozenset({"ssh"})),
    "rails": (frozenset(), frozenset(), frozenset({"console", "c", "dbconsole", "db"})),
    "flask": (frozenset({"--app", "-A", "-e", "--env-file"}), frozenset(), frozenset({"shell"})),
    "jupyter": (frozenset(), frozenset(), frozenset({"console", "qtconsole"})),
    "django-admin": (frozenset(), frozenset(), frozenset({"shell", "dbshell"})),
}
#: Wrapper options that start a shell of their own.
_ROOT_SHELL = frozenset({"-i", "-s", "-", "-l", "--login", "--shell"})
#: Words of shell grammar before or after a command: ``(bash)``, ``{ bash; }``, ``! bash``,
#: ``if true; then bash; fi``.
_GRAMMAR = frozenset(
    {"(", ")", "{", "}", "!", "then", "do", "else", "elif", "if", "while", "until"}
)
_GRAMMAR_END = frozenset({")", "}", "fi", "done", "esac"})
#: A redirection: optional file descriptor, the operator, and maybe its target joined on.
_REDIRECT = re.compile(r"^(\d*)(<<<|<<-|<<|<>|<&|>&|&>>|&>|>>|>\||<|>)(.*)$")
#: Input that is the session's own: Codex's terminal, or the input passed down unchanged.
_SESSION_INPUT = frozenset({"/dev/tty", "/dev/stdin", "/dev/fd/0", "con", "con:", "&0", "0"})


def _family(name: str) -> Optional[str]:
    if name in ("pwsh", "powershell"):
        return "pwsh"
    if name == "cmd":
        return "cmd"
    if _SHELL.fullmatch(name) and name != "ssh":
        return "shell"
    if _PYTHON.fullmatch(name):
        return "python"
    if name in ("node", "nodejs", "deno", "bun", "ts-node", "tsx"):
        return "node"
    if name in ("perl", "ruby", "php"):
        return name
    if re.fullmatch(r"lua(?:jit|[0-9.]*)", name):
        return "lua"
    if name in _OTHER:
        return "default"
    return None


#: Characters with a meaning to the shell, kept as text when quoted: each is read as a
#: private stand-in until the words are split, so `bash -c "true; bash"` stays one command.
_SPECIAL = ";&|<>()\n#`$'\""
_MASK = {c: chr(0xE000 + i) for i, c in enumerate(_SPECIAL)}
_UNMASK = {v: k for k, v in _MASK.items()}
#: A backslash that is one of a word's own characters, in the reading named ``words``.
_BACKSLASH = chr(0xE000 + len(_SPECIAL))
#: A word that is the end word of a heredoc: read up to a blank or an operator.
_WORD_END = frozenset(" \t\n;&|<>()")
#: The words of ``case`` that change how ``|`` and ``)`` are read.
_CASE_WORD = re.compile(r"(case|in|esac)(?=[\s;&|()]|$)")
#: The longest command line read; a longer one is refused as unread.
_MAX_LENGTH = 32768
#: What a command too long to read is reported as.
TOO_LONG = "a command too long to read"


def _masked(text: str) -> str:
    return "".join(_MASK.get(c, c) for c in text)


def _unmask(word: str) -> str:
    return "".join(_UNMASK.get(c, c) for c in word)


def _close(text: str, start: int) -> int:
    """The index of the ``)`` that closes a ``(`` before ``start``, or the text's end."""
    depth, quote, i = 1, "", start
    while i < len(text):
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
            elif c == "\\" and quote == '"':
                i += 1
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def _substitutions(body: str) -> List[str]:
    """The commands a heredoc body runs as it expands: ``$(...)`` and backticks. Quotes and
    ``<<`` are text there; only ``\\`` escapes a ``$`` or a backtick."""
    found: List[str] = []
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            i += 2
        elif body.startswith("$(", i):
            end = _close(body, i + 2)
            found.append(body[i + 2 : end])  # `$((1+2))` gives `(1+2)`, which runs nothing
            i = end + 1
        elif c == "`":
            end = body.find("`", i + 1)
            end = n if end < 0 else end
            found.append(body[i + 1 : end])
            i = end + 1
        else:
            i += 1
    return found


def _heredoc_word(command: str, start: int) -> Tuple[str, bool, int]:
    """The end word of a heredoc whose word starts at ``start``, as bash reads it: quotes and
    backslashes removed (``E"O"F`` and ``E\\OF`` end at ``EOF``), whether any part was quoted
    (then the body does not expand), and where the word ends."""
    word: List[str] = []
    quoted = False
    i, n = start, len(command)
    while i < n and command[i] not in _WORD_END:
        c = command[i]
        if c in "'\"":
            end = command.find(c, i + 1)
            end = n if end < 0 else end
            word.append(command[i + 1 : end])
            quoted = True
            i = end + 1
        elif c == "\\" and i + 1 < n:
            word.append(command[i + 1])
            quoted = True
            i += 2
        else:
            word.append(c)
            i += 1
    return "".join(word), quoted, i


def _lex(command: str, dialect: str = "sh") -> Tuple[str, List[str]]:
    """The command as the shell splits it, and the commands it runs inside it.

    Quoted text and substitutions are kept as text (their special characters stood in for),
    a comment and a heredoc's body are left out, and the body of each command substitution
    (``$(...)``, backticks) and process substitution (``<(...)``, ``>(...)``) is returned to
    be read in its turn: each starts with the session's input. A heredoc whose end word is
    not quoted expands its substitutions too. ``dialect`` is ``sh`` (bash and its kin) or
    ``pwsh`` (PowerShell: a backtick escapes, ``<# #>`` is a comment; a here-string's quotes
    are read as quotes, so ``@"$(python)"@`` runs ``python`` as PowerShell runs it);
    what one of them cannot parse runs nothing in it, so each reading may keep the other's
    rules where they do not conflict. ``words`` is ``sh`` with each backslash that stays in a
    word kept, for a caller that reads the words (``"R\\&D"``, ``R\\\\``)."""
    pwsh = dialect == "pwsh"
    escape = "`" if pwsh else "\\"
    out: List[str] = []
    bodies: List[str] = []
    pending: List[Tuple[str, bool, bool]] = []
    quote = ""
    word_start = True
    case = ""  # "", "subject", "pattern" or "body": where in a `case` the reading is
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if quote == "'":
            out.append(c if c == "'" else _MASK.get(c, c))
            quote = "" if c == "'" else quote
            i += 1
            continue
        if c == escape and i + 1 < n:
            if command[i + 1] == "\n":
                i += 2  # a line continued
                continue
            if dialect == "words" and (
                command[i + 1] == "\\" or (quote and command[i + 1] not in '$`"')
            ):
                out.append(_BACKSLASH)
                i += 2 if command[i + 1] == "\\" else 1
                word_start = False
                continue
            # each shell drops its escape character (a Windows path's backslashes are read by
            # the PowerShell reading, where they are plain text)
            out.append(_MASK.get(command[i + 1], command[i + 1]))
            i += 2
            word_start = False
            continue
        if command.startswith("$(", i) or (
            not quote and not pwsh and c in "<>" and command.startswith("(", i + 1)
        ):
            # `$((1+2))` is read as `$(` with the body `(1+2)`, which runs nothing, and bash's
            # own `$((cmd) )` runs `cmd`
            end = _close(command, i + 2)
            bodies.append(command[i + 2 : end])
            out.append(_masked(command[i : end + 1]))
            i = end + 1
            word_start = False
            continue
        if not pwsh and c == "`":
            end = command.find("`", i + 1)
            end = n if end < 0 else end
            bodies.append(command[i + 1 : end])
            out.append(_masked(command[i : end + 1]))
            i = end + 1
            word_start = False
            continue
        if quote == '"':
            out.append(c if c == '"' else _MASK.get(c, c))
            quote = "" if c == '"' else quote
            i += 1
            continue
        if not pwsh and command.startswith("$'", i):
            j = i + 2  # bash's $'...': a backslash escapes, `\'` included
            while j < n and command[j] != "'":
                j += 2 if command[j] == "\\" else 1
            # the word it makes: `$'bash'` is bash (escapes read as the letter they escape)
            made = _masked(ansi_c(command[i + 2 : j]))
            out.append(made.replace("\\", _BACKSLASH) if dialect == "words" else made)
            i = j + 1
            word_start = False
            continue
        if not pwsh and command.startswith("$[", i):
            end = command.find("]", i)  # bash's old arithmetic: `$[1<<y]`
            end = n - 1 if end < 0 else end
            out.append(_masked(command[i : end + 1]))
            i = end + 1
            word_start = False
            continue
        if not pwsh and word_start and command.startswith("((", i):
            # an arithmetic command, or a subshell in a subshell: its text read as a command
            # (`(( x = 1 <<y ))` runs nothing; `((bash) )` runs bash)
            end = _close(command, i + 1)
            bodies.append(command[i + 1 : end])
            out.append(_masked(command[i : end + 1]))
            i = end + 1
            word_start = False
            continue
        if pwsh and command.startswith("<#", i):
            end = command.find("#>", i + 2)
            i = n if end < 0 else end + 2  # a block comment
            continue
        if c in "'\"":
            quote = c
            out.append(c)
            i += 1
            word_start = False
            continue
        if c == "#" and word_start:
            end = command.find("\n", i)
            i = n if end < 0 else end  # a comment, to the end of its line
            continue
        if not pwsh and word_start:
            match = _CASE_WORD.match(command, i)
            if match:
                word = match.group(1)
                if word == "case":
                    case = "subject"
                elif word == "in" and case == "subject":
                    case = "pattern"
                elif word == "esac":
                    case = ""
                out.append(word)
                i = match.end()
                word_start = False
                continue
        if case == "pattern" and c in "|()":
            out.append(_MASK[c])
            i += 1
            if c == ")":
                out.append(";")  # the pattern ends; the arm's commands follow
                case = "body"
                word_start = True
            continue
        if case == "body" and command.startswith((";;", ";&"), i):
            out.append(";")
            i += 3 if command.startswith(";;&", i) else 2
            case = "pattern"
            word_start = True
            continue
        if command.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        if command.startswith("<<", i):
            j = i + 2
            dash = command[j : j + 1] == "-"
            j += dash
            while j < n and command[j] in " \t":
                j += 1
            word, quoted, end = _heredoc_word(command, j)
            if word:
                pending.append((word, dash, not quoted))
                out.append("<<" + _masked(word))
                i = end
                word_start = False
                continue
        if c == "\n" and pending:
            out.append(c)
            i += 1
            for word, tabs, expands in pending:
                lines: List[str] = []
                while i < n:
                    end = command.find("\n", i)
                    end = n if end < 0 else end
                    line = command[i:end]
                    i = end + 1
                    if (line.lstrip("\t") if tabs else line) == word:
                        break
                    lines.append(line)
                if expands:
                    bodies.extend(_substitutions("\n".join(lines)))
            pending = []
            word_start = True
            continue
        out.append(c)
        word_start = c in " \t\n;&|()"
        i += 1
    return "".join(out), bodies


def _words(text: str) -> List[str]:
    text = text.replace("\\", "/")
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


#: Bash's ``$'...'`` word, its body read up to the closing quote (``\'`` escaped).
ANSI_C_WORD = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.DOTALL)
_ANSI_C_ESCAPE = re.compile(
    r"\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c(.)|(.))",
    re.DOTALL,
)
_ANSI_C_LETTERS = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}


def ansi_c(body: str) -> str:
    """The text bash makes of a ``$'...'`` body: ``\x62``, ``\142``, ``\u0062`` are ``b``."""

    def one(m: "re.Match[str]") -> str:
        hexa, short, long, octal, control, letter = m.groups()
        if hexa:
            return chr(int(hexa, 16))
        if short or long:
            value = int(short or long, 16)
            return chr(value) if value < 0x110000 else ""
        if octal:
            return chr(int(octal, 8) & 0xFF)
        if control is not None:
            return chr(ord(control) & 0x1F)
        if letter in _ANSI_C_LETTERS:
            return _ANSI_C_LETTERS[letter]
        # `\\`, `\'`, `\"` and `\?` are the character; bash keeps any other escape whole
        return letter if letter in "\\'\"?" else "\\" + letter

    return _ANSI_C_ESCAPE.sub(one, body)


def _name(word: str) -> str:
    name = word.rsplit("/", 1)[-1].lower().replace("^", "")  # cmd's escape: p^y is py
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("$shell", "${shell}", "$0", "$comspec", "%comspec%", "$env:comspec"):
        return "sh"
    return name


#: Where a command line splits into commands: ``;``, ``&&``, ``||``, new lines, and a lone
#: ``&`` (not the one in ``2>&1`` or ``&>``).
_PARTS = re.compile(r"&&|\|\||[;\n]|(?<![<>&])&(?![>&])")
#: Where a command splits into pipeline stages: ``|`` and ``|&``, not ``>|``.
_STAGES = re.compile(r"(?<!>)\|&?")


def starts_interactive(
    command: object, _depth: int = 0, _dialect: Optional[str] = None
) -> Optional[str]:
    """The program ``command`` leaves running for input, or None.

    Each part of the command (split on ``;``, ``&&``, ``||``, ``&`` and new lines) is read.
    In a pipeline the first program reads the session's input; a later one does too when the
    programs before it only pass input along (``cat | bash``). A stage whose input is a file,
    a heredoc or a string (``bash -s < setup.sh``, ``python3 - <<'EOF'``) reads that and ends.
    A known shell, interpreter, prompt, editor, pager, multiplexer or remote shell counts when
    it is given no script or command, or is told to stay interactive. The line is read as
    bash reads it and as PowerShell reads it, and either finding counts. A command too long or
    nested too deeply to read is reported as such, never passed."""
    if not isinstance(command, str):
        return None
    if _depth > _MAX_DEPTH:
        return TOO_DEEP  # not read, so not passed
    if len(command) > _MAX_LENGTH:
        return TOO_LONG
    for m in _PWSH_PAGER.finditer(command):
        if _pager(m.group(1)):
            return _pager(m.group(1))
    for dialect in (_dialect,) if _dialect else ("sh", "pwsh"):
        found = _read_line(command, _depth, dialect)
        if found is not None:
            return found
    return None


def _read_line(command: str, depth: int, dialect: str) -> Optional[str]:
    text, bodies = _lex(command, dialect)
    for body in bodies:  # $(bash), `bash`, <(bash): each reads the session's input
        found = starts_interactive(body, depth + 1, dialect)
        if found is not None:
            return found
    if dialect == "pwsh":
        # PowerShell runs what is in `( )`, `{ }` and after `=` as statements of their own:
        # `Write-Output (py)`, `if ($a) { py }`, `1 | ForEach-Object { py }`, `$x = py`
        text = _PWSH_ASSIGNMENT.sub(";", text)  # `$a = $b = py`: the chain in one match
        text = _PWSH_STATEMENT.sub(lambda m: m.group(0) if m.group(0) == "{}" else ";", text)
    for part in _PARTS.split(text):
        reading = True  # this stage reads the session's input
        for stage in _STAGES.split(part):
            masked, own_input = _redirections(_ungroup(_words(stage)))
            words = [_unmask(w) for w in masked]
            if words and _name(words[0]) in _SCREEN_PROGRAMS:
                # a pager or an editor reads its keys from the terminal, whatever its input
                program = _interactive_words(words, depth)
                if program is not None:
                    return program
            if reading and not own_input:
                program = _interactive_words(words, depth)
                if program is not None:
                    return program
            reading = reading and not own_input and _passes_input(words)
    return None


#: What PowerShell reads as the end of one statement and the start of another, outside
#: quotes: a block's or a group's bracket. An empty `{}` is a word (`xargs -I{} python {}`).
_PWSH_STATEMENT = re.compile(r"\{\}|[{}()]")
#: The start of a statement whose rest is a statement of its own: an assignment to a
#: variable, an element or a property, cast or not (`$x = py`, `${x} = py`, `$a[0] = py`,
#: `$h.k = py`, `[string]$x = py`, `$env:A += py`), PowerShell's dot-source and call
#: operators, and `return`, `throw`, `exit`. Only at a statement's start, so `EDITOR=vim` is
#: not one.
_PWSH_TARGET = (
    r"(?:\[[\w.]{1,64}(?:\[[\w., ]{0,64}\])?\][ \t]*)*"  # casts: [string], [List[string]]
    r"\$(?:\{[^}\n]{1,64}\}|[\w:?]{1,64})"  # $x, ${x}, $env:A
    r"(?:\[[^\]\n]{0,64}\]|\.[\w]{1,64})*"  # $a[0], $h.k
)
_PWSH_ASSIGNMENT = re.compile(
    r"(?:^|(?<=[;\n|{(]))[ \t]*"
    r"(?:"
    # one or more: `$a = $b = py`, and `$x, $y = py`
    rf"(?:{_PWSH_TARGET}(?:[ \t]*,[ \t]*{_PWSH_TARGET})*[ \t]*(?:[+\-*/%]|\?\?)?=(?!=)[ \t]*)+"
    r"|\.(?=[ \t])|(?:return|throw|exit)\b"
    r")",
    re.IGNORECASE,
)


def _ungroup(words: List[str]) -> List[str]:
    """The command without the shell grammar around it: ``if``, ``do``, ``{``, a function's
    name and parentheses (``f() { bash; }`` reads ``bash``), the brackets of a subshell."""
    start, end = 0, len(words)
    while True:
        before = start
        while start < end and words[start] in _GRAMMAR:
            start += 1
        if start < end and words[start] == "function":
            start += 2  # function f {
        elif start < end and words[start].endswith("()") and len(words[start]) > 2:
            start += 1  # f() {
        elif start + 2 < end and words[start + 1 : start + 3] == ["(", ")"]:
            start += 3  # f ( ) {
        if start == before:
            break
    while end > start and words[end - 1] in _GRAMMAR_END:
        end -= 1
    words = words[start:end]
    if words:
        words = [words[0].lstrip("({")] + words[1:]
        last = words[-1]
        if "${" not in last and "$(" not in last:  # ${SHELL} keeps its own brace
            last = last.rstrip(")}")
        words = words[:-1] + [last]
        words = [w for w in words if w]
    return words


#: A process's descriptors by path: ``/proc/self/fd/0``, ``/proc/$PPID/fd/2``.
_PROC_FD = re.compile(r"/proc/[^/]+/fd/\d+")
#: Devices that are not a terminal.
_NOT_A_TERMINAL = frozenset({"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/full"})


def _is_session_input(word: str) -> bool:
    """A file name that may be the session's terminal. Codex gives a terminal session's
    program the same terminal on its input, output and error (``utils/pty``), so any of them
    is the input ``write_stdin`` sends: ``/dev/stdin``, ``/dev/stderr``, ``/dev/tty``, a
    ``/proc`` descriptor, any device but ``/dev/null`` and its kin, or a process
    substitution that passes its input along (``<(cat)``)."""
    low = word.lower()
    if low.startswith("<(") and len(low) > 2:
        body = word[2:-1] if word.endswith(")") else word[2:]
        return _passes_input(_words(body))
    if _CONSOLE.fullmatch(low):
        return True  # CON, CONIN$, \\.\CON, \\.\CONIN$: Windows's console input
    if low.startswith("/"):
        low = posixpath.normpath(low)
        low = "/" + low.lstrip("/")
        # a device is a terminal unless it is one of the few that are not; /dev/shm holds files
        if low.startswith("/dev/") and low not in _NOT_A_TERMINAL:
            return not low.startswith(("/dev/shm/", "/dev/mqueue/"))
    return low in _SESSION_INPUT or bool(_PROC_FD.fullmatch(low))


#: Windows's console input by its device names, bare or under ``\\.\``.
_CONSOLE = re.compile(r"(?:[\\/]{1,2}\.[\\/])?(?:con:?|conin\$)")


def _redirections(words: List[str]) -> Tuple[List[str], bool]:
    """``words`` without their redirections, and whether the command's input comes from
    somewhere other than the session: a file, a heredoc, a here-string, or closed."""
    out: List[str] = []
    own_input = False
    i = 0
    while i < len(words):
        match = _REDIRECT.match(words[i])
        if match is None or words[i] in ("-", "--"):
            out.append(words[i])
            i += 1
            continue
        fd, op, target = match.groups()
        if not target and op not in ("<<", "<<-", "<<<") and i + 1 < len(words):
            target = words[i + 1]
            i += 1
        elif not target and op in ("<<", "<<-", "<<<") and i + 1 < len(words):
            i += 1  # the heredoc's end word or the here-string
        i += 1
        if op.startswith("<") and fd in ("", "0"):
            target = _unmask(target)
            if op in ("<<", "<<-", "<<<"):
                own_input = True
            elif op == "<&":
                own_input = target == "-"  # <&2, <&3: another descriptor; <&- closes it
            else:
                # a name the shell computes (`< "$(tty)"`) cannot be read here
                computed = target.startswith(("$(", "`"))
                own_input = not (_is_session_input(target) or computed)
    return out, own_input


def _passes_input(words: List[str]) -> bool:
    """A pipeline stage that hands its own input to the next: ``cat``, ``tee`` or ``dd`` with
    no file to read instead."""
    if not words or _name(words[0]) not in ("cat", "tee", "dd", "stdbuf", "pv", "head", "tail"):
        return False
    if _name(words[0]) in ("head", "tail"):
        # `head -c 100`, `head -n 5`: values, not files
        words = [words[0]] + _after_options(words[1:], frozenset({"-c", "-n"}), 0)
        return len(words) == 1
    return all(w.startswith("-") or w == "-" for w in words[1:])


#: A variable set for the one command after it: ``HOME=/tmp bash``, ``X+=y``.
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")


def _interactive_words(words: List[str], depth: int) -> Optional[str]:
    if depth > _MAX_DEPTH:
        return TOO_DEEP  # ssh h ssh h ...: not read, so not passed
    assigned = set()
    while words:
        head, rest = words[0], words[1:]
        name = _name(head)
        if _ASSIGNMENT.match(head):
            key, _, value = head.partition("=")
            if _PAGER_VARIABLE.fullmatch(key) and _pager(value):
                return _pager(value)  # GIT_PAGER=less git log
            assigned.add(key.upper())
            words = rest  # VAR=value before the program
            continue
        if name == "command":
            if any(w in ("-v", "-V") for w in rest):
                return None  # `command -v python3` looks a name up
            words = [w for w in rest if not w.startswith("-")]
            continue
        if name == "env":
            for k, w in enumerate(rest[:-1]):
                if w in ("-S", "--split-string"):
                    # env -S "bash -i": the value is the command line, split in words
                    return _interactive_words(_words(rest[k + 1]) + rest[k + 2 :], depth + 1)
        paged = _pager_set(name, rest)
        if paged:
            return paged
        if name in _WRAPPERS:
            values, skip = _WRAPPERS[name]
            if name in ("sudo", "doas", "su", "runas") and (
                not rest or any(w in _ROOT_SHELL for w in rest)
            ):
                return name  # a root shell
            words = _after_options(rest, values, skip)
            continue
        if name in _RUNNERS:
            values, runs, shells = _RUNNERS[name]
            after = _after_options(rest, values, 0)
            if not after:
                return None
            if after[0] in shells:
                return f"{name} {after[0]}"
            if after[0] not in runs:
                return None
            if name == "uv" and after[0] == "tool" and after[1:2] == ["run"]:
                after = after[1:]
            words = _after_options(after[1:], values, 0)
            continue
        if name == "su":
            return name if all(w.startswith("-") for w in rest) else None
        if name == "xargs":
            # at the head of the line it reads the session's input, one command per line
            return None if any(w.startswith(("-a", "--arg-file")) for w in rest) else name
        if name in ("iex", "invoke-expression"):
            return starts_interactive(" ".join(rest), depth + 1, "pwsh")
        if name in ("start-process", "saps"):
            # with -NoNewWindow it runs in this console, on its input; else in a window
            return _started_process(rest, depth)
        if name in ("source", ".", "eval"):
            if name == "eval":
                return starts_interactive(" ".join(rest), depth + 1, "sh")
            return name if rest[:1] and (rest[0] == "-" or _is_session_input(rest[0])) else None
        if name in ("awk", "gawk", "mawk", "nawk", "sed", "gsed") and any(
            rest[k] == "-f" and _is_session_input(rest[k + 1]) for k in range(len(rest) - 1)
        ):
            return name  # its program is the session's input
        if name == "docker-compose":
            return _container("docker", ["compose", *rest], depth)
        if name == "git":
            if assigned & {"GIT_EDITOR", "EDITOR", "VISUAL", "GIT_SEQUENCE_EDITOR"}:
                return None  # the editor is named for this command, not the terminal
            return _git(rest, words)
        return _program(name, rest, depth)
    return None


def _after_options(rest: List[str], values: FrozenSet[str], skip: int) -> List[str]:
    i = 0
    while i < len(rest):
        word = rest[i]
        if word == "--":
            i += 1
            break
        if word.startswith("-") and len(word) > 1:
            i += 2 if word in values else 1
            continue
        if "=" in word:
            i += 1  # env's NAME=value
            continue
        break
    return rest[i + skip :]


#: ``git`` subcommands that open an editor in the terminal unless told what to write.
_GIT_MESSAGE = frozenset(
    {"-m", "--message", "-F", "--file", "-C", "--reuse-message", "--no-edit", "--fixup"}
)


def _short_message(arg: str) -> bool:
    """A cluster of git's short options that gives the message: ``-m``, ``-am``, ``-qam``,
    ``-Fmsg.txt``, ``-C HEAD``. Read left to right up to the first option that takes a value."""
    if not arg.startswith("-") or arg.startswith("--"):
        return False
    for letter in arg[1:]:
        if letter in "mFC":
            return True
        if not letter.isalpha() or letter in "ctSu":  # -c, -t, -S, -u take a value
            return False
    return False


def _git(rest: List[str], words: List[str]) -> Optional[str]:
    """``git commit`` with no message, ``git rebase -i``, ``git tag -a`` with no message,
    ``git add -p``: each waits in an editor or prompt for what the terminal types. An editor
    named for the command (``GIT_EDITOR=true``, ``-c core.editor=...``) is not the terminal's."""
    if any(w.startswith("core.editor=") or w.startswith("sequence.editor=") for w in rest):
        return None
    sub_args = _after_options(rest, frozenset({"-c", "-C", "--git-dir", "--work-tree"}), 0)
    if not sub_args:
        return None
    sub, args = sub_args[0], sub_args[1:]
    given = any(a.split("=")[0] in _GIT_MESSAGE or _short_message(a) for a in args)
    if sub == "commit" and not given:
        return "git commit"
    if sub == "tag" and any(a in ("-a", "-s", "--annotate", "--sign") for a in args) and not given:
        return "git tag"
    if sub == "rebase" and any(a in ("-i", "--interactive") for a in args):
        return "git rebase -i"
    if sub in ("add", "checkout", "reset", "restore", "stash") and any(
        a in ("-p", "--patch", "-i", "--interactive", "-e", "--edit") for a in args
    ):
        return f"git {sub}"
    return None


def _program(name: str, rest: List[str], depth: int) -> Optional[str]:
    if name in _MULTIPLEXERS:
        return _multiplexer(name, rest)
    if name == "script":
        return None if any(w in ("-c", "--command") for w in rest) else name
    if name in _CONTAINERS:
        return _container(name, rest, depth)
    if name in _EDITORS:
        if any(w in _INFO or w in ("--batch", "-batch", "--headless") for w in rest):
            return None
        return name
    if name == "nix-shell":
        return None if any(w in ("--run", "--command") for w in rest) else name
    if name == "manage.py" or (name in ("artisan",) and rest[:1] == ["tinker"]):
        return name
    family = _family(name)
    if family is None and name not in _CONNECT and name not in _BARE_PROMPTS:
        return None
    key = family or name
    values = _VALUE.get(key, _VALUE.get(name, frozenset()))
    code = _CODE.get(key, frozenset() if family is None else _CODE["default"])
    # a connection program's -i is an identity file or a flag of its own, never "stay"
    stay = frozenset() if family is None else _STAY.get(key, _STAY["default"])
    fold = key in ("pwsh", "cmd")  # option names are not case sensitive there

    plain: List[str] = []
    i = 0
    while i < len(rest):
        word = rest[i]
        prefix = word.startswith("-") or (key == "cmd" and word.startswith("/"))
        prefix = prefix or (key == "shell" and word.startswith("+") and len(word) > 1)
        if word == "--" and key != "wsl":
            plain.extend(rest[i + 1 :])  # options end: the rest is plain
            break
        if not prefix or len(word) == 1:
            plain.append(word)
            i += 1
            continue
        option = word.lower() if fold else word
        if word in _INFO or option in _VERSION.get(key, ()):
            return None  # prints and exits
        if option in stay:
            return name
        if key == "shell":
            if not option.startswith(("--", "+")) and "c" in option[1:]:
                return _given(rest[i + 1 :], depth, dialect="sh")  # bash -c CMD: read CMD
            if not option.startswith(("--", "+")) and ("i" in option[1:] or "s" in option[1:]):
                return name  # bash -li, -ls
        elif key == "pwsh" and option in ("-command", "-c"):
            given = rest[i + 1 :]
            if given[:1] == ["-"]:
                return name  # -Command -: reads its commands from input
            return _given(given, depth, joined=True, dialect="pwsh")
        elif key == "cmd" and option in ("/c", "/r"):
            # cmd keeps a backslash as text, as PowerShell does; its `^` is dropped from names
            return _given(rest[i + 1 :], depth, joined=True, dialect="pwsh")
        elif key == "python":
            if option == "-m":
                module = rest[i + 1] if i + 1 < len(rest) else ""
                return name if module.split(".")[0] in _PROMPT_MODULES else None
            if not option.startswith("--") and "c" in option[1:]:
                return None  # -Bc
            if not option.startswith("--") and "i" in option[1:] and option[1:].isalpha():
                return name  # -Bi
        elif key == "perl" and not option.startswith("--"):
            if "d" in option[1:]:
                return name  # perl -de0: the debugger prompt
            if "e" in option[1:].lower():
                return None
        elif option in code:
            return None
        if "=" in word:
            i += 1
        else:
            i += 2 if option in values else 1
    if plain and (plain[0] == "-" or _is_session_input(plain[0])):
        return name  # `bash -`, `python3 /dev/stdin`: the script is the input
    if name == "ssh" and len(plain) > 1:
        return _interactive_words(plain[1:], depth + 1)  # the remote command, read the same way
    if name == "telnet":
        return name  # it sends what is typed, whatever it connects to
    if family == "node" and plain and plain[0] in _PROMPT_SUBCOMMANDS:
        return name  # deno repl, bun repl
    if family == "python" and plain and _name(plain[0]) == "manage.py":
        return name if plain[1:2] and plain[1] in ("shell", "dbshell", "shell_plus") else None
    if name in _BARE_PROMPTS:
        return None if plain else name
    if name in _CONNECT:
        # `ssh host` with no remote command is a shell; `psql db` is a prompt
        return name if len(plain) <= 1 else None
    return None if plain else name


#: Start-Process's parameters: those that take a value, and the switches. PowerShell binds
#: a parameter by its name, an alias, or any prefix that names one parameter only.
_SAPS_VALUES = {
    "filepath": "filepath",
    "pspath": "filepath",
    "path": "filepath",
    "argumentlist": "argumentlist",
    "args": "argumentlist",
    "credential": "credential",
    "runas": "credential",
    "workingdirectory": "workingdirectory",
    "redirectstandardinput": "redirectstandardinput",
    "rsi": "redirectstandardinput",
    "redirectstandardoutput": "redirectstandardoutput",
    "rso": "redirectstandardoutput",
    "redirectstandarderror": "redirectstandarderror",
    "rse": "redirectstandarderror",
    "verb": "verb",
    "windowstyle": "windowstyle",
    "environment": "environment",
    "erroraction": "erroraction",
    "ea": "erroraction",
    "warningaction": "warningaction",
    "wa": "warningaction",
    "informationaction": "informationaction",
    "infa": "informationaction",
    "errorvariable": "errorvariable",
    "ev": "errorvariable",
    "warningvariable": "warningvariable",
    "wv": "warningvariable",
    "informationvariable": "informationvariable",
    "iv": "informationvariable",
    "outvariable": "outvariable",
    "ov": "outvariable",
    "outbuffer": "outbuffer",
    "ob": "outbuffer",
    "pipelinevariable": "pipelinevariable",
    "pv": "pipelinevariable",
    "progressaction": "progressaction",  # PowerShell 7.4
    "proga": "progressaction",
}
_SAPS_SWITCHES = {
    "nonewwindow": "nonewwindow",
    "nnw": "nonewwindow",
    "wait": "wait",
    "passthru": "passthru",
    "loaduserprofile": "loaduserprofile",
    "lup": "loaduserprofile",
    "usenewenvironment": "usenewenvironment",
    "verbose": "verbose",
    "vb": "verbose",
    "debug": "debug",
    "db": "debug",
}


#: The dashes PowerShell reads as a parameter's `-`.
_PWSH_DASHES = "–—―"


def _saps_parameter(word: str) -> Optional[str]:
    """The parameter a ``-Name`` word binds, by name, alias or unique prefix, or None."""
    name = word[1:].lower()
    for table in (_SAPS_VALUES, _SAPS_SWITCHES):
        if name in table:
            return table[name]
    found = {
        table[k] for table in (_SAPS_VALUES, _SAPS_SWITCHES) for k in table if k.startswith(name)
    }
    return found.pop() if name and len(found) == 1 else None


def _started_process(rest: List[str], depth: int) -> Optional[str]:
    """``Start-Process FILE [ARGS] -NoNewWindow``: the program it runs in this console, read
    with its arguments, its parameters bound as PowerShell binds them."""
    named: Dict[str, str] = {}
    positional: List[str] = []
    i = 0
    while i < len(rest):
        word = rest[i]
        if word[:1] in _PWSH_DASHES:
            word = "-" + word[1:]  # PowerShell reads an en dash or an em dash as `-`
        head, colon, attached = word.partition(":")
        parameter = _saps_parameter(head) if word.startswith("-") and len(head) > 1 else None
        if parameter is None:
            positional.append(word)  # a value, or a number such as `-3.12`
            i += 1
            continue
        if parameter in _SAPS_SWITCHES.values():
            named[parameter] = "" if not colon else attached
            i += 1
            continue
        if colon:
            value = attached
            i += 1
        else:
            value = rest[i + 1] if i + 1 < len(rest) else ""
            i += 2
        while value.endswith(",") and i < len(rest):  # `-ArgumentList '-3.12', 'x.py'`
            value += " " + rest[i]
            i += 1
        named[parameter] = value
    if "nonewwindow" not in named or named["nonewwindow"].lower() == "$false":
        return None  # it opens a window of its own
    if "redirectstandardinput" in named:
        return None  # its input is that file
    program = named.get("filepath") or (positional.pop(0) if positional else "")
    if not program:
        return None
    arguments = named.get("argumentlist")
    if arguments is None and positional:
        arguments = positional[0]
    given = [program] + (_words(arguments.replace(",", " ")) if arguments else [])
    return _interactive_words([_unmask(w) for w in given], depth + 1)


def _given(
    words: List[str], depth: int, *, joined: bool = False, dialect: Optional[str] = None
) -> Optional[str]:
    """The command handed to ``bash -c``, ``pwsh -Command`` or ``cmd /c``, read the same way,
    in that shell's grammar, so a command handed on is read once at each level."""
    if not words:
        return None
    # `pwsh -Command a b` and `cmd /c a b` run the rest of the line; `bash -c CMD` only CMD
    text = " ".join(words) if joined else words[0]
    return starts_interactive(text, depth + 1, dialect)


def _multiplexer(name: str, rest: List[str]) -> Optional[str]:
    if any(w in ("-ls", "-list", "-Q", "-v", "-V", "--version", "-h", "--help") for w in rest):
        return None  # lists sessions or prints and exits
    flags = [w[1:] for w in rest if w.startswith("-") and not w.startswith("--")]
    args = [w for w in rest if not w.startswith("-")]
    if name == "screen":
        # -dm (and -d -m): starts its session detached; -d -r reattaches one here
        detached = any("d" in f and "m" in f for f in flags) or (
            any("d" in f for f in flags) and any("m" in f for f in flags)
        )
        return None if detached else name
    if not args or args[0] in ("new", "new-session"):
        return None if any("d" in f for f in flags) else name
    return name if args[0] in ("attach", "attach-session", "a") else None


#: Container options that take a value (``docker run -e K=V -v a:b img``).
_CONTAINER_VALUES = frozenset(
    "-e --env -v --volume -w --workdir -u --user --name -p --publish --network --net "
    "--entrypoint --env-file -l --label --mount --platform -m --memory --cpus --add-host "
    "--device --hostname -h --log-driver --restart --pull --cap-add --cap-drop --security-opt "
    "--tmpfs --ulimit --gpus --detach-keys --shm-size --pid --ipc --index -c --container "
    "--image -n --namespace --context -f --file --project-name --profile --kubeconfig "
    "--project-directory --target --env-from --overrides --mode".split()
)
_CONTAINER_GLOBAL = frozenset(
    "-H --host --context -c --config -n --namespace --kubeconfig --log-level -l --cluster "
    "--user -s --server -f --file -p --project-name --profile --env-file "
    "--project-directory".split()
)


def _container(name: str, rest: List[str], depth: int) -> Optional[str]:
    """A container or cluster command that keeps the session's input open to a program in
    it: ``docker exec -it c sh``, ``kubectl exec -it pod -- sh``, ``docker compose exec web
    bash``, ``docker run -it img`` (its default program). A command it runs is read the same
    way (``docker exec -i db psql -c 'select 1'`` runs and ends); a detached one is not."""
    head = _after_options(rest, _CONTAINER_GLOBAL, 0)
    if not head:
        return None
    sub, args = head[0], head[1:]
    compose = sub == "compose"
    if compose:
        head = _after_options(args, _CONTAINER_GLOBAL, 0)
        if not head:
            return None
        sub, args = head[0], head[1:]
    if name in ("lxc", "incus"):
        if sub in ("shell", "console"):
            return name
        if sub != "exec":
            return None
    elif sub not in ("exec", "run", "attach", "debug", "start"):
        return None
    flags = [w for w in args if w.startswith("-") and w != "--"]
    short = "".join(w[1:] for w in flags if not w.startswith("--"))
    if "--detach" in flags or "-d" in flags or (short and "d" in short and len(short) <= 4):
        return None
    opens = (
        compose
        or name in ("lxc", "incus")
        or sub == "attach"
        or any(w in ("--interactive", "--stdin", "--interactive=true", "-a") for w in flags)
        or "i" in short
    )
    if not opens:
        return None
    if sub == "attach":
        return name
    if name in ("kubectl", "oc", "lxc", "incus"):
        inner = args[args.index("--") + 1 :] if "--" in args else []
    else:
        after = _after_options(args, _CONTAINER_VALUES, 0)
        inner = after[1:]  # past the container, image or service
    if not inner:
        return name  # its own default program, a shell in most images
    found = _interactive_words(_redirections(inner)[0], depth + 1)
    return found
