"""Does a shell command leave a program running that reads what to do from its input?

Codex CLI runs a shell command in a session that can stay open, and sends it more input with
``write_stdin``, a tool no ``PreToolUse`` hook sees (``core/src/tools/handlers/unified_exec/``
at ``rust-v0.174.0``). A bare ``bash`` or ``python3`` started that way would run every later
line unchecked. :func:`starts_interactive` names such a program, so the Codex hook can refuse
starting it.

It reads the command's text, so it is a best effort with a known edge: a program it does not
know, or an option value it reads as a script, can still leave a session open. It is built to
refuse the common ways an agent opens a session and to leave alone the commands an agent runs
all day (``python script.py``, ``bash -c '...'``, ``python -m pytest``, ``ssh host ls``).
"""

import re
import shlex
from typing import Dict, FrozenSet, List, Optional, Tuple

# --- program families ---------------------------------------------------------------------

#: Shells: given code by an option cluster holding ``c`` (``-c``, ``-lc``, ``-ec``).
_SHELL = re.compile(r"(?:(?:ba|z|da|k|c|tc|fi|a|mk|ya|r)?sh|nu|xonsh|elvish|ion|oil|osh)")
#: Language interpreters and prompts.
_PYTHON = re.compile(r"(?:python|pypy)(?:[0-9][0-9.]*)?w?|py")
_OTHER = frozenset(
    {
        "ipython",
        "ptpython",
        "bpython",
        "node",
        "nodejs",
        "deno",
        "bun",
        "irb",
        "pry",
        "ruby",
        "perl",
        "php",
        "lua",
        "luajit",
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
        "pwsh",
        "powershell",
        "cmd",
    }
)
#: Programs whose plain arguments say where to connect, not what to run.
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
        "redis-cli",
        "sqlite3",
        "sqlcmd",
        "nc",
        "ncat",
        "socat",
    }
)
#: Programs that hold a terminal open and run a shell in it.
_MULTIPLEXERS = frozenset({"tmux", "screen", "zellij", "byobu"})
#: Container and cluster tools: ``exec``/``run``/``attach`` with ``-i`` keeps input open.
_CONTAINERS = frozenset({"docker", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus"})

#: Options that take the next word as their value, per program (an option's value is not a
#: script or a host). Long options written ``--opt=value`` carry their own value.
_VALUE: Dict[str, FrozenSet[str]] = {
    "python": frozenset({"-W", "-X", "-Q"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--input-type", "--title"}),
    "ssh": frozenset("-B -b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w".split()),
    "psql": frozenset({"-U", "-h", "-p", "-d", "-v", "--set", "-P", "-T", "-L", "-o"}),
    "mysql": frozenset({"-u", "-h", "-P", "-D", "-S", "--user", "--host", "--port"}),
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
    "pwsh": frozenset({"-command", "-c", "-file", "-f", "-encodedcommand", "-ec", "-e"}),
    "cmd": frozenset({"/c", "/r"}),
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
#: ``python -m`` modules that are prompts themselves.
_PROMPT_MODULES = frozenset({"code", "asyncio", "idlelib", "IPython", "ptpython", "bpython"})
#: Subcommands that start a prompt.
_PROMPT_SUBCOMMANDS = frozenset({"repl", "shell", "console", "inspect"})

#: Wrappers that run the program after them, with the options that take a value and the
#: number of plain words they consume before the program.
_WRAPPERS: Dict[str, Tuple[FrozenSet[str], int]] = {
    "exec": (frozenset({"-a"}), 0),
    "env": (frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}), 0),
    "nohup": (frozenset(), 0),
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
}
#: Wrapper options that start a shell of their own.
_ROOT_SHELL = frozenset({"-i", "-s", "-", "-l", "--login", "--shell"})


def _family(name: str) -> Optional[str]:
    if name in ("pwsh", "powershell"):
        return "pwsh"
    if name == "cmd":
        return "cmd"
    if _SHELL.fullmatch(name) and name != "ssh":
        return "shell"
    if _PYTHON.fullmatch(name) or name in ("ipython", "ptpython", "bpython"):
        return "python"
    if name in ("node", "nodejs", "deno", "bun"):
        return "node"
    if name in ("perl", "ruby", "php", "lua", "luajit"):
        return "lua" if name == "luajit" else name
    if name in _OTHER:
        return "default"
    return None


def _strip_heredocs(command: str) -> str:
    """The command without heredoc bodies: a script written by ``cat <<'EOF'`` is data, and its
    ``#!/bin/bash`` line is not a command."""
    out: List[str] = []
    ends: List[Tuple[str, bool]] = []
    for line in command.split("\n"):
        if ends:
            word, tabs = ends[0]
            if (line.lstrip("\t") if tabs else line) == word:
                ends.pop(0)
            continue
        out.append(line)
        for dash, word in re.findall(r"<<(-?)\s*['\"]?([A-Za-z_][\w.-]*)['\"]?", line):
            ends.append((word, dash == "-"))
    return "\n".join(out)


def _words(text: str) -> List[str]:
    text = text.replace("\\", "/")
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def _name(word: str) -> str:
    name = word.rsplit("/", 1)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    if name in ("$shell", "${shell}", "$0", "$comspec", "%comspec%", "$env:comspec"):
        return "sh"
    return name


def starts_interactive(command: object) -> Optional[str]:
    """The program ``command`` leaves running for input, or None.

    Each part of the command (split on ``;``, ``&&``, ``||``, ``&`` and new lines) is read.
    In a pipeline the first program reads the session's input; a later one does too when the
    programs before it only pass input along (``cat | bash``). A known shell, interpreter,
    prompt or remote shell counts when it is given no script or command, or is told to stay
    interactive."""
    if not isinstance(command, str):
        return None
    for part in re.split(r"&&|\|\||[;\n&]", _strip_heredocs(command)):
        stages = re.split(r"\|", part)
        for index, stage in enumerate(stages):
            words = _words(stage)
            program = _interactive_words(words)
            if program is not None:
                return program
            if not _passes_input(words) or index == len(stages) - 1:
                break
    return None


def _passes_input(words: List[str]) -> bool:
    """A pipeline stage that hands its own input to the next: ``cat``, ``tee`` or ``dd`` with
    no file to read instead."""
    if not words or _name(words[0]) not in ("cat", "tee", "dd", "stdbuf", "pv"):
        return False
    return all(w.startswith("-") or w == "-" for w in words[1:])


def _interactive_words(words: List[str]) -> Optional[str]:
    while words:
        head, rest = words[0], words[1:]
        name = _name(head)
        if "=" in head and not head.startswith("-") and name == head.lower():
            words = rest  # VAR=value before the program
            continue
        if name == "command":
            if any(w in ("-v", "-V") for w in rest):
                return None  # `command -v python3` looks a name up
            words = [w for w in rest if not w.startswith("-")]
            continue
        if name in _WRAPPERS:
            values, skip = _WRAPPERS[name]
            if name in ("sudo", "doas", "su", "runas") and (
                not rest or any(w in _ROOT_SHELL for w in rest)
            ):
                return name  # a root shell
            words = _after_options(rest, values, skip)
            continue
        if name == "su":
            return name if all(w.startswith("-") for w in rest) else None
        return _program(name, rest)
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


def _program(name: str, rest: List[str]) -> Optional[str]:
    if name in _MULTIPLEXERS:
        if any(w in ("-ls", "-list", "-Q", "-v", "-V", "--version", "-h", "--help") for w in rest):
            return None  # lists sessions or prints and exits
        args = [w for w in rest if not w.startswith("-")]
        return name if not args or args[0] in ("new", "new-session", "attach", "a") else None
    if name == "script":
        return None if any(w in ("-c", "--command") for w in rest) else name
    if name in _CONTAINERS:
        sub = [w for w in rest if not w.startswith("-")]
        flags = [w for w in rest if w.startswith("-")]
        opens = any(
            w in ("-i", "--interactive", "--stdin", "-it", "-ti", "-itd")
            or (len(w) > 1 and not w.startswith("--") and "i" in w[1:] and len(w) <= 4)
            for w in flags
        )
        return name if opens and set(sub) & {"exec", "run", "attach", "debug"} else None
    family = _family(name)
    if family is None and name not in _CONNECT:
        return None
    key = family or name
    values = _VALUE.get(key, _VALUE.get(name, frozenset()))
    code = _CODE.get(key, _CODE["default"])
    # a connection program's -i is an identity file or a flag of its own, never "stay"
    stay = frozenset() if family is None else _STAY.get(key, _STAY["default"])
    fold = key in ("pwsh", "cmd")  # option names are not case sensitive there

    plain: List[str] = []
    i = 0
    while i < len(rest):
        word = rest[i]
        prefix = word.startswith("-") or (key == "cmd" and word.startswith("/"))
        if not prefix or len(word) == 1 or word == "--":
            plain.append(word)
            i += 1
            continue
        option = word.lower() if fold else word
        if word in _INFO:
            return None  # prints and exits
        if option in stay:
            return name
        if key == "shell":
            if not option.startswith("--") and "c" in option[1:]:
                return None  # bash -c, -lc, -ec: given its command
            if not option.startswith("--") and ("i" in option[1:] or "s" in option[1:]):
                return name  # bash -li, -ls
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
    if plain and plain[0] == "-":
        return name  # `bash -`, `python3 -`: the script is the input
    if family == "node" and plain and plain[0] in _PROMPT_SUBCOMMANDS:
        return name  # deno repl, bun repl
    if name in _CONNECT:
        # `ssh host` with no remote command is a shell; `psql db` is a prompt
        return name if len(plain) <= 1 else None
    return None if plain else name
