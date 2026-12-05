"""
Codex CLI adapter: run Recusal as a Codex ``PreToolUse`` hook.

Codex runs a ``PreToolUse`` hook before a shell command, a file edit, an MCP tool call or a
sub-agent starts. The hook reads one JSON event on stdin. This module turns a Recusal policy,
the same ``(tool_name, tool_input) -> findings`` function the Claude Code hook uses, into
Codex's answer.

What Codex does with an answer, read from its source at ``rust-v0.174.0``
(``codex-rs/hooks/src/events/pre_tool_use.rs`` and ``engine/output_parser.rs``):

- A call is refused by ``hookSpecificOutput.permissionDecision: "deny"`` with a non-empty
  reason on exit 0, or by exit code 2 with a non-empty reason on stderr.
- Everything else lets the call run: no output, ``"allow"`` without ``updatedInput``,
  ``"ask"``, a deny with an empty reason, output Codex cannot parse, any other exit code, a
  crash, a timeout. With ``"onFailure": "block"`` on the hook, Codex refuses the call instead
  for the failures among these.

So the gate here never answers ``allow`` or ``ask``. A clean call is answered with nothing and
exit 0, and Codex's own approvals and sandbox apply as before. A refusal is written all three
ways at once: the deny JSON on stdout, the reason on stderr, and exit code 2. Codex reads
stderr on exit 2; if the exit code were lost on the way, the JSON still refuses; and output
that arrives damaged is a failure that ``onFailure: "block"`` turns into a refusal.

Codex names its tools differently from Claude Code. The shell is ``Bash`` with
``{"command": ...}``, as in Claude Code. A file edit is ``apply_patch`` with the patch text
under ``command``: this module reads which files a patch touches (:func:`patch_files`), and
the reference policies judge those paths, not the patch as if it were a shell command. MCP
tools are ``mcp__<server>__<tool>``, as in Claude Code; a sub-agent is ``spawn_agent``.

Codex sets no project-directory variable for a hook and runs it in the session's directory,
so :func:`hook_entry` names the interpreter and the gate by absolute path. The event's
``cwd`` is the directory the call itself runs in, which can differ per call: the hook moves
there before the policy runs, so a relative path in a command or a patch is read as the call
will use it.

A hook Codex has not been told to trust does not run. ``recusal init --host codex`` says so,
and the first interactive ``codex`` session in the project asks to review the new hook.
"""

import json
import os
import re
import shlex
import sys
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ._adjudicate import (
    _MALFORMED_EVENT,
    Policy,
    _adjudicate,
    _bind_input,
    _error_detail,
    _record,
    _reset_control_identity,
)
from .evidence import Finding, compute_verdict

if TYPE_CHECKING:
    from .audit import AuditLog

#: The surface every Codex hook record carries. :func:`recusal.claude_code.decide` refuses
#: it, so an entry with it always came from a Codex ``PreToolUse`` event.
CODEX_SURFACE = "codex.pretooluse"

#: Event fields recorded as what the Codex runtime reported about itself. Not authenticated
#: identity, and never part of a decision.
_RUNTIME_CONTEXT_KEYS = (
    ("model", "runtime_model"),
    ("permission_mode", "runtime_permission_mode"),
    ("agent_id", "runtime_agent_id"),
    ("agent_type", "runtime_agent_type"),
)

#: The four headers that name a file in a Codex patch (``codex-rs/apply-patch/src/parser.rs``).
_PATCH_HEADERS = (
    ("*** Add File: ", "add"),
    ("*** Delete File: ", "delete"),
    ("*** Update File: ", "update"),
    ("*** Move to: ", "move"),
)

#: What a refusal says when nothing more specific is available. Codex lets a deny with an
#: empty reason through, so a refusal always carries this at least.
_DEFAULT_REASON = "Recusal refused this tool call"


def patch_files(patch: Any) -> List[Tuple[str, str]]:
    """Every ``(operation, path)`` a Codex ``apply_patch`` text names, in order.

    ``operation`` is ``"add"``, ``"delete"``, ``"update"`` or ``"move"`` (the new name of an
    updated file). Paths are as written: relative ones are relative to the call's ``cwd``.

    Read more widely than Codex reads it, so that no file Codex would touch is missed: Codex
    takes a header only where it starts a line, after the line is trimmed, and only in the
    right place in the patch. Here any line that starts with a header once trimmed counts,
    wherever it is. A line Codex would read as file content can therefore add a path, which
    can only add a refusal. Raises ``ValueError`` for anything that is not text.
    """
    if not isinstance(patch, str):
        raise ValueError(f"apply_patch input is {type(patch).__name__}, not patch text")
    found: List[Tuple[str, str]] = []
    # Codex splits on "\n" alone (Rust's ``str::lines``): splitting on more would cut a path
    # that holds another line separator, and judge a shorter path than the one written
    for line in patch.split("\n"):
        trimmed = line.strip()
        for header, operation in _PATCH_HEADERS:
            if trimmed.startswith(header):
                found.append((operation, trimmed[len(header) :]))
            elif trimmed.startswith(header.rstrip()):
                # not a header Codex reads ("*** Add File:x"), so Codex rejects the patch;
                # named anyway, which can only add a refusal
                found.append((operation, trimmed[len(header.rstrip()) :].lstrip()))
    return found


#: Programs that, started with no script or command, read what to run from their input: a
#: shell, a language interpreter, a database or remote shell. Compared on the base name,
#: lowercased, without ``.exe``.
_INTERACTIVE = re.compile(
    r"(?:(?:ba|z|da|k|c|tc|fi|a|mk|yash|)sh|nu|xonsh|elvish|cmd|pwsh|powershell"
    r"|(?:i?python|pypy)[0-9.]*w?|py|node(?:js)?|deno|bun|irb|ruby|perl|php|lua(?:jit)?|r"
    r"|julia|ghci|iex|erl|scala|clojure|tclsh|wish|gdb|lldb|jshell|groovysh"
    r"|sqlite3|psql|mysql|mariadb|mongo(?:sh)?|redis-cli|sqlcmd|ssh|telnet|ftp|sftp)"
)
#: Wrappers that run the program after them: skipped to find the program.
_WRAPPERS = frozenset({"exec", "env", "nohup", "command", "builtin", "time", "nice", "stdbuf"})
#: Wrappers that start a shell of their own with one of these flags.
_SU = frozenset({"sudo", "doas", "su", "runas"})
#: Options that hand the program what to run, so it does not read it from input.
_CODE_OPTIONS = frozenset(
    {
        "-c",
        "-e",
        "-p",
        "-m",
        "-r",
        "-x",
        "--eval",
        "--print",
        "-command",
        "-file",
        "-f",
        "-encodedcommand",
        "-ec",
        "/c",
    }
)
#: Options that print something and exit.
_INFO_OPTIONS = frozenset(
    {"--version", "-V", "-version", "-Version", "--help", "-h", "-help", "-Help", "/?", "-?"}
)
#: Options that keep the program reading input after it starts.
_STAY_OPTIONS = frozenset({"-i", "-s", "--interactive", "/k", "-noexit"})
#: Programs whose one plain argument is where to connect, not what to run.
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
    }
)


def starts_interactive(command: Any) -> Optional[str]:
    """The program a shell command leaves running for input, or None.

    Codex runs a shell command in a session that stays open, and sends it more input with
    ``write_stdin``, a tool no hook sees (``core/src/tools/handlers/unified_exec/``). A bare
    ``bash`` or ``python3`` would run every later line unchecked. Each part of the command
    (split on ``;``, ``&&``, ``||``, ``|`` and new lines) is read: a known shell or
    interpreter that is given no script or command, or is told to stay interactive, counts.
    Read generously toward refusing: an option's value can look like a script and let a
    session through, and that is the documented limit."""
    if not isinstance(command, str):
        return None
    for part in re.split(r"&&|\|\||[;\n&]", command):
        # in a pipeline only the first program reads the session's input; the rest read a pipe
        first = re.split(r"\|", part, maxsplit=1)[0]
        try:
            words = shlex.split(first.replace("\\", "/"), posix=True)
        except ValueError:
            words = first.replace("\\", "/").split()
        program = _interactive_words(words)
        if program is not None:
            return program
    return None


def _interactive_words(words: List[str]) -> Optional[str]:
    while words:
        head = words[0]
        name = head.rsplit("/", 1)[-1].lower()
        name = name[:-4] if name.endswith(".exe") else name
        rest = words[1:]
        if "=" in head and not head.startswith("-"):
            words = rest  # VAR=value before the program
        elif name in _WRAPPERS:
            while rest and (rest[0].startswith("-") or "=" in rest[0]):
                rest = rest[1:]
            words = rest
        elif name in _SU:
            lowered = [w.lower() for w in rest]
            if not rest or any(w in ("-i", "-s", "-", "-l", "--login", "--shell") for w in lowered):
                return name  # a root shell
            words = [w for w in rest if not w.startswith("-")]
        else:
            return _reads_input(name, rest) if _INTERACTIVE.fullmatch(name) else None
    return None


def _reads_input(name: str, rest: List[str]) -> Optional[str]:
    prefixes = ("-", "/") if name == "cmd" else ("-",)
    options = [w.lower() for w in rest if w.startswith(prefixes) and len(w) > 1]
    plain = [w for w in rest if not (w.startswith(prefixes) and len(w) > 1)]
    if any(o in _STAY_OPTIONS for o in options):
        return name
    if any(w in _INFO_OPTIONS for w in rest):
        return None  # prints and exits (case kept: python -v is verbose, -V the version)
    shell = name.endswith("sh") and name not in ("ssh", "pwsh", "powershell")
    for o in options:
        cluster = not o.startswith("--") and len(o) <= 4
        if shell:
            if cluster and "c" in o[1:]:
                return None  # bash -c, -lc, -ec: given its command
        elif o in _CODE_OPTIONS or (cluster and any(ch in o[1:] for ch in "cemr")):
            return None  # python -c / -m, node -e, php -r: given its code
    if name in _CONNECT:
        # `ssh host` with no remote command is a shell; `psql db` is a prompt
        return name if len(plain) <= 1 else None
    return None if plain else name


def _runtime_context(event: dict) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for source, target in _RUNTIME_CONTEXT_KEYS:
        value = event.get(source)
        if isinstance(value, str) and value:
            out[target] = value
    if out:
        out["provenance"] = "codex_pretooluse_event"
    return out


def _read_event(stdin: Any, own_stdin: bool) -> dict:
    if own_stdin and hasattr(stdin, "reconfigure"):
        # the event is UTF-8 JSON; Windows would read it in its own code page
        stdin.reconfigure(encoding="utf-8", errors="strict")
    event = json.load(stdin)
    if not isinstance(event, dict):
        raise ValueError("PreToolUse event is not a JSON object")
    # Codex always sends these three (PreToolUseCommandInput); an event without one is
    # not from Codex, and guessing a value would rule on a call nobody described
    for key in ("hook_event_name", "tool_input", "cwd"):
        if key not in event:
            raise ValueError(f"PreToolUse event has no {key!r}")
    name = event["hook_event_name"]
    if name != "PreToolUse":
        raise ValueError(f"event is {name!r}, not PreToolUse")
    tool_name = event.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("PreToolUse 'tool_name' must be a nonempty string")
    if not isinstance(event["tool_input"], dict):
        raise ValueError("PreToolUse 'tool_input' is not an object")
    cwd = event["cwd"]
    if not isinstance(cwd, str) or not os.path.isabs(cwd) or not os.path.isdir(cwd):
        raise ValueError(f"PreToolUse 'cwd' is not an existing absolute directory: {cwd!r}")
    return event


def run_codex_hook(
    policy: Policy,
    *,
    fail_closed: bool = True,
    audit: Optional["AuditLog"] = None,
    actor: Optional[str] = None,
    control: Optional[Dict[str, Any]] = None,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    safe_errors: bool = False,
) -> int:
    """Read a Codex ``PreToolUse`` event, apply ``policy``, answer Codex. Returns the exit code.

    The gate script ends with ``sys.exit(run_codex_hook(policy))``. A clean call returns 0 and
    writes nothing. A refusal writes the deny JSON to stdout and the reason to stderr, and
    returns 2. An event that cannot be read, a policy that raises, and an audit log that
    cannot be written are refusals, unless ``fail_closed=False``, in which case they let the
    call through (and are recorded when ``audit`` is given).

    ``audit``, ``actor``, ``control`` and ``safe_errors`` mean what they mean for
    :func:`recusal.claude_code.run_pretooluse_hook`; records carry the surface
    ``"codex.pretooluse"``, the event's ``tool_use_id`` and ``turn_id``, and the model and
    permission mode Codex reported. There is no ``allow_on_pass``: Codex does not accept
    ``allow`` from a hook.
    """
    own_stdin = stdin is None
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    for stream, own in (
        (stdout, own_stdin and stdout is sys.stdout),
        (stderr, stderr is sys.stderr),
    ):
        if own and hasattr(stream, "reconfigure"):
            # Codex reads hook output as UTF-8; Windows would write it in its own code page,
            # and a path with a letter outside ASCII would reach the model garbled
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    _reset_control_identity(policy)

    tool_name: Optional[str] = None
    input_sha256: Optional[str] = None
    event_ids: Dict[str, Any] = {}
    try:
        event = _read_event(stdin, own_stdin)
        tool_name = event["tool_name"]
        tool_input = event["tool_input"]
        for key in ("tool_use_id", "turn_id"):
            if isinstance(event.get(key), str) and event[key]:
                event_ids[key] = event[key]
        runtime = _runtime_context(event)
        if runtime:
            event_ids["runtime"] = runtime
        if actor is None and isinstance(event.get("session_id"), str) and event["session_id"]:
            actor = event["session_id"]
        # where the call runs: a relative path in it means a path under this directory
        os.chdir(event["cwd"])
        refused = None
        if audit is not None:
            input_sha256, refused = _bind_input(
                tool_input, fail_closed=fail_closed, safe_errors=safe_errors
            )
        program = starts_interactive(tool_input.get("command")) if tool_name == "Bash" else None
        if refused is not None:
            decision, reason, verdict = refused
        elif program is not None:
            # Codex keeps the session open for write_stdin, which no hook sees: every later
            # line typed into it would run unchecked
            verdict = compute_verdict(
                [
                    Finding.fail(
                        "codex_interactive_session",
                        severity="CRITICAL",
                        message=f"refusing to start an interactive `{program}`: Codex sends "
                        "later input to it through write_stdin, which no hook sees; pass the "
                        "program its script or command instead",
                    )
                ]
            )
            decision = "deny"
            reason = (
                f"Recusal refused `{tool_name}` [{verdict.decision.value}]: {verdict.reasons()}"
            )
        else:
            decision, reason, verdict = _adjudicate(
                tool_name,
                tool_input,
                policy,
                allow_on_pass=False,
                fail_closed=fail_closed,
                safe_errors=safe_errors,
            )
    except BaseException as exc:  # noqa: BLE001 - nothing may end the gate with a pass
        # BaseException: a policy that calls sys.exit(0) would otherwise end this process
        # with exit 0 and no output, which Codex reads as a pass
        detail = _error_detail(exc, code=_MALFORMED_EVENT, safe_errors=safe_errors)
        severity = "CRITICAL" if fail_closed else "WARNING"
        what = "malformed PreToolUse event" if tool_name is None else "the policy did not finish"
        verdict = compute_verdict(
            [Finding.fail("recusal_malformed_event", severity=severity, message=detail)]
        )
        if fail_closed:
            decision = "deny"
            reason = f"Recusal failed closed: {what} ({detail})"
        else:
            decision, reason = "defer", f"malformed PreToolUse event ignored: {detail}"
            input_sha256, event_ids = None, {}

    if audit is not None:
        decision, reason = _record(
            audit,
            verdict,
            surface=CODEX_SURFACE,
            tool_name=tool_name,
            decision=decision,
            reason=reason,
            input_sha256=input_sha256,
            event_ids=event_ids,
            policy=policy,
            control=control,
            actor=actor,
            fail_closed=fail_closed,
            safe_errors=safe_errors,
        )

    if decision != "deny":
        return 0
    reason = " ".join(str(reason).split()) or _DEFAULT_REASON
    json.dump(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        },
        stdout,
    )
    stdout.write("\n")
    stdout.flush()
    stderr.write(reason + "\n")
    stderr.flush()
    return 2


# --- registration --------------------------------------------------------------------------

#: The gate's file name under ``.codex/hooks/``.
GATE_FILENAME = "recusal_gate.py"
#: Seconds Codex waits for the gate; past it the run fails, and ``onFailure`` refuses the call.
HOOK_TIMEOUT = 60
HOOK_STATUS_MESSAGE = "Recusal is checking this call"


def interpreter_flags(version: Tuple[int, int] = sys.version_info[:2]) -> List[str]:
    """The options the gate runs with, the same on every supported version. ``-I``, isolated
    mode: no ``PYTHON*`` variable reaches it (no ``PYTHONPATH``, no ``PYTHONSTARTUP``), the
    user's own site folder and its ``.pth`` files are not loaded, and the gate's folder is not
    put on the import path. ``-u``: unbuffered, so a refusal is written before the process
    ends. ``.pth`` files in the interpreter's own ``site-packages`` still run at startup, which
    is why the deny-list refuses writes into ``site-packages``."""
    del version  # kept for callers; -I has meant this since Python 3.4
    return ["-I", "-u"]


def hook_commands(
    python: str, gate: str, version: Tuple[int, int] = sys.version_info[:2]
) -> Dict[str, str]:
    """The ``command`` (POSIX shells) and ``commandWindows`` (PowerShell) that start ``gate``
    with ``python``, both by absolute path."""
    flags = interpreter_flags(version)
    posix = " ".join(shlex.quote(part) for part in [python, *flags, gate])

    def ps(part: str) -> str:
        return "'" + part.replace("'", "''") + "'"

    windows = "& " + " ".join([ps(python), *flags, ps(gate)])
    return {"command": posix, "commandWindows": windows}


def hook_entry(python: str, gate: str, version: Tuple[int, int] = sys.version_info[:2]) -> dict:
    """The ``hooks.json`` handler that runs the gate: every tool, synchronous, a failure
    refuses the call."""
    return {
        "type": "command",
        **hook_commands(python, gate, version),
        "timeout": HOOK_TIMEOUT,
        "onFailure": "block",
        "statusMessage": HOOK_STATUS_MESSAGE,
    }


#: The gate ``recusal init --host codex`` writes. A gate that cannot start refuses the call by
#: itself (exit 2 with a reason), so it does not depend on ``onFailure`` being honored.
_GATE_TEMPLATE = '''\
#!/usr/bin/env python3
"""Recusal gate for Codex CLI, scaffolded by ``recusal init --host codex``.

Codex runs this before every tool call: a shell command, a file edit, an MCP tool, a
sub-agent. A refusal holds whatever the approval mode. If recusal cannot be imported, the
gate refuses the call rather than letting it through.

The policy below is a starting point, not a guarantee; edit it, it is yours.
Recipes: https://github.com/philpaz/recusal/blob/main/docs/COOKBOOK.md
Threat model and the deny-list ceiling: SECURITY.md in the same repo.
"""
import sys

try:
{imports}
    policy = {policy}
except BaseException as exc:  # noqa: BLE001 - a gate that cannot start refuses the call
    sys.stderr.write(f"Recusal gate could not start ({{type(exc).__name__}}: {{exc}}); refusing\\n")
    sys.exit(2)

if __name__ == "__main__":
    # safe_errors: an unexpected exception reaches Codex and the audit record as a stable
    # code and its class, never its text (which can carry a secret)
    try:
        code = run_codex_hook(policy, safe_errors=True)
    except BaseException as exc:  # noqa: BLE001 - a gate that breaks refuses the call
        sys.stderr.write(f"Recusal gate failed ({{type(exc).__name__}}); refusing\\n")
        code = 2
    sys.exit(code)
'''


def gate_source(posture: str = "deny-list", writable_root: Optional[str] = None) -> str:
    """The Codex gate script for ``posture``. The allowlist needs ``writable_root`` as an
    absolute path: Codex runs each call in its own directory, and the gate moves there."""
    if posture == "deny-list":
        imports = (
            "    from recusal.codex import run_codex_hook\n"
            "    from recusal.deny_list import deny_list_policy\n"
        )
        return _GATE_TEMPLATE.format(imports=imports.rstrip("\n"), policy="deny_list_policy()")
    if posture == "allowlist":
        if not writable_root or not os.path.isabs(writable_root):
            raise ValueError("the Codex allowlist needs an absolute writable root")
        imports = (
            "    from recusal.claude_code import allowlist_policy\n"
            "    from recusal.codex import run_codex_hook\n"
        )
        return _GATE_TEMPLATE.format(
            imports=imports.rstrip("\n"),
            policy=f"allowlist_policy(writable_root={writable_root!r})",
        )
    raise ValueError(f"unknown posture: {posture!r}")


def codex_home() -> str:
    """Codex's user folder: ``CODEX_HOME``, or ``~/.codex``."""
    return os.environ.get("CODEX_HOME") or os.path.join(os.path.expanduser("~"), ".codex")


def config_folder(project_dir: str, scope: str) -> str:
    """Where the hook is registered: the project's ``.codex`` or the user's Codex folder."""
    if scope == "project":
        return os.path.join(os.path.abspath(project_dir), ".codex")
    if scope == "user":
        return os.path.abspath(codex_home())
    raise ValueError(f"unknown scope: {scope!r}")


#: Imports recusal the way the gate will: the same flags, from no particular folder.
_PROBE = "import sys; sys.version_info >= (3, 9) or sys.exit(1); import recusal.codex"


def _interpreter_ok(python: str) -> bool:
    import subprocess
    import tempfile

    version = _interpreter_version(python)
    if version is None:
        return False
    with tempfile.TemporaryDirectory() as empty:
        try:
            ran = subprocess.run(
                [python, *interpreter_flags(version), "-c", _PROBE],
                cwd=empty,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return False
    return ran.returncode == 0


def _interpreter_version(python: str) -> Optional[Tuple[int, int]]:
    import subprocess

    try:
        ran = subprocess.run(
            [python, "-I", "-c", "import sys; print('%d %d' % sys.version_info[:2])"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        major, minor = ran.stdout.split()
        return int(major), int(minor)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


_U64_MAX = 2**64 - 1


def _u64(value: Any) -> bool:
    return type(value) is int and 0 <= value <= _U64_MAX


def _opt(value: Any, kind: type) -> bool:
    """``Option<kind>``: absent or null, or exactly that JSON type (a bool is not a number)."""
    return value is None or (type(value) is kind)


def hooks_file_errors(hooks_file: Any) -> List[str]:
    """Why Codex would refuse to load ``hooks_file``, as serde reads it at ``rust-v0.174.0``
    (``config/src/hook_config.rs`` ``HooksFile``, ``protocol/src/hooks.rs``). Codex drops a
    whole file it cannot read, with only a logged warning, so one bad sibling handler
    disables the gate as surely as removing it. Empty when Codex would load it.

    Read: the top level takes only ``description`` (text) and ``hooks`` (an object); an event
    Codex knows takes a list of groups (an unknown event name is ignored); a group's
    ``matcher`` is text or null and its ``hooks`` a list; a handler is tagged by ``type``
    (``command``, ``mcp_tool``, ``prompt``, ``agent``), with fields of exact types and other
    fields ignored."""
    if not isinstance(hooks_file, dict):
        return ["the file is not a JSON object"]
    errors: List[str] = []
    unknown = sorted(set(hooks_file) - {"description", "hooks"})
    if unknown:
        errors.append(f"unknown top-level field(s) {unknown}: Codex refuses unknown fields here")
    if not _opt(hooks_file.get("description"), str):
        errors.append("'description' is not text")
    events = hooks_file.get("hooks", {})
    if not isinstance(events, dict):
        return errors + ["'hooks' is not an object"]
    for event, groups in events.items():
        if event not in _KNOWN_EVENTS:
            continue
        if not isinstance(groups, list):
            errors.append(f"{event}: not a list")
            continue
        for i, group in enumerate(groups):
            where = f"{event}[{i}]"
            if not isinstance(group, dict):
                errors.append(f"{where}: not an object")
                continue
            if not _opt(group.get("matcher"), str):
                errors.append(f"{where}.matcher: not text")
            handlers = group.get("hooks", [])
            if not isinstance(handlers, list):
                errors.append(f"{where}.hooks: not a list")
                continue
            for j, handler in enumerate(handlers):
                errors.extend(f"{where}.hooks[{j}]: {e}" for e in _handler_errors(handler))
    return errors


_KNOWN_EVENTS = frozenset(
    {
        "PreModelRequest",
        "PostModelRequest",
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "PreCompact",
        "PostCompact",
        "SessionStart",
        "SessionEnd",
        "UserPromptSubmit",
        "SubagentStart",
        "SubagentStop",
        "Stop",
        "Interrupt",
    }
)


def _handler_errors(handler: Any) -> List[str]:
    if not isinstance(handler, dict):
        return ["not an object"]
    kind = handler.get("type")
    if kind in ("prompt", "agent"):
        return []
    errors: List[str] = []
    if kind == "command":
        if type(handler.get("command")) is not str:
            errors.append("'command' is missing or not text")
        for key in ("commandWindows", "command_windows", "statusMessage"):
            if not _opt(handler.get(key), str):
                errors.append(f"'{key}' is not text")
        if "async" in handler and type(handler["async"]) is not bool:
            errors.append("'async' is not true or false")
    elif kind == "mcp_tool":
        for key in ("server", "tool"):
            if type(handler.get(key)) is not str:
                errors.append(f"'{key}' is missing or not text")
        if "input" in handler and not isinstance(handler["input"], dict):
            errors.append("'input' is not an object")
        elif _holds_null(handler.get("input")):
            errors.append("'input' holds a null, which Codex refuses")
        if not _opt(handler.get("statusMessage"), str):
            errors.append("'statusMessage' is not text")
    else:
        return [f"'type' is {kind!r}, not one Codex knows"]
    for key in ("timeout", "additionalContextLimit"):
        if handler.get(key) is not None and not _u64(handler[key]):
            errors.append(f"'{key}' is not a whole number of zero or more")
    if handler.get("onFailure") not in (None, "continue", "block"):
        errors.append(f"'onFailure' is {handler['onFailure']!r}, not continue or block")
    return errors


def _holds_null(value: Any) -> bool:
    if isinstance(value, dict):
        return any(v is None or _holds_null(v) for v in value.values())
    if isinstance(value, list):
        return any(v is None or _holds_null(v) for v in value)
    return False


_INSIDE_PROJECT = (
    "the gate's interpreter is inside the project, where the agent can write. The deny-list "
    "refuses writes into site-packages, but an interpreter outside the project (pass --python) "
    "keeps the gate's own code out of the agent's reach."
)


def _inside(path: str, folder: str) -> bool:
    try:
        rel = os.path.relpath(os.path.realpath(path), os.path.realpath(folder))
    except ValueError:  # another drive
        return False
    return rel != os.pardir and not rel.startswith(os.pardir + os.sep)


def load_hooks_file(text: str) -> Any:
    """Parse ``hooks.json`` text, refusing a repeated key, which Codex refuses in its fields
    and Python's ``json`` would silently resolve to the last value."""

    def no_repeats(pairs: List[Tuple[str, Any]]) -> dict:
        seen: Dict[str, Any] = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError(f"the key {key!r} appears twice")
            seen[key] = value
        return seen

    return json.loads(text, object_pairs_hook=no_repeats)


def _gate_handlers(hooks_file: dict, gate: str) -> List[Tuple[Any, dict]]:
    """Every ``(matcher, handler)`` under PreToolUse in ``hooks_file`` that starts ``gate``."""
    found: List[Tuple[Any, dict]] = []
    hooks = hooks_file.get("hooks")
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        for handler in group.get("hooks") or []:
            if not isinstance(handler, dict):
                continue
            text = f"{handler.get('command', '')} {handler.get('commandWindows', '')}"
            if gate in text or gate.replace("'", "''") in text or shlex.quote(gate) in text:
                found.append((group.get("matcher"), handler))
    return found


def init(
    project_dir: str = ".",
    *,
    posture: str = "deny-list",
    writable_root: Optional[str] = None,
    scope: str = "project",
    python: Optional[str] = None,
    stdout: Any = None,
) -> int:
    """Scaffold the Codex gate and register it in ``hooks.json``. Returns an exit code.

    Never overwrites a gate that exists (it is the user's policy), never rewrites a
    ``hooks.json`` it cannot read, and refuses to register an interpreter that cannot import
    recusal, since that hook would refuse every call.
    """
    from .__main__ import _atomic_write

    out = stdout if stdout is not None else sys.stdout
    python = os.path.abspath(python or sys.executable)
    folder = config_folder(project_dir, scope)
    gate = os.path.join(folder, "hooks", GATE_FILENAME)
    hooks_path = os.path.join(folder, "hooks.json")
    if posture == "allowlist":
        root = writable_root or "workspace"
        writable_root = os.path.abspath(os.path.join(os.path.abspath(project_dir), root))

    version = _interpreter_version(python)
    if version is None or not _interpreter_ok(python):
        out.write(
            f"REFUSING: {python} cannot import recusal as the gate would run it (-I: no "
            "PYTHONPATH, no user site folder). Install recusal into that interpreter, or pass "
            "--python.\n"
        )
        return 1

    existing = ""
    if os.path.exists(hooks_path):
        with open(hooks_path, encoding="utf-8") as fh:
            existing = fh.read()
    try:
        hooks_file = load_hooks_file(existing) if existing.strip() else {}
        problems = hooks_file_errors(hooks_file)
    except (ValueError, RecursionError) as exc:
        hooks_file, problems = None, [str(exc)]
    if problems:
        # Codex would not load this file, the gate with it: adding to it would look installed
        out.write(
            f"REFUSING to edit {hooks_path}: Codex would not load it ({'; '.join(problems[:3])}). "
            "Fix it by hand, then run this again.\n"
        )
        return 1
    assert isinstance(hooks_file, dict)
    groups = hooks_file.setdefault("hooks", {}).setdefault("PreToolUse", [])

    if os.path.exists(gate):
        out.write(f"gate exists, left untouched: {gate}\n")
    else:
        os.makedirs(os.path.dirname(gate), exist_ok=True)
        _atomic_write(gate, gate_source(posture, writable_root), expected="")
        out.write(f"wrote {gate}  (posture: {posture})\n")

    assert isinstance(hooks_file, dict)
    if _gate_handlers(hooks_file, gate):
        out.write(f"{hooks_path} already registers the gate, no change\n")
    else:
        groups.append({"matcher": "*", "hooks": [hook_entry(python, gate, version)]})
        _atomic_write(hooks_path, json.dumps(hooks_file, indent=2) + "\n", expected=existing)
        out.write(f"registered the gate in {hooks_path}\n")

    if _inside(python, project_dir):
        out.write(f"\nWARNING: {_INSIDE_PROJECT}\n")
    where = "this project" if scope == "project" else "every project"
    out.write(
        f"\nDone. Codex runs the gate for {where} only once you trust the hook: start "
        "`codex` here and approve it when Codex asks you to review new hooks"
        + (", and trust this folder" if scope == "project" else "")
        + ". Until then the hook does not run, and `codex exec` does not ask.\n"
        "Check it with: python -m recusal doctor --host codex"
        + (" --scope user" if scope == "user" else "")
        + "\n"
    )
    return 0


def doctor_findings(project_dir: str = ".", *, scope: str = "project") -> List[Finding]:
    """Check a Codex registration: the gate file, the handler, and the interpreter it names.
    Reads files only and runs nothing from the project or its configuration. Whether Codex
    trusts the hook is not visible here, and is reported as such."""
    findings: List[Finding] = []
    folder = config_folder(project_dir, scope)
    gate = os.path.join(folder, "hooks", GATE_FILENAME)
    hooks_path = os.path.join(folder, "hooks.json")
    if not os.path.isfile(gate):
        findings.append(
            Finding.fail("codex_gate", severity="CRITICAL", message=f"no gate at {gate}")
        )
    else:
        findings.append(Finding.ok("codex_gate", message=gate))
    try:
        with open(hooks_path, encoding="utf-8") as fh:
            hooks_file = load_hooks_file(fh.read())
        problems = hooks_file_errors(hooks_file)
    except (OSError, ValueError, RecursionError) as exc:
        problems = [str(exc)]
    if problems:
        findings.append(
            Finding.fail(
                "codex_hooks_file",
                severity="CRITICAL",
                message=f"Codex would not load {hooks_path}, the gate with it: "
                + "; ".join(problems[:5]),
            )
        )
        return findings
    pairs = _gate_handlers(hooks_file, gate)
    if not pairs:
        findings.append(
            Finding.fail(
                "codex_registration",
                severity="CRITICAL",
                message=f"{hooks_path} has no PreToolUse hook that starts {gate}",
            )
        )
        return findings
    for matcher, handler in pairs:
        if handler.get("type", "command") != "command" or handler.get("async") is True:
            findings.append(
                Finding.fail(
                    "codex_registration",
                    severity="CRITICAL",
                    message="the gate is registered as an async or non-command hook, which "
                    "can never refuse a call",
                )
            )
        if matcher not in (None, "", "*"):
            findings.append(
                Finding.fail(
                    "codex_matcher",
                    severity="ERROR",
                    message=f"matcher {matcher!r}: tools it does not name are never checked",
                )
            )
        if handler.get("onFailure") != "block":
            findings.append(
                Finding.fail(
                    "codex_on_failure",
                    severity="ERROR",
                    message='no "onFailure": "block": a gate that times out or cannot start '
                    "lets the call through",
                )
            )
    findings.append(
        Finding.ok("codex_registration", message=f"{len(pairs)} handler(s) in {hooks_path}")
    )

    # read, never run: running the interpreter or the gate a project names would execute that
    # project's code without the trust step Codex itself asks for
    windows = os.name == "nt"
    for _, handler in pairs:
        python = _python_of(handler, windows=windows)
        if python is None or not os.path.isabs(python) or not os.path.isfile(python):
            findings.append(
                Finding.fail(
                    "codex_interpreter",
                    severity="CRITICAL",
                    message=f"the interpreter the hook starts on this system is not a file: "
                    f"{python!r}",
                )
            )
        elif _inside(python, project_dir):
            findings.append(
                Finding.fail("codex_interpreter", severity="WARNING", message=_INSIDE_PROJECT)
            )
    findings.append(
        Finding.ok(
            "codex_trust",
            severity="WARNING",
            message="not checked here: Codex runs the hook only after you trust it (and, for a "
            "project, the folder); start `codex` and review hooks if it has not asked",
        )
    )
    return findings


def _python_of(handler: dict, *, windows: bool) -> Optional[str]:
    """The interpreter a registered handler starts: on Windows the first quoted word of
    ``commandWindows`` (Codex runs it instead of ``command`` there), elsewhere the first word
    of ``command``."""
    if windows and isinstance(handler.get("commandWindows"), str):
        text = handler["commandWindows"].strip()
        text = text[1:].lstrip() if text.startswith("&") else text
        if not text.startswith("'"):
            return text.split()[0] if text.split() else None
        end, i = None, 1
        while i < len(text):
            if text[i] == "'":
                if text[i + 1 : i + 2] == "'":
                    i += 2
                    continue
                end = i
                break
            i += 1
        return None if end is None else text[1:end].replace("''", "'")
    try:
        words = shlex.split(str(handler.get("command", "")))
    except ValueError:
        return None
    return words[0] if words else None
