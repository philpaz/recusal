"""
Claude Code adapter, run Recusal as a PreToolUse hook.

Claude Code fires a ``PreToolUse`` hook before it executes any tool. The hook reads
a JSON event on stdin and writes a decision on stdout. This adapter turns a Recusal
policy, a function ``(tool_name, tool_input) -> findings``, into that decision.

Design: a governance gate should only ever **deny**, never force-allow. So:

    verdict PASS   → DEFER  (emit nothing; Claude Code's normal permission flow runs)
    verdict RETRY  → deny   (with the reasons, so Claude re-plans)
    verdict FAIL   → deny   (a PreToolUse "deny" is honored even under bypassPermissions)

Deferring on PASS is deliberate: the gate adds refusals, it does not strip away
Claude Code's own permission prompts. (Pass ``allow_on_pass=True`` only if you truly
want the gate to auto-approve and bypass the prompt.)

Wire it up in ``.claude/settings.json``. Use the interpreter-probe launcher below rather
than a bare ``python3 ...``. Exit-code semantics, exactly: a deny is exit 0 WITH
``permissionDecision: "deny"`` JSON (honored as a block); a defer is exit 0 with no
output; exit 2 is Claude's blocking-failure signal; any OTHER nonzero exit is a
non-blocking error and the tool call proceeds. That last rule means a hook whose command
fails to *launch* silently disables the gate, so a bare ``python3`` fails open on any
host without a ``python3`` on PATH (Windows, and any box where the py3 is ``python``).
The loop runs the first ``python3``/``python``/``py`` that is >=3.9 and coerces ANY
nonzero exit -- missing interpreter, wrong version, or a hook that fails to run -- into
``exit 2``, so those gate-process failure modes fail **closed**.

**Windows:** shell-form hooks run under Git Bash when it is installed, and Claude Code
falls back to PowerShell when it is not - where this POSIX loop is a *parse error* with a
non-blocking exit code, i.e. the gate silently disables. ``python -m recusal init``
therefore registers a PowerShell-native launcher (explicit ``"shell": "powershell"``) on
Windows; the POSIX form below is for macOS/Linux and Windows-with-Git-Bash only::

    {
      "hooks": {
        "PreToolUse": [
          { "matcher": ".*", "hooks": [
            { "type": "command", "command": "[ -n \"$CLAUDE_PROJECT_DIR\" ] || { echo 'gate: CLAUDE_PROJECT_DIR is empty, so the gate script cannot be found; failing closed' >&2; exit 2; }; unset PYTHONPATH; for p in python3 python py; do \"$p\" -c 'import sys; sys.path[:] = filter(None, sys.path); sys.version_info >= (3, 9) or sys.exit(1); import recusal' 2>/dev/null && { \"$p\" -u \"$CLAUDE_PROJECT_DIR/.claude/hooks/my_gate.py\"; rc=$?; [ \"$rc\" = 0 ] || { echo 'gate: hook did not run cleanly; failing closed' >&2; exit 2; }; exit 0; }; done; echo 'gate: no python>=3.9 that can import recusal; failing closed' >&2; exit 2" }
          ]}
        ]
      }
    }

``my_gate.py``::

    from recusal import Finding
    from recusal.claude_code import run_pretooluse_hook

    def policy(tool_name, tool_input):
        if tool_name == "Bash" and "rm -rf" in tool_input.get("command", ""):
            return [Finding.fail("destructive_bash", severity="CRITICAL",
                                 message="refusing rm -rf")]
        return []   # no opinion → defer to Claude Code

    run_pretooluse_hook(policy)

A hand-written policy like the above is a *deny-list* (refuse known-bad, defer the rest).
For high-stakes channels prefer :func:`allowlist_policy` (default-deny: nothing runs
unless affirmatively named), see the "Allowlist mode" section below.

No Anthropic-SDK dependency, this only speaks the hook's stdin/stdout JSON.
"""

import json
import os
import re
import shlex
import sys
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

from ._adjudicate import (  # noqa: F401, re-exported: the public path is this module
    _AUTHORITATIVE_CONTROL_KEYS,
    _HOOK_SURFACE,
    _MALFORMED_EVENT,
    ErrorCallback,
    Policy,
    _adjudicate,
    _bind_input,
    _control_identity,
    _error_detail,
    _findings_of,
    _identity_getter,
    _input_fingerprint,
    _notify_operator_errors,
    _record,
    _reset_control_identity,
    findings_of,
    identity_getter,
)
from ._adjudicate import decide as _decide_impl
from ._control_cwd import guard_finding
from .codex import patch_files
from .evidence import Finding, compute_verdict
from .settings import call_folder

if TYPE_CHECKING:  # runtime never needs the import; the hook only calls audit.append
    from .audit import AuditLog


def decide(
    tool_name: str,
    tool_input: dict,
    policy: Policy,
    *,
    allow_on_pass: bool = False,
    fail_closed: bool = True,
    audit: Optional["AuditLog"] = None,
    surface: Optional[str] = None,
    tool_use_id: Optional[str] = None,
    actor: Optional[str] = None,
    control: Optional[Dict[str, Any]] = None,
    safe_errors: bool = False,
    on_error: Optional[ErrorCallback] = None,
) -> Tuple[str, str]:
    return _decide_impl(
        tool_name,
        tool_input,
        policy,
        allow_on_pass=allow_on_pass,
        fail_closed=fail_closed,
        audit=audit,
        surface=surface,
        tool_use_id=tool_use_id,
        actor=actor,
        control=control,
        safe_errors=safe_errors,
        on_error=on_error,
    )


# The evaluator lives in recusal._adjudicate; this wrapper keeps the public callable here:
# same name, signature and docstring, ``__module__`` still ``recusal.claude_code``.
decide.__doc__ = _decide_impl.__doc__
decide.__wrapped__ = _decide_impl  # type: ignore[attr-defined]

#: Event fields copied onto the audit record as RUNTIME CONTEXT, renamed so the record
#: says what they are: what the Claude Code runtime reported about itself, with
#: provenance ``claude_pretooluse_event``. They are not authenticated identity and never
#: decide anything here; ``recusal.authorization`` binds a runtime label to a principal
#: only through an adopter-supplied trust rule. Measured on Claude Code 2.1.246: a main
#: session carries ``permission_mode`` and no ``agent_id``/``agent_type``; a subagent
#: carries all three.
_RUNTIME_CONTEXT_KEYS = (
    ("agent_id", "runtime_agent_id"),
    ("agent_type", "runtime_agent_type"),
    ("permission_mode", "runtime_permission_mode"),
)


def _runtime_context(event: dict) -> Dict[str, str]:
    """The runtime-reported context present in ``event``, or ``{}`` when none is."""
    out: Dict[str, str] = {}
    for source, target in _RUNTIME_CONTEXT_KEYS:
        value = event.get(source)
        if isinstance(value, str) and value:
            out[target] = value
    if out:
        out["provenance"] = "claude_pretooluse_event"
    return out


#: The finding a call refused by the control-folder guard carries
#: (:func:`recusal._control_cwd.guard_finding`): made from inside a folder that controls the
#: gate, and not a read the guard lets run there. The Codex hook's is ``codex_protected_cwd``.
_PROTECTED_CWD = "claude_code_protected_cwd"

#: A Windows long-path or device prefix: `\\?\`, `\\.\`, `\??\`.
_FOLDER_PREFIX = re.compile(r"^[\\/](?:[\\/][?.]|\?\?)[\\/]")


def _event_folder(cwd: str) -> str:
    """The event's ``cwd`` as the settings compare it with the project root: on Windows
    without a long-path or device prefix (:data:`_FOLDER_PREFIX`), a long UNC path read as
    the UNC path it names. Elsewhere, as sent."""
    if os.name == "nt" and _FOLDER_PREFIX.match(cwd):
        cwd = cwd[4:]
        if cwd[:4].lower() in ("unc\\", "unc/"):
            cwd = "\\\\" + cwd[4:]
    return cwd


def run_pretooluse_hook(
    policy: Policy,
    *,
    allow_on_pass: bool = False,
    fail_closed: bool = True,
    audit: Optional["AuditLog"] = None,
    actor: Optional[str] = None,
    control: Optional[Dict[str, Any]] = None,
    stdin: Any = None,
    stdout: Any = None,
    safe_errors: bool = False,
) -> Optional[dict]:
    """Read a Claude Code PreToolUse event on stdin, apply ``policy``, emit the decision.

    On a deny (or an explicit allow), writes the PreToolUse ``hookSpecificOutput`` JSON
    and returns it. On a defer, writes nothing and returns ``None``, Claude Code then
    proceeds with its normal permission flow.

    A malformed envelope (unparseable stdin, or valid JSON that is not an object) is
    treated like a policy error: it **fails closed** to a ``deny`` by default, so a
    garbled or truncated event cannot silently skip the gate. Pass ``fail_closed=False``
    to defer instead.

    Pass ``audit=`` (a :class:`recusal.audit.AuditLog`) to put every adjudication on the
    record - defer, allow, and deny alike - as one hash-chained entry naming the tool,
    the decision, the reasons, and a SHA-256 fingerprint of the proposed ``tool_input``
    (contents are never embedded). ``actor`` labels the entries; when omitted, the
    event's ``session_id`` is used if present. If the log cannot be written the hook
    fails **closed** to a deny - the record is part of the control - unless
    ``fail_closed=False``. The hook runs as a fresh process per tool call, so open the
    log with ``AuditLog(path, resume="tail")`` to avoid re-reading a grown log each call.

    ``control`` names the CONTROL IDENTITY on each audit entry: a verdict is replayable
    only when the adjudication rules are identifiable, so "same evidence" is
    insufficient if the policy changed. The recusal package version is recorded
    automatically; pass ``{"policy_id": ..., "policy_version": ...}`` (any JSON-safe
    identity) for the policy; a :func:`recusal.mcp.manifest_policy` contributes the
    manifest content digest it enforced automatically.

    ``safe_errors`` is :func:`decide`'s: by default an unexpected exception's text is in
    the reason Claude reads and on the record; with ``safe_errors=True`` a stable code and
    the exception's class name stand in for it (``RECUSAL_MALFORMED_EVENT`` for an
    envelope that cannot be read, and :func:`decide`'s codes for the rest).

    The settings' protect entries and cleanup grant
    (:func:`recusal.settings.settings_policy`) judge the call in the folder it runs in: the
    event's ``cwd``, which Claude Code sends with every event. A relative path the call
    names is read from there for them, whatever folder the hook process started in. The
    hook does not move into that folder: the process's folder, and the paths read from it
    (a relative audit log, a relative manifest, the deny-list's own controls), stay where
    the process started, as in 0.22.0. An event whose ``cwd`` is not an existing absolute
    directory is malformed; an event without one is judged in the process's folder.

    Before any policy, in every posture, the hook refuses a call made from inside a folder
    that controls the gate (``.claude``, ``.codex``, ``.git`` and the rest that
    :func:`recusal._control_cwd.protected_cwd` names), judged in that same folder: Claude
    Code keeps the folder a ``cd`` moved its shell to, and a bare ``settings.json`` there is
    ``.claude/settings.json``. Only a read-only tool, and a ``Bash`` line that is exactly
    one ``cd``, ``pwd``, ``ls``, ``cat``, ``head``, ``tail`` or ``grep``, or a
    ``PowerShell`` line that is one ``cd`` or ``Set-Location`` to a literal path, gets past
    it, to the policy. The finding is ``claude_code_protected_cwd``.
    """
    own_stdin = stdin is None
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout

    # Clear invocation-local control identity BEFORE the envelope is parsed: a
    # malformed event never reaches the policy (whose own clear runs when it executes),
    # and in a reused process its audit record would otherwise inherit the manifest
    # digest of the last valid adjudication in this context. An event that never
    # reached the policy must never carry the policy's provenance.
    _reset_control_identity(policy)

    tool_name: Optional[str] = None
    input_sha256: Optional[str] = None
    event_ids: Dict[str, Any] = {}
    errors: List[Tuple[str, BaseException]] = []
    audit_hash: List[Optional[str]] = []
    try:
        if own_stdin and hasattr(stdin, "reconfigure"):
            # the event is UTF-8; Windows would read it in its own code page, and a path with a
            # letter outside ASCII would be judged as another path
            stdin.reconfigure(encoding="utf-8", errors="strict")
        event = json.load(stdin)
        if not isinstance(event, dict):
            raise ValueError("PreToolUse event is not a JSON object")
        if "tool_name" not in event:
            raise ValueError("PreToolUse event missing 'tool_name'")
        if not isinstance(event["tool_name"], str) or not event["tool_name"]:
            # a null/empty/non-string tool name is a malformed envelope, not something a
            # policy should be asked to reason about (fail-closed posture, same as above)
            raise ValueError("PreToolUse 'tool_name' must be a nonempty string")
        tool_input = event.get("tool_input", {})
        if not isinstance(tool_input, dict):
            raise ValueError("PreToolUse 'tool_input' is not an object")
        folder: Optional[str] = None
        if "cwd" in event:
            # where the call runs: a relative path in it means a path under this directory
            cwd = event["cwd"]
            if not isinstance(cwd, str):
                raise ValueError(f"PreToolUse 'cwd' is not an existing absolute directory: {cwd!r}")
            folder = _event_folder(cwd)
            if not os.path.isabs(folder) or not os.path.isdir(folder):
                raise ValueError(f"PreToolUse 'cwd' is not an existing absolute directory: {cwd!r}")
        tool_name = event["tool_name"]
        # transcript linkage for the audit record: prompt_id is in the documented event
        # shape; tool_use_id is recorded defensively should the event ever carry one.
        for key in ("prompt_id", "tool_use_id"):
            if isinstance(event.get(key), str) and event[key]:
                event_ids[key] = event[key]
        runtime = _runtime_context(event)
        if runtime:
            event_ids["runtime"] = runtime
        if actor is None and isinstance(event.get("session_id"), str):
            actor = event["session_id"]
        refused = None
        if audit is not None:
            # fingerprinted only when recorded (without a log the hook never hashes, so
            # its decision cannot depend on whether the input is fingerprintable), and
            # BEFORE the policy sees the input, so the record binds the proposal and not
            # whatever a mutating policy left in the dict
            input_sha256, refused = _bind_input(
                tool_input,
                fail_closed=fail_closed,
                safe_errors=safe_errors,
                errors=errors,
            )
        # the folder the call runs in, taken once: the event's, else the process's. The
        # guard and the settings (call_folder) judge the call in this same folder. The
        # guard is asked before any policy, in every posture
        here = folder if folder is not None else os.getcwd()
        guard = guard_finding(_PROTECTED_CWD, event["tool_name"], tool_input, here)
        if refused is not None:
            decision, reason, verdict = refused
        elif guard is not None:
            verdict = compute_verdict([guard])
            decision = "deny"
            reason = (
                f"Recusal refused `{event['tool_name']}` [{verdict.decision.value}]: "
                f"{verdict.reasons()}"
            )
        else:
            with call_folder(here):
                decision, reason, verdict = _adjudicate(
                    event["tool_name"],
                    tool_input,
                    policy,
                    allow_on_pass=allow_on_pass,
                    fail_closed=fail_closed,
                    safe_errors=safe_errors,
                    errors=errors,
                )
    except Exception as exc:  # noqa: BLE001 - a malformed event must not silently disable the gate
        errors.append(("malformed_event", exc))
        detail = _error_detail(exc, code=_MALFORMED_EVENT, safe_errors=safe_errors)
        if not fail_closed:
            # fail-open: defer to Claude Code's normal flow. Still a decision: if a log
            # was asked for, record it (best-effort; PASS with the warning on record).
            if audit is not None:
                verdict = compute_verdict(
                    [
                        Finding.fail(
                            "recusal_malformed_event",
                            severity="WARNING",
                            message=f"deferred (fail_closed=False): {detail}",
                        )
                    ]
                )
                # the SAME recording path as every other adjudication: a fail-open
                # record still names what decided; a write failure is swallowed
                # because fail-open mode was chosen explicitly
                _record(
                    audit,
                    verdict,
                    surface=_HOOK_SURFACE,
                    tool_name=tool_name,
                    decision="defer",
                    reason=f"malformed PreToolUse event ignored: {detail}",
                    input_sha256=None,
                    event_ids={},
                    policy=policy,
                    control=control,
                    actor=actor,
                    fail_closed=False,
                    errors=errors,
                    notify_errors=False,
                    audit_hash_out=audit_hash,
                )

            _notify_operator_errors(
                errors,
                tool_name=tool_name,
                audit_hash=audit_hash[0] if audit_hash else None,
            )
            return None
        decision, reason = "deny", f"Recusal failed closed: malformed PreToolUse event ({detail})"
        verdict = compute_verdict(
            [Finding.fail("recusal_malformed_event", severity="CRITICAL", message=detail)]
        )

    if audit is not None:
        decision, reason = _record(
            audit,
            verdict,
            surface=_HOOK_SURFACE,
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
            errors=errors,
            notify_errors=False,  # the operator hears after the answer is written
            audit_hash_out=audit_hash,
        )

    if decision == "defer":
        _notify_operator_errors(
            errors,
            tool_name=tool_name,
            tool_use_id=event_ids.get("tool_use_id"),
            audit_hash=audit_hash[0] if audit_hash else None,
        )
        return None

    output = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,  # "allow" | "deny"
            "permissionDecisionReason": reason,
        }
    }
    json.dump(output, stdout)
    stdout.write("\n")

    _notify_operator_errors(
        errors,
        tool_name=tool_name,
        tool_use_id=event_ids.get("tool_use_id"),
        audit_hash=audit_hash[0] if audit_hash else None,
    )
    return output


# --- Allowlist mode (default-deny), the posture for high-stakes channels ----------------
#
# Every deny-list shares one ceiling: it cannot catch a command whose name is built at
# runtime (`c=$(printf '\x72\x6d'); $c -rf /`), and it cannot see code executed *inside* an
# interpreter, `python script.py` is one innocent-looking token followed by a program the
# gate never reads. Allowlist mode inverts the default: **nothing runs unless affirmatively
# named.** Unlisted tools, shell metacharacters (chaining/substitution/redirection), and bare
# interpreters are refused, which closes the write-a-script-then-run-it bypass a deny-list
# cannot. The claim, stated precisely: within a correctly registered routed tool channel,
# an unapproved capability is refused by default rather than inferred safe. Read-only means
# NONMUTATING, not authorized for all data - `cat` reads a credential file as happily as a
# README - so add path/subject-level read rules where confidentiality matters.

# Tools that only read; they defer regardless of arguments.
DEFAULT_READ_ONLY_TOOLS: FrozenSet[str] = frozenset({"Read", "Grep", "Glob"})
#: :data:`DEFAULT_READ_ONLY_TOOLS` and the Codex CLI tools that write nothing (its sub-agent
#: tool, a plan's text, an image shown to the model, a question to the person): the Codex
#: allowlist gate passes these.
CODEX_ALLOWLIST_READ_ONLY_TOOLS: FrozenSet[str] = DEFAULT_READ_ONLY_TOOLS | frozenset(
    {"spawn_agent", "update_plan", "view_image", "request_user_input"}
)

# First binaries safe *regardless of their arguments* -- read/inspect tools with no flag
# that spawns a process, imports code, or writes a file. Mutating tools (git, sed, find, rm)
# and interpreters (python, node, sh, ...) are deliberately absent: an interpreter's argument
# IS a program, so `python script.py` executes code no string check ever vets. Matched as
# the exact first argv token -- `./cat` or `/opt/x/cat` is NOT the vetted `cat`.
#
# NOT here, and why -- these run arbitrary code THROUGH an argument, so allowlisting the
# binary name would reopen the exact bypass this mode exists to close:
#   pytest  -> auto-imports conftest.py from the working tree
#   mypy    -> imports `[tool.mypy] plugins` from pyproject.toml
#   rg      -> `--pre <cmd>` / `--hostname-bin <cmd>` spawn an arbitrary binary
#   git     -> `-c core.pager=`, `-c alias.x='!sh'`, `-c core.sshCommand=` all execute
# If you add a binary, it must be safe under EVERY argument the agent could pass; a tool
# that reads a config/plugin/hook or has an exec flag does not qualify. Gate those with an
# `allow=` predicate that vets the arguments instead.
DEFAULT_SAFE_BINARIES: FrozenSet[str] = frozenset(
    {
        "ls",
        "cat",
        "head",
        "tail",
        "grep",
        "wc",
        "pwd",
        "stat",
        "diff",
    }  # fmt: skip
)

# Presence of any of these means the command can chain, substitute, redirect, or escape
# its way past the single-argv reading we vet -> refuse, don't reason. Glob (`*`, `?`,
# `[`) and tilde expansion are deliberately NOT in the set: they only widen which paths
# an allowlisted read-only binary reads, and any literal path is equally readable by
# design (`cat /etc/passwd` vets the same as `cat *`), so refusing them would add
# friction without removing a capability. They cannot smuggle in a second binary: an
# argv[0] containing a glob or tilde is not a literal allowlist match and is refused.
_SHELL_META: FrozenSet[str] = frozenset(";|&`$<>(){}\n\\")

# Interpreter names, recognized only to make the refusal reason precise (an unrecognized
# binary is refused anyway, recognition never widens what is allowed).
_INTERPRETER_NAMES: FrozenSet[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "python",
        "perl",
        "ruby",
        "node",
        "php",
        "pwsh",
        "powershell",
        "cmd",
        "deno",
        "bun",
        "lua",
        "osascript",
    }  # fmt: skip
)

_WRITE_TOOLS: FrozenSet[str] = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})


def _is_interpreter(argv0: str) -> bool:
    """True if the first argv token names an interpreter (`python`, `python3.12`,
    `node.exe`, ...). Used only to sharpen the refusal message."""
    base = os.path.basename(argv0.strip().lower())
    if base.endswith(".exe"):
        base = base[: -len(".exe")]
    base = re.sub(r"[\d.]+$", "", base)  # python3.12 -> python
    return base in _INTERPRETER_NAMES


def _under_root(root: str, path: str) -> bool:
    # realpath both sides so a symlink INSIDE the writable root that points outside it does
    # not escape confinement (commonpath alone would compare the innocent-looking link path).
    try:
        root_real = os.path.realpath(root)
        return os.path.commonpath([root_real, os.path.realpath(path)]) == root_real
    except ValueError:  # different drives on Windows
        return False


def _vet_bash(cmd: str, safe_binaries: FrozenSet[str]) -> Optional[str]:
    """Return None if the command is affirmatively safe, else the refusal reason."""
    meta = set(cmd) & _SHELL_META
    if meta:
        pretty = " ".join(sorted(repr(c) for c in meta))
        return f"shell metacharacters ({pretty}) make the command's expansion unvettable"
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return "unbalanced quoting"
    if not argv:
        return "empty command"
    if argv[0] in safe_binaries:
        return None
    if _is_interpreter(argv[0]):
        return (
            f"bare interpreter `{argv[0]}` executes unvetted code (a script file or -c "
            f"program the gate never reads)"
        )
    return f"first binary `{argv[0]}` is not on the allowlist"


def allowlist_policy(
    *,
    safe_binaries: Iterable[str] = DEFAULT_SAFE_BINARIES,
    read_only_tools: Iterable[str] = DEFAULT_READ_ONLY_TOOLS,
    writable_root: Optional[str] = None,
    allow: Optional[Dict[str, Callable[[dict], bool]]] = None,
    patch_tool: bool = False,
    protected_paths: Iterable[str] = (),
) -> Policy:
    """Build a default-deny :data:`Policy`: refuse every call not affirmatively vetted.

    - ``read_only_tools`` defer regardless of arguments (default: Read/Grep/Glob), unless
      ``allow`` names the tool, in which case its predicate decides.
    - ``Bash`` must have no shell metacharacters and a first binary in ``safe_binaries``.
      Bare interpreters (``python script.py``) are refused: the script is a program the
      gate cannot vet, the exact bypass that defeats a deny-list.
    - Write tools (Write/Edit/MultiEdit/NotebookEdit) are allowed only under
      ``writable_root``; with no root named, all writes are refused. With ``patch_tool``
      (the Codex gate sets it), a Codex CLI ``apply_patch`` is allowed only when every file
      it names is under the root; without it, ``apply_patch`` is unlisted. ``writable_root`` is
      resolved against the process working directory, so prefer an **absolute** path -- a
      relative root like ``./workspace`` shifts if the hook is ever launched from a different
      CWD (it fails toward refusal, never toward a wider root, but absolute is unambiguous).
    - ``allow`` maps a tool name to a predicate ``tool_input -> bool`` and **overrides**
      the built-in vetting for that tool (your predicate is the whole decision).
    - ``protected_paths``: path substrings, as the deny-list's are, that no write tool or
      patch may touch even under ``writable_root`` (the audited Codex gate names its own
      log). Each file is read as written and as its absolute path.

    Everything else, unlisted tools, MCP tools, anything unnamed, is refused. Plug the
    result into :func:`run_pretooluse_hook`. A vetted call still *defers* to Claude Code's
    normal permission flow; this policy only ever adds refusals.
    """
    safe = frozenset(safe_binaries)
    readonly = frozenset(read_only_tools)
    extra = dict(allow) if allow else {}
    protected = tuple(protected_paths)

    def names_protected(path: str) -> bool:
        if not protected or not path:
            return False
        from .deny_list import _names_protected

        # as written, and from the call's folder: `recusal.jsonl` in the log's own folder
        return any(
            _names_protected(form.lower(), protected) for form in (path, os.path.abspath(path))
        )

    def policy(tool_name: str, tool_input: dict) -> List[Any]:
        def refuse(reason: str) -> List[Any]:
            return [
                Finding.fail(
                    "not_allowlisted",
                    severity="CRITICAL",
                    message=f"`{tool_name}` call is not on the allowlist: {reason}",
                    tool=tool_name,
                )
            ]

        # an explicit predicate is the whole decision for its tool, ahead of every
        # built-in default, so a read-only tool can be narrowed (Read of secrets)
        if tool_name in extra:
            # the predicate's contract is a bool: only True allows and only False refuses.
            # Truthiness read "false", {"allowed": False} and a failed Finding as True and
            # removed the refusal; anything but a bool is now a named denial.
            result = extra[tool_name](tool_input)
            if result is True:
                return []
            if result is False:
                return refuse("predicate refused it")
            return [
                Finding.fail(
                    "allowlist_predicate_contract",
                    severity="CRITICAL",
                    message=f"`{tool_name}` predicate returned {type(result).__name__}, not a "
                    "bool; the allowlist refuses what it cannot read",
                    tool=tool_name,
                )
            ]
        if tool_name in readonly:
            return []
        if tool_name == "Bash":
            reason = _vet_bash(str(tool_input.get("command", "")), safe)
            return [] if reason is None else refuse(reason)
        if tool_name in _WRITE_TOOLS:
            if writable_root is None:
                return refuse("no writable_root is configured, so all writes are refused")
            path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
            if names_protected(path):
                return refuse(f"path {path!r} is a protected path")
            if path and _under_root(os.path.abspath(writable_root), path):
                return []
            return refuse(f"path {path!r} is outside the writable root")
        if tool_name == "apply_patch" and patch_tool:
            # Codex CLI's file edit: every file the patch names, deleted ones included, must
            # be under the writable root
            if writable_root is None:
                return refuse("no writable_root is configured, so all writes are refused")
            try:
                touched = patch_files(tool_input.get("command"))
            except ValueError as exc:
                return refuse(str(exc))
            root = os.path.abspath(writable_root)
            for _, path in touched:
                if names_protected(path):
                    return refuse(f"patch path {path!r} is a protected path")
                if not path or not _under_root(root, os.path.abspath(path)):
                    return refuse(f"patch path {path!r} is outside the writable root")
            return []
        return refuse("tool is not named in the allowlist")

    return policy
