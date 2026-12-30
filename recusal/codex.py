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

import ast
import json
import os
import re
import shlex
import sys
import threading
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, Iterator, List, Optional, Tuple

from ._adjudicate import (
    _MALFORMED_EVENT,
    Policy,
    _adjudicate,
    _bind_input,
    _control_identity,
    _error_detail,
    _record,
    _reset_control_identity,
)
from ._control_cwd import (  # noqa: F401
    _CONTROL_FOLDERS,
    _within,
    gate_environments,
    guard_finding,
    protected_cwd,
)
from ._credentials import bash_lines_for
from ._gate_start import (
    CODEX,
    NOT_UTF8,
    REPAIR,
    has_start,
    own_folder,
    read_code,
    read_gate,
    repair_command,
    start_findings,
    start_note,
    start_text,
    unchanged_note,
    with_start,
    without_start,
    written_note,
)
from ._sessions import _MAX_DEPTH as _MAX_COMMAND_DEPTH
from ._sessions import TOO_DEEP, TOO_LONG, starts_interactive
from .evidence import Finding, compute_verdict

if TYPE_CHECKING:
    from .audit import AuditLog

#: The surface every Codex hook record carries. :func:`recusal.claude_code.decide` refuses
#: it, so an entry with it always came from a Codex ``PreToolUse`` event.
CODEX_SURFACE = "codex.pretooluse"

#: Whether Codex runs here on Windows, where its own shell is PowerShell.
_WINDOWS = os.name == "nt"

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
        read = False
        for header, operation in _PATCH_HEADERS:
            if trimmed.startswith(header):
                found.append((operation, trimmed[len(header) :]))
                read = True
            elif trimmed.startswith(header.rstrip()):
                # not a header Codex reads ("*** Add File:x"), so Codex rejects the patch;
                # named anyway, which can only add a refusal
                found.append((operation, trimmed[len(header.rstrip()) :].lstrip()))
                read = True
        loose = None if read else _LOOSE_HEADER.fullmatch(trimmed)
        if loose:
            # a header in other spacing or case (`***  Add File:`, `*** add file:`): not
            # one Codex reads, named anyway, as above. One whose path cannot be read
            # is refused whole: the gate never passes a file it could not name
            operation = (loose.group("op") or loose.group("op2")).lower()
            path = loose.group("path").strip()
            if not path:
                raise ValueError(f"apply_patch has a header the gate cannot read: {trimmed!r}")
            found.append((operation, path))
    return found


#: a line that is a patch header in its words, whatever its spacing or case: `***`, then
#: `Add File`, `Delete File`, `Update File` or `Move to`, then the path after an optional `:`
_LOOSE_HEADER = re.compile(
    r"\*\*\*\s*(?:(?P<op>add|delete|update)\s+file|(?P<op2>move)\s+to)\b\s*:?\s*(?P<path>.*)",
    re.IGNORECASE | re.DOTALL,
)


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


def _guard_finding(tool_name: str, tool_input: dict, cwd: str) -> Optional[Finding]:
    """A refusal the hook makes before any policy, in every posture: a call run from inside
    a protected folder that is not a read the shared guard lets run there
    (:func:`recusal._control_cwd.guard_finding`, which the Claude Code hook asks too); or a
    command that starts an interactive session, which Codex then feeds through
    ``write_stdin``, which no hook sees."""
    guard = guard_finding("codex_protected_cwd", tool_name, tool_input, cwd)
    if guard is not None:
        return guard
    program = starts_interactive(tool_input.get("command")) if tool_name == "Bash" else None
    if program == TOO_LONG:
        return Finding.fail(
            "codex_interactive_session",
            severity="CRITICAL",
            message="refusing a command longer than the hook reads for a program left open "
            "for later input; write a script file and run it",
        )
    if program == TOO_DEEP:
        return Finding.fail(
            "codex_interactive_session",
            severity="CRITICAL",
            message=f"refusing a command nested more than {_MAX_COMMAND_DEPTH} levels deep: the hook "
            "reads that far for a program left open for later input; write it flatter",
        )
    if program is not None:
        return Finding.fail(
            "codex_interactive_session",
            severity="CRITICAL",
            message=f"refusing to start an interactive `{program}`: Codex sends "
            "later input to it through write_stdin, which no hook sees; pass the "
            "program its script or command instead",
        )
    return None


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

    Each record also says who reached its decision, ``decided_by``: ``"policy"``, or the
    gate's own refusal as ``"gate:<what>"`` (``timed_out``, ``malformed_event``,
    ``policy_error``, ``policy_did_not_finish``, ``input_not_fingerprinted``,
    ``audit_unavailable``, or the check of a refusal the hook makes before any policy, such
    as ``codex_protected_cwd``). ``decision`` is the answer written: ``"deny"`` (the deny
    JSON and exit 2) or ``"defer"`` (no output and exit 0, Codex's own approvals apply).
    ``execution`` is always ``"not_reported"``: Codex tells a ``PreToolUse`` hook nothing
    after it has the answer, so a record never says that the call ran. A record that the
    answer did not end up matching is followed by one that does and names it
    (``supersedes_seq``, ``supersedes_hash``); see :class:`_Watchdog`.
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
    watchdog = _Watchdog(stdout, stderr, audit) if own_stdin and fail_closed else None
    try:
        caller_cwd: Optional[str] = os.getcwd()
    except OSError:  # a directory since removed
        caller_cwd = None
    try:
        return _run_codex_hook(
            policy,
            fail_closed,
            audit,
            actor,
            control,
            stdin,
            stdout,
            stderr,
            safe_errors,
            own_stdin,
            watchdog,
        )
    finally:
        if watchdog is not None:
            watchdog.cancel()
        # the hook moved into the event's cwd to read its relative paths; a caller in the
        # same process (a test, a library) gets its own directory back
        if caller_cwd is not None:
            try:
                os.chdir(caller_cwd)
            except OSError:
                pass


#: Seconds the gate process may take to judge a call, well inside Codex's 60-second
#: ``HOOK_TIMEOUT`` (an older Codex lets a call run when its hook times out): past them the
#: gate writes a refusal itself and ends, whatever the policy is still doing
_GATE_SECONDS = 45.0

#: Seconds the watchdog, once it has refused the call, may spend putting that refusal on an
#: audit log before it answers Codex anyway: ``_GATE_SECONDS`` and these together stay well
#: inside ``HOOK_TIMEOUT``. Without an audit log it answers at once.
_RECORD_SECONDS = 5.0

#: ``decided_by`` on a Codex record: who reached the decision it states. ``"policy"``, or the
#: gate's own refusal, ``"gate:<what>"``.
DECIDED_BY_POLICY = "policy"
DECIDED_BY_TIMEOUT = "gate:timed_out"

#: ``execution`` on every Codex record. Codex reports nothing back to a ``PreToolUse`` hook
#: once it has the answer, so a record states what was decided and never that the call ran.
EXECUTION_NOT_REPORTED = "not_reported"


def _answer(stdout: Any, stderr: Any, reason: str, note: str = "") -> None:
    """Write a refusal the way Codex reads one: the deny JSON on stdout, the reason on stderr
    (and ``note``, what Codex is not told but an operator reading stderr should be)."""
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
    stderr.write(reason + "\n" + (note + "\n" if note else ""))
    stderr.flush()


class _Overtaken(Exception):
    """The watchdog answered Codex first: the policy's record is kept off the log."""


class _Watchdog:
    """Refuses the call and ends the gate process when it has not answered in
    ``_GATE_SECONDS``, the policy and the audit record together. Exactly one answer is
    written: the gate's own, or this one.

    With an audit log, the record says what Codex was told, and who decided it:

    - Before the policy's record is committed, the watchdog's answer wins for good: the
      record's commit step (the line written to the file) passes through :meth:`commit`,
      which keeps the policy's record off the log once the watchdog has answered. The
      watchdog then records its own refusal, ``decided_by: "gate:timed_out"``.
    - When the policy's record is already committed (the gate stalled after writing it, on
      a sink, a slow disk, or between the record and the answer), the watchdog's own entry
      follows it and names it, ``supersedes_seq`` and ``supersedes_hash``, the convention a
      correction already uses. The answer is never held back for the record: a log locked by
      another process or a sink that hangs could keep the gate past Codex's limit, and an
      older Codex lets a call run when its hook times out.
    - The refusal's record gets ``_RECORD_SECONDS``. When it cannot be written in that time,
      or at all, the call is still refused and stderr says the refusal is not on record. If
      the entry it would have followed is a policy deny, the watchdog gives Codex that deny's
      own reason instead, so the record still states the answer.

    A write that raised is not taken as written (:meth:`commit`): the refusal does not name
    it, and Codex is not given its reason.

    Three cases are left that no answer can fix, and stderr names each:

    - the policy's record says the call may run, the process then stalls holding the log's
      lock (a sink that hangs, a disk that does not return) for longer than
      ``_RECORD_SECONDS``, and the refusal cannot follow it: stderr says that the last entry
      for this call is not what Codex was told;
    - a stall inside the commit step of a policy deny: Codex is given the timeout's reason,
      not the deny's, and the deny's line may still land;
    - the process ends with ``os._exit(2)`` once it has answered, so a slow write cut off
      then can leave a part-written last line: every later append then fails, so every
      call is refused, and ``recusal audit verify`` fails, until ``recusal audit repair``.

    It runs between the interpreter's steps: one long call into C code (a regex match, a
    read from disk) delays it until that call returns, so the readings keep each such call
    short."""

    def __init__(self, stdout: Any, stderr: Any, audit: Optional["AuditLog"] = None) -> None:
        self.stdout, self.stderr = stdout, stderr
        self.audit = audit
        self.lock = threading.Condition()
        #: someone owns the answer; ``fired``: the watchdog does
        self.answered = self.fired = False
        #: the entry whose commit step is under way, and the last one committed (or tried)
        self.writing: Optional[Dict[str, Any]] = None
        self.written: Optional[Dict[str, Any]] = None
        #: what the refusal's record says about the call, once the event is read
        self.context: Dict[str, Any] = {}
        self.timer = threading.Timer(_GATE_SECONDS, self._fire)
        self.timer.daemon = True
        self.timer.start()

    def claim(self) -> bool:
        """The gate's own answer: from here the watchdog writes nothing. False when the
        watchdog has answered already: the caller then writes nothing either."""
        with self.lock:
            if self.fired:
                return False
            self.answered = True
        self.timer.cancel()
        return True

    def cancel(self) -> None:
        if not self.claim():
            # the watchdog's answer is being written, and it ends the process: nothing here
            # may end it first, with another exit code or an answer of its own
            threading.Event().wait()

    @contextmanager
    def commit(self, entry: Dict[str, Any]) -> Iterator[None]:
        """Held around the step that commits ``entry`` to the audit log. ``entry`` counts as
        written only once that step returns: a write that raised is not on the log as far as
        the gate can tell, so the refusal neither names it nor gives Codex its reason."""
        with self.lock:
            if self.fired:
                raise _Overtaken("the call was refused at the gate's time limit first")
            self.writing = entry
        landed = False
        try:
            yield
            landed = True
        finally:
            with self.lock:
                self.writing = None
                if landed:
                    self.written = entry
                self.lock.notify_all()

    def _fire(self) -> None:
        deadline = time.monotonic() + _RECORD_SECONDS
        with self.lock:
            if self.answered:
                return
            self.answered = self.fired = True
            # a record being written now: wait for it, so the refusal can name it
            while self.writing is not None and time.monotonic() < deadline:
                self.lock.wait(max(0.0, deadline - time.monotonic()))
            follows = self.writing or self.written
            settled = self.writing is None
        try:
            reason = (
                f"Recusal failed closed: the call was not judged within {_GATE_SECONDS:g} "
                f"seconds, inside Codex's {HOOK_TIMEOUT}-second hook limit"
            )
            note = ""
            if self.audit is not None:
                problem = self._record(reason, follows, deadline)
                if problem is not None:
                    note = f"Recusal: {problem}"
                    action = follows.get("action") if settled and follows else None
                    recorded = action.get("reason") if isinstance(action, dict) else None
                    if (
                        isinstance(action, dict)
                        and action.get("decision") == "deny"
                        and isinstance(recorded, str)
                        and recorded.strip()
                    ):
                        # the record holds a deny: give Codex that one, in its own words
                        reason = recorded
                        note += "; Codex was given the recorded deny's own reason"
                    elif follows is not None:
                        note += (
                            "; the last entry for this call on the log is not the answer "
                            "Codex was given"
                        )
            _answer(self.stdout, self.stderr, " ".join(reason.split()), note)
        finally:
            os._exit(2)

    def _record(
        self, reason: str, follows: Optional[Dict[str, Any]], deadline: float
    ) -> Optional[str]:
        """Put the watchdog's refusal on the audit log within ``deadline``; what went wrong,
        or None."""
        assert self.audit is not None
        context = self.context
        action: Dict[str, Any] = {
            "surface": CODEX_SURFACE,
            "tool": context.get("tool_name"),
            "decision": "deny",
            "reason": reason,
        }
        if context.get("input_sha256") is not None:
            action["input_sha256"] = context["input_sha256"]
        action.update(context.get("event_ids", {}))
        action["decided_by"] = DECIDED_BY_TIMEOUT
        action["execution"] = EXECUTION_NOT_REPORTED
        # the policy did not finish: no manifest digest it verified is claimed for it
        action["control"] = _control_identity(None, context.get("control"))  # type: ignore[arg-type]
        if follows is not None:
            action["supersedes_seq"] = follows.get("seq")
            action["supersedes_hash"] = follows.get("hash")
        verdict = compute_verdict(
            [Finding.fail("recusal_timed_out", severity="CRITICAL", message=reason)]
        )
        audit = self.audit
        outcome: List[Optional[BaseException]] = []

        def write() -> None:
            try:
                audit.append(verdict, action=action, actor=context.get("actor"))
                outcome.append(None)
            except BaseException as exc:  # noqa: BLE001 - reported, the answer is a deny anyway
                outcome.append(exc)

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        writer.join(max(0.0, deadline - time.monotonic()))
        if not outcome:
            return (
                f"the refusal could not be put on the audit log within {_RECORD_SECONDS:g} seconds"
            )
        if outcome[0] is not None:
            return f"the refusal could not be put on the audit log ({type(outcome[0]).__name__})"
        return None


def _run_codex_hook(
    policy: Policy,
    fail_closed: bool,
    audit: Optional["AuditLog"],
    actor: Optional[str],
    control: Optional[Dict[str, Any]],
    stdin: Any,
    stdout: Any,
    stderr: Any,
    safe_errors: bool,
    own_stdin: bool,
    watchdog: Optional[_Watchdog],
) -> int:
    _reset_control_identity(policy)

    tool_name: Optional[str] = None
    input_sha256: Optional[str] = None
    event_ids: Dict[str, Any] = {}
    decided_by = DECIDED_BY_POLICY
    if watchdog is not None:
        watchdog.context = {"actor": actor, "control": control}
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
        if watchdog is not None:
            watchdog.context = {
                "tool_name": tool_name,
                "input_sha256": input_sha256,
                "event_ids": dict(event_ids),
                "actor": actor,
                "control": control,
            }
        guard = _guard_finding(tool_name, tool_input, event["cwd"])
        if refused is not None:
            decision, reason, verdict = refused
            decided_by = "gate:input_not_fingerprinted"
        elif guard is not None:
            verdict = compute_verdict([guard])
            decision = "deny"
            reason = (
                f"Recusal refused `{tool_name}` [{verdict.decision.value}]: {verdict.reasons()}"
            )
            decided_by = f"gate:{guard.check}"
        else:
            # Codex calls its shell tool `Bash` whatever shell it is, and the event does not
            # say which: on Windows PowerShell, unless the model named another for the command
            # (`exec_command`'s `shell`), so a line there is read for either. Off Windows it is
            # read as bash, a Codex whose shell is `pwsh` too: a limit.
            with bash_lines_for("" if _WINDOWS else "bash"):
                decision, reason, verdict = _adjudicate(
                    tool_name,
                    tool_input,
                    policy,
                    allow_on_pass=False,
                    fail_closed=fail_closed,
                    safe_errors=safe_errors,
                )
            if any(f.check == "recusal_policy_error" for f in verdict.failures):
                decided_by = "gate:policy_error"
    except BaseException as exc:  # noqa: BLE001 - nothing may end the gate with a pass
        # BaseException: a policy that calls sys.exit(0) would otherwise end this process
        # with exit 0 and no output, which Codex reads as a pass
        detail = _error_detail(exc, code=_MALFORMED_EVENT, safe_errors=safe_errors)
        severity = "CRITICAL" if fail_closed else "WARNING"
        what = "malformed PreToolUse event" if tool_name is None else "the policy did not finish"
        decided_by = "gate:malformed_event" if tool_name is None else "gate:policy_did_not_finish"
        verdict = compute_verdict(
            [Finding.fail("recusal_malformed_event", severity=severity, message=detail)]
        )
        if fail_closed:
            decision = "deny"
            reason = f"Recusal failed closed: {what} ({detail})"
        else:
            decision, reason = "defer", f"malformed PreToolUse event ignored: {detail}"
            input_sha256, event_ids = None, {}

    if decision == "deny":
        # the reason as Codex will read it: the record holds the words Codex is given
        reason = " ".join(str(reason).split()) or _DEFAULT_REASON
    # the watchdog stands down only once the record is written: an audit lock held by another
    # process cannot keep the call waiting past the gate's time. Its commit step passes
    # through the watchdog, which keeps it off the log once the watchdog has answered.
    if audit is not None:
        decision, reason = _record(
            audit,
            verdict,
            surface=CODEX_SURFACE,
            tool_name=tool_name,
            decision=decision,
            reason=reason,
            input_sha256=input_sha256,
            event_ids={
                **event_ids,
                "decided_by": decided_by,
                "execution": EXECUTION_NOT_REPORTED,
            },
            policy=policy,
            control=control,
            actor=actor,
            fail_closed=fail_closed,
            safe_errors=safe_errors,
            guard=watchdog.commit if watchdog is not None else None,
        )
    if watchdog is not None and not watchdog.claim():
        # the watchdog answered first, and its answer ends the process: write nothing
        threading.Event().wait()

    if decision != "deny":
        return 0
    _answer(stdout, stderr, " ".join(str(reason).split()) or _DEFAULT_REASON)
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
    put on the import path. ``-S``: no site module, so no ``.pth`` file and no
    ``sitecustomize`` of the interpreter's own ``site-packages`` runs either; the gate file
    finds recusal itself (:mod:`recusal._gate_start`). ``-u``: unbuffered, so a refusal is
    written before the process ends."""
    del version  # kept for callers; -I has meant this since Python 3.4
    return ["-I", "-S", "-u"]


#: What ends each command: any end of the interpreter but 0 is the refusal, exit 2, and one
#: that is not the gate's own refusal says so. An interpreter that is gone is refused by this.
_DID_NOT_RUN = (
    "recusal gate: the Python this hook starts did not run the gate to its end; refusing. "
    f"{REPAIR[CODEX]} writes its start again, recusal doctor --host codex checks it"
)
#: On a POSIX system the shell that reads the command may be the person's login shell, which
#: need not read sh. So the command is one plain call, and what needs sh is a word of it.
_POSIX_START = [
    "/bin/sh",
    "-c",
    f'"$@" || {{ [ $? = 2 ] || echo "{_DID_NOT_RUN}" >&2; exit 2; }}',
    "recusal",
]
_WINDOWS_END = (
    "; if ($? -and ($LASTEXITCODE -eq 0)) { exit 0 }; if ($LASTEXITCODE -ne 2) "
    f"{{ [Console]::Error.WriteLine('{_DID_NOT_RUN}') }}; exit 2"
)


def _posix(words: List[str]) -> str:
    return " ".join(shlex.quote(word) for word in words)


def _commands(python: str, flags: List[str], gate: str) -> Dict[str, str]:
    posix = _posix([python, *flags, gate])

    def ps(part: str) -> str:
        return "'" + part.replace("'", "''") + "'"

    windows = "& " + " ".join([ps(python), *flags, ps(gate)])
    return {"command": posix, "commandWindows": windows}


def hook_commands(
    python: str, gate: str, version: Tuple[int, int] = sys.version_info[:2]
) -> Dict[str, str]:
    """The ``command`` (POSIX shells) and ``commandWindows`` (PowerShell) that start ``gate``
    with ``python``, both by absolute path."""
    lines = _commands(python, interpreter_flags(version), gate)
    return {
        "command": f"{_posix(_POSIX_START)} {lines['command']}",
        "commandWindows": lines["commandWindows"] + _WINDOWS_END,
    }


def _old_hook_commands(python: str, gate: str) -> Dict[str, str]:
    """The same two as every release before 0.23.3 registered them."""
    return _commands(python, ["-I", "-u"], gate)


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
{start}import sys
{audit_header}
try:
{imports}
    policy = {policy}
{audit_open}except BaseException as exc:  # noqa: BLE001 - a gate that cannot start refuses the call
    sys.stderr.write(f"Recusal gate could not start ({{type(exc).__name__}}: {{exc}}); refusing\\n")
    sys.exit(2)

if __name__ == "__main__":
    # safe_errors: an unexpected exception reaches Codex and the audit record as a stable
    # code and its class, never its text (which can carry a secret)
    try:
        code = run_codex_hook(policy{audit_arg}, safe_errors=True)
    except BaseException as exc:  # noqa: BLE001 - a gate that breaks refuses the call
        sys.stderr.write(f"Recusal gate failed ({{type(exc).__name__}}); refusing\\n")
        code = 2
    sys.exit(code)
'''


def gate_source(
    posture: str = "deny-list",
    writable_root: Optional[str] = None,
    audit_log: Optional[str] = None,
    scope: str = "project",
    folder: Optional[str] = None,
) -> str:
    """The Codex gate script for ``posture``, with the start that finds recusal; ``folder``
    is the last place it looks, the folder recusal stands in (by default, where this one does).
    The allowlist needs ``writable_root`` as an absolute path: Codex runs each call in its own
    directory, and the gate moves there.
    ``audit_log``, an absolute path, makes an audited gate: its decisions are recorded to that
    :class:`recusal.audit.AuditLog`, and a call whose decision cannot be is refused (stderr
    says when that refusal is not on record either: see :class:`_Watchdog`).

    The deny-list gate applies the settings files (:mod:`recusal.settings`): the home
    folder's, and, for a ``scope="project"`` gate, the project's at the root it is installed
    in (``<project>/.codex/hooks/``). A ``scope="user"`` gate serves every project, so it has
    no project root: no project file is read and no project-relative exception applies."""
    if scope not in ("project", "user"):
        raise ValueError(f"unknown scope: {scope!r}")
    start = start_text(CODEX, own_folder() if folder is None else folder)
    audited = audit_log is not None
    audit_import = "    from recusal.audit import AuditLog\n" if audited else ""
    # an audited gate's own log is a protected path in either posture
    log_name = "audit_protected_paths, " if audited else ""
    if posture == "deny-list":
        imports = (
            audit_import
            + f"    from recusal.codex import {log_name}gate_protected_paths, run_codex_hook\n"
            "    from recusal.deny_list import CODEX_READ_ONLY_TOOLS, DEFAULT_PROTECTED_PATHS\n"
            "    from recusal.settings import settings_policy\n"
            "    import os\n"
        )
        # the project root is where a project gate is installed, never a folder a call names
        root = (
            "os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))"
            if scope == "project"
            else "None"
        )
        # the interpreter running the gate, and its environment, are protected paths too:
        # a changed pyvenv.cfg or a replaced python.exe changes what the gate is
        protected = "DEFAULT_PROTECTED_PATHS + gate_protected_paths(__file__)"
        if audited:
            protected = (
                "(\n            DEFAULT_PROTECTED_PATHS\n"
                "            + gate_protected_paths(__file__)\n"
                "            + audit_protected_paths(AUDIT_LOG, __file__)\n        )"
            )
        policy = (
            "settings_policy(\n"
            f"        {root},\n"
            f"        protected_paths={protected},\n"
            "        read_only_tools=CODEX_READ_ONLY_TOOLS,\n"
            "        patch_tool=True,\n"
            "    )"
        )
        return _GATE_TEMPLATE.format(
            start=start, imports=imports.rstrip("\n"), policy=policy, **_audit_parts(audit_log)
        )
    if posture == "allowlist":
        if not writable_root or not os.path.isabs(writable_root):
            raise ValueError("the Codex allowlist needs an absolute writable root")
        imports = (
            audit_import
            + "    from recusal.claude_code import CODEX_ALLOWLIST_READ_ONLY_TOOLS, allowlist_policy\n"
            f"    from recusal.codex import {log_name}run_codex_hook\n"
        )
        protect = "        protected_paths=audit_protected_paths(AUDIT_LOG, __file__),\n"
        return _GATE_TEMPLATE.format(
            start=start,
            imports=imports.rstrip("\n"),
            policy=(
                f"allowlist_policy(\n        writable_root={writable_root!r},\n"
                "        read_only_tools=CODEX_ALLOWLIST_READ_ONLY_TOOLS,\n"
                f"        patch_tool=True,\n{protect if audited else ''}    )"
            ),
            **_audit_parts(audit_log),
        )
    raise ValueError(f"unknown posture: {posture!r}")


#: The line of an audited gate that names its log; ``doctor`` reads it, never runs the gate.
_AUDIT_LINE = re.compile(r"^AUDIT_LOG = (?P<value>.+)$", re.MULTILINE)


def _audit_parts(audit_log: Optional[str]) -> Dict[str, str]:
    """What an audited gate adds to the template; nothing at all for one without a log, so
    that gate is the same, byte for byte, as before audited gates existed."""
    if audit_log is None:
        return {"audit_header": "", "audit_open": "", "audit_arg": ""}
    if not os.path.isabs(audit_log):
        raise ValueError("the Codex gate's audit log needs an absolute path")
    return {
        "audit_header": (
            "\n#: This gate records its decisions to this audit log (recusal init --audit). A call\n"
            "#: whose decision cannot be recorded is refused, and stderr says when that refusal\n"
            "#: is not on record either. Codex reports nothing back once it has the answer: an\n"
            "#: entry says what was decided, never that the call ran.\n"
            f"AUDIT_LOG = {audit_log!r}\n"
        ),
        "audit_open": '    audit = AuditLog(AUDIT_LOG, resume="tail")\n',
        "audit_arg": ", audit=audit",
    }


def gate_audit_log(source: str) -> Optional[str]:
    """The audit log a gate's source names on its ``AUDIT_LOG = ...`` line, or None for a gate
    without one. Read as text, never run. Raises ``ValueError`` for a line whose value is not
    a plain string."""
    found = _AUDIT_LINE.search(source)
    if found is None:
        return None
    try:
        value = ast.literal_eval(found.group("value").strip())
    except (ValueError, SyntaxError):
        value = None
    if not isinstance(value, str) or not value:
        raise ValueError(f"its AUDIT_LOG line is not a plain path: {found.group(0)[:200]!r}")
    return value


def audit_log_problem(path: str, *, create_folder: bool = False) -> Optional[str]:
    """Why the gate could not write the audit log at ``path`` (and its ``.lock`` file), or
    None. Reads only, and creates nothing. Permissions are as the system reports them
    (``os.access``); a full disk shows only when a record is written, and is a refusal
    then. ``create_folder``: a missing folder is not a problem, ``init`` creates it."""
    if not os.path.isabs(path):
        return "is not an absolute path"
    if os.path.isdir(path):
        return "is a folder"
    for name, what in ((path, "the log"), (path + ".lock", "its lock file")):
        if os.path.lexists(name):
            if not os.path.isfile(name):
                return f"cannot be used: {what} {name} is not a regular file"
            if not os.access(name, os.R_OK | os.W_OK):
                return f"cannot be written: {what} {name} is read-only to this user"
    folder = os.path.dirname(path)
    while not os.path.isdir(folder):
        if not create_folder:
            return f"cannot be written: its folder {folder} does not exist"
        if os.path.lexists(folder):
            return f"cannot be written: {folder} is not a folder"
        parent = os.path.dirname(folder)
        if parent == folder:
            return "cannot be written: no folder above it exists"
        folder = parent
    if not os.access(folder, os.W_OK | os.X_OK):
        return f"cannot be written: its folder {folder} is read-only to this user"
    return None


def _audit_finding(gate: str) -> Finding:
    """Whether the installed gate keeps an audit record, where, and whether the log can be
    written. Reads the gate as text and the log's folder; creates nothing."""
    try:
        source = read_code(gate)
        log = gate_audit_log(source)
    except (OSError, ValueError) as exc:
        return Finding.fail(
            "codex_audit",
            severity="WARNING",
            message=f"cannot tell whether the gate keeps an audit record: {exc}",
        )
    if log is None:
        return Finding.ok(
            "codex_audit",
            message="not audited: the gate keeps no record of its decisions "
            "(`recusal init --host codex --audit PATH` installs one that does)",
        )
    if "audit=audit" not in source:
        return Finding.fail(
            "codex_audit",
            severity="WARNING",
            message=f"the gate names the audit log {log} but does not appear to pass it to "
            "run_codex_hook (audit=audit): its decisions may not be recorded",
        )
    problem = audit_log_problem(log)
    if problem is not None:
        return Finding.fail(
            "codex_audit",
            severity="ERROR",
            message=f"audited, to {log}, but it {problem}: the gate will refuse every call",
        )
    return Finding.ok(
        "codex_audit",
        message=f"audited: decisions are recorded to {log}, which can be written; a call "
        "whose decision cannot be recorded is refused, and stderr says when that refusal is "
        "not on record (check the log with `recusal audit verify`)",
    )


def gate_protected_paths(gate_file: str) -> Tuple[str, ...]:
    """The virtual environment running the gate, as a deny-list protected path: absolute,
    and also relative to the project when it lies inside it (``.venv/``), since a command
    names it that way. It holds the interpreter, ``pyvenv.cfg`` and the ``site-packages``
    the gate imports from. :func:`recusal._control_cwd.gate_environments` finds it, by
    ``sys.prefix`` and by where the interpreter stands. The project is the folder above
    ``.codex``, where ``init`` puts the gate. An interpreter that is not a virtual
    environment adds nothing: its folder is a system one (``/usr``), where a path like
    ``/usr/bin/env`` is ordinary work, and its ``site-packages`` is protected by name
    already. A filesystem root is never added."""
    from .deny_list import _one_folder

    gate_dir = os.path.dirname(os.path.abspath(gate_file))
    project = os.path.dirname(os.path.dirname(gate_dir))
    found: List[str] = []
    for full in gate_environments():
        found.append(_one_folder(full))
        try:
            rel = os.path.relpath(full, project)
        except ValueError:  # another drive
            continue
        if rel != os.curdir and not rel.startswith(os.pardir):
            found.append(_one_folder(rel))
    return tuple(dict.fromkeys(found))


def audit_protected_paths(audit_log: str, gate_file: str) -> Tuple[str, ...]:
    """An audited gate's own log, as protected paths, wherever it is: an agent the gate
    governs must not append to it, truncate, move or delete it, or its ``.lock`` file. Each
    entry is a spelling of the log's path without a trailing ``/``, so the deny-list's
    substring match also covers ``<log>.lock`` and any file named after the log. The
    spellings: the absolute path, and a Windows one also as Git Bash and WSL write it
    (``/c/...``); relative to the project (the folder above ``.codex``), when the log is
    inside it; and under the user's home as ``~``, ``$HOME``, ``$env:USERPROFILE`` and
    ``%USERPROFILE%`` name it. Each is lowercased with ``/`` separators, as a command is read,
    and also with each run of blanks as one, as a shell line is read. The deny-list also reads
    each word of a line that writes under every folder the line ``cd``s into and with each
    variable it sets read as its value (`cd audit && rm recusal.jsonl`, `D=audit; rm
    $D/recusal.jsonl`), and as an absolute path from the folder the call runs in.

    Last come the folders that hold the log, each as :data:`recusal.deny_list.PROTECTED_FOLDER`
    and its absolute path: the log's own folder, and every folder between it and the project
    (or the home folder, for a log there outside the project). Moving or removing one of them
    is refused, since the log could be edited under the folder's new name and moved back.

    A path a program computes (`python -c` joining its parts) is not seen by the deny-list,
    which reads what is written; the allowlist posture refuses such a program. Keeping the
    log under ``.codex/hooks``, which every gate protects, is the safest place."""
    from .deny_list import PROTECTED_FOLDER, _folded_path

    full = os.path.abspath(audit_log)
    drive, rest = os.path.splitdrive(full)
    names = [full]
    if len(drive) == 2 and drive[1] == ":":
        names.append("/" + drive[0] + rest)  # /c/Users/..., also inside /mnt/c/Users/...
    project = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(gate_file))))
    home = os.path.abspath(os.path.expanduser("~"))
    home_names = ("~/", "$home/", "${home}/", "$env:userprofile/", "${env:userprofile}/")
    for folder, prefixes in ((project, ("",)), (home, home_names + ("%userprofile%/",))):
        try:
            rel = os.path.relpath(full, folder)
        except ValueError:  # another drive
            continue
        if not rel.startswith(os.pardir):
            names += [prefix + rel for prefix in prefixes]
    found: List[str] = []
    for name in names:
        low = re.sub(r"/+", "/", name.lower().replace("\\", "/"))
        found += [_folded_path(low), _folded_path(re.sub(r"\s+", " ", low))]
    # the folders that hold it, each a move or remove target: the log's own folder and every
    # folder between it and the project (or the home folder, for a log there outside it)
    folder = os.path.dirname(full)
    top = next(
        (f for f in (project, home) if _below(folder, f)),
        None,
    )
    while True:
        found.append(PROTECTED_FOLDER + folder)
        parent = os.path.dirname(folder)
        if top is None or parent == folder or not _below(parent, top):
            break
        folder = parent
    return tuple(dict.fromkeys(found))


def _below(path: str, folder: str) -> bool:
    """Whether ``path`` lies below ``folder`` (never ``folder`` itself)."""
    try:
        rel = os.path.relpath(path, folder)
    except ValueError:  # another drive
        return False
    return rel != os.curdir and rel != os.pardir and not rel.startswith(os.pardir + os.sep)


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


def linked_worktree_hooks_folder(project_dir: str) -> Optional[str]:
    """For a project inside a linked git worktree, the ``.codex`` folder Codex reads its
    hooks from instead: the same place in the root checkout (``config/src/loader/mod.rs``
    ``root_checkout_hooks_folder_for_dir``). None for a regular checkout or no git at all."""
    project = os.path.abspath(project_dir)
    folder = project
    while True:
        dot_git = os.path.join(folder, ".git")
        if os.path.isdir(dot_git):
            return None
        if os.path.isfile(dot_git):
            break
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent
    try:
        with open(dot_git, encoding="utf-8") as fh:
            line = fh.read().strip()
        if not line.startswith("gitdir:"):
            return None
        git_dir = os.path.join(folder, line[len("gitdir:") :].strip())
        with open(os.path.join(git_dir, "commondir"), encoding="utf-8") as fh:
            common = os.path.normpath(os.path.join(git_dir, fh.read().strip()))
    except OSError:
        return None
    if os.path.basename(common) != ".git":
        return None  # a bare repository: no root checkout to read
    root = os.path.dirname(common)
    return os.path.join(root, os.path.relpath(project, folder), ".codex")


def _recusal_folder(python: str) -> Optional[str]:
    """The folder that holds the recusal ``python`` imports in an isolated start with its site
    module, an editable install's own folder too; None where it imports none."""
    import subprocess
    import tempfile

    ask = "import json, os, recusal; print(json.dumps(os.path.dirname(recusal.__path__[0])))"
    with tempfile.TemporaryDirectory() as empty:
        try:
            ran = subprocess.run(
                [python, "-I", "-c", ask],
                cwd=empty,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
            )
            folder = json.loads(ran.stdout.splitlines()[-1]) if ran.returncode == 0 else None
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            return None
    return folder if isinstance(folder, str) and os.path.isabs(folder) else None


def _interpreter_ok(python: str, source: str) -> bool:
    """Initialize the generated policy in isolation, without running a project gate."""
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as empty:
        gate = os.path.join(empty, GATE_FILENAME)
        with open(gate, "w", encoding="utf-8") as fh:
            fh.write(source)
        try:
            ran = subprocess.run(
                [
                    python,
                    *interpreter_flags(),
                    "-c",
                    "import runpy, sys; sys.version_info >= (3, 9) or sys.exit(1); "
                    "runpy.run_path(sys.argv[1]); print('gate ready')",
                    gate,
                ],
                cwd=empty,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return False
    return ran.returncode == 0 and ran.stdout.splitlines()[-1:] == [b"gate ready"]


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
    top = _struct(hooks_file, _FILE_FIELDS)
    if top is None:
        return ["the file is not a JSON object (or a list of at most its two fields)"]
    errors: List[str] = _repeated(top, _FILE_FIELDS, "the file")
    unknown = sorted(set(top) - set(_FILE_FIELDS))
    if unknown:
        errors.append(f"unknown top-level field(s) {unknown}: Codex refuses unknown fields here")
    if not _opt(top.get("description"), str):
        errors.append("'description' is not text")
    events = _struct(top.get("hooks", {}), _EVENT_ORDER)
    if events is None:
        return errors + ["'hooks' is not an object"]
    errors += _repeated(events, _KNOWN_EVENTS, "'hooks'")
    for event, groups in events.items():
        if event not in _KNOWN_EVENTS:
            continue
        if not isinstance(groups, list):
            errors.append(f"{event}: not a list")
            continue
        for i, raw_group in enumerate(groups):
            where = f"{event}[{i}]"
            group = _struct(raw_group, _GROUP_FIELDS)
            if group is None:
                errors.append(f"{where}: not an object")
                continue
            errors += _repeated(group, _GROUP_FIELDS, where)
            if not _opt(group.get("matcher"), str):
                errors.append(f"{where}.matcher: not text")
            handlers = group.get("hooks", [])
            if not isinstance(handlers, list):
                errors.append(f"{where}.hooks: not a list")
                continue
            for j, handler in enumerate(handlers):
                errors.extend(f"{where}.hooks[{j}]: {e}" for e in _handler_errors(handler))
    return errors


def _repeated(obj: Any, fields: Any, where: str) -> List[str]:
    """A field of Codex's own types that the text gives twice: serde refuses it."""
    twice = sorted(set(getattr(obj, "repeats", ())) & set(fields))
    return [f"{where}: {key!r} appears twice" for key in twice]


def _holds_big_int(value: Any) -> bool:
    """A whole number Codex refuses in an mcp_tool input: one that fits 64 bits unsigned
    but not signed (``representable``: ``!n.is_u64() || n.as_i64().is_some()``). A larger or
    more negative one is read as a float, which it accepts."""
    if type(value) is int:
        return 2**63 <= value < 2**64
    if isinstance(value, dict):
        return any(_holds_big_int(v) for v in value.values())
    if isinstance(value, list):
        return any(_holds_big_int(v) for v in value)
    return False


#: Codex's hook events in the order ``HookEventsToml`` declares them
#: (``protocol/src/hooks.rs``): the order its positional array form is read in.
_EVENT_ORDER = (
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
)
_KNOWN_EVENTS = frozenset(_EVENT_ORDER)
_FILE_FIELDS = ("description", "hooks")
_GROUP_FIELDS = ("matcher", "hooks")


def _struct(value: Any, fields: Tuple[str, ...]) -> Optional[dict]:
    """``value`` as serde reads one of Codex's structs: an object, or an array giving its
    fields in declared order (serde accepts both, and every field here has a default, so a
    shorter array is whole). None for anything else, or an array longer than the fields."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list) and len(value) <= len(fields):
        return dict(zip(fields, value))
    return None


def _pre_tool_use_groups(hooks_file: Any) -> List[dict]:
    """The PreToolUse groups of a file Codex loads, read in either form."""
    top = _struct(hooks_file, _FILE_FIELDS) or {}
    events = _struct(top.get("hooks", {}), _EVENT_ORDER) or {}
    groups = events.get("PreToolUse")
    found = [_struct(g, _GROUP_FIELDS) for g in groups] if isinstance(groups, list) else []
    return [g for g in found if g is not None]


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _plain_form(hooks_file: Any) -> bool:
    """A file written with objects all the way to its PreToolUse handlers: the form ``init``
    edits. A file in serde's array form loads in Codex, but is left for its author to edit."""
    if not isinstance(hooks_file, dict) or not isinstance(hooks_file.get("hooks", {}), dict):
        return False
    groups = hooks_file.get("hooks", {}).get("PreToolUse", [])
    return isinstance(groups, list) and all(
        isinstance(g, dict) and all(isinstance(h, dict) for h in _as_list(g.get("hooks")))
        for g in groups
    )


#: Each handler type's fields in the order ``HookHandlerConfig`` declares them
#: (``protocol/src/hooks.rs``), and how many lead without a default: serde reads a handler
#: from a list too, its type first and these fields after it, in this order.
_VARIANT_FIELDS: Dict[str, Tuple[Tuple[str, ...], int]] = {
    "command": (
        (
            "command",
            "commandWindows",
            "timeout",
            "async",
            "statusMessage",
            "onFailure",
            "additionalContextLimit",
        ),
        1,
    ),
    "mcp_tool": (
        (
            "server",
            "tool",
            "input",
            "timeout",
            "statusMessage",
            "onFailure",
            "additionalContextLimit",
        ),
        2,
    ),
    "prompt": ((), 0),
    "agent": ((), 0),
}


def _handler_errors(handler: Any) -> List[str]:
    if isinstance(handler, list):
        if not handler:
            return ["missing its 'type'"]
        kind = handler[0]
        if not isinstance(kind, str) or kind not in _VARIANT_FIELDS:
            return [f"'type' is {kind!r}, not one Codex knows"]
        fields, required = _VARIANT_FIELDS[kind]
        values = handler[1:]
        if not required <= len(values) <= len(fields):
            return [f"a {kind} handler written as a list takes {required} to {len(fields)} fields"]
        handler = {"type": kind, **dict(zip(fields, values))}
    if not isinstance(handler, dict):
        return ["not an object"]
    kind = handler.get("type")
    own = (
        set(_VARIANT_FIELDS[kind][0])
        if isinstance(kind, str) and kind in _VARIANT_FIELDS
        else set()
    )
    if kind == "command":
        own.add("command_windows")  # the alias of commandWindows
    errors: List[str] = _repeated(handler, own | {"type"}, "the handler")
    if kind in ("prompt", "agent"):
        return errors
    if kind == "command":
        if "commandWindows" in handler and "command_windows" in handler:
            errors.append("both 'commandWindows' and its alias 'command_windows'")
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
        given = handler.get("input")
        if "input" in handler and not (
            isinstance(given, dict)
            # serde_json with arbitrary_precision, as the codex CLI is built, hands a float, or a
            # whole number past 64 bits, to a map as its own one-entry map; one that fits 64
            # bits is a plain integer, which a map refuses
            or isinstance(given, float)
            or (type(given) is int and not -(2**63) <= given < 2**64)
        ):
            errors.append("'input' is not an object")
        elif _holds_null(handler.get("input")):
            errors.append("'input' holds a null, which Codex refuses")
        elif _holds_big_int(handler.get("input")):
            errors.append("'input' holds a whole number past 64 bits, which Codex refuses")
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
    """``path`` as written or where it leads is inside ``folder``. A venv's `bin/python` is a
    link to an interpreter elsewhere, but the link itself is in the project, where the agent
    can replace it."""
    for p, f in (
        (os.path.abspath(path), os.path.abspath(folder)),
        (os.path.realpath(path), os.path.realpath(folder)),
    ):
        try:
            rel = os.path.relpath(p, f)
        except ValueError:  # another drive
            continue
        if rel != os.pardir and not rel.startswith(os.pardir + os.sep):
            return True
    return False


class _Object(dict):
    """A JSON object that remembers which keys it held more than once. Codex refuses a
    repeated field of its own types, but not a repeated key of a free-form map (an unknown
    event name, an ``mcp_tool`` input), so the repeat is judged where it occurs."""

    repeats: FrozenSet[str] = frozenset()


#: serde_json's nesting limit: deeper text is refused as a whole.
_MAX_DEPTH = 127


def load_hooks_file(text: str) -> Any:
    """Parse ``hooks.json`` text as Codex's JSON reader (serde_json) would, or raise
    ``ValueError`` for text it refuses whatever the fields: ``NaN`` and ``Infinity``, a lone
    UTF-16 surrogate, and nesting past serde_json's limit. Python's ``json`` accepts all three.
    Repeated keys are kept as :class:`_Object` ``repeats`` for :func:`hooks_file_errors`."""

    def remember(pairs: List[Tuple[str, Any]]) -> "_Object":
        obj = _Object()
        repeats = set()
        for key, value in pairs:
            if key in obj:
                repeats.add(key)
            obj[key] = value
        obj.repeats = frozenset(repeats)
        return obj

    def refuse(name: str) -> Any:
        raise ValueError(f"{name} is not JSON that Codex reads")

    value = json.loads(text, object_pairs_hook=remember, parse_constant=refuse)
    _check_values(_parsed_parts(value), 0)
    return value


def _parsed_parts(doc: Any) -> Any:
    """``doc`` with the parts serde skips unread set to None: an unknown event's value and a
    group's unknown fields (``IgnoredAny``), where a lone surrogate or deep nesting is never
    decoded. Everything else, handlers whole, is read. Same shape, so depth counts the same."""

    def group(g: Any) -> Any:
        if isinstance(g, dict):
            return {k: (v if k in _GROUP_FIELDS else None) for k, v in g.items()}
        return g

    def groups(gs: Any) -> Any:
        return [group(g) for g in gs] if isinstance(gs, list) else gs

    def events(e: Any) -> Any:
        if isinstance(e, dict):
            return {k: (groups(v) if k in _KNOWN_EVENTS else None) for k, v in e.items()}
        if isinstance(e, list):
            return [groups(v) for v in e]
        return e

    if isinstance(doc, dict):
        return {k: (events(v) if k == "hooks" else v) for k, v in doc.items()}
    if isinstance(doc, list) and 1 <= len(doc) <= 2:
        return doc[:1] + [events(v) for v in doc[1:]]
    return doc


def _check_values(value: Any, depth: int) -> None:
    if isinstance(value, (dict, list)):
        if depth >= _MAX_DEPTH:
            raise ValueError(f"nesting deeper than {_MAX_DEPTH} levels, which Codex refuses")
        items = list(value.items()) if isinstance(value, dict) else [(None, v) for v in value]
        for key, item in items:
            if key is not None:
                _check_values(key, depth)
            _check_values(item, depth + 1)
    elif isinstance(value, str) and any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ValueError("a lone UTF-16 surrogate, which Codex refuses")


def _gate_handlers(hooks_file: dict, gate: str) -> List[Tuple[Any, dict]]:
    """Every ``(matcher, handler)`` under PreToolUse in ``hooks_file`` that starts ``gate``."""
    found: List[Tuple[Any, dict]] = []
    for group in _pre_tool_use_groups(hooks_file):
        handlers = group.get("hooks")
        for handler in handlers if isinstance(handlers, list) else []:
            if not isinstance(handler, dict):
                continue
            words = _command_words(handler, windows=os.name == "nt")
            if words and len(words) >= 2 and _same_file(words[-1], gate):
                found.append((group.get("matcher"), handler))
    return found


#: Matchers that match every tool name. Codex reads a matcher as a regular expression, with
#: ``*`` or empty meaning every tool (``hooks/src/engine/matcher.rs``).
_EVERY_TOOL = (None, "", "*", ".*", "^.*$", "(.*)", ".*?", "^.*")


def _same_file(a: str, b: str) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _command_words(handler: dict, *, windows: bool) -> Optional[List[str]]:
    """The words that start the gate in the command Codex runs for ``handler`` on this system,
    without what ``init`` puts around them. Use the Windows override when present. Read
    PowerShell words on Windows and POSIX shell words elsewhere. None when the text cannot be
    read as plain words."""
    command = _host_command(handler, windows=windows)
    if not isinstance(command, str):
        return None
    if windows:
        if command.endswith(_WINDOWS_END):
            command = command[: -len(_WINDOWS_END)]
        return _powershell_words(command)
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    around = len(_POSIX_START)
    return words[around:] if words[:around] == _POSIX_START else words


def _host_command(handler: dict, *, windows: bool) -> Any:
    if windows:
        override = handler.get("commandWindows", handler.get("command_windows"))
        if override is not None:
            return override
    return handler.get("command")


def _powershell_words(text: str) -> Optional[List[str]]:
    """``& 'C:\\a b\\python.exe' -I -u 'C:\\gate.py'`` as words: single-quoted words with
    ``''`` for a quote, or bare words. Anything else (a pipe, a variable, a double quote)
    is not a plain command line, and gives None."""
    text = text.strip()
    if text.startswith("&"):
        text = text[1:]
    words: List[str] = []
    i = 0
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        if text[i] == "'":
            word, i = "", i + 1
            while True:
                if i >= len(text):
                    return None
                if text[i] == "'":
                    if text[i + 1 : i + 2] == "'":
                        word, i = word + "'", i + 2
                        continue
                    i += 1
                    break
                word, i = word + text[i], i + 1
            words.append(word)
            continue
        j = i
        while j < len(text) and not text[j].isspace():
            if text[j] in '"$`|;&<>(){}':
                return None
            j += 1
        words.append(text[i:j])
        i = j
    return words


def _starts_without_site(handler: dict) -> bool:
    return "-S" in (_command_words(handler, windows=os.name == "nt") or [])[1:-1]


def _registered(
    hooks_path: str, gate: str, out: Any
) -> Optional[Tuple[str, dict, List[Tuple[Any, dict]]]]:
    """``hooks.json`` as text and as read, with every handler that starts ``gate``; None, and
    why in ``out``, for a file or a registration that is not one to add to or change."""
    hooks_file: Any
    try:
        try:
            with open(hooks_path, encoding="utf-8") as fh:
                existing = fh.read()
        except FileNotFoundError:
            existing, hooks_file = "", {}
        else:
            hooks_file = load_hooks_file(existing)
        problems = hooks_file_errors(hooks_file)
    except (ValueError, RecursionError) as exc:
        hooks_file, problems = None, [str(exc)]
    if problems:
        # Codex would not load this file, the gate with it: adding to it would look installed
        out.write(
            f"REFUSING to edit {hooks_path}: Codex would not load it ({'; '.join(problems[:3])}). "
            "Fix it by hand, then run this again.\n"
        )
        return None
    if not _plain_form(hooks_file):
        out.write(
            f"REFUSING to edit {hooks_path}: it is written in serde's array form, which Codex "
            "reads but this command does not rewrite. Write it with objects, then run this again.\n"
        )
        return None
    assert isinstance(hooks_file, dict)
    hooks_file.setdefault("hooks", {}).setdefault("PreToolUse", [])
    pairs = _gate_handlers(hooks_file, gate)
    problems = [f.message for f in _registration_problems(pairs, gate)]
    if problems:
        out.write(
            f"REFUSING: fix the existing gate registration in {hooks_path}: "
            + "; ".join(problems)
            + "\n"
        )
        return None
    return existing, hooks_file, pairs


def _init_command(scope: str) -> str:
    return "recusal init --host codex" + (" --scope user" if scope == "user" else "")


def _no_gate(gate: str, scope: str) -> str:
    return f"there is no gate file at {gate}: run `{_init_command(scope)}` to write one"


def _is_this_python(python: str) -> bool:
    """Whether ``python`` is the interpreter that is running, by the same name or another in
    the same folder (``python`` and ``python3`` of one environment)."""
    try:
        return os.path.samefile(python, sys.executable) and os.path.samefile(
            os.path.dirname(python), os.path.dirname(sys.executable)
        )
    except OSError:
        return False


def repair_launcher(project_dir: str = ".", *, scope: str = "project", stdout: Any = None) -> int:
    """Bring a Codex gate to the start ``init`` writes now: the start part of the gate file and
    the command in ``hooks.json``. Returns an exit code.

    The policy, every other line and the line ends of the gate file stay, and so do the
    interpreter and the audit log. A second run changes nothing. Only a command ``init`` wrote
    is changed, and a gate file it did not write is left as it is and named, exit 1. The
    interpreter the project's file names is never started from here: it has to be the one that
    runs this."""
    from ._atomic import atomic_write as _atomic_write

    out = stdout if stdout is not None else sys.stdout
    folder = config_folder(project_dir, scope)
    gate = os.path.join(folder, "hooks", GATE_FILENAME)
    hooks_path = os.path.join(folder, "hooks.json")
    user = scope == "user"
    read = _registered(hooks_path, gate, out)
    if read is None:
        return 1
    existing, hooks_file, pairs = read
    if not pairs:
        out.write(f"{hooks_path} does not register {gate}; run `recusal init --host codex`\n")
        return 1
    pythons = [str(_python_of(handler, windows=os.name == "nt")) for _, handler in pairs]
    for python in pythons:
        if not _is_this_python(python):
            out.write(
                f"REFUSING: the hook starts another Python, {python!r}; this one is "
                f"{sys.executable!r}. That path stands in a file of the project: check that it is "
                "one you set up, activate its environment, and there give "
                f"`{repair_command(CODEX, user)}` again. If it is not, move {hooks_path} aside and "
                "set the gate up new.\n"
            )
            return 1
    reads_site = not all(_starts_without_site(handler) for _, handler in pairs)
    try:
        gate_text = read_gate(gate)
    except FileNotFoundError:
        out.write(f"{_no_gate(gate, scope)}\n")
        return 1
    except ValueError:
        out.write(unchanged_note(gate, NOT_UTF8, reads_site))
        return 1
    stands = _recusal_folder(sys.executable)
    # the start is tried in a generated gate; the project's own is never run from here
    if stands is None or not _interpreter_ok(sys.executable, gate_source(folder=stands)):
        out.write(
            f"REFUSING: {sys.executable} cannot import recusal (-I: no PYTHONPATH, no user site "
            "folder). Install recusal into that interpreter, then run this again.\n"
        )
        return 1
    new_gate, unknown = with_start(gate_text, CODEX, stands, user, gate)
    if new_gate is None:
        out.write(unchanged_note(gate, unknown or "", reads_site))
        return 1
    changed = 0
    for _, handler in pairs:
        words = _command_words(handler, windows=os.name == "nt") or []
        old = _old_hook_commands(words[0], words[-1])
        new = hook_commands(words[0], words[-1])
        for name in ("command", "commandWindows", "command_windows"):
            field = "command" if name == "command" else "commandWindows"
            if name in handler and handler[name] == old[field]:
                handler[name] = new[field]
                changed += 1
            elif name in handler and handler[name] not in (None, new[field]):
                out.write(f"left a customized {name!r} in {hooks_path} untouched; review it\n")
    if new_gate == gate_text and not changed:
        out.write("the gate already has the new start; no change\n")
        return 0
    # the gate file first: with its start in it, it runs under either command
    if new_gate != gate_text:
        _atomic_write(gate, new_gate.encode("utf-8"), expected=gate_text.encode("utf-8"))
        out.write(written_note(gate, gate_text))
    if changed:
        _atomic_write(hooks_path, json.dumps(hooks_file, indent=2) + "\n", expected=existing)
        out.write(
            f"registered the new start in {hooks_path}. Codex asks you to review a hook that "
            "changed: start `codex` here and approve it; until then it does not run\n"
        )
    return 0


def init(
    project_dir: str = ".",
    *,
    posture: str = "deny-list",
    writable_root: Optional[str] = None,
    scope: str = "project",
    python: Optional[str] = None,
    audit: Optional[str] = None,
    stdout: Any = None,
) -> int:
    """Scaffold the Codex gate and register it in ``hooks.json``. Returns an exit code.

    Never overwrites a gate that exists (it is the user's policy), never rewrites a
    ``hooks.json`` it cannot read, and refuses to register an interpreter that cannot import
    recusal, since that hook would refuse every call.

    ``audit`` writes an audited gate, which records its decisions to that audit log. A
    relative path is resolved here, against ``project_dir`` (a leading ``~`` is the home
    folder), and the gate holds the absolute path: the gate moves into each call's own
    folder (the event's ``cwd``), and a user-scope gate serves every project, so a relative
    path there would name a different log from call to call. The log's folder is created if
    it is missing; the log itself is created by the first record. An existing gate that does
    not record to that log is refused, not left looking audited.
    """
    from ._atomic import atomic_write as _atomic_write

    out = stdout if stdout is not None else sys.stdout
    python = os.path.abspath(python or sys.executable)
    audit_log = (
        os.path.abspath(os.path.join(os.path.abspath(project_dir), os.path.expanduser(audit)))
        if audit is not None
        else None
    )
    elsewhere = linked_worktree_hooks_folder(project_dir) if scope == "project" else None
    if elsewhere is not None:
        # a hook written here would never run: Codex reads this worktree's hooks there
        out.write(
            f"REFUSING: this is a linked git worktree, and Codex reads its project hooks from "
            f"{os.path.normpath(elsewhere)} in the root checkout. Run this in the root checkout, "
            "or use --scope user.\n"
        )
        return 1
    folder = config_folder(project_dir, scope)
    gate = os.path.join(folder, "hooks", GATE_FILENAME)
    hooks_path = os.path.join(folder, "hooks.json")
    if posture == "allowlist":
        root = writable_root or "workspace"
        writable_root = os.path.abspath(os.path.join(os.path.abspath(project_dir), root))

    if audit_log is not None:
        existing_log: Optional[str] = None
        now = "keeps no audit record"
        if os.path.isfile(gate):
            try:
                with open(gate, encoding="utf-8") as fh:
                    existing_log = gate_audit_log(fh.read())
                if existing_log is not None:
                    now = f"records to {existing_log}"
            except (OSError, ValueError) as exc:
                now = f"cannot be read for its audit log ({exc})"
        same = existing_log is not None and os.path.normcase(
            os.path.normpath(existing_log)
        ) == os.path.normcase(audit_log)
        if os.path.isfile(gate) and not same:
            # left untouched, it would look audited and record nothing (or elsewhere)
            out.write(
                f"REFUSING: a gate exists at {gate} and {now}. It is your policy, so it is "
                "never overwritten: move it aside (keep a copy of any edits), then run this "
                "again.\n"
            )
            return 1
        problem = audit_log_problem(audit_log, create_folder=True)
        if problem is not None:
            out.write(
                f"REFUSING: the audit log {audit_log} {problem}; an audited gate would refuse "
                "every call.\n"
            )
            return 1

    stands = _recusal_folder(python)
    source = gate_source(posture, writable_root, audit_log, scope=scope, folder=stands)
    if stands is None or not _interpreter_ok(python, source):
        out.write(
            f"REFUSING: {python} cannot import recusal or initialize the {posture} gate (-I: no "
            "PYTHONPATH, no user site folder). Install recusal into that interpreter, or pass "
            "--python.\n"
        )
        return 1

    read = _registered(hooks_path, gate, out)
    if read is None:
        return 1
    existing, hooks_file, pairs = read
    groups = hooks_file["hooks"]["PreToolUse"]

    if audit_log is not None:
        os.makedirs(os.path.dirname(audit_log), exist_ok=True)

    if os.path.exists(gate):
        out.write(f"gate exists, left untouched: {gate}\n")
        from .settings import kept_gate_warnings

        # the root the gate itself uses, as doctor reads it: none for a user gate
        kept_root = (
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(gate))))
            if scope == "project"
            else None
        )
        for warning in kept_gate_warnings(gate, kept_root):
            out.write(f"WARNING: {warning}\n")
    else:
        os.makedirs(os.path.dirname(gate), exist_ok=True)
        _atomic_write(gate, source, expected="")
        out.write(f"wrote {gate}  (posture: {posture})\n")
    if audit_log is not None:
        out.write(
            f"audited: decisions are recorded to {audit_log}; a call whose decision cannot "
            "be recorded is refused, and stderr says when that refusal is not on record\n"
        )

    entries = [handler for _, handler in pairs]
    if pairs:
        out.write(f"{hooks_path} already registers the gate, no change\n")
    else:
        entry = hook_entry(python, gate)
        entries = [entry]
        try:
            no_site = has_start(read_gate(gate))
        except (OSError, ValueError):
            no_site = False
        if not no_site:  # a gate file from before the start, which the new command cannot run
            entry.update(_old_hook_commands(python, gate))
        groups.append({"matcher": "*", "hooks": [entry]})
        _atomic_write(hooks_path, json.dumps(hooks_file, indent=2) + "\n", expected=existing)
        out.write(f"registered the gate in {hooks_path}\n")
    without_site = [_starts_without_site(entry) for entry in entries]
    out.write(start_note(gate, CODEX, without_site, scope == "user"))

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
        + (
            f'\nVerify the record with: python -m recusal audit verify "{audit_log}"'
            if audit_log is not None
            else ""
        )
        + "\nHook contract tested with Codex CLI 0.174.0. Version 0.147.0 ignores onFailure.\n"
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
    elsewhere = linked_worktree_hooks_folder(project_dir) if scope == "project" else None
    if elsewhere is not None:
        findings.append(
            Finding.fail(
                "codex_worktree",
                severity="CRITICAL",
                message=f"this is a linked git worktree: Codex reads its project hooks from "
                f"{os.path.normpath(elsewhere)} in the root checkout, not {folder}",
            )
        )
    gate_text = ""
    if not os.path.isfile(gate):
        findings.append(
            Finding.fail("codex_gate", severity="CRITICAL", message=_no_gate(gate, scope))
        )
    else:
        findings.append(Finding.ok("codex_gate", message=gate))
        findings.append(_audit_finding(gate))
        try:
            gate_text = read_code(gate)
            # read, never run
            code = ast.walk(ast.parse(without_start(gate_text)))
            if not any(isinstance(node, ast.Call) for node in code):
                findings.append(
                    Finding.fail(
                        "codex_gate_decides",
                        severity="CRITICAL",
                        message=f"{gate} has no code that could refuse a call, so every call goes "
                        f"ahead - move it aside and run `{_init_command(scope)}`",
                    )
                )
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            findings.append(
                Finding.fail(
                    "codex_gate_decides",
                    severity="ERROR",
                    message=f"{gate} cannot be read as Python: {exc}",
                )
            )
        if gate_text:
            from ._gate_recusal import for_pythons, with_recusal
            from .settings import doctor_settings_findings, gate_has_root

            # the root the gate itself uses, by its text: where a project gate is installed,
            # none for a user gate, which serves every project
            root = (
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(gate))))
                if scope == "project" or gate_has_root(gate_text)
                else None
            )
            reading = for_pythons(gate_text, _gate_pythons(hooks_path, gate))
            sure = reading.state == "sure"
            settings = doctor_settings_findings(gate_text, root, in_force=sure)
            findings.extend(with_recusal(reading, settings, from_path=False))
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
    registration_problems = _registration_problems(pairs, gate)
    if registration_problems:
        findings.extend(registration_problems)
    else:
        findings.append(
            Finding.ok("codex_registration", message=f"{len(pairs)} handler(s) in {hooks_path}")
        )

    if gate_text:
        without_site = [_starts_without_site(handler) for _, handler in pairs]
        own = any(problem.check == "codex_launcher" for problem in registration_problems)
        findings.extend(start_findings(gate_text, CODEX, without_site, scope == "user", own, gate))

    # Only inspect the interpreter path. The project's configuration supplies it.
    for _, handler in pairs:
        python = _python_of(handler, windows=os.name == "nt")
        if python and _inside(python, project_dir):
            findings.append(
                Finding.fail("codex_interpreter", severity="WARNING", message=_INSIDE_PROJECT)
            )
    findings.extend(_config_findings(project_dir, scope, hooks_path))
    findings.append(
        Finding.ok(
            "codex_trust",
            severity="WARNING",
            message="not checked here: Codex runs the hook only after you trust it (and, for a "
            "project, the folder); start `codex` and review hooks if it has not asked",
        )
    )
    return findings


def _gate_pythons(hooks_path: str, gate: str) -> List[str]:
    """The interpreter of each registered command that starts ``gate``, as this system runs it;
    none where the file cannot be read or a command is not one ``init`` writes."""
    try:
        with open(hooks_path, encoding="utf-8") as fh:
            hooks_file = load_hooks_file(fh.read())
        if hooks_file_errors(hooks_file):
            return []
    except (OSError, ValueError, RecursionError):
        return []
    pairs = _gate_handlers(hooks_file, gate)
    if any(problem.check == "codex_launcher" for problem in _registration_problems(pairs, gate)):
        return []
    pythons = [_python_of(handler, windows=os.name == "nt") for _, handler in pairs]
    return [] if None in pythons else [str(python) for python in pythons]


def _same_launcher(found: Any, expected: str, windows: bool) -> bool:
    """Whether a registered command is the launcher ``init`` writes. On Windows the
    interpreter and the gate are the same files in any case of their path (`c:\\` for
    `C:\\`); everything else, the `&` that makes PowerShell run it included, must be
    exactly as written."""
    if not isinstance(found, str):
        return False
    if found == expected or not windows:
        return found == expected
    if expected.endswith(_WINDOWS_END):
        if not found.endswith(_WINDOWS_END):
            return False
        found, expected = found[: -len(_WINDOWS_END)], expected[: -len(_WINDOWS_END)]
    a, b = _powershell_words(found), _powershell_words(expected)
    if not a or not b or len(a) != len(b) or len(b) < 2:
        return False

    def quoted(path: str) -> str:
        return "'" + path.replace("'", "''") + "'"

    head, tail = quoted(b[0]), quoted(b[-1])
    at, end = expected.find(head), expected.rfind(tail)
    if at < 0 or end < at + len(head):
        return False
    # the written line with only its two paths spelled as the registration spells them
    respelled = expected[:at] + quoted(a[0]) + expected[at + len(head) : end] + quoted(a[-1])
    respelled += expected[end + len(tail) :]
    return respelled == found and _same_file(a[0], b[0]) and _same_file(a[-1], b[-1])


def _registration_problems(pairs: List[Tuple[Any, dict]], gate: str) -> List[Finding]:
    findings: List[Finding] = []
    for matcher, handler in pairs:
        windows = os.name == "nt"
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
        else:
            field = "commandWindows" if windows else "command"
            found = _host_command(handler, windows=windows)
            # the old command is one init wrote; start_findings says what it lacks
            known = (hook_commands(python, gate)[field], _old_hook_commands(python, gate)[field])
            if not any(_same_launcher(found, expected, windows) for expected in known):
                findings.append(
                    Finding.fail(
                        "codex_launcher",
                        severity="ERROR",
                        message="cannot verify this custom launcher; expected the isolated gate command generated by init",
                    )
                )
        if handler.get("type", "command") != "command" or handler.get("async") is True:
            findings.append(
                Finding.fail(
                    "codex_registration",
                    severity="CRITICAL",
                    message="the gate is registered as an async or non-command hook, which "
                    "can never refuse a call",
                )
            )
        if matcher not in _EVERY_TOOL:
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
    return findings


def _config_findings(project_dir: str, scope: str, hooks_path: str) -> List[Finding]:
    """What Codex's ``config.toml`` files say about hooks: ``[features] hooks = false`` turns
    every hook off, and ``enabled = false`` under ``[hooks.state."<hooks.json>:pre_tool_use:
    ..."]`` turns one off (``hooks/src/engine/discovery.rs``). Read with ``tomllib``, so only
    on Python 3.11 and later; a managed ``requirements.toml`` is not read."""
    try:
        import tomllib  # type: ignore[import-not-found,unused-ignore]
    except ImportError:
        return [
            Finding.ok(
                "codex_config",
                severity="WARNING",
                message="Codex's config.toml not checked: reading it needs Python 3.11 or later",
            )
        ]
    home = codex_home()
    base = os.path.join(home, "config.toml")
    # (path, is a user layer, applies always): the base user file always; a profile file
    # (`<name>.config.toml`, profile-v2) only for a Codex started with `--profile <name>`;
    # the project's own file always, but a project layer cannot write hook state
    # (hooks/src/config_rules.rs)
    files: List[Tuple[str, bool, bool]] = [(base, True, True)]
    try:
        names = sorted(os.listdir(home))
    except OSError:
        names = []
    files += [
        (os.path.join(home, n), True, False)
        for n in names
        if n.lower().endswith(".config.toml") and n.lower() != "config.toml"
    ]
    if scope == "project":
        files.append(
            (os.path.join(os.path.abspath(project_dir), ".codex", "config.toml"), False, True)
        )
    findings: List[Finding] = []

    def off(path: str, always: bool, what: str) -> None:
        if always:
            findings.append(
                Finding.fail("codex_config", severity="CRITICAL", message=f"{path} {what}")
            )
        else:
            findings.append(
                Finding.fail(
                    "codex_config",
                    severity="WARNING",
                    message=f"{path} {what}, for a Codex started with that profile",
                )
            )

    def hooks_off(table: Any) -> bool:
        features = table.get("features") if isinstance(table, dict) else None
        # `codex_hooks` is the feature's legacy key (features/src/legacy.rs)
        return isinstance(features, dict) and any(
            features.get(k) is False for k in ("hooks", "codex_hooks")
        )

    for path, user_layer, always in files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)
        except (OSError, ValueError) as exc:
            findings.append(
                Finding.fail("codex_config", severity="WARNING", message=f"{path}: {exc}")
            )
            continue
        if hooks_off(data):
            off(path, always, "turns hooks off ([features] hooks = false): Codex runs no hook")
        profiles = data.get("profiles") if user_layer else None
        selected = data.get("profile")
        for name, table in (profiles if isinstance(profiles, dict) else {}).items():
            if hooks_off(table):
                off(
                    path,
                    always and name == selected,
                    f"turns hooks off in [profiles.{name}]"
                    + (", the profile it selects" if name == selected else ""),
                )
        hooks = data.get("hooks") if user_layer else None
        state = hooks.get("state") if isinstance(hooks, dict) else None
        for key, value in (state if isinstance(state, dict) else {}).items():
            source, _, rest = str(key).partition(":pre_tool_use:")
            if (
                rest
                and isinstance(value, dict)
                and value.get("enabled") is False
                and _same_file(source, hooks_path)
            ):
                off(
                    path,
                    always,
                    f"switches off a PreToolUse hook of {hooks_path} (enabled = false for {key!r})",
                )
    if not findings:
        findings.append(Finding.ok("codex_config", message="no setting turns the hook off"))
    return findings


def _python_of(handler: dict, *, windows: bool) -> Optional[str]:
    """The interpreter a registered handler starts: the first word of the command Codex runs
    on this system (``commandWindows`` on Windows when there is one)."""
    words = _command_words(handler, windows=windows)
    return words[0] if words else None
