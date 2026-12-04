"""
Hash-chained audit log, a linked record of every verdict.

A gate that can refuse is only half of an auditable control; the other half is a
record you can replay and an auditor can read. ``recusal.audit`` appends each verdict to an
append-only, hash-chained log: every entry carries the SHA-256 hash of the entry
before it, so an **in-place edit or a reordering** of any entry that has at least one
untampered successor breaks the chain, and ``verify`` catches it, naming the entry and
the reason.

What this does and does not guarantee (read before relying on it):

- It detects in-place edits and reordering **of any entry that still has an untampered
  entry after it**. It is tamper-**evident**, not tamper-proof.
- The digest is **unkeyed** and the head is **unanchored**, so an attacker with write
  access to the file can rewrite any **tail suffix** (in the limit, just the last entry,
  the most recently recorded action), recomputing only that suffix's hashes, or truncate
  the tail, and still pass ``verify``. Anyone with write access can also append a valid new
  entry; the log proves chain consistency, not who wrote it. To catch all of these, commit
  the head ``(count, last_hash)`` somewhere the attacker cannot also rewrite (a witness, a
  WORM store, a signature) and pass it as ``verify(..., expected_head=...)``.
- File-backed appends are **serialized with an inter-process lock** (``<path>.lock``)
  and re-derive the chain head from the file under that lock, so concurrent writers
  (e.g. hooks for parallel tool calls) extend one chain instead of forking it. The
  in-memory ``entries`` mirror is still per-process: under concurrency, verify the
  FILE (``verify_file``), not one process's mirror.
- One entry per line is the framing, and every append checks it under the same lock:
  a complete final record that lost its newline is terminated before the next entry is
  written, so both stay readable; a file that ends in an incomplete record refuses the
  append (``AuditFramingError``) rather than fuse the new entry onto the damaged bytes,
  and a hook fails closed to a deny. Recovery is the operator's, and explicit.
- Resuming an existing file does **not** re-verify it by default. Pass
  ``verify_on_open=True`` to refuse (``AuditIntegrityError``) to extend a file that fails
  strict verification, and ``expected_head=(count, last_hash)`` to also anchor the resume
  against truncation, tail-suffix rewrite, and forged appends.
- To keep such an anchor, or to mirror the record into a store the attacker cannot
  rewrite (WORM, another host), pass ``sinks=[...]``: every committed entry is handed to
  each :class:`AuditSink`, and a sink failure surfaces as a failed append (fail closed).
  Each sink gets a copy of its own, and so does the caller of ``append``: nothing either
  does to its copy reaches another sink, the ``entries`` mirror or the head.
- **The log contains what you put in it.** ``tool_input`` is never embedded by the hook
  wiring (fingerprint only), but finding *messages*, verdict reasons, and exception text
  are stored in plaintext - a policy that writes a secret or a regulated value into a
  message has put it on the record. Keep payloads out of messages. Exception text is the
  part a policy author does not write: ``decide(..., safe_errors=True)`` and
  ``run_pretooluse_hook(..., safe_errors=True)`` record a stable code and the exception's
  class in its place.

Deterministic and dependency-free: SHA-256 over canonical JSON, standard library only.
The record shape maps cleanly onto OWASP Agentic logging and EU AI Act Article 12
(record-keeping).
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Protocol, Sequence, Tuple

from ._adjudicate import _RECEIPT
from .evidence import Verdict

if sys.platform == "win32":
    import msvcrt as _msvcrt

    msvcrt: Any = _msvcrt
else:
    import fcntl

    # Present on every platform so the Windows lock helper type-checks everywhere and
    # tests can substitute a fake; it is only ever called on Windows.
    msvcrt: Any = None

GENESIS = "0" * 64  # the prev_hash of the first entry

#: How long a Windows writer keeps trying to acquire the inter-process lock before it
#: gives up and the append fails (closed). ``msvcrt.locking(LK_LOCK)`` retries only ten
#: times one second apart, which four writers on a slow runner can exhaust; a
#: non-blocking attempt in a short-sleep loop keeps the same fail-closed outcome without
#: the ten-second cliff.
_LOCK_TIMEOUT_SECONDS = 60.0
_LOCK_RETRY_SECONDS = 0.005

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class AuditIntegrityError(Exception):
    """Raised when ``verify_on_open`` (or an ``expected_head`` anchor) refuses a resume.

    Extending a log that already fails verification would hash-chain new entries onto a
    tampered or truncated record, laundering the break behind fresh valid links. So the
    refusal happens at construction, before any resume state exists: the caller gets no
    log object to append to. ``problems`` carries the verifier's findings verbatim.
    """

    def __init__(self, path: str, problems: List[str]) -> None:
        super().__init__(f"audit log {path!r} failed verification on open: " + "; ".join(problems))
        self.path = path
        self.problems = problems


class AuditFramingError(AuditIntegrityError):
    """Raised by ``append`` when the file ends in an incomplete record it cannot extend.

    One entry per line is the framing of the record. A file that ends in bytes with no
    line terminator that are not a complete JSON value (a writer killed mid-write, a
    truncated copy) has no line boundary to append after: writing the next entry at EOF
    would join the two into one unreadable line, and the decision it records would be
    lost while the append reports success. So the append refuses, before any byte is
    written, and the damaged bytes are preserved for the operator. Recovery is explicit:
    ``recusal audit repair`` keeps a copy of the file, removes the incomplete trailing
    bytes and verifies what is left, then resume. A complete final record that
    merely lost its terminator is not this error: ``append`` terminates it and continues.
    """

    def __init__(self, path: str, offset: int, length: int) -> None:
        message = (
            f"audit log {path!r} ends in an incomplete record ({length} byte(s) after "
            f"offset {offset} with no line terminator, not valid JSON); refusing to append "
            "onto it. Run `recusal audit repair` on it, which keeps a copy, then resume."
        )
        Exception.__init__(self, message)
        self.path = path
        self.problems = [message]
        self.offset = offset
        self.length = length


class AuditSink(Protocol):
    """Structural protocol for mirroring committed audit entries somewhere else.

    The chain in the local file is tamper-evident, not tamper-proof: an attacker with
    write access can rewrite a tail suffix or truncate it (see the module docstring). A
    sink is the extension point for the countermeasure - hand each committed entry to a
    store that attacker cannot also rewrite (a WORM bucket, another host, a signer).
    Any object with a matching ``write`` method qualifies; no registration, no base class.

    Contract:

    - ``write(entry)`` receives the entry dict AFTER the local record is committed,
      in chain order (on a file-backed log it is called inside the append lock, so a
      shared sink sees one global order even under concurrent writers).
    - The dict is the sink's own: a separate copy of the entry in its stored form, the
      line of the file decoded, made for that sink alone. A sink may keep it and may
      change it, during ``write`` or later; no other sink, the log's ``entries`` mirror,
      its head, or the entry ``append`` returns sees the change. The copy verifies with
      ``verify`` as received.
    - Each entry carries its own ``seq`` and ``hash``, so a sink can maintain the
      external head anchor directly: ``(entry["seq"] + 1, entry["hash"])`` is exactly
      the ``expected_head`` that ``verify``/``verify_file``/``verify_on_open`` accept.
    - A sink signals failure by raising. The exception propagates out of ``append`` so
      the caller fails closed (the hook wiring already turns that into a deny); the
      local entry remains on record, and a retry appends a NEW entry with a new seq -
      a sink must tolerate a seq gap, never assume it saw every attempt.
    - Where that local entry says the call may run, ``decide`` and the hook follow it with
      one that says deny and names it (``action.supersedes_seq``). It goes to the local
      record and to the sinks that took the first entry, not to the one that failed. A
      log of your own that hands entries to several logs, retries them or writes on another
      thread is outside this: it answers for its own record.
    """

    def write(self, entry: Dict[str, Any]) -> None:
        """Record one committed entry; raise to report failure."""


@contextmanager
def _interprocess_lock(lock_path: str) -> Iterator[None]:
    """Exclusive cross-process lock on ``lock_path`` (created on first use).

    Claude Code runs hooks for parallel tool calls concurrently, so two short-lived hook
    processes can append to the same audit file at the same moment; without a lock both
    read the same head and write sibling entries, forking the chain with neither append
    reporting an error. The lock serializes the whole read-head-plus-append transaction.
    On Windows an uncontended-timeout failure raises, which a caller must treat as a
    failed append (fail closed), never a silent skip.
    """
    with open(lock_path, "a+b") as fh:
        if sys.platform == "win32":
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                try:
                    fh.write(b"\0")
                    fh.flush()
                except PermissionError:
                    pass  # another writer's first append already created this byte
            _acquire_windows_lock(fh, lock_path)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _acquire_windows_lock(fh: Any, lock_path: str) -> None:
    """Take the one-byte range lock with non-blocking attempts until the deadline.

    Raises ``OSError`` when the deadline passes, so the caller's append fails closed
    exactly as an unwritable log does; the lock is never silently skipped.
    """
    deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
    while True:
        fh.seek(0)
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            return
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EDEADLK):
                raise  # not contention (a bad descriptor, an unsupported handle): fail now
            if time.monotonic() >= deadline:
                raise OSError(
                    f"could not acquire the audit lock {lock_path!r} within "
                    f"{_LOCK_TIMEOUT_SECONDS:g}s ({exc}); refusing to append off the record"
                ) from exc
            time.sleep(_LOCK_RETRY_SECONDS)


def _tail_state(path: str) -> Tuple[int, str]:
    """Recover ``(next_seq, last_hash)`` from the END of a JSONL audit file.

    Seeks backward in growing windows to the last nonblank line that parses as an entry
    object carrying a usable ``seq`` and ``hash``, so the cost is proportional to the
    final record, not the log (a corrupt trailing line from a killed writer is walked
    past, the same tolerance as ``_scan``). A log whose trailing entries never yield a
    usable head falls back to one forward scan.
    """

    def _full_scan() -> Tuple[int, str]:
        # Matches the resume="full" accounting exactly: every parseable line counts
        # toward seq; the head is the last entry that carries a hash.
        next_seq, last_hash = 0, GENESIS
        for entry in _scan(path):
            next_seq += 1
            head = entry.get("hash") if isinstance(entry, dict) else None
            if isinstance(head, str) and head:
                last_hash = head
        return next_seq, last_hash

    try:
        size = os.path.getsize(path)
    except OSError:
        return 0, GENESIS
    window = 64 * 1024
    with open(path, "rb") as fh:
        while size > 0:
            start = max(0, size - window)
            fh.seek(start)
            # a lone carriage return ends a line, as it does for every reader of the file
            lines = fh.read(size - start).replace(b"\r", b"\n").split(b"\n")
            if start > 0:
                lines = lines[1:]  # the first piece may be a partial line; drop it
            for raw in reversed(lines):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    entry = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError, RecursionError):
                    # corrupt/partial tail line, or one nested too deeply to parse (the
                    # parser raises RecursionError, which is not a ValueError): keep
                    # walking backward, as ``_scan`` skips the same line
                    continue
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("seq"), int)
                    and entry["seq"] >= 0
                    and isinstance(entry.get("hash"), str)
                    and entry["hash"]
                ):
                    return entry["seq"] + 1, entry["hash"]
                # Parseable but not a usable entry: walking PAST it could recover a
                # stale head and fork the chain; only a full scan accounts for it.
                return _full_scan()
            if start == 0:
                break
            window *= 4
    return _full_scan()


def _tail_fragment(path: str) -> Tuple[int, bytes]:
    """Return ``(offset, bytes)`` of whatever follows the final line terminator.

    ``(size, b"")`` for an empty file or one that ends in a newline: the next entry has
    its line boundary. Anything else is an unterminated final line; ``append`` decides
    whether it is a complete record that lost its newline or an incomplete one.
    """
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0, b""
    window = 64 * 1024
    with open(path, "rb") as fh:
        while True:
            start = max(0, size - window)
            fh.seek(start)
            chunk = fh.read(size - start)
            cut = chunk.rfind(b"\n")
            if cut >= 0:
                return start + cut + 1, chunk[cut + 1 :]
            if start == 0:
                return 0, chunk
            window *= 4


def _canonical(entry: Dict[str, Any]) -> str:
    """Stable serialization of an entry for hashing, everything but the hash field."""
    payload = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    )


def _digest(entry: Dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()


def _stored_form(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The entry as a reader of the file will get it back: one pass through the writer's
    own serialization.

    The hash has to cover what is stored, because a verifier only ever sees what is stored.
    Serializing changes some values (an integer key becomes a string, a tuple a list, and
    ``default=str`` turns any other object into its text), and key order after that change
    is not the order before it: ``{1: .., 2: .., 10: ..}`` sorts 1, 2, 10 in memory and
    "1", "10", "2" once read back. An entry hashed before the change and verified after
    it reported "content tampered" on a file nobody had touched. An entry that is already
    plain JSON with string keys comes back equal, so its hash is what it always was.
    """
    stored: Dict[str, Any] = json.loads(json.dumps(entry, ensure_ascii=True, default=str))
    return stored


def _line(entry: Dict[str, Any]) -> str:
    """The one line a file-backed log writes for an entry (without its terminator)."""
    return json.dumps(entry, ensure_ascii=True, default=str)


def _decoded(line: str) -> Dict[str, Any]:
    """A separate copy of an entry, decoded from its line as a reader of the file does.

    Every holder of an entry other than the log itself (each sink, the caller of
    ``append``) gets one of these, so no two of them share a dict, a nested dict or a
    list. An entry is in its stored form before its line is written, and the stored form
    decodes back equal to itself, so the copy carries the same ``seq`` and ``hash`` and
    verifies on its own. ``_stored_form`` has already made this same round trip on the
    entry, so the decode here is one that has succeeded once.
    """
    copy: Dict[str, Any] = json.loads(line)
    return copy


def _summarize(verdict: Verdict) -> Dict[str, Any]:
    return {
        "decision": verdict.decision.value,
        "highest_severity": verdict.highest_severity.value,
        "reasons": verdict.reasons(),
        "failures": [
            {"check": f.check, "severity": f.severity.value, "message": f.message}
            for f in verdict.failures
        ],
    }


class AuditLog:
    """Append-only, hash-chained log of verdicts.

    Pass ``path`` to persist as JSONL (one entry per line); otherwise it lives in
    memory on ``self.entries``. An existing file is resumed, the chain continues
    from its last entry.

    ``resume`` controls what a resume holds in memory:

    - ``"full"`` (default): load every prior entry into ``self.entries`` and keep
      every new append there too, so ``verify(log.entries)`` works directly. The
      cost is the whole log in memory - fine for a short-lived process (a per-call
      hook), unbounded for a long-running gate over a growing log.
    - ``"tail"``: recover the chain head (last hash, next seq) from the END of the
      file (backward seek to the final usable record, full-scan fallback only for
      pathological logs) and retain **no** entries in memory, before or after -
      appends go to disk only and ``self.entries`` stays empty. Bounded memory and
      final-record-proportional time regardless of log size; verify with
      ``verify_file(path)``. Requires ``path``.

    ``verify_on_open=True`` runs the strict verifier over an existing file BEFORE
    resuming and raises :class:`AuditIntegrityError` if it is not intact - you never
    extend a log you cannot trust. An absent file is a new log, not a failure (absence
    is only tamper-evidence against an anchor). ``expected_head=(count, last_hash)``
    supplies that anchor: it implies ``verify_on_open`` and additionally refuses
    truncation, tail-suffix rewrite, and forged appends, including a missing file
    unless the anchor itself says empty (``(0, GENESIS)``). Verification reads the
    whole file once, even with ``resume="tail"`` (integrity is a whole-chain property).
    Both require ``path``.

    ``sinks`` (a list or tuple of :class:`AuditSink`) mirrors every committed entry to
    external stores; see the protocol's contract for ordering and failure semantics.
    """

    def __init__(
        self,
        path: Optional[str] = None,
        *,
        clock: Optional[Callable[[], datetime]] = None,
        resume: str = "full",
        fsync: bool = False,
        sinks: Optional[Sequence[AuditSink]] = None,
        verify_on_open: bool = False,
        expected_head: Optional[Tuple[int, str]] = None,
    ) -> None:
        if resume not in ("full", "tail"):
            raise ValueError(f"resume must be 'full' or 'tail', got {resume!r}")
        if resume == "tail" and not path:
            raise ValueError("resume='tail' requires a path (an in-memory log IS its entries)")
        if sinks is None:
            self._sinks: Tuple[AuditSink, ...] = ()
        else:
            # Strict container discipline (same doctrine as the manifest verifier): a
            # sink that silently is not one would drop the mirror without an error.
            if not isinstance(sinks, (list, tuple)):
                raise ValueError(
                    f"sinks must be a list or tuple of AuditSink objects, got {type(sinks).__name__}"
                )
            for sink in sinks:
                if not callable(getattr(sink, "write", None)):
                    raise ValueError(
                        f"sink {sink!r} has no callable write(entry) method (see AuditSink)"
                    )
            self._sinks = tuple(sinks)
        if expected_head is not None:
            verify_on_open = True  # an anchor you do not check is not an anchor
        if verify_on_open and not path:
            raise ValueError("verify_on_open requires a path (an in-memory log starts empty)")
        if path and verify_on_open:
            if not os.path.exists(path):
                if expected_head is not None:
                    count, last_hash = expected_head
                    if count != 0 or last_hash != GENESIS:
                        raise AuditIntegrityError(
                            path,
                            [
                                f"no audit log at {path!r} but the anchor expects "
                                f"{count} entries - a missing log is not an intact log"
                            ],
                        )
                # no file and no (non-empty) anchor: a NEW log, nothing to verify yet
            else:
                intact, problems = verify_file(path, expected_head=expected_head)
                if not intact:
                    raise AuditIntegrityError(path, problems)
        self.path = path
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._retain = resume == "full"
        self._fsync = fsync
        # one process, many threads (an agent runtime runs parallel tool calls on a pool):
        # the whole append, file transaction and in-memory mirror alike, is serialized
        # here, so the mirror and the sequence counter advance in chain order
        self._append_lock = threading.Lock()
        self.entries: List[Dict[str, Any]] = []
        self.last_hash = GENESIS
        self._next_seq = 0
        if path:
            if self._retain:
                for entry in _scan(path):
                    self.entries.append(entry)
                    self._next_seq += 1
                    head = entry.get("hash") if isinstance(entry, dict) else None
                    if head is not None:
                        self.last_hash = head
            else:
                self._next_seq, self.last_hash = _tail_state(path)

    def _build(
        self, verdict: Verdict, seq: int, prev_hash: str, action: Any, actor: Optional[str], ts: str
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "seq": seq,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            **_summarize(verdict),
            "prev_hash": prev_hash,
        }
        # hashed, written, mirrored and handed to sinks in the one form the file holds
        entry = _stored_form(entry)
        entry["hash"] = _digest(entry)
        return entry

    def append(
        self,
        verdict: Verdict,
        *,
        action: Any = None,
        actor: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record one verdict. ``action`` is any JSON-serializable description of what
        was adjudicated (e.g. ``{"tool": "Bash", "command": "..."}``); ``actor`` is an
        optional agent/session id. Returns the written entry (including its hash) as
        a dict the caller owns: it is a copy, so changing it changes neither the record
        nor ``entries``.

        A file-backed append is one serialized transaction: an inter-process lock
        (``<path>.lock``) is held while the chain head is re-read from the END of the
        file and the new entry is written, so concurrent writers (Claude Code runs hooks
        for parallel tool calls concurrently) extend one chain instead of forking it.
        In-memory state commits only AFTER the write succeeds: a failed write raises and
        never advances the chain. ``fsync=True`` additionally forces the entry to stable
        storage before the lock is released.

        Sinks are notified AFTER the local record is committed (on a file-backed log,
        inside the same lock, so a shared sink sees entries in chain order even under
        concurrent writers). A sink that raises makes this call raise - the caller must
        fail closed - while the local entry remains on record; the in-memory head/mirror
        is then stale until the next append re-derives it from the file, which is why
        under concurrency you verify the FILE, not one process's mirror. (An in-memory
        log has no file to re-derive from: its entry and head have already advanced
        when a sink raises.) Each sink is handed a copy of its own, decoded from the
        entry's stored line, so a sink that changes or keeps its argument cannot alter
        what the next sink receives, what ``entries`` holds, or what this call returns.

        Within one process, concurrent threads (an agent runtime that runs the calls of
        one turn on a thread pool) are serialized by a process-level lock around the whole
        append, file transaction and mirror alike, so ``entries`` holds the chain in
        sequence order and an in-memory log never hands two threads the same ``seq``.
        """
        ts = timestamp or self._clock().isoformat()
        with self._append_lock:
            if self.path:
                with _interprocess_lock(self.path + ".lock"):
                    # The file is the shared truth under concurrency; our in-memory head
                    # may be behind another process's appends, so it is re-derived here.
                    next_seq, last_hash = _tail_state(self.path)
                    # The new entry needs a line boundary to follow. A file ending in an
                    # unterminated final line is either a complete record that lost its
                    # newline (terminated here, so both records stay readable) or an
                    # incomplete one, which refuses: appending onto it would fuse the two
                    # into one unreadable line while reporting success.
                    offset, fragment = _tail_fragment(self.path)
                    terminate_first = False
                    if fragment.strip():
                        try:
                            # records a carriage return ends are complete too
                            for piece in fragment.split(b"\r"):
                                if piece.strip():
                                    json.loads(piece.decode("utf-8"))
                        except (ValueError, UnicodeDecodeError, RecursionError):
                            # RecursionError: bytes nested too deeply to parse cannot be
                            # shown to be a complete record, so they refuse like the rest
                            raise AuditFramingError(self.path, offset, len(fragment)) from None
                        terminate_first = True
                    elif fragment:
                        terminate_first = True  # whitespace with no newline: same boundary
                    entry = self._build(verdict, next_seq, last_hash, action, actor, ts)
                    line = _line(entry)
                    try:
                        with open(self.path, "a", encoding="utf-8") as fh:
                            if terminate_first:
                                fh.write("\n")
                            fh.write(line + "\n")
                            fh.flush()
                            if self._fsync:
                                os.fsync(fh.fileno())
                    except Exception:
                        # a failed sync leaves the entry in the file, and so can a failed
                        # flush, which closing the file tries again
                        if _tail_state(self.path)[1] == entry["hash"]:
                            self._committed(next_seq)
                        raise
                    self._committed(next_seq)
                    self._deliver(line)
                self._next_seq = next_seq + 1
                self.last_hash = entry["hash"]
                if not self._retain:
                    return entry  # nothing else holds it, so it is the caller's already
                self.entries.append(entry)
                return _decoded(line)
            entry = self._build(verdict, self._next_seq, self.last_hash, action, actor, ts)
            line = _line(entry)
            self._next_seq += 1
            self.entries.append(entry)
            self.last_hash = entry["hash"]
            self._committed(entry["seq"])
            self._deliver(line)
            return _decoded(line)

    def _committed(self, seq: int) -> None:
        """Note for the caller's :class:`_Receipt`, if it set one, that an entry is on record."""
        receipt = _RECEIPT.get()
        if receipt is not None and receipt.log is None:
            receipt.log, receipt.seq = self, seq

    def _deliver(self, line: str) -> None:
        """Hand a committed entry to each sink; a correction, to those that took the first."""
        receipt = _RECEIPT.get()
        if receipt is None or receipt.log is not self:
            receipt = None
        if receipt is not None and receipt.correcting:
            for sink in receipt.reached:
                try:
                    sink.write(_decoded(line))
                except Exception:  # noqa: BLE001, the sinks after it must still hear the deny
                    pass
            return
        for sink in self._sinks:
            sink.write(_decoded(line))  # its own copy: see AuditSink
            if receipt is not None:
                receipt.reached.append(sink)


def _scan(path: str) -> Iterator[Dict[str, Any]]:
    """Yield entries from a JSONL audit file one at a time (nothing if it is absent).

    A line that is not valid JSON (e.g. a partial final line left by a process killed
    mid-append) is skipped rather than crashing the read, so a half-written tail can never
    brick the log. A line that is not valid UTF-8 is skipped the same way, which is what
    ``_tail_state`` already does: the file is read as bytes and each line decoded on its
    own, so one damaged byte costs that line and not every read, resume and append after
    it. A line nested too deeply for the parser (it raises ``RecursionError``, which is
    not a ``ValueError``) is skipped as well: it is one more line this reader cannot
    read. ``verify`` still surfaces any resulting chain break, and ``verify_file``, the
    strict reader, reports such a file as unreadable.
    """
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue  # skip a line that is not UTF-8 instead of bricking the log
                # a lone carriage return ends a line too, as it did when this file was
                # opened in text mode
                for line in text.split("\r"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield json.loads(line)
                    except (json.JSONDecodeError, RecursionError):
                        continue  # skip a corrupt/partial line instead of bricking the log
    except FileNotFoundError:
        return


def load(path: str) -> List[Dict[str, Any]]:
    """Read a JSONL audit file into a list of entries (empty if the file is absent).

    Corrupt/partial lines are skipped, not fatal - see ``_scan``.
    """
    return list(_scan(path))


def verify(
    entries: List[Dict[str, Any]],
    *,
    expected_head: Optional[Tuple[int, str]] = None,
) -> Tuple[bool, List[str]]:
    """Check the hash chain. Returns ``(intact, problems)``, ``problems`` is empty when the
    log is intact, otherwise it names each broken entry and why.

    This detects in-place edits and reordering of any entry that still has an untampered
    successor. It does **not**, on its own, detect truncation of the tail, a rewrite of any
    tail suffix (in the limit, just the last entry, recomputing only that suffix's hashes),
    or a valid forged append (the digest is unkeyed and the head is unanchored). Pass
    ``expected_head=(count, last_hash)``, a value committed somewhere the attacker cannot
    also rewrite, to catch truncation, tail-suffix rewrite, and forged appends.
    """
    problems: List[str] = []
    prev: str = GENESIS
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            # valid JSON is not necessarily an audit entry; a verifier must name that,
            # not crash out of a verdict (a crash is not a verification result).
            problems.append(
                f"entry {i}: not an audit entry object ({type(entry).__name__}) - the log "
                "carries a record this verifier cannot even inspect"
            )
            prev = ""
            continue
        seq = entry.get("seq")
        if not isinstance(seq, int) or seq < 0:
            problems.append(f"entry {i} (seq {seq!r}): seq is not a nonnegative integer")
        if seq != i:
            problems.append(f"entry {i} (seq {seq}): out of order or gap - seq != position")
        if not isinstance(entry.get("hash"), str) or not _HEX64.fullmatch(entry.get("hash") or ""):
            problems.append(f"entry {i} (seq {seq}): hash is not a sha256 hex digest")
        if entry.get("prev_hash") != prev:
            problems.append(f"entry {i} (seq {seq}): broken link - prev_hash does not match")
        try:
            digest: Optional[str] = _digest(entry)
        except RecursionError:
            # an entry the parser read can still nest too deeply to serialize for its
            # hash, a few frames further down; that is a problem to name, not a crash
            digest = None
            problems.append(
                f"entry {i} (seq {seq}): nested too deeply to hash - its content cannot be checked"
            )
        if digest is not None and entry.get("hash") != digest:
            problems.append(f"entry {i} (seq {seq}): content tampered - hash does not match")
        if entry.get("decision") not in ("PASS", "RETRY", "FAIL"):
            problems.append(
                f"entry {i} (seq {seq}): unrecognized decision {entry.get('decision')!r}"
            )
        prev = entry.get("hash") or ""
    if expected_head is not None:
        count, last_hash = expected_head
        if len(entries) != count:
            problems.append(
                f"length mismatch: {len(entries)} entries, anchor expects {count} (possible truncation)"
            )
        actual_head: Optional[str]
        if not entries:
            actual_head = GENESIS
        elif isinstance(entries[-1], dict):
            actual_head = entries[-1].get("hash")
        else:
            # a non-object final record has no head; that is a mismatch to NAME, not a
            # crash to raise (the anchor exists precisely to catch a mangled tail)
            actual_head = None
        if actual_head != last_hash:
            problems.append("head mismatch: last hash does not match the external anchor")
    return (not problems), problems


def _verify_read(
    path: str, expected_head: Optional[Tuple[int, str]] = None
) -> Tuple[bool, List[str], int, str]:
    """``verify_file``, with the count and the head of the entries it checked, from the one
    read that gave the verdict. Raises where the file cannot be read.
    """
    entries: List[Dict[str, Any]] = []
    bad_lines: List[int] = []
    deep_lines: List[int] = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                bad_lines.append(lineno)
            except RecursionError:
                deep_lines.append(lineno)
    intact, problems = verify(entries, expected_head=expected_head)
    if bad_lines:
        intact = False
        shown = ", ".join(str(n) for n in bad_lines[:5])
        more = ", ..." if len(bad_lines) > 5 else ""
        problems.append(
            f"{len(bad_lines)} nonblank line(s) are not valid JSON (line {shown}{more}) - "
            "the log's most recent entries may be unreadable or tampered"
        )
    if deep_lines:
        intact = False
        shown = ", ".join(str(n) for n in deep_lines[:5])
        more = ", ..." if len(deep_lines) > 5 else ""
        problems.append(
            f"{len(deep_lines)} nonblank line(s) are nested too deeply to parse (line "
            f"{shown}{more}) - a line this verifier cannot read is not a verified entry"
        )
    head = GENESIS
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("hash"), str):
            head = entry["hash"]
    return intact, problems, len(entries), head


def verify_file(
    path: str, *, expected_head: Optional[Tuple[int, str]] = None
) -> Tuple[bool, List[str]]:
    """Load a JSONL audit file and verify its chain, **strictly**.

    Reading and verifying have different duties. ``load`` (and a resume) is tolerant: a
    half-written tail must not brick an application reading the earlier entries. A
    *verifier* must not share that tolerance - skipping an unreadable line and blessing
    the rest would certify a log whose most recent entries are unreadable or tampered.
    So here a nonblank line that does not parse as JSON is a verification failure, and a
    missing file is a failure too: a missing log is not an intact log. A line nested too
    deeply for the parser to read is a failure of the same kind, named apart from the
    lines that are not JSON: the answer is ``(False, problems)``, never a
    ``RecursionError``.
    """
    try:
        intact, problems, _, _ = _verify_read(path, expected_head)
    except FileNotFoundError:
        return False, [f"no audit log at {path!r} - a missing log is not an intact log"]
    except (OSError, UnicodeDecodeError) as exc:
        # permission denied, a directory, invalid UTF-8, an I/O failure mid-read: an
        # operational inability to inspect the log must not read as an intact log.
        return False, [f"cannot read audit log at {path!r}: {exc}"]
    return intact, problems
