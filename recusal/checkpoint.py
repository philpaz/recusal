"""Checking an audit log against a checkpoint: two results, never one green "verified".

A checkpoint is the head of the chain as someone other than the operator saw it (0.23 design,
`_internal/recusal-023-design-2026-12-12.md`): ``(count, last_hash)``, or a C2SP checkpoint
(origin, size, Merkle root; :mod:`recusal.tlog`). Checking a log against one answers two
separate questions.

- **History** (:func:`verify_through`): how much of this log the checkpoint covers.
  ``verified`` through N, with any later entries counted as unwitnessed, never verified;
  ``short`` where the log stops before the checkpoint (an older, internally valid history:
  nothing is verified); ``conflict`` where an entry at or below the checkpoint is not the one
  it covers; ``broken`` where the chain itself does not verify.
- **Disposition** (:func:`disposition`): what the verified prefix establishes for one call.
  ``allowed`` (the gate let it through: Recusal deferred to the host, not that it ran),
  ``refused`` and ``retry``, each as of the checkpoint: the words name the entries it covers,
  since nothing recorded after it, or left out of the log handed over, can appear here;
  ``superseded`` (a later refusal inside the prefix names it), ``provisional`` (that refusal
  lies past the checkpoint: unwitnessed, so the final authorization is not established),
  ``not_established`` (the call lies past the checkpoint, is not in the log, or the history
  did not verify).

One numbering in every message (0.23 sign-off, 4.6): a count is "N entries", a place in the
log is "seq K", the entry's own zero-based ``seq``; no message says "entry K".

:func:`check_log` is the one place both are computed for a log file: it reads the file once,
strictly, and returns one :class:`Check`, which the CLI renders as words
(:meth:`Check.lines`) or JSON (:meth:`Check.to_dict`) and computes nothing else.

What this does not do: check who signed a checkpoint, or that it came from anyone but the
operator. A checkpoint is taken as given, and every result says so (:class:`Anchor`'s
``status``: ``as_given``, or ``not_checked`` where it carries signatures this release cannot
check). The exact-head ``verify(..., expected_head=...)`` in :mod:`recusal.audit` is
unchanged."""

import base64
import hashlib
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

from .audit import GENESIS, _read_strict, _unreadable, verify
from .tlog import Tree, entry_leaves, parse_checkpoint, split_note

__all__ = [
    "Checkpoint",
    "History",
    "Disposition",
    "verify_through",
    "disposition",
    "RESULT_FORMAT",
    "HISTORY_STATUSES",
    "CALL_STATUSES",
    "ANCHOR_FORMS",
    "ANCHOR_STATUSES",
    "ExtensionLines",
    "Anchor",
    "Source",
    "Call",
    "Check",
    "check_log",
]

#: The version of :meth:`Check.to_dict`'s shape; a reader of saved results checks it.
RESULT_FORMAT = 1
HISTORY_STATUSES = ("verified", "short", "conflict", "broken")
CALL_STATUSES = ("allowed", "refused", "retry", "superseded", "provisional", "not_established")
ANCHOR_FORMS = ("count_hash", "c2sp")
ANCHOR_STATUSES = ("as_given", "not_checked")


class Checkpoint(NamedTuple):
    """The head of a chain as a witness saw it: ``length`` entries, the last one's hash
    (``GENESIS`` for none)."""

    length: int
    last_hash: str


class History(NamedTuple):
    """How much of a log a checkpoint covers. ``through`` is the number of entries
    independently verified where ``status`` is ``verified``, and 0 otherwise: a ``short``
    history verifies nothing. ``unwitnessed`` counts the entries after them; ``problems``
    says why where the status is not ``verified``."""

    status: str
    through: int
    unwitnessed: int
    problems: List[str]


class Disposition(NamedTuple):
    """What a verified prefix establishes for one call, and in words why."""

    status: str
    detail: str


def verify_through(entries: List[Dict[str, Any]], checkpoint: Checkpoint) -> History:
    """Check ``entries`` (a log, read from its file) against ``checkpoint``.

    The chain is checked first, as :func:`recusal.audit.verify` checks it: a broken chain is
    ``broken`` whatever the checkpoint. Then the entry at position ``count - 1`` must carry
    the checkpoint's hash: the chain makes every entry before it the one the checkpoint
    covers too. A log that stops before ``count`` is ``short``; one whose entry there
    differs is a ``conflict``. A negative count describes no log and is refused."""
    count, _ = checkpoint
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError(f"a checkpoint's count is a whole number of entries, not {count!r}")
    intact, problems = verify(entries)
    if not intact:
        return History("broken", 0, 0, list(problems))
    return _covered(entries, checkpoint)


def _covered(entries: List[Dict[str, Any]], checkpoint: Checkpoint) -> History:
    """:func:`verify_through` for entries whose chain has been verified."""
    count, last_hash = checkpoint
    held = len(entries)
    if held < count:
        return History(
            "short",
            0,
            0,
            [f"the log holds {held} entries; the checkpoint covers {count}"],
        )
    if count == 0:
        if last_hash != GENESIS:
            return History("conflict", 0, 0, ["an empty checkpoint must name the genesis hash"])
        return History("verified", 0, held, [])
    entry = entries[count - 1]
    if entry.get("hash") != last_hash:
        last = count - 1
        return History(
            "conflict",
            0,
            0,
            [
                f"seq {last} does not carry the checkpoint's hash: the log through seq {last} "
                f"is not the history the checkpoint covers, and it differs at or before seq {last}"
            ],
        )
    return History("verified", count, held - count, [])


def _first(count: int) -> str:
    """The first ``count`` entries, in words."""
    return "the first entry" if count == 1 else f"the first {count} entries"


def _span(lo: int, hi: int) -> str:
    """The places ``lo`` up to (not including) ``hi``, as seq numbers."""
    if hi <= lo:
        return "no entry"
    return f"seq {lo}" if hi - lo == 1 else f"seq {lo} to {hi - 1}"


def disposition(
    entries: List[Dict[str, Any]], entry_hash: str, through: Union[int, History]
) -> Disposition:
    """What the verified prefix of ``entries`` establishes for the call recorded as the entry
    whose hash is ``entry_hash``. ``through`` is the :class:`History` :func:`verify_through`
    gave (any status but ``verified`` establishes nothing), or its count of verified entries.

    A refusal that names an entry (``action.supersedes_hash``, as the hooks write after a
    permit whose record could not be completed) supersedes it: inside the verified prefix
    that is ``superseded``; past it, ``provisional``, since the correction is unwitnessed.
    ``allowed``, ``refused`` and ``retry`` name where the checkpoint ends (0.23 sign-off,
    4.2): a correction recorded after it, or held back from the log handed over, would not
    appear here."""
    if isinstance(through, History):
        if through.status != "verified":
            return Disposition("not_established", "the history did not verify")
        count = through.through
    else:
        count = through
    position = _position(entries, entry_hash)
    if position is None:
        return Disposition("not_established", "no entry in this log has that hash")
    if position >= count:
        return Disposition(
            "not_established",
            f"the call is seq {position}, past the checkpoint, which covers {_span(0, count)}",
        )
    correction = _correction(entries, entry_hash, position)
    if correction is not None and correction < count:
        return Disposition(
            "superseded",
            f"seq {correction}, inside the checkpoint, refuses it and names it",
        )
    decision = entries[position].get("decision")
    if correction is not None:
        return Disposition(
            "provisional",
            f"the checkpoint covers this {decision} decision; seq {correction}, past the "
            "checkpoint and so unwitnessed, refuses it: the final authorization is not "
            "established",
        )
    covered = f"as of the checkpoint ({_first(count)})"
    if decision == "PASS":
        return Disposition(
            "allowed",
            f"{covered}, the gate let it through (Recusal deferred to the host), not that it "
            "ran, and no refusal inside the checkpoint names it. A correction recorded after "
            "the checkpoint, or left out of the log handed over, would not appear here",
        )
    if decision == "FAIL":
        return Disposition(
            "refused",
            f"{covered}, the gate refused it. What was recorded after the checkpoint, or left "
            "out of the log handed over, would not appear here",
        )
    if decision == "RETRY":
        return Disposition(
            "retry",
            f"{covered}, the gate asked for a retry. A retry recorded after the checkpoint, "
            "as a new entry, or left out of the log handed over, would not appear here",
        )
    return Disposition("not_established", f"the entry records no known decision ({decision!r})")


def _position(entries: List[Dict[str, Any]], entry_hash: str) -> Optional[int]:
    for i, entry in enumerate(entries):
        if isinstance(entry, dict) and entry.get("hash") == entry_hash:
            return i
    return None


def _correction(entries: List[Dict[str, Any]], entry_hash: str, after: int) -> Optional[int]:
    """The first later refusal that names the entry by its hash."""
    for i in range(after + 1, len(entries)):
        entry = entries[i]
        action = entry.get("action") if isinstance(entry, dict) else None
        if (
            isinstance(action, dict)
            and action.get("supersedes_hash") == entry_hash
            and entry.get("decision") == "FAIL"
        ):
            return i
    return None


# ---- one result, computed once ---------------------------------------------------------------


class ExtensionLines(ValueError):
    """A C2SP checkpoint that carries extension lines, which recusal does not read: no
    signature covers them. ``lines`` are those lines, as read."""

    def __init__(self, lines: Tuple[str, ...]) -> None:
        self.lines = tuple(lines)
        shown = ", ".join(repr(line[:80]) for line in self.lines[:3])
        more = f" and {len(self.lines) - 3} more" if len(self.lines) > 3 else ""
        noun = "an extension line" if len(self.lines) == 1 else f"{len(self.lines)} extension lines"
        super().__init__(
            f"it carries {noun} ({shown}{more}), which no signature covers; recusal reads no "
            "checkpoint that has one"
        )


class Anchor(NamedTuple):
    """The checkpoint a log is checked against, as supplied. ``form`` is ``count_hash``
    (``COUNT:HASH``: ``head`` is the last entry's hash) or ``c2sp`` (a C2SP checkpoint:
    ``head`` is its Merkle root in hex, ``origin`` its log). ``status`` says what is known of
    who made it: ``as_given`` (unsigned, taken as supplied) or ``not_checked`` (it carries
    signatures, which this release does not check). ``signatures`` stays empty until signing
    lands."""

    form: str
    size: int
    head: str
    origin: Optional[str]
    status: str
    signatures: Tuple[Any, ...]

    @classmethod
    def count_hash(cls, size: int, head: str) -> "Anchor":
        """A ``COUNT:HASH`` checkpoint, taken as given."""
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"a checkpoint's count is a whole number of entries, not {size!r}")
        return cls("count_hash", size, head, None, "as_given", ())

    @classmethod
    def c2sp(cls, text: str) -> "Anchor":
        """A C2SP checkpoint (c2sp.org/tlog-checkpoint) as text: its body alone, or the signed
        note (the body, an empty line, then signature lines in the form signed-note sets).
        Signatures are not checked yet: a note that carries them is ``not_checked``. Anything
        else raises ``ValueError``, including a byte order mark or a control character other
        than a newline (a carriage return, say), which signed-note forbids.

        A checkpoint with extension lines is refused with :class:`ExtensionLines`, which names
        them (0.23 sign-off, 4.12): tlog-checkpoint, "Extension lines are ignored and not
        covered by the signature", so nothing read from one could be shown as checked, and
        recusal writes none."""
        if text.startswith(chr(0xFEFF)):
            raise ValueError("the text starts with a byte order mark")
        if any(c < " " and c != "\n" for c in text):
            raise ValueError(
                "it holds a control character other than a newline (a carriage return, say)"
            )
        body, signatures = split_note(text) if "\n\n" in text else (text, ())
        head = parse_checkpoint(body)
        if head.extensions:
            raise ExtensionLines(head.extensions)
        status = "not_checked" if signatures else "as_given"
        return cls("c2sp", head.size, head.root.hex(), head.origin, status, ())


class Source(NamedTuple):
    """The bytes that were judged: the path as given, their SHA-256 and size (``None`` where
    the file could not be read), and the entries they hold (``None`` where the log is
    broken)."""

    name: str
    sha256: Optional[str]
    size: Optional[int]
    entries: Optional[int]


class Call(NamedTuple):
    """What the check establishes for one call: its entry ``hash``, ``position`` in the log
    (``None`` where no entry has it, or the history did not verify), the decision
    ``recorded`` there, the disposition ``status`` and ``detail``, whether the checkpoint
    covers it (``witnessed``), and the position of the refusal that names it
    (``corrected_by``)."""

    hash: str
    position: Optional[int]
    recorded: Optional[str]
    status: str
    detail: str
    witnessed: bool
    corrected_by: Optional[int]


_LABELS = {
    "verified": "VERIFIED",
    "short": "SHORT OF CHECKPOINT",
    "conflict": "CONFLICT",
    "broken": "BROKEN",
}
_ANCHOR_WORDS = {
    "as_given": "checked against a checkpoint you supplied; it carries no signature, so nothing "
    "shows who made it",
    "not_checked": "checked against a checkpoint you supplied; its signatures are not checked",
}


class Check(NamedTuple):
    """One check of one log against one checkpoint, from one read: everything the words and
    the JSON say, and the exit code, decided here and nowhere else."""

    format: int
    recusal_version: str
    source: Source
    anchor: Anchor
    history: History
    calls: Tuple[Call, ...]
    exit_code: int

    def to_dict(self) -> Dict[str, Any]:
        """The JSON: every field, the calls as a list (one element for one call)."""
        history, anchor = self.history, self.anchor
        return {
            "format": self.format,
            "recusal_version": self.recusal_version,
            "source": dict(self.source._asdict()),
            "anchor": {
                "form": anchor.form,
                "size": anchor.size,
                "head": anchor.head,
                "origin": anchor.origin,
                "status": anchor.status,
                "signatures": list(anchor.signatures),
            },
            "status": history.status,
            "through": history.through,
            "entries": self.source.entries,
            "unwitnessed": history.unwitnessed,
            "problems": list(history.problems),
            "calls": [dict(call._asdict()) for call in self.calls],
            "exit_code": self.exit_code,
        }

    def lines(self) -> List[str]:
        """The words, one line each: the history beside the checkpoint's status, each
        problem, a C2SP checkpoint's origin, size and root, then each call."""
        history, anchor = self.history, self.anchor
        if history.status == "verified":
            n, later = history.through, history.unwitnessed
            total = n + later
            first = f"VERIFIED: the first {n} of {total} {'entry' if total == 1 else 'entries'}"
            if n:
                first += f" ({_span(0, n)})"
            if later:
                noun = "entry" if later == 1 else "entries"
                first += f"; {later} later {noun} ({_span(n, n + later)}) unwitnessed"
        else:
            first = f"{_LABELS[history.status]} - nothing verified"
        out = [f"{first}; checkpoint {anchor.status} ({_ANCHOR_WORDS[anchor.status]})"]
        out += [f"  {problem}" for problem in history.problems]
        if anchor.form == "c2sp":
            root = base64.b64encode(bytes.fromhex(anchor.head)).decode("ascii")
            out.append(f"checkpoint: C2SP, origin {anchor.origin}, size {anchor.size}, root {root}")
        out += [f"call {c.hash}: {c.status} - {c.detail}" for c in self.calls]
        return out


def _against(entries: List[Dict[str, Any]], anchor: Anchor) -> History:
    """The history of verified ``entries`` against ``anchor``. A C2SP checkpoint matches
    where the Merkle root of the log's first ``size`` entries is its root; it then stands
    for the chain checkpoint at that size."""
    if anchor.form == "c2sp" and len(entries) >= anchor.size:
        root = Tree(entry_leaves(entries[: anchor.size])).root()
        if root.hex() != anchor.head:
            ours = base64.b64encode(root).decode("ascii")
            theirs = base64.b64encode(bytes.fromhex(anchor.head)).decode("ascii")
            return History(
                "conflict",
                0,
                0,
                [
                    f"the Merkle root of the log's first {anchor.size} entries is {ours}; "
                    f"the checkpoint's is {theirs}"
                ],
            )
        last = entries[anchor.size - 1]["hash"] if anchor.size else GENESIS
        return _covered(entries, Checkpoint(anchor.size, last))
    return _covered(entries, Checkpoint(anchor.size, anchor.head))


def _call(entries: List[Dict[str, Any]], entry_hash: str, history: History) -> Call:
    found = disposition(entries, entry_hash, history)
    position = _position(entries, entry_hash) if history.status == "verified" else None
    if position is None:
        return Call(entry_hash, None, None, found.status, found.detail, False, None)
    return Call(
        entry_hash,
        position,
        entries[position].get("decision"),
        found.status,
        found.detail,
        position < history.through,
        _correction(entries, entry_hash, position),
    )


#: The call statuses that leave the call's final authorization unknown: never exit 0.
_UNSETTLED = ("provisional", "not_established")


def _exit_code(history: History, calls: Tuple[Call, ...]) -> int:
    """0 verified, and every call settled; 1 short, conflict or broken; 3 verified, and a
    call provisional or not established. (2 is the command's: a checkpoint it cannot read.)
    The checkpoint's status does not change it: it is named beside the result instead."""
    if history.status != "verified":
        return 1
    if any(call.status in _UNSETTLED for call in calls):
        return 3
    return 0


def check_log(path: str, anchor: Anchor, *, calls: Union[None, str, Sequence[str]] = None) -> Check:
    """Check the log at ``path`` against ``anchor`` and, for each hash in ``calls`` (one
    hash, or several), what that establishes for the call. The file is read once, strictly,
    as ``recusal audit verify`` reads it; every result comes from the entries of that one
    read. A file that cannot be read is ``broken``."""
    from . import __version__

    asked = () if calls is None else (calls,) if isinstance(calls, str) else tuple(calls)
    entries: List[Dict[str, Any]] = []
    try:
        read = _read_strict(path)
    except (OSError, UnicodeDecodeError) as exc:
        source = Source(path, None, None, None)
        history = History("broken", 0, 0, [_unreadable(path, exc)])
    else:
        held = len(read.entries) if read.intact else None
        source = Source(path, hashlib.sha256(read.data).hexdigest(), len(read.data), held)
        if read.intact:
            entries = read.entries
            history = _against(entries, anchor)
        else:
            history = History("broken", 0, 0, list(read.problems))
    found = tuple(_call(entries, h, history) for h in asked)
    return Check(
        RESULT_FORMAT,
        __version__,
        source,
        anchor,
        history,
        found,
        _exit_code(history, found),
    )
