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
  ``superseded`` (a permit that a later refusal inside the prefix names), ``provisional``
  (that refusal lies past the checkpoint: unwitnessed, so the final authorization is not
  established),
  ``not_established`` (the call lies past the checkpoint, is not in the log, or the history
  did not verify).

One numbering in every message (0.23 sign-off, 4.6): a count is "N entries", a place in the
log is "seq K", the entry's own zero-based ``seq``; no message says "entry K".

:func:`check_log` is the one place both are computed for a log file: it reads the file once,
strictly, and returns one :class:`Check`, which the CLI renders as words
(:meth:`Check.lines`) or JSON (:meth:`Check.to_dict`), and ``recusal._audit_html`` as one
offline page; none of them computes anything. Every word of a result is written here
(:meth:`Check.words`), so no rendering owns a word.

Who made a checkpoint is said beside every result (:class:`Anchor`'s ``status``):
``as_given`` (no signature: taken as supplied), ``not_checked`` (it carries signatures, but
none by its log was checked against a key the reader gave), ``authenticated`` (the log's
signature verifies under a full key string the reader gave, and no signature by a key given
fails), or ``signature_failed`` (a signature by a key given does not verify: the checkpoint is
refused whole, and the history is ``signature_failed`` too, verifying nothing). Each signature
line is named, with its algorithm, role and status (:mod:`recusal._signing`). A key proves
who signed only if the reader obtained its full key string themselves. The exact-head
``verify(..., expected_head=...)`` in :mod:`recusal.audit` is unchanged."""

import base64
import bisect
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

from ._signing import ML_DSA_44, Signature, check_note
from .audit import GENESIS, _read_strict, verify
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
    "NoSignature",
    "Anchor",
    "Source",
    "Call",
    "SHOWN_FIELDS",
    "Words",
    "Check",
    "check_log",
]

#: The version of :meth:`Check.to_dict`'s shape; a reader of saved results checks it.
RESULT_FORMAT = 1
HISTORY_STATUSES = ("verified", "short", "conflict", "broken", "signature_failed")
CALL_STATUSES = ("allowed", "refused", "retry", "superseded", "provisional", "not_established")
ANCHOR_FORMS = ("count_hash", "c2sp")
ANCHOR_STATUSES = ("as_given", "not_checked", "authenticated", "signature_failed")


class Checkpoint(NamedTuple):
    """The head of a chain as a witness saw it: ``length`` entries, the last one's hash
    (``GENESIS`` for none)."""

    length: int
    last_hash: str


class History(NamedTuple):
    """How much of a log a checkpoint covers. ``through`` is the number of entries
    independently verified where ``status`` is ``verified``, and 0 otherwise: a ``short``
    history verifies nothing, nor does one checked against a checkpoint whose signature
    failed (``signature_failed``). ``unwitnessed`` counts the entries after them;
    ``problems`` says why where the status is not ``verified``."""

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

    A refusal that names a permit (``action.supersedes_hash``, as the hooks write after a
    permit whose record could not be completed) supersedes it: inside the verified prefix
    that is ``superseded``; past it, ``provisional``, since the correction is unwitnessed. A
    refusal or retry that a later refusal names stays ``refused`` or ``retry`` (0.23 sign-off,
    4.8).
    ``allowed``, ``refused`` and ``retry`` name where the checkpoint ends (0.23 sign-off,
    4.2): a correction recorded after it, or held back from the log handed over, would not
    appear here."""
    if isinstance(through, History):
        if through.status != "verified":
            return Disposition("not_established", _NOT_VERIFIED)
        count = through.through
    else:
        count = through
    return _dispose(entries, _book(entries), entry_hash, count)[0]


_NOT_VERIFIED = "the history did not verify"


class _Book(NamedTuple):
    """One pass over a log: where each hash first appears, and the positions of the refusals
    that name each entry (``action.supersedes_hash``), in order. Judging every call of a log
    is then linear, not one scan of the log per call."""

    positions: Dict[str, int]
    corrections: Dict[str, List[int]]


def _book(entries: List[Dict[str, Any]]) -> _Book:
    positions: Dict[str, int] = {}
    corrections: Dict[str, List[int]] = {}
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        own = entry.get("hash")
        if isinstance(own, str):
            positions.setdefault(own, i)
        action = entry.get("action")
        named = action.get("supersedes_hash") if isinstance(action, dict) else None
        if isinstance(named, str) and entry.get("decision") == "FAIL":
            corrections.setdefault(named, []).append(i)
    return _Book(positions, corrections)


def _correction(book: _Book, entry_hash: str, after: int) -> Optional[int]:
    """The first refusal after ``after`` that names the entry by its hash."""
    later = book.corrections.get(entry_hash, [])
    i = bisect.bisect_right(later, after)
    return later[i] if i < len(later) else None


def _dispose(
    entries: List[Dict[str, Any]], book: _Book, entry_hash: str, count: int
) -> Tuple[Disposition, Optional[int], Optional[int]]:
    """:func:`disposition` over a verified prefix of ``count`` entries, with the call's
    position and the refusal that supersedes it (``None`` where there is none).

    Only a permit is superseded (0.23 sign-off, 4.8): the hooks name an entry in a refusal
    after a permit whose record could not be completed, so ``superseded`` and ``provisional``
    apply where the entry's decision is PASS alone. A refusal or a retry that a later refusal
    names stays ``refused`` or ``retry``."""
    position = book.positions.get(entry_hash)
    if position is None:
        return Disposition("not_established", "no entry in this log has that hash"), None, None
    decision = entries[position].get("decision")
    correction = _correction(book, entry_hash, position) if decision == "PASS" else None
    found = _decide(decision, position, correction, count)
    return found, position, correction


def _decide(decision: Any, position: int, correction: Optional[int], count: int) -> Disposition:
    """The disposition of the call at ``position``, recorded as ``decision``, that the
    refusal at ``correction`` names, against a checkpoint over ``count`` entries."""
    if position >= count:
        return Disposition(
            "not_established",
            f"the call is seq {position}, past the checkpoint, which covers {_span(0, count)}",
        )
    if correction is not None and correction < count:
        return Disposition(
            "superseded",
            f"seq {correction}, inside the checkpoint, refuses it and names it",
        )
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


class NoSignature(ValueError):
    """Keys were given to check a C2SP checkpoint that carries no signature: nothing could be
    checked, so nothing is shown as if it were."""


class Anchor(NamedTuple):
    """The checkpoint a log is checked against, as supplied. ``form`` is ``count_hash``
    (``COUNT:HASH``: ``head`` is the last entry's hash) or ``c2sp`` (a C2SP checkpoint:
    ``head`` is its Merkle root in hex, ``origin`` its log). ``status`` says what is known of
    who made it (one of :data:`ANCHOR_STATUSES`, as the module describes), and
    ``signatures`` holds what each of its signature lines is (:class:`recusal._signing.
    Signature`), in the note's order."""

    form: str
    size: int
    head: str
    origin: Optional[str]
    status: str
    signatures: Tuple[Signature, ...]

    @classmethod
    def count_hash(cls, size: int, head: str) -> "Anchor":
        """A ``COUNT:HASH`` checkpoint, taken as given."""
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValueError(f"a checkpoint's count is a whole number of entries, not {size!r}")
        return cls("count_hash", size, head, None, "as_given", ())

    @classmethod
    def c2sp(cls, text: str, keys: Sequence[str] = ()) -> "Anchor":
        """A C2SP checkpoint (c2sp.org/tlog-checkpoint) as text: its body alone, or the signed
        note (the body, an empty line, then signature lines in the form signed-note sets),
        its signatures checked against ``keys``, verifier key strings
        (:func:`recusal._signing.check_note`). ``cryptography`` is needed only where a line
        is by a key given; without it that raises :class:`recusal._signing.
        SigningUnavailable`. Keys given for a checkpoint with no signature raise
        :class:`NoSignature`; anything that is not a checkpoint raises ``ValueError``,
        including a byte order mark or a control character other than a newline (a carriage
        return, say), which signed-note forbids.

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
        body, lines = split_note(text) if "\n\n" in text else (text, ())
        head = parse_checkpoint(body)
        if head.extensions:
            raise ExtensionLines(head.extensions)
        if keys and not lines:
            raise NoSignature("carries no signature, so no key given can check it")
        found = check_note(body, lines, keys)
        return cls("c2sp", head.size, head.root.hex(), head.origin, _anchor_status(found), found)


def _anchor_status(signatures: Tuple[Signature, ...]) -> str:
    """What the signatures of a checkpoint show of who made it (:data:`ANCHOR_STATUSES`).
    signed-note: "If a signature from a known key fails to verify, clients SHOULD reject the
    whole note"; recusal does."""
    if not signatures:
        return "as_given"
    if any(s.status == "failed" for s in signatures):
        return "signature_failed"
    if any(s.role == "log" and s.status == "verified" for s in signatures):
        return "authenticated"
    return "not_checked"


class Source(NamedTuple):
    """The bytes that were judged: the log's file name, their SHA-256 and size (``None`` where
    the file could not be read), and the entries they hold (``None`` where the log is
    broken). The name is the last part of the path given, never its folders: a result sent to
    an auditor names the log by its file name and SHA-256 and does not show where the
    operator keeps it (D-V1, 2026-12-13)."""

    name: str
    sha256: Optional[str]
    size: Optional[int]
    entries: Optional[int]


class Call(NamedTuple):
    """What the check establishes for one call: its entry ``hash``, ``position`` in the log
    (``None`` where no entry has it, or the history did not verify), the decision
    ``recorded`` there, the disposition ``status`` and ``detail``, whether the checkpoint
    covers it (``witnessed``), the position of the refusal that names it
    (``corrected_by``), and what of the entry's action may be shown beside it (``shown``:
    pairs of a field's name and its value as JSON text; see :data:`SHOWN_FIELDS`)."""

    hash: str
    position: Optional[int]
    recorded: Optional[str]
    status: str
    detail: str
    witnessed: bool
    corrected_by: Optional[int]
    shown: Tuple[Tuple[str, str], ...]


#: What of an entry's action a check carries beside a call, and so all a page or the JSON shows
#: of it: the tool, the entry a refusal names, and the identity of what decided, recorded with
#: the decision (the ``action.control`` fields ``recusal._adjudicate`` alone writes). Never
#: the call's arguments. A field is added here, or nowhere.
SHOWN_FIELDS = (
    "tool",
    "supersedes_hash",
    "control.recusal_version",
    "control.manifest_sha256",
    "control.settings_sha256",
    "control.settings_sources",
    "control.settings_entries",
)


def _shown(entry: Dict[str, Any]) -> Tuple[Tuple[str, str], ...]:
    action = entry.get("action")
    if not isinstance(action, dict):
        return ()
    out = []
    for name in SHOWN_FIELDS:
        holder: Any = action
        *within, key = name.split(".")
        for part in within:
            holder = holder.get(part) if isinstance(holder, dict) else None
        value = holder.get(key) if isinstance(holder, dict) else None
        if value is not None:
            out.append((name, json.dumps(value, ensure_ascii=True, sort_keys=True)))
    return tuple(out)


_LABELS = {
    "verified": "VERIFIED",
    "short": "SHORT OF CHECKPOINT",
    "conflict": "CONFLICT",
    "broken": "BROKEN",
    "signature_failed": "SIGNATURE FAILED",
}
_ANCHOR_WORDS = {
    "as_given": "checked against a checkpoint you supplied; it carries no signature, so nothing "
    "shows who made it",
    "not_checked": "checked against a checkpoint you supplied; it carries signatures, but none "
    "by its log was checked against a key you gave (--key), so nothing shows who made it",
    "authenticated": "checked against a checkpoint you supplied; its log's signature verifies "
    "under a key you gave",
    "signature_failed": "a signature on the checkpoint you supplied does not verify under the "
    "key you gave for it, so the checkpoint is refused whole and nothing is verified",
}
_EXIT_WORDS = {
    0: "the history verified, and no call listed is provisional or not established",
    1: "the history did not verify: short of the checkpoint, in conflict with it, or broken, "
    "or a signature on the checkpoint by a key you gave failed",
    2: "no checkpoint the command can read, or one it refuses, or a signed checkpoint whose "
    "log signature was not checked against a key you gave",
    3: "the history verified, and a call listed is provisional or not established",
}
#: What a check does not cover, said beside every result a page shows.
_LIMITS = (
    "Whether a call ran: allowed means the gate let it through and Recusal deferred to the "
    "host, not that the call ran.",
    "Anything recorded after the checkpoint: later entries are counted as unwitnessed, never "
    "verified, and nothing is established for a call among them.",
    "An entry left out of the log handed over: an entry cut from after the checkpoint cannot "
    "be seen, which is why the words for each call end at the checkpoint.",
    "Who made the checkpoint, unless its log's signature verifies under a key you gave "
    "(--key): a checkpoint shows only what its source says. A key shows who signed only if "
    "you obtained its full key string yourself.",
    "How old the checkpoint is: a signature's time is shown as its signer wrote it; this "
    "release compares it with no clock and sets no age limit.",
    "A call's arguments: beside each call only its tool, the entry a refusal names, and what "
    "decided it (the recusal version and the policy digests recorded with the decision) are "
    "carried.",
)


def _anchor_words(anchor: "Anchor") -> str:
    """What is known of who made ``anchor``, in words: an authenticated checkpoint names the
    algorithm of each log signature that verified, and says so where none is post-quantum."""
    words = _ANCHOR_WORDS[anchor.status]
    if anchor.status == "authenticated":
        good = [s for s in anchor.signatures if s.role == "log" and s.status == "verified"]
        names = sorted({s.algorithm for s in good})
        words += f" ({', '.join(names)})"
        if not any(s.type == ML_DSA_44 for s in good):
            words += "; Ed25519 only: a classical signature, not a post-quantum one"
    return words


def _when(seconds: int) -> str:
    """A signature's time, as POSIX seconds and in UTC."""
    try:
        shown = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return f"time {seconds} (past any calendar date)"
    return f"time {seconds} ({shown})"


def _signature_words(s: Signature) -> str:
    """One signature line of the checkpoint, in words: who, with what, in what role, and its
    status; a time where it verified and its type carries one."""
    line = f"signature by {s.name}, key ID {s.key_id}: {s.algorithm}, {s.role}, {s.status}"
    return line if s.time is None else f"{line}, {_when(s.time)}"


def _failed(signatures: Tuple[Signature, ...]) -> List[str]:
    """Why a checkpoint whose signature failed verifies nothing: each failed line, named."""
    return [
        f"the {s.role} signature by {s.name} (key ID {s.key_id}, {s.algorithm}) does not "
        "verify under the key you gave for it: the checkpoint is refused whole, and no entry "
        "is compared with it"
        for s in signatures
        if s.status == "failed"
    ]


class Words(NamedTuple):
    """What a check says, in its parts: :meth:`Check.lines` is ``headline``, each problem
    (indented), ``checkpoint``, ``signatures`` (one line for each signature line of the
    checkpoint) and ``calls``, in that order, and the command prints those lines. ``label``
    names the history, ``anchor`` what is known of the checkpoint, ``exit`` what the exit
    code means, and ``limits`` what a check does not cover; a page shows each part in its
    place."""

    label: str
    headline: str
    anchor: str
    problems: Tuple[str, ...]
    checkpoint: Optional[str]
    signatures: Tuple[str, ...]
    calls: Tuple[str, ...]
    exit: str
    limits: Tuple[str, ...]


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
                "signatures": [dict(s._asdict()) for s in anchor.signatures],
            },
            "status": history.status,
            "through": history.through,
            "entries": self.source.entries,
            "unwitnessed": history.unwitnessed,
            "problems": list(history.problems),
            "calls": [
                dict(
                    call._replace(shown=())._asdict(),
                    shown={name: json.loads(text) for name, text in call.shown},
                )
                for call in self.calls
            ],
            "exit_code": self.exit_code,
        }

    def lines(self) -> List[str]:
        """The words, one line each: the history beside the checkpoint's status, each
        problem, a C2SP checkpoint's origin, size and root, each of its signatures, then each
        call."""
        words = self.words()
        out = [words.headline] + [f"  {problem}" for problem in words.problems]
        if words.checkpoint is not None:
            out.append(words.checkpoint)
        return out + list(words.signatures) + list(words.calls)

    def words(self) -> Words:
        """Every word of this result, in its parts (:class:`Words`)."""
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
            first = f"{_LABELS[history.status]}: nothing verified"
        checkpoint = None
        if anchor.form == "c2sp":
            root = base64.b64encode(bytes.fromhex(anchor.head)).decode("ascii")
            checkpoint = (
                f"checkpoint: C2SP, origin {anchor.origin}, size {anchor.size}, root {root}"
            )
        said = _anchor_words(anchor)
        return Words(
            _LABELS[history.status],
            f"{first}; checkpoint {anchor.status} ({said})",
            said,
            tuple(history.problems),
            checkpoint,
            tuple(_signature_words(s) for s in anchor.signatures),
            tuple(f"call {c.hash}: {c.status}: {c.detail}" for c in self.calls),
            _EXIT_WORDS.get(self.exit_code, "not an exit code recusal audit check gives"),
            _LIMITS,
        )


def _against(entries: List[Dict[str, Any]], anchor: Anchor) -> History:
    """The history of verified ``entries`` against ``anchor``. A checkpoint whose signature
    failed is compared with nothing: ``signature_failed``, each failed line named. A C2SP
    checkpoint matches where the Merkle root of the log's first ``size`` entries is its root;
    it then stands for the chain checkpoint at that size."""
    if anchor.status == "signature_failed":
        return History("signature_failed", 0, 0, _failed(anchor.signatures))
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


def _call(entries: List[Dict[str, Any]], book: _Book, entry_hash: str, history: History) -> Call:
    if history.status != "verified":
        return Call(entry_hash, None, None, "not_established", _NOT_VERIFIED, False, None, ())
    found, position, correction = _dispose(entries, book, entry_hash, history.through)
    if position is None:
        return Call(entry_hash, None, None, found.status, found.detail, False, None, ())
    entry = entries[position]
    return Call(
        entry_hash,
        position,
        entry.get("decision"),
        found.status,
        found.detail,
        position < history.through,
        correction,
        _shown(entry),
    )


def _unreadable(name: str, exc: BaseException) -> str:
    """Why a log that could not be read is not an intact log, naming it by its file ``name``
    alone: an operating system's message would carry the whole path, so only its reason is
    kept (``strerror``)."""
    if isinstance(exc, FileNotFoundError):
        return f"no audit log named {name!r}: a missing log is not an intact log"
    if isinstance(exc, OSError):
        return f"cannot read the audit log {name!r}: {exc.strerror or type(exc).__name__}"
    return f"cannot read the audit log {name!r}: {exc}"  # UnicodeDecodeError names no path


#: The call statuses that leave the call's final authorization unknown: never exit 0.
_UNSETTLED = ("provisional", "not_established")


def _exit_code(history: History, anchor: Anchor, calls: Tuple[Call, ...]) -> int:
    """1 short, conflict, broken or signature_failed; else 2 where the checkpoint is
    ``not_checked`` (signed, but its log's signature was not checked against a key given:
    0.23 ruling D-A7, item 1); else 3 where a call is provisional or not established; else 0.
    (The command also exits 2 for a checkpoint it cannot read.) An ``as_given`` checkpoint
    exits as an authenticated one does; its status is named beside the result."""
    if history.status != "verified":
        return 1
    if anchor.status == "not_checked":
        return 2
    if any(call.status in _UNSETTLED for call in calls):
        return 3
    return 0


def check_log(
    path: str,
    anchor: Anchor,
    *,
    calls: Union[None, str, Sequence[str]] = None,
    covered: bool = False,
) -> Check:
    """Check the log at ``path`` against ``anchor`` and, for each hash in ``calls`` (one
    hash, or several), what that establishes for the call; ``covered`` asks it instead of
    every entry the checkpoint covers, in order (none where the history did not verify). The
    file is read once, strictly, as ``recusal audit verify`` reads it; every result comes
    from the entries of that one read, in one pass however many calls are asked. A file that
    cannot be read is ``broken``. The result names the log by its file name and SHA-256 only
    (:class:`Source`), and no word of it carries the path."""
    from . import __version__

    if covered and calls is not None:
        raise ValueError("give calls or covered, not both")
    entries: List[Dict[str, Any]] = []
    name = os.path.basename(os.path.normpath(path))
    try:
        read = _read_strict(path)
    except (OSError, UnicodeDecodeError) as exc:
        source = Source(name, None, None, None)
        history = History("broken", 0, 0, [_unreadable(name, exc)])
    else:
        held = len(read.entries) if read.intact else None
        source = Source(name, hashlib.sha256(read.data).hexdigest(), len(read.data), held)
        if read.intact:
            entries = read.entries
            history = _against(entries, anchor)
        else:
            history = History("broken", 0, 0, list(read.problems))
    if covered:
        count = history.through if history.status == "verified" else 0
        asked: Tuple[str, ...] = tuple(entry["hash"] for entry in entries[:count])
    else:
        asked = () if calls is None else (calls,) if isinstance(calls, str) else tuple(calls)
    book = _book(entries) if asked else _Book({}, {})
    found = tuple(_call(entries, book, h, history) for h in asked)
    return Check(
        RESULT_FORMAT,
        __version__,
        source,
        anchor,
        history,
        found,
        _exit_code(history, anchor, found),
    )
