"""Checking an audit log against a checkpoint: two results, never one green "verified".

A checkpoint is the head of the chain as someone other than the operator saw it (the 0.23
design): ``(count, last_hash)``, or a C2SP checkpoint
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
fails; no witness was required), ``witnessed`` (that, and every witness the reader required,
``--witness``, cosigned it: 0.23 ruling D-W1), ``witness_missing`` (a witness required has no
line under the key given for it), or ``signature_failed`` (a signature by a key given does not
verify: the checkpoint is refused whole, and the history is ``signature_failed`` too,
verifying nothing). Each signature line is named, with its algorithm, role and status
(:mod:`recusal._signing`), and so is each witness required (:class:`Required`). A key proves
who signed only if the reader obtained its full key string themselves. The exact-head
``verify(..., expected_head=...)`` in :mod:`recusal.audit` is unchanged.

How old a C2SP checkpoint is (:class:`Age`; 0.23 sign-off, blocker 4.4, and ruling D-F1) is
read from a signed time that verifies under a key the reader gave, against a clock that is
named (this computer's, or a time the caller gave), and the words say whose time it is: the
cosignature of each witness the reader required (``--witness``; the oldest of them, since all
have confirmed the checkpoint only as of then, unless one is dated ahead of the clock, which
establishes no age), or with none required, the log's own
signature, which the words call the operator's claim (sign-off, ruling 1: "The log's own
``0x06`` signature carries a timestamp from the operator's clock. It is the operator's
claim."). A freshness limit is the reader's to set (``--max-age``); none is set by
default ("no freshness limit configured"). With one, a checkpoint is ``fresh`` or
``overdue``; overdue still verifies the history, and freshness is not established (exit 2).
Where the history verified and the checkpoint is overdue, the first line says so (ruling
D-B1): it leads with OVERDUE, who cosigned the checkpoint of the entries covered, how old
that is and the limit, and the history's own line follows it unchanged
(:attr:`Check.headline`).

Where a witness the reader required (``--witness``) did not confirm the checkpoint, that
leads instead (ruling D-H1, applying D-W1): the first line says NOT WITNESSED
(``witness_missing``) or SIGNATURE FAILED (``signature_failed``), names each such witness, and
says what the entries are then checked against, the operator's own signature where its log's
signature verified; a history that verified follows as MATCHES CHECKPOINT, "match the
checkpoint the log's own key signed", never VERIFIED, which would read as the reader's own
verdict; and each call is ``not_established``, never ``allowed`` or ``refused``. The exit
codes are as before. The
deployment is the last part of an origin in the form recusal writes (D-S1,
``<domain>/recusal-audit/v1/<deployment>``); a checkpoint for another origin than the one
pinned is refused (:class:`OtherOrigin`)."""

import base64
import bisect
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union

from ._signing import ED25519, ML_DSA_44, Signature, check_note, read_keys
from .audit import _HEX64, GENESIS, _read_strict, verify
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
    "REQUIRED_STATUSES",
    "AGE_STATUSES",
    "AGE_SOURCES",
    "CLOCKS",
    "HEADLINE_STATUSES",
    "ExtensionLines",
    "NoSignature",
    "OtherOrigin",
    "NotAWitness",
    "Required",
    "Anchor",
    "Age",
    "NO_AGE",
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
ANCHOR_STATUSES = (
    "as_given",
    "not_checked",
    "authenticated",
    "witnessed",
    "witness_missing",
    "signature_failed",
)
#: What became of a witness the reader required (``--witness``): its cosignature verified
#: under the key given, failed, or is missing (no line by its name and key ID).
REQUIRED_STATUSES = ("verified", "failed", "missing")
#: How a checkpoint's age stands against a limit the reader set: none set, within it, or past
#: it (or no verified time shows it within it, or its signed time is ahead of the clock).
AGE_STATUSES = ("no_limit", "fresh", "overdue")
#: Whose signed time dates a checkpoint: the log's own signature (its operator's claim), or,
#: where the reader required witnesses, their cosignatures (0.23 ruling D-F1).
AGE_SOURCES = ("log", "witness")
#: The clock an age is read against: this computer's (``system``), or a time the caller gave.
CLOCKS = ("system", "given")
#: What the first line of a result leads with (:attr:`Check.headline`, the JSON's
#: ``headline``): ``witness_missing`` or ``signature_failed`` where a witness the reader
#: required did not confirm the checkpoint (0.23 ruling D-H1: "The JSON `headline` carries
#: "witness_missing" or "signature_failed""); else ``overdue`` where the history verified and
#: the checkpoint is past the limit the reader set (ruling D-B1: "when `--max-age` is exceeded,
#: the FIRST line must say OVERDUE"); else ``nothing_covered`` where the history verified
#: against a checkpoint of no entries while the log holds some, so that a pass is never read
#: over a log of which nothing is covered (0.23 sign-off review 2, section 6, item 3); and
#: otherwise the history's status. The history's own status is unchanged.
HEADLINE_STATUSES = HISTORY_STATUSES + ("witness_missing", "overdue", "nothing_covered")

#: The origin recusal writes (0.23 ruling D-S1): ``<domain>/recusal-audit/v1/<deployment>``.
_DEPLOYMENT = re.compile(r".+/recusal-audit/v1/([^/]+)")
_ORIGIN_FORM = "NAME/recusal-audit/v1/DEPLOYMENT"


def _deployment(origin: Optional[str]) -> Optional[str]:
    """The deployment ``origin`` names: its last part, where it has the form recusal writes;
    ``None`` for another origin, or none."""
    found = _DEPLOYMENT.fullmatch(origin) if origin is not None else None
    return found.group(1) if found else None


def _naming(origin: str) -> str:
    """An origin and the deployment it names, in words."""
    found = _deployment(origin)
    if found is None:
        return f"origin {origin} (no deployment: it is not in the form {_ORIGIN_FORM})"
    return f"origin {origin} (deployment {found})"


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


def _refuse_unless_one(count: Any, head: Any, *, genesis: bool) -> None:
    """Raise ``ValueError`` unless ``count`` is a whole number of entries and ``head`` is 64
    lowercase hex digits, as recusal writes a hash, and, where ``genesis``, unless a count of
    0 names the genesis hash. A checkpoint that is not one is refused, never read as a log in
    conflict with it: a well-formed wrong value can be a real disagreement, a malformed one
    cannot (0.23 sign-off, 4.7; sign-off review 2, B3; review 3, change 3)."""
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError(f"a checkpoint's count is a whole number of entries, not {count!r}")
    if not isinstance(head, str) or _HEX64.fullmatch(head) is None:
        raise ValueError(f"a checkpoint's hash is 64 lowercase hex digits, not {head!r}")
    if genesis and count == 0 and head != GENESIS:
        raise ValueError("a checkpoint of no entries names the genesis hash, 64 zeros")


def verify_through(entries: List[Dict[str, Any]], checkpoint: Checkpoint) -> History:
    """Check ``entries`` (a log, read from its file) against ``checkpoint``.

    The chain is checked first, as :func:`recusal.audit.verify` checks it: a broken chain is
    ``broken`` whatever the checkpoint. Then the entry at position ``count - 1`` must carry
    the checkpoint's hash: the chain makes every entry before it the one the checkpoint
    covers too. A log that stops before ``count`` is ``short``; one whose entry there
    differs is a ``conflict``. A checkpoint that is not one (a count that is not a whole
    number of entries, a hash that is not 64 lowercase hex digits, or a count of 0 with any
    hash but the genesis hash) describes no log and raises ``ValueError``."""
    count, last_hash = checkpoint
    _refuse_unless_one(count, last_hash, genesis=True)
    intact, problems = verify(entries)
    if not intact:
        return History("broken", 0, 0, list(problems))
    return _covered(entries, checkpoint)


def _covered(entries: List[Dict[str, Any]], checkpoint: Checkpoint) -> History:
    """:func:`verify_through` for entries whose chain has been verified. ``checkpoint`` is
    a chain checkpoint (a C2SP one arrives here as its size and the last entry's hash), so a
    count of 0 names the genesis hash. It refuses a checkpoint that is not one itself, by
    :func:`_refuse_unless_one`, the one rule, rather than trust its callers to: a caller
    that does not check first gets the same ``ValueError``, never a verified history
    (sign-off review 3, round 4)."""
    count, last_hash = checkpoint
    _refuse_unless_one(count, last_hash, genesis=True)
    held = len(entries)
    if held < count:
        return History(
            "short",
            0,
            0,
            [f"the log holds {held} entries; the checkpoint covers {count}"],
        )
    if count == 0:  # its hash is the genesis hash: refused above otherwise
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


class OtherOrigin(ValueError):
    """A C2SP checkpoint of another log than the origin pinned: it says nothing of the
    deployment asked about, so it is refused before anything is compared with it (0.23
    sign-off, section 6, item 8: "Present another deployment's log. Closed only if the
    verifier pins the origin"). ``origin`` is the checkpoint's, ``pinned`` the one given."""

    def __init__(self, origin: str, pinned: str) -> None:
        self.origin = origin
        self.pinned = pinned
        super().__init__(
            f"it is the checkpoint of {_naming(origin)}, not of {_naming(pinned)}, the origin "
            "you pinned: a checkpoint of another deployment verifies nothing here"
        )


class NotAWitness(ValueError):
    """A key required as a witness's that is named after the checkpoint's origin: the log's
    own key, the operator vouching for itself, which is no witness (0.23 ruling D-W1: "The
    log operator's own key is the operator vouching for itself; the customer's question is
    'did MY witness sign it'"). Or a key of type 0x01, an Ed25519 log signature, which C2SP
    gives the log alone ("This signature type only supports the log itself") and which
    carries no time, so it cannot date a checkpoint as a witness's cosignature does (0.23
    sign-off review 2, section 6, item 1)."""


class Required(NamedTuple):
    """A witness the reader required (``--witness``): its key ``name`` and ``key_id`` (8 hex
    digits), its ``status`` (one of :data:`REQUIRED_STATUSES`), and the ``time`` its
    cosignature carries (POSIX seconds) where it verified."""

    name: str
    key_id: str
    status: str
    time: Optional[int]


class Anchor(NamedTuple):
    """The checkpoint a log is checked against, as supplied. ``form`` is ``count_hash``
    (``COUNT:HASH``: ``head`` is the last entry's hash) or ``c2sp`` (a C2SP checkpoint:
    ``head`` is its Merkle root in hex, ``origin`` its log). ``status`` says what is known of
    who made it (one of :data:`ANCHOR_STATUSES`, as the module describes),
    ``signatures`` holds what each of its signature lines is (:class:`recusal._signing.
    Signature`), in the note's order, and ``required`` each witness the reader required
    (:class:`Required`), in the order given."""

    form: str
    size: int
    head: str
    origin: Optional[str]
    status: str
    signatures: Tuple[Signature, ...]
    required: Tuple[Required, ...] = ()

    @property
    def deployment(self) -> Optional[str]:
        """The deployment the origin names: its last part, where the origin has the form
        recusal writes (``<domain>/recusal-audit/v1/<deployment>``, 0.23 ruling D-S1);
        ``None`` for another origin, or none. Read from ``origin`` alone, so the two cannot
        disagree."""
        return _deployment(self.origin)

    @classmethod
    def count_hash(cls, size: int, head: str) -> "Anchor":
        """A ``COUNT:HASH`` checkpoint, taken as given. ``head`` is an entry's hash as recusal
        writes it, 64 lowercase hex digits, and the genesis hash where ``size`` is 0; anything
        else raises ``ValueError``, so that a mistyped checkpoint is never read as a log in
        conflict with it (0.23 sign-off, 4.7; sign-off review 2, B3)."""
        _refuse_unless_one(size, head, genesis=True)
        return cls("count_hash", size, head, None, "as_given", ())

    @classmethod
    def c2sp(
        cls,
        text: str,
        keys: Sequence[str] = (),
        *,
        origin: Optional[str] = None,
        witnesses: Sequence[str] = (),
    ) -> "Anchor":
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
        recusal writes none. ``origin``, where given, pins the log: a checkpoint of any other
        origin is refused with :class:`OtherOrigin`, before a signature is checked.

        ``witnesses`` are the verifier key strings of the witnesses the reader requires (0.23
        ruling D-W1): each is checked as a key given is, and each must have a cosignature
        that verifies under it, by its name and key ID, for the checkpoint to be
        ``witnessed``. A key named after the checkpoint's origin is the log's own and is
        refused with :class:`NotAWitness`, as is a key of type 0x01 (an Ed25519 log
        signature, never a cosignature)."""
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
        if origin is not None and head.origin != origin:
            raise OtherOrigin(head.origin, origin)
        wanted = list(read_keys(witnesses).values())
        for key in wanted:
            if key.name == head.origin:
                raise NotAWitness(
                    f"the key {key.name}+{key.key_id.hex()} is named after the checkpoint's "
                    "origin: it is the log's own key, the operator vouching for itself, not a "
                    "witness (give it with --key)"
                )
            if key.type == ED25519:
                raise NotAWitness(
                    f"the key {key.name}+{key.key_id.hex()} is of type 0x01, an Ed25519 log "
                    'signature, which "only supports the log itself" (C2SP tlog-checkpoint) and '
                    "carries no time: a witness cosigns with type 0x04 (Ed25519) or 0x06 "
                    "(ML-DSA-44)"
                )
        if (keys or wanted) and not lines:
            raise NoSignature("carries no signature, so no key given can check it")
        found = check_note(body, lines, [*keys, *witnesses])
        required = tuple(_required(key.name, key.key_id.hex(), found) for key in wanted)
        status = _anchor_status(found, required)
        return cls("c2sp", head.size, head.root.hex(), head.origin, status, found, required)


def _required(name: str, key_id: str, found: Tuple[Signature, ...]) -> Required:
    """What became of the witness ``name`` (key ID ``key_id``) the reader required: its line
    in ``found`` by that name and key ID, or ``missing``."""
    line = next((s for s in found if (s.name, s.key_id) == (name, key_id)), None)
    if line is None:
        return Required(name, key_id, "missing", None)
    return Required(name, key_id, line.status, line.time)


def _anchor_status(signatures: Tuple[Signature, ...], required: Tuple[Required, ...] = ()) -> str:
    """What the signatures of a checkpoint show of who made it (:data:`ANCHOR_STATUSES`).
    signed-note: "If a signature from a known key fails to verify, clients SHOULD reject the
    whole note"; recusal does. A witness required whose cosignature is missing makes it
    ``witness_missing``; one whose cosignature verifies still needs the log's own signature
    checked (``not_checked`` otherwise, 0.23 ruling D-A7); with both, ``witnessed``."""
    if not signatures:
        return "as_given"
    if any(s.status == "failed" for s in signatures):
        return "signature_failed"
    if any(r.status != "verified" for r in required):
        return "witness_missing"
    if not any(s.role == "log" and s.status == "verified" for s in signatures):
        return "not_checked"
    return "witnessed" if required else "authenticated"


class Age(NamedTuple):
    """How old a checkpoint is, and how that stands against the limit the reader set (0.23
    sign-off, 4.4; ruling D-F1). ``status`` is one of :data:`AGE_STATUSES`; ``source`` says
    whose signed time dates it (one of :data:`AGE_SOURCES`; ``None`` where no signed time
    verified under a key given), ``signer`` the key name that signed that time and ``signed``
    the time (POSIX seconds); ``limit`` is the limit in seconds (``None``: "no freshness limit
    configured"); ``clock`` (one of :data:`CLOCKS`) and ``now`` name the clock and its
    reading, read only where a signed time verified; ``seconds`` is the age, ``now`` less
    ``signed`` (below 0 where the signed time is ahead of the clock)."""

    status: str
    source: Optional[str]
    signer: Optional[str]
    signed: Optional[int]
    limit: Optional[int]
    clock: Optional[str]
    now: Optional[int]
    seconds: Optional[int]


#: The age of a checkpoint that carries no time and was given no limit (a ``COUNT:HASH``).
NO_AGE = Age("no_limit", None, None, None, None, None, None, None)


def _dated_by(anchor: "Anchor") -> Optional[Tuple[str, str, int]]:
    """Whose signed time dates ``anchor``, as ``(source, signer, time)``, or ``None``: where
    the reader required witnesses, the oldest of their verified cosignature times, and only
    where every one verified (tlog-cosignature: a cosignature "is also a statement that, as
    of the specified time, this is the" "largest consistent tree the cosigner has observed
    for the log"; all of them have said so only as of the oldest); else the newest time a
    verified log signature carries (an ML-DSA-44 line; an Ed25519 log line carries none). A
    checkpoint refused whole (``signature_failed``) is dated by nothing."""
    if anchor.status == "signature_failed":
        return None
    if anchor.required:
        cosigned = [r for r in anchor.required if r.status == "verified" and r.time is not None]
        if len(cosigned) != len(anchor.required):
            return None
        oldest = min(cosigned, key=lambda r: r.time or 0)
        assert oldest.time is not None
        return "witness", oldest.name, oldest.time
    logged = [
        s
        for s in anchor.signatures
        if s.role == "log" and s.status == "verified" and s.time is not None
    ]
    if not logged:
        return None
    newest = max(logged, key=lambda s: s.time or 0)
    assert newest.time is not None
    return "log", newest.name, newest.time


def _age(anchor: "Anchor", limit: Optional[int], now: Optional[float]) -> Age:
    """How old ``anchor`` is, against ``limit`` (seconds) and the clock (``now``, or this
    computer's where it is ``None``), as :class:`Age` describes, dated as :func:`_dated_by`
    says (0.23 ruling D-F1). With a limit, a checkpoint no verified time dates is
    ``overdue``: nothing shows it within the limit. So is one whose signed time is ahead of
    the clock: one of the two clocks is wrong, so no age is established, and no allowance is
    made (0.23 sign-off review 2, section 6, item 2). Where several witnesses are required,
    every one's cosignature must be within the limit: one dated ahead of the clock is the one
    judged and named, however recent the others (sign-off review 3, change 1), as the oldest
    is where none is ahead."""
    dated = _dated_by(anchor)
    if dated is None:
        status = "no_limit" if limit is None else "overdue"
        return Age(status, None, None, None, limit, None, None, None)
    source, signer, signed = dated
    clock, read = ("system", int(time.time())) if now is None else ("given", int(now))
    if source == "witness":  # every required cosignature verified and carries a time
        ahead = max(anchor.required, key=lambda r: r.time or 0)
        if ahead.time is not None and ahead.time > read:
            signer, signed = ahead.name, ahead.time
    seconds = read - signed
    if limit is None:
        status = "no_limit"
    else:
        status = "fresh" if 0 <= seconds <= limit else "overdue"
    return Age(status, source, signer, signed, limit, clock, read, seconds)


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
    ``recorded`` there, the disposition ``status`` and ``detail``, whether its place lies
    inside the checkpoint (``covered``: a place in the log, whoever made the checkpoint; it
    says nothing of a witness, which the checkpoint's status says: 0.23 sign-off review 2,
    B2), the position of the refusal that names it (``corrected_by``), and what of the
    entry's action may be shown beside it (``shown``: pairs of a field's name and its value
    as JSON text; see :data:`SHOWN_FIELDS`)."""

    hash: str
    position: Optional[int]
    recorded: Optional[str]
    status: str
    detail: str
    covered: bool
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
    "authenticated": "checked against a checkpoint you supplied with no witness required "
    "(--witness), so nothing shows a witness of yours saw it; its log's signature verifies "
    "under a key you gave",
    "witnessed": "checked against a checkpoint you supplied; every witness you required "
    "(--witness) cosigned it under the key you gave, and its log's signature verifies under a "
    "key you gave",
    "witness_missing": "checked against a checkpoint you supplied; a witness you required "
    "(--witness) has no cosignature on it under the key you gave, so it is not established "
    "that your witness saw it",
    "signature_failed": "a signature on the checkpoint you supplied does not verify under the "
    "key you gave for it, so the checkpoint is refused whole and nothing is verified",
}
#: A witness the reader required, by what became of it (:data:`REQUIRED_STATUSES`).
_REQUIRED_WORDS = {
    "verified": "cosigned it, verified under the key you gave",
    "failed": "its cosignature does not verify under the key you gave",
    "missing": "missing: the checkpoint carries no signature line by that name and key ID",
}
#: What the first line leads with where a witness the reader required did not confirm the
#: checkpoint (ruling D-H1), by the headline it gives.
_LEADS = {"witness_missing": "NOT WITNESSED", "signature_failed": "SIGNATURE FAILED"}
#: The history's label where it verified against a checkpoint that a witness the reader
#: required did not confirm (D-H1): never VERIFIED, which reads as the reader's own verdict.
_MATCHED = "MATCHES CHECKPOINT"
#: A witness the reader required that did not confirm the checkpoint, by what became of it.
_UNCONFIRMED_WORDS = {
    "missing": "has no cosignature on it under the key you gave (--witness)",
    "failed": "has a cosignature on it that does not verify under the key you gave (--witness)",
}
_EXIT_WORDS = {
    0: "the history verified, and no call listed is provisional or not established",
    1: "the history did not verify: short of the checkpoint, in conflict with it, or broken, "
    "or a signature on the checkpoint by a key you gave failed",
    2: "no checkpoint the command can read, or one it refuses, or a signed checkpoint whose "
    "log signature was not checked against a key you gave, or one a witness you required "
    "(--witness) did not cosign, or one past the limit you set (--max-age): freshness not "
    "established",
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
    "(--key), and that a witness of yours saw it, unless you required that witness "
    "(--witness): a checkpoint shows only what its source says. A key shows who signed only "
    "if you obtained its full key string yourself.",
    "How old the checkpoint is, beyond the signed time its age is measured from, which the "
    "words name: the log's own signature is its operator's claim. A recent time does not show "
    "that no newer checkpoint exists: that needs a source for the witness's latest state "
    "other than the checkpoint handed over.",
    "Records held back from your witness and left out of the log handed over: nothing shows "
    "them, not even the age. An operator that holds entries back can have your witness cosign "
    "the old head again, freshly, so a fresh cosignature shows your witness was asked "
    "recently, not that it was shown everything.",
    "A call's arguments: beside each call only its tool, the entry a refusal names, and what "
    "decided it (the recusal version and the policy digests recorded with the decision) are "
    "carried.",
)


def _anchor_words(anchor: "Anchor") -> str:
    """What is known of who made ``anchor``, in words: an authenticated checkpoint names the
    algorithm of each log signature that verified, and says so where none is post-quantum."""
    words = _ANCHOR_WORDS[anchor.status]
    if anchor.status in ("authenticated", "witnessed"):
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


def _plural(n: int, unit: str) -> str:
    return f"{n} {unit}" if n == 1 else f"{n} {unit}s"


def _duration(n: int) -> str:
    """``n`` seconds (0 or more) in words: seconds below a minute; minutes (and seconds) below
    two hours; days, hours, minutes and seconds past that, each with the exact seconds."""
    if n < 60:
        return _plural(n, "second")
    if n < 7200:
        parts = [_plural(n // 60, "minute")] + ([_plural(n % 60, "second")] if n % 60 else [])
    else:
        sizes = (("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1))
        parts, rest = [], n
        for unit, size in sizes:
            count, rest = divmod(rest, size)
            if count:
                parts.append(_plural(count, unit))
    return f"{' '.join(parts)} ({n} seconds)"


_CLOCK_WORDS = {"system": "this computer's clock", "given": "the time given"}
#: Whose signed time dates a checkpoint, in words (:data:`AGE_SOURCES`).
_SOURCE_WORDS = {
    "log": "in the log's own signature, its operator's claim",
    "witness": "in its cosignature",
}


def _entries_of(anchor: "Anchor") -> str:
    """The entries a C2SP checkpoint covers, in words."""
    return f"{_first(anchor.size)} ({_span(0, anchor.size)})"


def _undated(anchor: "Anchor") -> str:
    """Why no signed time dates a C2SP checkpoint (:func:`_dated_by` found none)."""
    if anchor.status == "signature_failed":
        return "the checkpoint is refused whole"
    if anchor.required:
        return "a witness you required (--witness) has no cosignature that verifies"
    return "no log signature with a time verifies under a key you gave"


def _confirmed_by(anchor: "Anchor", age: Age) -> str:
    """Which of the witnesses required dates the checkpoint, in words: the oldest
    cosignature, or, where one is dated ahead of the clock, that one (:func:`_age`)."""
    n = len(anchor.required)
    if n == 1:
        return "the witness you required"
    if age.seconds is not None and age.seconds < 0:
        return f"one of the {n} witnesses you required, its cosignature dated ahead of the clock"
    return f"the oldest cosignature of the {n} witnesses you required"


def _old(seconds: int, clock: Optional[str]) -> str:
    """An age, by the clock named: old, or ahead of the clock."""
    named = _CLOCK_WORDS.get(clock or "", "the clock")
    if seconds >= 0:
        return f"{_duration(seconds)} old by {named}"
    return f"{_duration(-seconds)} ahead of {named}"


def _age_words(age: Age, anchor: "Anchor") -> Optional[str]:
    """The age of a C2SP checkpoint, in words (0.23 sign-off, 4.4; ruling D-F1): whose signed
    time dates the entries it covers, that time, the age by the clock named, and the limit
    the reader set and whether the checkpoint is fresh or overdue, or "no freshness limit
    configured". ``None`` for a ``COUNT:HASH``, which carries no time."""
    if anchor.form != "c2sp":
        return None
    entries = _entries_of(anchor)
    if age.limit is None:
        limit = "no freshness limit configured"
    else:
        verdict = "fresh" if age.status == "fresh" else "OVERDUE, freshness not established"
        if age.status != "fresh" and age.seconds is not None and age.seconds < 0:
            verdict += ": a signed time ahead of the clock establishes no age"
        limit = f"the limit you set (--max-age), {_duration(age.limit)}: {verdict}"
    if age.source is None or age.signed is None or age.now is None or age.seconds is None:
        return f"age: no signed time dates {entries}: {_undated(anchor)}; {limit}"
    old = _old(age.seconds, age.clock)
    if age.source == "witness":
        said = f"{age.signer}, {_confirmed_by(anchor, age)}, cosigned the checkpoint of {entries}"
        said += f" at {_when(age.signed)} {_SOURCE_WORDS[age.source]}"
    else:
        said = f"{age.signer} signed {entries} at {_when(age.signed)}, {_SOURCE_WORDS[age.source]}"
    return f"age: {said}: {old}, which read {_when(age.now)}; {limit}"


def _overdue_words(age: Age, anchor: "Anchor") -> str:
    """The first line of a result whose history verified and whose checkpoint is past the
    limit the reader set (ruling D-B1), in the order of the decisive scenario (D-F1: "the
    witness confirmed through entry 100, age 61 minutes, customer limit 60 minutes,
    overdue"): who confirmed (or, with no witness required, signed) the entries covered, how
    old that is by the clock named, the limit, and that freshness is not established. The
    history is said on the line after it, in its own words."""
    entries = _entries_of(anchor)
    limit = f"the limit you set (--max-age), {_duration(age.limit or 0)}"
    if age.source is None or age.seconds is None:
        said = (
            f"no signed time dates {entries}: {_undated(anchor)}, so nothing shows the "
            f"checkpoint within {limit}"
        )
    else:
        if age.source == "witness":
            said = (
                f"{age.signer}, {_confirmed_by(anchor, age)}, cosigned the checkpoint of {entries}"
            )
        else:
            said = (
                f"{age.signer} signed {entries} in the log's own signature (its operator's claim)"
            )
        if age.seconds < 0:  # one of the two clocks is wrong: no age is established
            said += f", {_old(age.seconds, age.clock)}, so no age within {limit} is established"
        else:
            said += f", {_old(age.seconds, age.clock)}, past {limit}"
    return f"OVERDUE: {said}: freshness not established"


def _is_overdue(history: History, age: Age) -> bool:
    """Whether the first lines say OVERDUE (ruling D-B1): the history verified and the
    checkpoint is past the limit the reader set."""
    return history.status == "verified" and age.status == "overdue"


#: The history's label where it verified against a checkpoint that covers no entry of a log
#: that holds some: every word true, and none of it a pass.
_NOTHING_COVERED = "NOTHING COVERED"


def _covers_nothing(history: History) -> bool:
    """Whether the history verified against a checkpoint of no entries while the log holds
    some (0.23 sign-off review 2, section 6, item 3): the history's line then says NOTHING
    COVERED, never VERIFIED. An empty log against a checkpoint of no entries is VERIFIED."""
    return history.status == "verified" and history.through == 0 and history.unwitnessed > 0


def _required_words(r: Required) -> str:
    """One witness the reader required, in words: who, and what became of it."""
    line = f"witness required, {r.name}, key ID {r.key_id}: {_REQUIRED_WORDS[r.status]}"
    return line if r.time is None else f"{line}, {_when(r.time)}"


def _unconfirmed(anchor: "Anchor") -> Tuple[Required, ...]:
    """The witnesses the reader required (``--witness``) whose cosignature did not verify."""
    return tuple(r for r in anchor.required if r.status != "verified")


def _led_by(anchor: "Anchor") -> Optional[str]:
    """What the first line leads with where a witness the reader required did not confirm
    ``anchor`` (ruling D-H1): ``signature_failed`` where a signature on it failed, else
    ``witness_missing``; ``None`` where every witness required confirmed it, or none was."""
    if not _unconfirmed(anchor):
        return None
    return "signature_failed" if anchor.status == "signature_failed" else "witness_missing"


def _unconfirmed_reason(anchor: "Anchor") -> str:
    """Why nothing is established for a call where a witness the reader required did not
    confirm ``anchor`` (D-H1: "not established (no witness you required confirmed this
    checkpoint)"); "not every" where one of several did confirm it."""
    if len(_unconfirmed(anchor)) == len(anchor.required):
        return "no witness you required confirmed this checkpoint"
    return "not every witness you required confirmed this checkpoint"


def _logged(anchor: "Anchor") -> bool:
    """Whether a signature by the checkpoint's own log verifies under a key the reader gave."""
    return any(s.role == "log" and s.status == "verified" for s in anchor.signatures)


def _vouched(anchor: "Anchor") -> str:
    """What the entries of a checkpoint that a witness required did not confirm are checked
    against, in words: the signatures on it that verify under a key the reader gave, the
    log's own (the operator's) first."""
    said = ["the operator's own signature (the log's key)"] if _logged(anchor) else []
    names: List[str] = []
    for s in anchor.signatures:
        if s.role != "log" and s.status == "verified" and s.name not in names:
            names.append(s.name)
    said += [f"the cosignature of {name}" for name in names]
    if not said:
        return (
            "no signature on it verifies under a key you gave, so nothing shows who made the "
            "checkpoint the entries are checked against"
        )
    return "the entries are checked only against " + " and ".join(said)


def _witness_words(anchor: "Anchor") -> Optional[str]:
    """The first line where a witness the reader required did not confirm the checkpoint
    (ruling D-H1): NOT WITNESSED or SIGNATURE FAILED, why, each witness required that did not
    confirm it by name and key ID, and what the entries are checked against; where a signature
    failed, that the checkpoint is refused whole, so that no entry is checked at all."""
    led = _led_by(anchor)
    if led is None:
        return None
    reason = _unconfirmed_reason(anchor)
    who = ", and ".join(
        f"{r.name} (key ID {r.key_id}) {_UNCONFIRMED_WORDS[r.status]}" for r in _unconfirmed(anchor)
    )
    if led == "signature_failed":
        then = (
            "a signature on it fails under the key you gave for it, so the checkpoint is "
            "refused whole and no entry is checked against it"
        )
    else:
        then = _vouched(anchor)
    return f"{_LEADS[led]}: {reason}: {who}; {then}"


def _matching(anchor: "Anchor") -> str:
    """The checkpoint a history that verified matches, where a witness required did not
    confirm it (D-H1: "matches the checkpoint the log's own key signed")."""
    if _logged(anchor):
        return "the checkpoint the log's own key signed"
    return (
        "the checkpoint you supplied, on which no signature by its log verifies under a key "
        "you gave (--key)"
    )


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
    """What a check says, in its parts: :meth:`Check.lines` is ``witness`` (only where a
    witness the reader required did not confirm the checkpoint: the first line then says NOT
    WITNESSED or SIGNATURE FAILED, ``witness_label``; ruling D-H1), ``overdue`` (only where the
    history verified and the checkpoint is past the limit the reader set: that line says
    OVERDUE; ruling D-B1), ``history`` (the history beside the checkpoint's status), each
    problem (indented), ``checkpoint``, ``signatures`` (one line for each signature line of
    the checkpoint), ``required`` (one for each witness required), ``age`` and ``calls``, in
    that order, and the command prints those lines.
    ``label`` names the history, ``anchor`` what is known of the checkpoint, ``exit`` what
    the exit code means, and ``limits`` what a check does not cover; a page shows each part
    in its place."""

    label: str
    witness_label: Optional[str]
    witness: Optional[str]
    overdue: Optional[str]
    history: str
    anchor: str
    problems: Tuple[str, ...]
    checkpoint: Optional[str]
    signatures: Tuple[str, ...]
    required: Tuple[str, ...]
    age: Optional[str]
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
    age: Age = NO_AGE

    @property
    def headline(self) -> str:
        """What the first line leads with (:data:`HEADLINE_STATUSES`): ``witness_missing`` or
        ``signature_failed`` where a witness the reader required did not confirm the
        checkpoint, whatever the history (ruling D-H1: an operator-signed history never
        headlines as VERIFIED); else ``overdue`` where the history verified and the checkpoint
        is past the limit the reader set, so that a reader of the first line sees it (ruling
        D-B1); else ``nothing_covered`` where the history verified against a checkpoint of no
        entries while the log holds some; otherwise the history's status. A history that did
        not verify leads with its own status otherwise, as it exits 1 whatever the age. The
        exit code does not follow ``nothing_covered``: as for any history that verified, it is
        0 where no call listed is unsettled."""
        led = _led_by(self.anchor)
        if led is not None:
            return led
        if _is_overdue(self.history, self.age):
            return "overdue"
        if _covers_nothing(self.history):
            return "nothing_covered"
        return self.history.status

    def to_dict(self) -> Dict[str, Any]:
        """The JSON: every field, the calls as a list (one element for one call), and the
        ``headline`` the first line leads with."""
        history, anchor = self.history, self.anchor
        return {
            "format": self.format,
            "recusal_version": self.recusal_version,
            "headline": self.headline,
            "source": dict(self.source._asdict()),
            "anchor": {
                "form": anchor.form,
                "size": anchor.size,
                "head": anchor.head,
                "origin": anchor.origin,
                "deployment": anchor.deployment,
                "status": anchor.status,
                "signatures": [dict(s._asdict()) for s in anchor.signatures],
                "required": [dict(r._asdict()) for r in anchor.required],
            },
            "age": dict(self.age._asdict()),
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
        """The words, one line each: NOT WITNESSED or SIGNATURE FAILED first where a witness
        required did not confirm the checkpoint, then OVERDUE where the history verified past
        the limit, then the history beside the checkpoint's status, each problem, a C2SP
        checkpoint's origin, size, root and deployment, each of its signatures, each witness
        required, its age, then each call."""
        words = self.words()
        out = [line for line in (words.witness, words.overdue) if line is not None]
        out += [words.history] + [f"  {problem}" for problem in words.problems]
        if words.checkpoint is not None:
            out.append(words.checkpoint)
        out += list(words.signatures) + list(words.required)
        if words.age is not None:
            out.append(words.age)
        return out + list(words.calls)

    def words(self) -> Words:
        """Every word of this result, in its parts (:class:`Words`)."""
        history, anchor = self.history, self.anchor
        led = _led_by(anchor)
        label = _MATCHED if led is not None and history.status == "verified" else None
        if label is None and _covers_nothing(history):
            label = _NOTHING_COVERED
        if history.status == "verified":
            n, later = history.through, history.unwitnessed
            total = n + later
            first = f"the first {n} of {total} {'entry' if total == 1 else 'entries'}"
            if n:
                first += f" ({_span(0, n)})"
            if label is None:
                first = f"VERIFIED: {first}"
            elif label == _NOTHING_COVERED:  # every word true, and none of it a pass
                first = f"{label}: {first}"
            else:  # D-H1: what it matches, never the reader's own verdict
                verb = "matches" if n == 1 else "match"
                first = f"{label}: {first} {verb} {_matching(anchor)}"
            if later:
                noun = "entry" if later == 1 else "entries"
                first += f"; {later} later {noun} ({_span(n, n + later)}) unwitnessed"
        else:
            first = f"{_LABELS[history.status]}: nothing verified"
        checkpoint = None
        if anchor.form == "c2sp":
            root = base64.b64encode(bytes.fromhex(anchor.head)).decode("ascii")
            deployment = anchor.deployment
            named = (
                f"deployment {deployment}"
                if deployment is not None
                else f"no deployment (the origin is not in the form {_ORIGIN_FORM})"
            )
            checkpoint = (
                f"checkpoint: C2SP, origin {anchor.origin}, size {anchor.size}, root {root}, "
                f"{named}"
            )
        said = _anchor_words(anchor)
        return Words(
            label or _LABELS[history.status],
            None if led is None else _LEADS[led],
            _witness_words(anchor),
            _overdue_words(self.age, anchor) if _is_overdue(history, self.age) else None,
            f"{first}; checkpoint {anchor.status} ({said})",
            said,
            tuple(history.problems),
            checkpoint,
            tuple(_signature_words(s) for s in anchor.signatures),
            tuple(_required_words(r) for r in anchor.required),
            _age_words(self.age, anchor),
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


def _call(
    entries: List[Dict[str, Any]],
    book: _Book,
    entry_hash: str,
    history: History,
    unconfirmed: Optional[str] = None,
) -> Call:
    """What the check establishes for the call whose entry has ``entry_hash``. Where a
    witness the reader required did not confirm the checkpoint, ``unconfirmed`` says so, and
    the call is ``not_established`` for that reason, never ``allowed`` or ``refused`` (ruling
    D-H1); where it would be not established anyway, its own reason follows."""
    if history.status != "verified":
        detail = _NOT_VERIFIED if unconfirmed is None else f"{unconfirmed}, and {_NOT_VERIFIED}"
        return Call(entry_hash, None, None, "not_established", detail, False, None, ())
    found, position, correction = _dispose(entries, book, entry_hash, history.through)
    if unconfirmed is not None:
        also = f", and {found.detail}" if found.status == "not_established" else ""
        found = Disposition("not_established", unconfirmed + also)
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
#: The checkpoint statuses that leave who saw it not established: exit 2.
_NOT_ESTABLISHED = ("not_checked", "witness_missing")


def _exit_code(history: History, anchor: Anchor, age: Age, calls: Tuple[Call, ...]) -> int:
    """1 short, conflict, broken or signature_failed; else 2 where the checkpoint is
    ``not_checked`` (signed, but its log's signature was not checked against a key given:
    0.23 ruling D-A7, item 1), ``witness_missing`` (ruling D-W1: "exit 2 (not established)")
    or ``overdue`` (ruling D-F1: "overdue still authenticates the prefix, and exits 2
    (freshness not established)"); else 3 where a call is provisional or not established;
    else 0. (The command also exits 2 for a checkpoint it cannot read.) An ``as_given``
    checkpoint exits as an authenticated one does; its status is named beside the result."""
    if history.status != "verified":
        return 1
    if anchor.status in _NOT_ESTABLISHED or age.status == "overdue":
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
    max_age: Optional[int] = None,
    now: Optional[float] = None,
) -> Check:
    """Check the log at ``path`` against ``anchor`` and, for each hash in ``calls`` (one
    hash, or several), what that establishes for the call; ``covered`` asks it instead of
    every entry the checkpoint covers, in order (none where the history did not verify). The
    file is read once, strictly, as ``recusal audit verify`` reads it; every result comes
    from the entries of that one read, in one pass however many calls are asked. A file that
    cannot be read is ``broken``. The result names the log by its file name and SHA-256 only
    (:class:`Source`), and no word of it carries the path.

    ``max_age`` (seconds, above 0) is the freshness limit for a C2SP checkpoint (:class:`Age`);
    a ``COUNT:HASH`` carries no time, so a limit for one raises ``ValueError``. ``now`` (POSIX
    seconds) is the time to read the age against, named ``given``; without it this
    computer's clock is read, named ``system``, and only where a signed time verified.

    An ``anchor`` whose size is not a whole number of entries, or whose head is not 64
    lowercase hex digits (or, for a ``COUNT:HASH``, a size of 0 with any hash but the
    genesis hash), raises ``ValueError`` before the log is read, as
    :meth:`Anchor.count_hash` does: an anchor built directly is held to the same form."""
    from . import __version__

    if covered and calls is not None:
        raise ValueError("give calls or covered, not both")
    # an Anchor built directly, not through count_hash or c2sp, is held to the same form
    _refuse_unless_one(anchor.size, anchor.head, genesis=anchor.form == "count_hash")
    if max_age is not None:
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age <= 0:
            raise ValueError(
                f"a freshness limit is a whole number of seconds above 0, not {max_age!r}"
            )
        if anchor.form != "c2sp":
            raise ValueError(
                "a COUNT:HASH checkpoint carries no time, so no age limit applies to it"
            )
    age = _age(anchor, max_age, now) if anchor.form == "c2sp" else NO_AGE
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
    reason = None if _led_by(anchor) is None else _unconfirmed_reason(anchor)
    found = tuple(_call(entries, book, h, history, reason) for h in asked)
    return Check(
        RESULT_FORMAT,
        __version__,
        source,
        anchor,
        history,
        found,
        _exit_code(history, anchor, age, found),
        age,
    )
