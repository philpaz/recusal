"""Checking an audit log against a checkpoint: two results, never one green "verified".

A checkpoint is ``(count, last_hash)``: the head of the chain as someone other than the
operator saw it (0.23 design, `_internal/recusal-023-design-2026-12-12.md`). Checking a log
against one answers two separate questions.

- **History** (:func:`verify_through`): how much of this log the checkpoint covers.
  ``verified`` through N, with any later entries counted as unwitnessed, never verified;
  ``short`` where the log stops before the checkpoint (an older, internally valid history);
  ``conflict`` where an entry at or below the checkpoint is not the one it covers;
  ``broken`` where the chain itself does not verify.
- **Disposition** (:func:`disposition`): what the verified prefix establishes for one call.
  ``allowed`` (the gate let it through: Recusal deferred to the host, not that it ran),
  ``refused``, ``retry``, ``superseded`` (a later refusal inside the prefix names it),
  ``provisional`` (that refusal lies past the checkpoint: unwitnessed, so the final
  authorization is not established), ``not_established`` (the call lies past the
  checkpoint, or is not in the log).

What this does not do: check who signed a checkpoint, or that it came from anyone but the
operator. Those belong to the witness and its trust material; this module takes a
checkpoint as given and says exactly what it covers. The exact-head ``verify(...,
expected_head=...)`` in :mod:`recusal.audit` is unchanged."""

from typing import Any, Dict, List, NamedTuple, Optional

from .audit import GENESIS, load, verify, verify_file

__all__ = [
    "Checkpoint",
    "History",
    "Disposition",
    "verify_through",
    "check_file",
    "disposition",
]


class Checkpoint(NamedTuple):
    """The head of a chain as a witness saw it: ``length`` entries, the last one's hash
    (``GENESIS`` for none)."""

    length: int
    last_hash: str


class History(NamedTuple):
    """How much of a log a checkpoint covers. ``through`` is the number of entries
    independently verified where ``status`` is ``verified`` (where it is ``short``, the
    entries the log holds; otherwise 0); ``unwitnessed`` the entries after them; ``problems`` says why where the status is not ``verified``."""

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
    count, last_hash = checkpoint
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError(f"a checkpoint's count is a whole number of entries, not {count!r}")
    intact, problems = verify(entries)
    if not intact:
        return History("broken", 0, 0, list(problems))
    held = len(entries)
    if held < count:
        return History(
            "short",
            held,
            0,
            [f"the log holds {held} entries; the checkpoint covers {count}"],
        )
    if count == 0:
        if last_hash != GENESIS:
            return History("conflict", 0, 0, ["an empty checkpoint must name the genesis hash"])
        return History("verified", 0, held, [])
    entry = entries[count - 1]
    if entry.get("hash") != last_hash:
        return History(
            "conflict",
            0,
            0,
            [f"entry {count - 1} is not the entry the checkpoint covers (its hash differs)"],
        )
    return History("verified", count, held - count, [])


def check_file(path: str, checkpoint: Checkpoint) -> History:
    """:func:`verify_through` for the log at ``path``, read **strictly** first, as
    ``recusal audit verify`` reads it: a missing file or a nonblank line that does not
    parse is ``broken``, never skipped. The entries are then read for the comparison, and
    the chain is checked again on what was read."""
    intact, problems = verify_file(path)
    if not intact:
        return History("broken", 0, 0, list(problems))
    return verify_through(load(path), checkpoint)


def disposition(entries: List[Dict[str, Any]], entry_hash: str, through: int) -> Disposition:
    """What the first ``through`` entries of ``entries`` (as :func:`verify_through` verified
    them) establish for the call recorded as the entry whose hash is ``entry_hash``.

    A refusal that names an entry (``action.supersedes_hash``, as the hooks write after a
    permit whose record could not be completed) supersedes it: inside the verified prefix
    that is ``superseded``; past it, ``provisional``, since the correction is unwitnessed."""
    position = _position(entries, entry_hash)
    if position is None:
        return Disposition("not_established", "no entry in this log has that hash")
    if position >= through:
        return Disposition(
            "not_established",
            f"the call is entry {position}, past the {through} entries the checkpoint covers",
        )
    correction = _correction(entries, entry_hash, position)
    if correction is not None and correction < through:
        return Disposition(
            "superseded",
            f"entry {correction}, inside the checkpoint, refuses it and names it",
        )
    decision = entries[position].get("decision")
    if correction is not None:
        return Disposition(
            "provisional",
            f"the checkpoint covers this {decision} decision; entry {correction}, past the "
            "checkpoint and so unwitnessed, refuses it: the final authorization is not "
            "established",
        )
    if decision == "PASS":
        return Disposition(
            "allowed",
            "the gate let it through (Recusal deferred to the host), not that it ran",
        )
    if decision == "FAIL":
        return Disposition("refused", "the gate refused it")
    if decision == "RETRY":
        return Disposition("retry", "the gate asked for a retry")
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
