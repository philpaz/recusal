"""Delivering a log's committed entries to a witness, outside the append path.

0.23 design, section 3 (`_internal/recusal-023-design-2026-12-12.md`, a draft for review).
The gate's append path is not touched: delivery is a separate step that reads the log file,
asks the witness how far it has accepted (``latest``), and submits only the entries after
that. It keeps no state of its own, so after a restart it resumes from the witness's
acknowledgment. A witness outage raises here and changes nothing in the log: the gate keeps
deciding and recording, and the entries wait as an unwitnessed suffix until the next
delivery. A log that no longer holds what the witness accepted (shorter, or a different
entry where the acknowledgment ends) is reported as :class:`DeliveryConflict` and nothing is
submitted.

It reads the whole file each time: a reference, not tuned for large logs."""

from typing import Any, Dict, List, Optional

from .audit import load
from .witness import Signed, Witness

__all__ = ["deliver", "DeliveryConflict"]


class DeliveryConflict(Exception):
    """The log does not hold the history the witness already accepted."""


def deliver(path: str, deployment: str, witness: Witness, *, batch: Optional[int] = None) -> Signed:
    """Submit the entries of the log at ``path`` that follow ``witness``'s latest checkpoint
    for ``deployment``, at most ``batch`` per submission, in order. Returns the checkpoint the
    witness holds afterwards."""
    if batch is not None and (isinstance(batch, bool) or not isinstance(batch, int) or batch < 1):
        raise ValueError(f"a batch is at least one entry, not {batch!r}")
    held = witness.latest(deployment)
    entries: List[Dict[str, Any]] = load(path)  # empty where the file is absent
    if len(entries) < held.length:
        raise DeliveryConflict(
            f"{path} holds {len(entries)} entries; the witness has accepted {held.length}"
        )
    if held.length and entries[held.length - 1].get("hash") != held.last_hash:
        raise DeliveryConflict(
            f"{path}: entry {held.length - 1} differs from the last entry the witness accepted"
        )
    pending = entries[held.length :]
    step = batch or len(pending) or 1
    for start in range(0, len(pending), step):
        held = witness.submit(deployment, pending[start : start + step])
    return held
