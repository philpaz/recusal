"""Delivering a log's tree head to a C2SP witness, outside the append path.

The C2SP form of :mod:`recusal.deliver`, and it sends no entries. From the log file it builds
the tree (:mod:`recusal.tlog`), the checkpoint for the log's current size and the consistency
proof from the size the witness last cosigned, has the log's key sign the checkpoint, and
submits the ``add-checkpoint`` request (``submit``: the reference witness's
:meth:`recusal.tlog_witness.TreeWitness.add_checkpoint`, or a client for a witness across the
network, which this module does not include).

The log's key signs in one of two ways. ``key_files``: the paths of the log's own key files
(:func:`recusal._signing.load_log_keys`: an ML-DSA-44 key named after the origin, and an
Ed25519 one only as an opt-in second line), read here, by the delivery step, never by the
agent; this needs ``pip install "recusal[witness]"``. Or ``sign``: a function that turns the
checkpoint text into the log's signature lines, for a signer kept elsewhere. One of the two,
never both.

The size the witness last cosigned comes from the caller (``old_size``: the size of the last
delivery, where it is known), and otherwise from the witness itself. tlog-witness answers a
wrong old size with 409 and its own size, and says: "If a client doesn't have information on
the latest cosigned checkpoint, it MAY initially make a request with a old size of zero to
obtain it." Delivery then builds the proof again from that size, once. So it keeps no state of
its own, and after a restart resumes from the witness's answer.

- 200: the witness's cosignature lines, returned in a :class:`Delivered`.
- 409 with a size larger than the log, or 422 (the witness holds a tree this log does not
  extend: a fork): :class:`recusal.deliver.DeliveryConflict`, and nothing more is sent.
- Any other answer, a second 409, or an answer that cannot be read: :class:`WitnessError`.
- A witness that cannot be reached raises from ``submit`` and changes nothing in the log: the
  entries wait as an unwitnessed suffix until the next delivery.

The log is read once, strictly, as ``recusal audit verify`` reads it, and the tree is built
from the entries of that one read; a log that does not verify is not delivered
(``ValueError``). An absent log is the empty tree, as :func:`recusal.deliver.deliver` treats
it: delivering it shows a witness that holds more as a conflict. It reads the whole file each
time: a reference, not tuned for large logs."""

from functools import partial
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence

from ._signing import load_log_keys, sign_lines
from .audit import _read_strict
from .deliver import DeliveryConflict
from .tlog import (
    Tree,
    WitnessAnswer,
    add_checkpoint_body,
    checkpoint_text,
    entry_leaves,
    parse_size_body,
    split_note,
)

__all__ = ["deliver_checkpoint", "Delivered", "WitnessError"]


class Delivered(NamedTuple):
    """What the witness cosigned: the log's ``origin``, the tree ``size`` and ``root``, the
    ``old_size`` the accepted proof started from, the checkpoint ``note`` sent (signed by the
    log), and the witness's ``cosignature`` lines; ``note`` followed by ``cosignature`` is the
    cosigned checkpoint."""

    origin: str
    size: int
    root: bytes
    old_size: int
    note: str
    cosignature: str


class WitnessError(Exception):
    """An answer delivery cannot act on; ``status`` is the HTTP status it came with."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"the witness answered {status}: {detail}")
        self.status = status
        self.detail = detail


def _said(answer: WitnessAnswer) -> str:
    return answer.body.decode("utf-8", "replace").strip()[:200]


def deliver_checkpoint(
    path: str,
    origin: str,
    submit: Callable[[bytes], WitnessAnswer],
    *,
    sign: Optional[Callable[[bytes], str]] = None,
    key_files: Sequence[str] = (),
    old_size: int = 0,
) -> Delivered:
    """Deliver the tree head of the log at ``path`` to the witness behind ``submit``, as the
    module describes: signed by the log's ``key_files``, or by ``sign``, one of the two. The
    keys are read before the log, so a key that cannot sign sends nothing."""
    if not isinstance(old_size, int) or isinstance(old_size, bool) or old_size < 0:
        raise ValueError(f"an old size is a whole number of entries, not {old_size!r}")
    if isinstance(key_files, str):
        raise ValueError("key_files is a list of key file paths, not one string")
    if (sign is None) == (not key_files):
        raise ValueError("give the log's key_files or a sign function: one of the two")
    if sign is None:
        sign = partial(sign_lines, signers=load_log_keys(key_files, origin))
    entries: List[Dict[str, Any]] = []
    try:
        read = _read_strict(path)
    except FileNotFoundError:
        pass  # an absent log is the empty tree
    else:
        if not read.intact:
            raise ValueError(f"{path} does not verify, so nothing was sent: {read.problems[0]}")
        entries = read.entries
    tree = Tree(entry_leaves(entries))
    root = tree.root()
    text = checkpoint_text(origin, tree.size, root)
    note = text + "\n" + sign(text.encode("utf-8"))

    def ask(old: int) -> WitnessAnswer:
        if old > tree.size:
            raise DeliveryConflict(
                f"the witness has cosigned {old} entries of {origin}; {path} holds {tree.size}"
            )
        return submit(add_checkpoint_body(old, tree.consistency_proof(old), note))

    old = old_size
    answer = ask(old)
    if answer.status == 409:
        try:
            old = parse_size_body(answer.content_type, answer.body)
        except ValueError as exc:
            raise WitnessError(409, f"its size cannot be read: {exc}") from None
        answer = ask(old)
        if answer.status == 409:
            raise WitnessError(409, f"its size changed between two requests: {_said(answer)}")
    if answer.status == 422:
        raise DeliveryConflict(
            f"the witness holds a tree of {origin} that {path} does not extend: {_said(answer)}"
        )
    if answer.status != 200:
        raise WitnessError(answer.status, _said(answer))
    try:
        cosignature = answer.body.decode("utf-8")
        split_note(text + "\n" + cosignature)
    except ValueError as exc:
        raise WitnessError(200, f"its answer is not signature lines: {exc}") from None
    return Delivered(origin, tree.size, root, old, note, cosignature)
