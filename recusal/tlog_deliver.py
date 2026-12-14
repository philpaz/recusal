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
time: a reference, not tuned for large logs.

Delivery never takes the audit log's lock (``<log>.lock``, which every append holds): it reads
the file as it stands, so the request to the witness, however slow, holds up no append, and a
witness that cannot be reached leaves the gate deciding and recording as before; the entries
past the last cosignature wait as an unwitnessed suffix (0.23 design, section 3, item 2: "A
witness outage leaves a visible unwitnessed suffix; it never changes a decision").

:func:`deliver_and_record` resumes from a record: a file holding what the witness last
cosigned, the cosigned checkpoint itself (the checkpoint, the log's signature lines and the
witness's cosignature lines: a file ``recusal audit check --checkpoint-file`` reads). It
starts from the size recorded, and after the witness answers writes the new cosigned
checkpoint in its place in one step (:func:`recusal._atomic.atomic_write`, compared with what
it read). A crash between the witness's answer and that write leaves the record one delivery
behind: the next delivery sends the old size, the witness answers 409 with its own, and
delivery follows it, so the witness's acknowledgment, not the record, decides where delivery
resumes (section 3, item 2: "After a restart it resumes from the witness's acknowledgment,
never from local memory").

:func:`keep_delivering` delivers in rounds, one every ``every`` seconds, an interval the
operator sets: each round submits the log's current head, new entries or none, so while the
witness answers its newest cosignature is never older than the interval and the time a round
takes (0.23 ruling D-F1: "The deliverer re-submits the current head during idle periods (the
interval is the operator's, documented as below the customer's limit)"). Set it below the
freshness limit the customer checks with (``recusal audit check --max-age``), with room for a
round that fails. A round the witness does not answer is reported and the next one tries
again; a conflict stops the rounds. Nothing here sets an interval of its own.

What travels with the log is a checkpoint: the record above, handed over beside it, shows
what the witness had cosigned when it was written. Whether a NEWER checkpoint exists, one
the witness has cosigned since and that this log does not extend, a checkpoint handed over
cannot say, however recent its time: that needs a source for the witness's latest state
other than the operator (the witness asked directly, by the customer)."""

import time
from functools import partial
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Union

from ._atomic import atomic_write
from ._signing import load_log_keys, sign_lines
from .audit import _read_strict
from .deliver import DeliveryConflict
from .tlog import (
    Tree,
    WitnessAnswer,
    add_checkpoint_body,
    checkpoint_text,
    entry_leaves,
    parse_checkpoint,
    parse_size_body,
    split_note,
)

__all__ = [
    "deliver_checkpoint",
    "deliver_and_record",
    "keep_delivering",
    "read_record",
    "Delivered",
    "Record",
    "WitnessError",
]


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


class Record(NamedTuple):
    """What a record holds: the cosigned checkpoint ``text`` (the checkpoint, the log's
    signature lines, the witness's cosignature lines), and its ``origin``, ``size`` and
    ``root``, read from it."""

    origin: str
    size: int
    root: bytes
    text: str


def read_record(record: str, origin: str) -> Optional[Record]:
    """The record at ``record``: ``None`` where there is no file. A file that is not a signed
    C2SP checkpoint, or is one of another origin than ``origin``, raises ``ValueError``: a
    record is never guessed from. Its signatures are not checked here: the witness is asked
    with the size it gives, and corrects it (409) where it is behind."""
    try:
        with open(record, encoding="utf-8", newline="") as fh:
            text = fh.read()
    except FileNotFoundError:
        return None
    try:
        body, lines = split_note(text)
        head = parse_checkpoint(body)
    except ValueError as exc:
        raise ValueError(f"the record {record} is not a cosigned checkpoint: {exc}") from None
    if head.origin != origin:
        raise ValueError(f"the record {record} is a checkpoint of {head.origin}, not of {origin}")
    return Record(head.origin, head.size, head.root, text)


def deliver_and_record(
    path: str,
    origin: str,
    submit: Callable[[bytes], WitnessAnswer],
    record: str,
    *,
    sign: Optional[Callable[[bytes], str]] = None,
    key_files: Sequence[str] = (),
) -> Delivered:
    """One delivery of the log at ``path``, resumed from the record at ``record`` and
    recorded there, as the module describes: the size recorded is the old size (0 where there
    is no record yet: tlog-witness, "If a client doesn't have information on the latest
    cosigned checkpoint, it MAY initially make a request with a old size of zero to obtain
    it."), and the cosigned checkpoint the witness answers with replaces the record in one
    step. Where the witness does not answer, or answers with a conflict, the record is left
    as it was."""
    held = read_record(record, origin)
    done = deliver_checkpoint(
        path,
        origin,
        submit,
        sign=sign,
        key_files=key_files,
        old_size=0 if held is None else held.size,
    )
    atomic_write(record, done.note + done.cosignature, expected="" if held is None else held.text)
    return done


#: What one round of :func:`keep_delivering` came to: the delivery, or why there was none.
Round = Union[Delivered, OSError, WitnessError]


def keep_delivering(
    path: str,
    origin: str,
    submit: Callable[[bytes], WitnessAnswer],
    record: str,
    *,
    every: float,
    rounds: Optional[int] = None,
    sign: Optional[Callable[[bytes], str]] = None,
    key_files: Sequence[str] = (),
    report: Callable[[Round], None] = lambda done: None,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Deliver the log at ``path`` in rounds, ``every`` seconds apart (the operator's
    interval, set below the customer's freshness limit, as the module describes), each with
    :func:`deliver_and_record`; ``rounds`` of them, or until stopped. Each round's outcome
    goes to ``report``: what was delivered, or the error of a witness that could not be
    reached (an ``OSError`` from ``submit``) or did not cosign (:class:`WitnessError`), and
    the next round tries again. A conflict (:class:`recusal.deliver.DeliveryConflict`), a log
    that does not verify or a record that cannot be read (``ValueError``) stops the rounds:
    retrying would send the same thing again."""
    if isinstance(every, bool) or not isinstance(every, (int, float)) or not every > 0:
        raise ValueError(f"an interval is a number of seconds above 0, not {every!r}")
    if rounds is not None and (isinstance(rounds, bool) or not isinstance(rounds, int)):
        raise ValueError(f"rounds is a whole number, not {rounds!r}")
    if isinstance(key_files, str):
        raise ValueError("key_files is a list of key file paths, not one string")
    if (sign is None) == (not key_files):
        raise ValueError("give the log's key_files or a sign function: one of the two")
    if sign is None:  # read once, before any round: a key that cannot sign stops here
        sign = partial(sign_lines, signers=load_log_keys(key_files, origin))
    done = 0
    while rounds is None or done < rounds:
        if done:
            sleep(every)
        outcome: Round
        try:
            outcome = deliver_and_record(path, origin, submit, record, sign=sign)
        except (OSError, WitnessError) as exc:
            outcome = exc
        report(outcome)
        done += 1
