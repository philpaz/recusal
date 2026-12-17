"""A reference C2SP witness for one process: it cosigns a log's tree head only where it extends
the last one it cosigned for that log.

c2sp.org/tlog-witness@v1.1.0: "For each log, uniquely identified by its origin line, the witness
is only required to keep track of the latest checkpoint it observed and verified." This one
keeps, per origin, the latest size and root it cosigned, in a store folder, and answers
``add-checkpoint`` request bodies (:func:`recusal.tlog.parse_add_checkpoint`) with the status
codes the spec gives, checked in its order:

- 400 Bad Request: a body that is not an ``add-checkpoint`` request, or "The old size MUST be
  equal to or lower than the checkpoint size."
- 404 Not Found: "If the checkpoint origin is unknown".
- 403 Forbidden: no valid signature by the log's key (each of ``logs`` decides that).
- 409 Conflict: "The witness MUST check that the old size matches the size of the latest
  checkpoint it cosigned for the checkpoint's origin (or zero if it never cosigned a
  checkpoint for that origin)." The body is that size and a newline, ``text/x.tlog.size``,
  so the client can build the proof again from it.
- 422 Unprocessable Entity: a size-0 checkpoint whose root is not the empty tree's; a proof
  sent with old size 0; a consistency proof from the tree it last cosigned that does not
  verify (:func:`recusal.tlog.verify_consistency`), including the same size with another
  root. Each is a fork, or a request no honest log sends.
- 200: it records the new size and root, then answers its cosignature lines (``sign``). The
  same size with the same root is cosigned again, freshly, as the 0.23 spike saw omniwitness
  do ("R old 65 -> C65 again: HTTP 200", "byte-identical=False").

Where the spike's omniwitness differs from the spec, this follows the spec: omniwitness
answered a first request with ``old 7`` with HTTP 200; the spec's answer is 409 with size 0.

Refusals made after the origin and the log's signature checked out are kept, so the customer
sees the attempts: "If the origin is known, and the signature is valid, the witness MAY log
the request even if the checkpoint fails one of the consistency checks above (but MUST NOT
cosign the checkpoint), as it might be proof of log misbehavior." A request that is not one,
or that no trusted key signed, is answered and not kept: anyone can send those.

It never sees an entry: a tree head and a proof are all it is given. So what it attests is
narrower than the chain witness's (:mod:`recusal.witness`), which recomputes every entry: that
the tree it is shown extends the tree it last cosigned. Checking the chain stays with the
customer's verifier.

What this is not: a network service, or a signer. ``sign`` turns the checkpoint text into the
witness's cosignature lines, and each function in ``logs`` says whether a note's signature
lines hold a valid signature by that log's key. No signature algorithm is in the standard
library; with the ``recusal[witness]`` extra, :mod:`recusal._signing` supplies both: a
witness's ML-DSA-44 key (``load_key(path).sign``; tlog-witness: "Witnesses SHOULD use
ML-DSA-44.") and ``trusts(keys)`` for each log; :meth:`TreeWitness.from_key_file` builds a
witness from the two, given a key file and each log's verifier keys. One process: a lock makes each
check-and-record atomic, as the spec requires ("checking the old size against the latest
checkpoint and persisting the new checkpoint must be performed atomically"); two processes
sharing a store folder are not serialized."""

import base64
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from ._atomic import atomic_write
from .tlog import (
    EMPTY_ROOT,
    SIZE_CONTENT_TYPE,
    AddCheckpoint,
    WitnessAnswer,
    parse_add_checkpoint,
    size_body,
    split_note,
    verify_consistency,
)

__all__ = ["TreeWitness", "Cosigned"]

#: Whether ``signatures`` (a note's signature lines) hold a valid signature by the log's key
#: over ``text`` (the note text).
LogKey = Callable[[str, Tuple[str, ...]], bool]

_PLAIN = "text/plain; charset=utf-8"


class Cosigned(NamedTuple):
    """The latest tree head the witness cosigned for ``origin``: its ``size`` and ``root``,
    the checkpoint ``note`` as it was submitted, and the witness's ``cosignature`` lines;
    ``note`` followed by ``cosignature`` is the cosigned checkpoint. For a log it has cosigned
    nothing for, the empty tree, with neither."""

    origin: str
    size: int
    root: bytes
    note: Optional[str]
    cosignature: Optional[str]


class _Refused(Exception):
    def __init__(self, status: int, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.reason = reason
        self.detail = detail


def _plain(status: int, text: str) -> WitnessAnswer:
    return WitnessAnswer(status, _PLAIN, (text + "\n").encode("utf-8"))


class TreeWitness:
    """A file-backed C2SP witness in ``folder`` for the origins in ``logs``; ``sign`` turns a
    checkpoint's text into the witness's cosignature lines."""

    def __init__(self, folder: str, *, sign: Callable[[bytes], str], logs: Mapping[str, LogKey]):
        self.folder = folder
        self.sign = sign
        self.logs = dict(logs)
        self._lock = threading.Lock()

    @classmethod
    def from_key_file(
        cls, folder: str, key_file: str, *, logs: Mapping[str, Sequence[str]]
    ) -> "TreeWitness":
        """The witness in ``folder``, cosigning with the private key in ``key_file`` (as
        ``recusal key generate`` writes it), and trusting for each origin in ``logs`` the
        verifier keys given for it (``trusts(keys)``). Needs the ``witness`` extra: without it
        :class:`recusal._signing.SigningUnavailable` is raised and nothing is made. Keys given
        as one string, or a witness key named after an origin it cosigns (its lines would
        read as that log's own), raise ``ValueError``."""
        from ._signing import load_key, trusts

        for origin, keys in logs.items():
            if isinstance(keys, str):
                raise ValueError(f"the keys trusted for {origin} are a list, not one string")
        signer = load_key(key_file)
        if signer.name in logs:
            raise ValueError(
                f"the witness's key is named {signer.name}, a log it cosigns: its lines would "
                "read as that log's own"
            )
        trusted = {origin: trusts(list(keys)) for origin, keys in logs.items()}
        return cls(folder, sign=signer.sign, logs=trusted)

    def latest(self, origin: str) -> Cosigned:
        """What the customer reads from their witness: the tree head it last cosigned."""
        try:
            with open(self._path(origin, ".json"), encoding="utf-8") as f:
                held = json.load(f)
        except FileNotFoundError:
            return Cosigned(origin, 0, EMPTY_ROOT, None, None)
        root = base64.b64decode(held["root"])
        return Cosigned(origin, held["size"], root, held["note"], held["cosignature"])

    def refusals(self, origin: str) -> List[Dict[str, Any]]:
        """The refused requests kept for ``origin``, oldest first."""
        try:
            with open(self._path(origin, ".refusals.jsonl"), encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def add_checkpoint(self, body: bytes) -> WitnessAnswer:
        """Answer one ``add-checkpoint`` request body, as the module describes."""
        try:
            request = parse_add_checkpoint(body)
        except ValueError as exc:
            return _plain(400, f"not an add-checkpoint request: {exc}")
        origin = request.checkpoint.origin
        trusted = self.logs.get(origin)
        if trusted is None:
            return _plain(404, f"not a log this witness is configured for: {origin}")
        if not trusted(request.text, request.signatures):
            return _plain(403, "no valid signature by the log's key")
        with self._lock:
            held = self.latest(origin)
            try:
                self._extends(request, held)
            except _Refused as refused:
                self._keep(refused, request, held)
                if refused.status == 409:
                    return WitnessAnswer(409, SIZE_CONTENT_TYPE, size_body(held.size))
                return _plain(refused.status, f"{refused.reason}: {refused.detail}")
            cosignature = self.sign(request.text.encode("utf-8"))
            split_note(request.text + "\n" + cosignature)  # its answer must be signature lines
            record = {
                "origin": origin,
                "size": request.checkpoint.size,
                "root": base64.b64encode(request.checkpoint.root).decode("ascii"),
                "note": request.text + "\n" + "".join(s + "\n" for s in request.signatures),
                "cosignature": cosignature,
            }
            self._write(self._path(origin, ".json"), json.dumps(record))
        return WitnessAnswer(200, _PLAIN, cosignature.encode("utf-8"))

    @staticmethod
    def _extends(request: AddCheckpoint, held: Cosigned) -> None:
        """Raise :class:`_Refused` unless ``request`` extends ``held``, in the spec's order."""
        old, head, proof = request.old_size, request.checkpoint, request.proof
        if old > head.size:
            raise _Refused(400, "old size too large", f"old size {old} is above {head.size}")
        if old != held.size:
            raise _Refused(
                409, "old size mismatch", f"old size {old}; the latest cosigned is {held.size}"
            )
        if head.size == 0 and head.root != EMPTY_ROOT:
            raise _Refused(422, "inconsistent", "a tree of size 0 has the empty tree's root")
        if old == 0:
            if proof:
                raise _Refused(422, "inconsistent", "a proof was sent from old size 0")
        elif not verify_consistency(old, head.size, proof, held.root, head.root):
            raise _Refused(
                422,
                "inconsistent",
                f"the tree of size {head.size} does not extend the tree of size {old} "
                "this witness cosigned",
            )

    def _keep(self, refused: _Refused, request: AddCheckpoint, held: Cosigned) -> None:
        line = json.dumps(
            {
                "status": refused.status,
                "reason": refused.reason,
                "detail": refused.detail,
                "held_size": held.size,
                "old_size": request.old_size,
                "size": request.checkpoint.size,
                "root": base64.b64encode(request.checkpoint.root).decode("ascii"),
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        os.makedirs(self.folder, exist_ok=True)
        path = self._path(request.checkpoint.origin, ".refusals.jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _path(self, origin: str, suffix: str) -> str:
        """The store file for ``origin``: named by its SHA-256, so no origin names a path."""
        if origin not in self.logs:
            raise ValueError(f"not a log this witness is configured for: {origin!r}")
        name = hashlib.sha256(origin.encode("utf-8")).hexdigest()
        return os.path.join(self.folder, name + suffix)

    def _write(self, path: str, text: str) -> None:
        os.makedirs(self.folder, exist_ok=True)
        atomic_write(path, text)
