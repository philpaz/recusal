"""A witness that signs a checkpoint only for a history that extends the last one it accepted.

0.23 design, section 4 (`_internal/recusal-023-design-2026-12-12.md`, a draft for review).
A service that signs whatever head it is sent proves it received those bytes. This one
keeps, per deployment, the last checkpoint it accepted, and signs a new one only when the
submitted entries continue that chain: every link and every hash recomputed with the audit
log's own digest. So its statement says "this history extends the one I accepted before",
which is what lets a customer catch a rewritten or rolled-back log.

- ``submit(deployment, entries)``: the entries may be the whole log or only those after the
  last checkpoint; either way they must cover the stored head exactly. A retry of a
  submission already accepted returns the same signed statement. A fork, a rewrite, a gap,
  an unchained or empty submission is refused (:class:`WitnessRefusal`), and the refusal
  is kept, so the customer can see that someone tried.
- ``latest(deployment)``: what the customer fetches from the witness themselves.

What this is not, yet: the signature scheme, key custody and the network service are open
for review; the witness takes a ``sign`` function. It is a reference for one process: two
processes sharing a store folder are not serialized. It sees the entry bodies, because an
entry's hash covers its whole body; a witness the customer runs sees their own decisions."""

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, NamedTuple, Optional

from .audit import GENESIS, _digest

__all__ = ["Witness", "WitnessRefusal", "Signed"]

_DEPLOYMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class WitnessRefusal(Exception):
    """A submission the witness will not sign; ``reason`` is its short name."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class Signed(NamedTuple):
    """The latest checkpoint for a deployment: ``length`` entries ending at ``last_hash``,
    the exact ``statement`` bytes signed and the ``signature``. A deployment the witness
    has accepted nothing for is the empty chain, with no statement."""

    length: int
    last_hash: str
    checkpoint_id: Optional[str]
    statement: Optional[bytes]
    signature: Optional[str]


_EMPTY = Signed(0, GENESIS, None, None, None)


class Witness:
    """A file-backed witness in ``folder``; ``sign`` turns the statement's bytes into a
    signature."""

    def __init__(self, folder: str, *, sign: Callable[[bytes], str]) -> None:
        self.folder = folder
        self.sign = sign

    def latest(self, deployment: str) -> Signed:
        path = self._path(deployment, ".json")
        try:
            with open(path, encoding="utf-8") as f:
                stored = json.load(f)
        except FileNotFoundError:
            return _EMPTY
        return Signed(
            stored["length"],
            stored["last_hash"],
            stored["checkpoint_id"],
            stored["statement"].encode("utf-8"),
            stored["signature"],
        )

    def refusals(self, deployment: str) -> List[Dict[str, Any]]:
        path = self._path(deployment, ".refusals.jsonl")
        try:
            with open(path, encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def submit(self, deployment: str, entries: List[Dict[str, Any]]) -> Signed:
        held = self.latest(deployment)
        try:
            new_length, new_hash = self._extends(held, entries)
        except WitnessRefusal as refusal:
            self._refused(deployment, refusal, held)
            raise
        if new_length == held.length:
            return held  # a retry: nothing new, the same statement
        statement = json.dumps(
            {
                "deployment": deployment,
                "length": new_length,
                "last_hash": new_hash,
                "previous": held.checkpoint_id,
                "accepted_at": datetime.now(timezone.utc).isoformat(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        record = {
            "length": new_length,
            "last_hash": new_hash,
            "checkpoint_id": hashlib.sha256(statement).hexdigest(),
            "statement": statement.decode("utf-8"),
            "signature": self.sign(statement),
        }
        self._write(self._path(deployment, ".json"), json.dumps(record))
        return self.latest(deployment)

    @staticmethod
    def _extends(held: Signed, entries: List[Dict[str, Any]]) -> "tuple[int, str]":
        """The new head, where ``entries`` chain correctly and cover ``held`` exactly."""
        if not entries:
            raise WitnessRefusal("no entries", "the submission holds no entries")
        previous: Optional[Dict[str, Any]] = None
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("seq"), int):
                raise WitnessRefusal("not chained", "an entry is not an audit entry")
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry.get("hash") != _digest(body):
                raise WitnessRefusal("not chained", f"entry {entry['seq']}: hash does not match")
            if previous is not None and (
                entry["seq"] != previous["seq"] + 1 or entry.get("prev_hash") != previous["hash"]
            ):
                raise WitnessRefusal("not chained", f"entry {entry['seq']}: broken chain link")
            previous = entry
        first, last = entries[0], entries[-1]
        start, end = first["seq"], last["seq"] + 1
        # a chain from entry 0 must start at GENESIS: the empty head's hash, compared below
        if held.length == start:
            covers = first.get("prev_hash") == held.last_hash
        elif start < held.length <= end:
            covers = entries[held.length - 1 - start]["hash"] == held.last_hash
        else:
            covers = False
        if not covers:
            raise WitnessRefusal(
                "does not extend",
                f"the entries {start} to {end - 1} do not continue the {held.length} "
                "entries already accepted",
            )
        return end, last["hash"]

    def _refused(self, deployment: str, refusal: WitnessRefusal, held: Signed) -> None:
        line = json.dumps(
            {
                "reason": refusal.reason,
                "detail": refusal.detail,
                "held_length": held.length,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        )
        os.makedirs(self.folder, exist_ok=True)
        with open(self._path(deployment, ".refusals.jsonl"), "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _path(self, deployment: str, suffix: str) -> str:
        if not isinstance(deployment, str) or not _DEPLOYMENT.fullmatch(deployment):
            raise ValueError(
                "a deployment name is 1 to 64 letters, digits, '.', '_' or '-', "
                "starting with a letter or digit"
            )
        return os.path.join(self.folder, deployment + suffix)

    def _write(self, path: str, text: str) -> None:
        os.makedirs(self.folder, exist_ok=True)
        handle, temporary = tempfile.mkstemp(prefix=".witness-", suffix=".tmp", dir=self.folder)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
