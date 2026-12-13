"""A Merkle tree over an audit log, in the shape transparency logs use (RFC 6962 / RFC 9162).

The audit log stays a hash chain; this tree sits beside it, over the same entries, so a
checkpoint can be written in the C2SP ``tlog-checkpoint`` format (origin, tree size, root
hash) and checked by witness software that already exists. Standard library only.

- The leaves are the 32 raw bytes of each entry's ``hash`` field, in order
  (:func:`entry_leaves`). RFC 6962 hashes a leaf as SHA-256(0x00 || data) and an inner node
  as SHA-256(0x01 || left || right); the empty tree's root is SHA-256 of nothing.
- :class:`Tree` computes roots and the two proofs: inclusion (this entry is in the tree of
  that size) and consistency (the tree of the old size is the start of the new one).
- :func:`verify_inclusion` and :func:`verify_consistency` check a proof from the root hashes
  alone, as RFC 9162 sections 2.1.3.2 and 2.1.4.2 lay out. They share no code with
  :class:`Tree`, so one cannot hide the other's mistake.
- :func:`checkpoint_text` and :func:`parse_checkpoint` write and read the unsigned body of a
  C2SP checkpoint. Signing it is not here: no signature algorithm is in the standard library.

What this does not do: decide who is trusted, sign anything, or talk to a witness."""

import base64
import binascii
import hashlib
import re
from typing import Any, Iterable, List, Mapping, NamedTuple, Optional, Sequence

__all__ = [
    "EMPTY_ROOT",
    "leaf_hash",
    "node_hash",
    "Tree",
    "entry_leaves",
    "verify_inclusion",
    "verify_consistency",
    "TreeHead",
    "checkpoint_text",
    "parse_checkpoint",
]

HASH_SIZE = 32
EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 inner node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two smaller than ``n`` (``n`` > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


class Tree:
    """Every leaf's tree over ``leaves`` (raw leaf data), with roots and proofs for any size
    up to :attr:`size`. Keeps each perfect, aligned subtree hash, level by level."""

    def __init__(self, leaves: Iterable[bytes]) -> None:
        level = [leaf_hash(bytes(d)) for d in leaves]
        self.size = len(level)
        self._levels = [level]
        while len(level) > 1:
            level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
            self._levels.append(level)

    def _mth(self, lo: int, hi: int) -> bytes:
        """RFC 6962 MTH(D[lo:hi])."""
        n = hi - lo
        if n == 0:
            return EMPTY_ROOT
        if n & (n - 1) == 0 and lo % n == 0:
            h = n.bit_length() - 1
            return self._levels[h][lo >> h]
        k = _split(n)
        return node_hash(self._mth(lo, lo + k), self._mth(lo + k, hi))

    def _size(self, size: Optional[int]) -> int:
        n = self.size if size is None else size
        if not 0 <= n <= self.size:
            raise ValueError(f"tree size {n} outside 0..{self.size}")
        return n

    def root(self, size: Optional[int] = None) -> bytes:
        """The root of the tree of the first ``size`` leaves (all of them by default)."""
        return self._mth(0, self._size(size))

    def inclusion_proof(self, index: int, size: Optional[int] = None) -> List[bytes]:
        """RFC 6962 PATH(index, D[size]): the proof that leaf ``index`` is in that tree."""
        n = self._size(size)
        if not 0 <= index < n:
            raise ValueError(f"leaf {index} is not in a tree of size {n}")
        return self._path(index, 0, n)

    def _path(self, m: int, lo: int, hi: int) -> List[bytes]:
        n = hi - lo
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self._mth(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self._mth(lo, lo + k)]

    def consistency_proof(self, old_size: int, size: Optional[int] = None) -> List[bytes]:
        """RFC 6962 PROOF(old_size, D[size]): the proof that the tree of ``old_size`` is the
        start of the tree of ``size``. Empty where ``old_size`` is 0 or equals ``size``."""
        n = self._size(size)
        if not 0 <= old_size <= n:
            raise ValueError(f"old size {old_size} outside 0..{n}")
        if old_size == 0 or old_size == n:
            return []
        return self._subproof(old_size, 0, n, True)

    def _subproof(self, m: int, lo: int, hi: int, whole: bool) -> List[bytes]:
        n = hi - lo
        if m == n:
            return [] if whole else [self._mth(lo, hi)]
        k = _split(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, whole) + [self._mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._mth(lo, lo + k)]


_HEX64 = re.compile(r"[0-9a-f]{64}")


def entry_leaves(entries: Iterable[Mapping[str, Any]]) -> List[bytes]:
    """The leaf data for audit entries: each entry's ``hash`` (64 lowercase hex digits) as
    32 raw bytes, in the order given. A missing or malformed hash raises ``ValueError``."""
    out = []
    for i, e in enumerate(entries):
        h = e.get("hash")
        if not isinstance(h, str) or not _HEX64.fullmatch(h):
            raise ValueError(f"entry {i} has no well-formed hash")
        out.append(bytes.fromhex(h))
    return out


def _sized(hashes: Iterable[bytes]) -> bool:
    return all(isinstance(h, bytes) and len(h) == HASH_SIZE for h in hashes)


def verify_inclusion(
    leaf: bytes, index: int, size: int, proof: Sequence[bytes], root: bytes
) -> bool:
    """True where ``proof`` shows the leaf whose RFC 6962 hash is ``leaf`` at ``index`` in
    the tree of ``size`` whose root is ``root`` (RFC 9162 section 2.1.3.2)."""
    if not 0 <= index < size or not _sized([leaf, root, *proof]):
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(
    old_size: int, size: int, proof: Sequence[bytes], old_root: bytes, root: bytes
) -> bool:
    """True where ``proof`` shows the tree of ``old_size`` with root ``old_root`` is the
    start of the tree of ``size`` with root ``root`` (RFC 9162 section 2.1.4.2). Equal sizes
    need an empty proof and equal roots. An old size of 0 is always False: a proof from the
    empty tree shows nothing, so a first checkpoint is taken on its own terms, not here."""
    if not 0 < old_size <= size or not _sized([old_root, root, *proof]):
        return False
    if old_size == size:
        return not proof and old_root == root
    if not proof:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)
    fn, sn = old_size - 1, size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == root and sn == 0


class TreeHead(NamedTuple):
    """The body of a C2SP checkpoint: the log's ``origin``, the tree ``size``, its
    ``root``, and any extension lines (without their newlines)."""

    origin: str
    size: int
    root: bytes
    extensions: tuple


_SIZE = re.compile(r"0|[1-9][0-9]*")


def checkpoint_text(origin: str, size: int, root: bytes) -> str:
    """The unsigned C2SP ``tlog-checkpoint`` body: origin, decimal size and base64 root,
    each on its own line. This text is what a log key signs."""
    if not origin or origin != origin.strip() or "\n" in origin:
        raise ValueError("the origin must be one non-empty line without surrounding blanks")
    if not isinstance(size, int) or size < 0:
        raise ValueError("the size must be a non-negative integer")
    if not _sized([root]):
        raise ValueError(f"the root must be {HASH_SIZE} bytes")
    return f"{origin}\n{size}\n{base64.b64encode(root).decode('ascii')}\n"


def parse_checkpoint(text: str) -> TreeHead:
    """Read an unsigned C2SP checkpoint body (as :func:`checkpoint_text` writes it, with
    any extension lines). Anything else raises ``ValueError``; nothing is guessed."""
    if not text.endswith("\n") or "\n\n" in text:
        raise ValueError("a checkpoint body is lines each ending in a newline, none empty")
    lines = text[:-1].split("\n")
    if len(lines) < 3:
        raise ValueError("a checkpoint body has an origin, a size and a root")
    origin, size, root = lines[0], lines[1], lines[2]
    if not origin or origin != origin.strip():
        raise ValueError("the origin line is empty or has surrounding blanks")
    if not _SIZE.fullmatch(size):
        raise ValueError("the size line is not a decimal number without leading zeros")
    try:
        raw = base64.b64decode(root)
    except (binascii.Error, ValueError):
        raise ValueError("the root line is not base64") from None
    # Re-encoding must give the line back: this refuses any character outside the
    # alphabet, the URL-safe alphabet, and padding bits that are not zero.
    if len(raw) != HASH_SIZE or base64.b64encode(raw).decode("ascii") != root:
        raise ValueError(f"the root line is not {HASH_SIZE} bytes in standard base64")
    return TreeHead(origin, int(size), raw, tuple(lines[3:]))
