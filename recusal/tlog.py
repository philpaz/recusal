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
  The origin must be a name as tlog-cosignature defines one; recusal writes no extension
  lines, and :func:`parse_checkpoint` returns any it reads, for its caller to report.
- :func:`split_note` separates a C2SP signed note's text from its signature lines, checking
  only their form.
- :func:`add_checkpoint_body` and :func:`parse_add_checkpoint` write and read the request body
  of the C2SP ``tlog-witness`` ``add-checkpoint`` call; :func:`size_body` and
  :func:`parse_size_body` the ``409`` answer that tells a client the witness's own size.

What this does not do: decide who is trusted, sign or verify any signature, or send anything:
it writes and reads the texts a witness exchange uses."""

import base64
import binascii
import hashlib
import re
from typing import Any, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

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
    "split_note",
    "MAX_PROOF_LINES",
    "SIZE_CONTENT_TYPE",
    "AddCheckpoint",
    "add_checkpoint_body",
    "parse_add_checkpoint",
    "WitnessAnswer",
    "size_body",
    "parse_size_body",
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

#: tlog-cosignature: a name is "at most 255 bytes long".
_MAX_NAME_BYTES = 255


def _origin(origin: Any, what: str) -> str:
    """``origin``, refused unless it is a log's name as c2sp.org/tlog-cosignature sets one out:
    "A cosigner name is a non-empty UTF-8 string, at most 255 bytes long and containing no
    Unicode spaces, plus (U+002B) characters, or control characters (those below U+0020)."
    "Logs are also identified by strings following the above construction." A plus would also
    break the verification key text, which is "three parts separated by a plus (U+002B)
    character" (signed-note)."""
    if not isinstance(origin, str):
        raise ValueError(f"{what} is not text")
    if not origin:
        raise ValueError(f"{what} is empty")
    try:
        size = len(origin.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError(f"{what} is not UTF-8") from None
    if size > _MAX_NAME_BYTES:
        raise ValueError(f"{what} is {size} bytes long; a name is at most {_MAX_NAME_BYTES}")
    for c in origin:
        if c < " " or c.isspace() or c == "+":
            raise ValueError(
                f"{what} holds {c!r}: a name holds no space, plus or control character"
            )
    return origin


def checkpoint_text(origin: str, size: int, root: bytes) -> str:
    """The unsigned C2SP ``tlog-checkpoint`` body: origin, decimal size and base64 root,
    each on its own line, and no extension line. This text is what a log key signs."""
    _origin(origin, "the origin")
    if not _whole(size):
        raise ValueError("the size must be a non-negative integer")
    if not _sized([root]):
        raise ValueError(f"the root must be {HASH_SIZE} bytes")
    return f"{origin}\n{size}\n{base64.b64encode(root).decode('ascii')}\n"


def parse_checkpoint(text: str) -> TreeHead:
    """Read an unsigned C2SP checkpoint body (as :func:`checkpoint_text` writes it, with
    any extension lines, returned in ``extensions`` for the caller to report: no signature
    covers them). Anything else raises ``ValueError``; nothing is guessed."""
    if not text.endswith("\n") or "\n\n" in text:
        raise ValueError("a checkpoint body is lines each ending in a newline, none empty")
    lines = text[:-1].split("\n")
    if len(lines) < 3:
        raise ValueError("a checkpoint body has an origin, a size and a root")
    origin, size, root = _origin(lines[0], "the origin line"), lines[1], lines[2]
    if not _SIZE.fullmatch(size):
        raise ValueError("the size line is not a decimal number without leading zeros")
    return TreeHead(origin, int(size), _hash_line(root, "the root line"), tuple(lines[3:]))


def _canonical_b64(line: str, what: str) -> bytes:
    """The bytes of ``line`` in standard base64 with ``=`` padding, refused unless
    re-encoding them gives the line back. That refuses any character outside the alphabet,
    the URL-safe alphabet, and padding bits that are not zero. signed-note: "Encoders MUST
    generate canonical base64 according to RFC 4648, Section 3.5, and decoders MUST reject
    non-canonical encodings." """
    try:
        raw = base64.b64decode(line)
    except (binascii.Error, ValueError):
        raise ValueError(f"{what} is not base64") from None
    if base64.b64encode(raw).decode("ascii") != line:
        raise ValueError(f"{what} is not in canonical standard base64")
    return raw


def _hash_line(line: str, what: str) -> bytes:
    """One hash written as a line: 32 bytes in canonical standard base64."""
    raw = _canonical_b64(line, what)
    if len(raw) != HASH_SIZE:
        raise ValueError(f"{what} is not {HASH_SIZE} bytes in standard base64")
    return raw


# ---- the signed-note envelope (c2sp.org/signed-note) ---------------------------------------

#: The character a signature line starts with: U+2014, written as an escape here.
_DASH = "\u2014"


def _signature_line(line: str) -> str:
    """One signature line without its newline, refused unless it has the form signed-note
    gives: "em dash (U+2014), space (U+0020), key name, space, base64-encoded signature".
    "Key names MUST be non-empty and MUST NOT contain any Unicode spaces or plus (U+002B)
    characters." "Signatures are the base64 encoding of 4+n bytes": a 4-byte key ID, then the
    signature; recusal also refuses n of 0, which signs nothing (ours)."""
    if not line.startswith(_DASH + " "):
        raise ValueError("a signature line does not start with U+2014 and a space")
    name, _, signature = line[2:].partition(" ")
    if not name or "+" in name or any(c.isspace() for c in name):
        raise ValueError("a signature line's key name is empty or holds a space or a plus")
    if len(_canonical_b64(signature, "a signature")) < 5:
        raise ValueError("a signature is shorter than a key ID and one byte")
    return line


def split_note(note: str) -> Tuple[str, Tuple[str, ...]]:
    """A C2SP signed note's text (with its final newline) and its signature lines (without
    theirs). Only the form is checked here; whether any signature verifies is not.

    signed-note: "A signed note consists of a text ending in newline (U+000A), followed by a
    blank line (only a newline), followed by one or more signature lines"; "Signed notes MUST
    be valid UTF-8 and MUST NOT contain any ASCII control characters (those below U+0020)
    other than newline."; "the text is separated from the signatures by the last empty line
    in the note." Anything else raises ``ValueError``."""
    if any(c < " " and c != "\n" for c in note):
        raise ValueError("a note holds a control character other than a newline")
    blank = note.rfind("\n\n")
    if blank < 0 or not note.endswith("\n"):
        raise ValueError("a signed note is a text, an empty line, then signature lines")
    block = note[blank + 2 : -1]
    if not block:
        raise ValueError("a signed note has one or more signature lines")
    return note[: blank + 1], tuple(_signature_line(s) for s in block.split("\n"))


# ---- the add-checkpoint exchange (c2sp.org/tlog-witness) ------------------------------------

#: tlog-witness: "The client MUST NOT send more than 63 consistency proof lines."
MAX_PROOF_LINES = 63

#: tlog-witness, of a 409 answer: "The response MUST have a `Content-Type` of
#: `text/x.tlog.size`."
SIZE_CONTENT_TYPE = "text/x.tlog.size"

_OLD = re.compile(r"old (0|[1-9][0-9]*)")


class AddCheckpoint(NamedTuple):
    """An ``add-checkpoint`` request, read: the claimed ``old_size``, the consistency
    ``proof``, the submitted ``checkpoint``, the note ``text`` its signatures cover, and the
    ``signatures`` (lines without their newlines, unverified)."""

    old_size: int
    proof: Tuple[bytes, ...]
    checkpoint: TreeHead
    text: str
    signatures: Tuple[str, ...]


def _whole(n: Any) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and n >= 0


def add_checkpoint_body(old_size: int, proof: Sequence[bytes], note: str) -> bytes:
    """The body of an ``add-checkpoint`` request, as tlog-witness sets it out: "The request
    body MUST be a sequence of an old size line, zero or more consistency proof lines, and an
    empty line, followed by a checkpoint." "Each line MUST terminate in a newline character
    (U+000A)." "The old size line MUST consist of the string `old`, a single space (0x20), and
    the tree size of the previous checkpoint encoded as an ASCII decimal with no leading
    zeroes"; "Each consistency proof line MUST encode a single hash in base64."

    ``note`` is the checkpoint as a signed note. A request the witness must refuse is not
    written: more than 63 proof lines, a hash that is not 32 bytes, an old size above the
    checkpoint's, or a note that is not a signed checkpoint raises ``ValueError``. So does a
    checkpoint with extension lines: recusal writes none (0.23 sign-off, 4.12)."""
    if not _whole(old_size):
        raise ValueError("the old size is a non-negative integer")
    if len(proof) > MAX_PROOF_LINES or not _sized(proof):
        raise ValueError(
            f"a consistency proof is at most {MAX_PROOF_LINES} hashes of {HASH_SIZE} bytes"
        )
    text, _ = split_note(note)
    head = parse_checkpoint(text)
    if head.extensions:
        raise ValueError("the checkpoint carries extension lines, which recusal does not write")
    if old_size > head.size:
        raise ValueError("the old size is above the checkpoint's size")
    lines = [f"old {old_size}\n"] + [base64.b64encode(h).decode("ascii") + "\n" for h in proof]
    return ("".join(lines) + "\n" + note).encode("utf-8")


def parse_add_checkpoint(body: bytes) -> AddCheckpoint:
    """Read an ``add-checkpoint`` request body (see :func:`add_checkpoint_body`). A body that
    is not one raises ``ValueError``; whether its sizes, proof and signatures hold is the
    witness's to decide, not this reader's."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the request body is not UTF-8") from None
    head, blank, note = text.partition("\n\n")
    if not blank:
        raise ValueError("no empty line follows the old size and proof lines")
    lines = head.split("\n")
    old = _OLD.fullmatch(lines[0])
    if not old:
        raise ValueError("the first line is not 'old', a space and a size")
    if len(lines) - 1 > MAX_PROOF_LINES:
        raise ValueError(f"more than {MAX_PROOF_LINES} consistency proof lines")
    proof = tuple(_hash_line(line, "a consistency proof line") for line in lines[1:])
    signed, signatures = split_note(note)
    return AddCheckpoint(int(old.group(1)), proof, parse_checkpoint(signed), signed, signatures)


class WitnessAnswer(NamedTuple):
    """A witness's answer to ``add-checkpoint``: the HTTP ``status``, the ``content_type``
    (``None`` where there is none) and the ``body``."""

    status: int
    content_type: Optional[str]
    body: bytes


def size_body(size: int) -> bytes:
    """The body of a ``409`` answer: "The response body MUST consist of the tree size of the
    latest cosigned checkpoint in decimal, followed by a newline (U+000A)." (tlog-witness)"""
    if not _whole(size):
        raise ValueError("a size is a non-negative integer")
    return f"{size}\n".encode("ascii")


def parse_size_body(content_type: Optional[str], body: bytes) -> int:
    """The witness's size from a ``409`` answer (see :func:`size_body`). The media type is
    compared without its parameters or case; anything but ``text/x.tlog.size`` and one decimal
    size ending in a newline raises ``ValueError``."""
    media = (content_type or "").split(";")[0].strip().lower()
    if media != SIZE_CONTENT_TYPE:
        raise ValueError(f"the answer's content type is not {SIZE_CONTENT_TYPE}")
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("the answer is not ASCII") from None
    if not text.endswith("\n") or not _SIZE.fullmatch(text[:-1]):
        raise ValueError("the answer is not a decimal size and a newline")
    return int(text[:-1])
