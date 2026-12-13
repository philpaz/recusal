"""Signing and checking C2SP checkpoint notes with ML-DSA-44 and Ed25519.

The one module of recusal that imports ``cryptography``, and only inside its functions, so
``import recusal`` needs the standard library alone. Signing, and checking a signature
against a key, need the ``witness`` extra: ``pip install "recusal[witness]"``, which installs
``cryptography`` 48.0.0 or later (its changelog, 48.0.0: "Added support for ... mldsa when
using OpenSSL 3.5.0 or later, in addition to the existing AWS-LC and BoringSSL support. This
means post-quantum algorithms are now available to users of our wheels."). Without it,
:class:`SigningUnavailable` says so; reading keys and signature lines needs nothing.

What is here, each in the form the C2SP text sets out (c2sp.org, read 2026-12-13):

- **Verifier keys.** signed-note: "<key name>+hex(32-bit key ID)+base64(signature type ||
  public key)", with "key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]".
  :func:`parse_key` reads one, refusing a key ID that is not the one its name, type and key
  give; :func:`verifier_key` writes one.
- **Three signature types.** ``0x06`` ML-DSA-44 (tlog-checkpoint: "This signature type can be
  used either by the log to authenticate itself, or by an arbitrary cosigner role"): the
  signature covers tlog-cosignature's ``CosignedSubtree`` (``"subtree/v1\\n\\0"``, the signer's
  name, an 8-byte time, the origin, 0, the size and the root), and the line carries "The
  timestamp as an eight-byte, big-endian integer" before it. ``0x01`` Ed25519 log signature:
  "computed by signing the note text with Ed25519. This signature type only supports the log
  itself", with no time. ``0x04`` Ed25519 cosignature, over ``cosignature/v1``, ``time T`` and
  the checkpoint's lines, with the time before it. recusal signs with ``0x06`` and ``0x01``
  and checks all three.
- **Log keys** (0.23 rulings D-S1 and D-S2). A log key is ML-DSA-44 by default (tlog-checkpoint:
  "ML-DSA-44 checkpoint cosignatures SHOULD be used"), named after the log's origin ("When the
  log is authenticating itself, the cosigner name SHOULD be the log origin"). Ed25519 is only
  an opt-in second log line, with its own key (signed-note: "The same public key SHOULD NOT be
  reused for different signature types"); no composite of the two is made here.
  :func:`load_log_keys` refuses a log key named after another origin. The same :class:`Signer`
  serves a witness, whose ML-DSA-44 key cosigns the checkpoints of the logs it is given.
- **Key files.** :func:`generate_key` writes the private key (its 32-byte seed) to a new file
  as one UTF-8 line (a name may be any UTF-8 name a log may have),
  ``PRIVATE+KEY+<name>+<key ID>+base64(type || seed)``, the layout of Go's note package
  (golang.org/x/mod/sumdb/note: ``skey = fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, h,
  base64.StdEncoding.EncodeToString(privkey))``, ``privkey`` the type byte and the seed, for
  Ed25519 and ML-DSA-44 alike; tests/test_signing.py reads its documented example key), created
  exclusively (an existing file is never overwritten) with mode 0600 (:func:`recusal._atomic.create_new`, the
  package's one way to make a new private file). On POSIX that makes it owner-only, and
  :func:`load_key` refuses a key file that grants its group or others any access. On Windows
  the mode is not enforced: the file takes its folder's access list, recusal sets none and
  checks none, so keep the key in a folder only its owner can open.
- **Checking a note.** :func:`check_note` checks every signature line against the full key
  strings given and names, for each, the signer, the key ID, the algorithm, the role (``log``
  where the key name is the checkpoint's origin, ``cosigner`` otherwise), the status, and the
  time a timestamped type carries. signed-note: "Verifiers MUST ignore signatures from unknown
  keys, even if they share a name or ID (but not both) with a known key. If the key name and
  ID match a known key, verifiers MUST verify the signature." A line from no key given is
  ``unknown_key`` (``not_checked`` where no key was given at all); one from a key given is
  ``verified`` or ``failed``. The type comes from the key given, never from the signature's
  length, so a time is read only from a type that carries one.

A key ID is four bytes: it names a key, it does not prove who holds it (signed-note: "the key
ID is intentionally short, as it is an identifier, and not a cryptographically strong hash").
Trust a key only from its full key string, obtained yourself."""

import base64
import hashlib
import os
import re
import struct
import time
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from ._atomic import create_new
from .tlog import _DASH, TreeHead, _canonical_b64, _origin, parse_checkpoint

__all__ = [
    "INSTALL",
    "ED25519",
    "ED25519_COSIGNATURE",
    "ML_DSA_44",
    "ALGORITHMS",
    "SIGNATURE_STATUSES",
    "MAX_SIGNATURES",
    "SigningUnavailable",
    "VerifierKey",
    "Signature",
    "Signer",
    "key_id",
    "verifier_key",
    "parse_key",
    "read_keys",
    "check_note",
    "trusts",
    "available",
    "generate_key",
    "load_key",
    "load_log_keys",
    "sign_lines",
]

#: What installs the signing support.
INSTALL = 'pip install "recusal[witness]"'

#: signed-note, type 0x01: "Ed25519 signatures as specified by this document."
ED25519 = 0x01
#: signed-note, type 0x04: "Timestamped Ed25519 checkpoint cosignatures".
ED25519_COSIGNATURE = 0x04
#: signed-note, type 0x06: "Timestamped ML-DSA-44 checkpoint cosignatures".
ML_DSA_44 = 0x06

ALGORITHMS = {ED25519: "Ed25519", ED25519_COSIGNATURE: "Ed25519", ML_DSA_44: "ML-DSA-44"}
#: The public key's length for each type: Ed25519's 32 bytes; tlog-checkpoint, "1312-byte
#: ML-DSA-44 cosigner public key".
_PUBLIC = {ED25519: 32, ED25519_COSIGNATURE: 32, ML_DSA_44: 1312}
#: The signature's length after the key ID (and the 8-byte time, where the type has one).
_SIGNED = {ED25519: 64, ED25519_COSIGNATURE: 64, ML_DSA_44: 2420}
_TIMESTAMPED = (ED25519_COSIGNATURE, ML_DSA_44)
#: The types recusal signs with: a log's ML-DSA-44 line, and its opt-in Ed25519 line.
_SIGNS = {"ML-DSA-44": ML_DSA_44, "Ed25519": ED25519}

SIGNATURE_STATUSES = ("verified", "failed", "unknown_key", "not_checked")

#: signed-note: "Verifiers SHOULD apply a maximum limit to the number of signatures in a note
#: ... but MUST accept at least up to 16 signatures."
MAX_SIGNATURES = 16

#: tlog-cosignature: "uint8 label[12] = "subtree/v1\n\0";".
_LABEL = b"subtree/v1\n\x00"
_KEY_ID = re.compile(r"[0-9a-f]{8}")
_PRIVATE = "PRIVATE+KEY+"
_SEED = 32


class SigningUnavailable(ImportError):
    """Signing, or checking a signature against a key, was asked for where ``cryptography``
    with ML-DSA-44 is not installed. The message names what installs it."""


class VerifierKey(NamedTuple):
    """A verifier key read from its text: the key ``name``, the 4-byte ``key_id``, the
    signature ``type`` and the ``public`` key."""

    name: str
    key_id: bytes
    type: int
    public: bytes


class Signature(NamedTuple):
    """What one signature line of a note is: the signer's ``name``, its ``key_id`` (8 hex
    digits), the signature ``type`` and ``algorithm`` (from the key given; ``None`` and
    ``unknown`` without one), its ``role`` (``log`` where the name is the checkpoint's origin,
    ``cosigner`` otherwise), its ``status`` (one of :data:`SIGNATURE_STATUSES`), and the
    ``time`` it carries (POSIX seconds) where its type has one and it verified."""

    name: str
    key_id: str
    type: Optional[int]
    algorithm: str
    role: str
    status: str
    time: Optional[int]


def _crypto() -> Any:
    """The ``cryptography`` modules this needs, imported here and nowhere else."""
    try:
        from cryptography import exceptions
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
    except ImportError as exc:
        raise SigningUnavailable(
            f"signing and checking signatures need the witness extra: {INSTALL} "
            f"(cryptography 48.0.0 or later; here: {exc})"
        ) from None
    return _Crypto(exceptions, ed25519, mldsa)


class _Crypto(NamedTuple):
    exceptions: Any
    ed25519: Any
    mldsa: Any


def _unsupported() -> SigningUnavailable:
    return SigningUnavailable(
        "this cryptography build has no ML-DSA-44 (it needs OpenSSL 3.5.0 or later, AWS-LC or "
        f"BoringSSL; the wheels {INSTALL} installs have it)"
    )


def key_id(name: str, type_: int, public: bytes) -> bytes:
    """signed-note: "key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]"."""
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([type_]) + public).digest()[:4]


def verifier_key(name: str, type_: int, public: bytes) -> str:
    """The verifier key text for ``public``, a key of signature type ``type_`` named
    ``name``."""
    blob = base64.b64encode(bytes([type_]) + public).decode("ascii")
    return f"{name}+{key_id(name, type_, public).hex()}+{blob}"


def parse_key(text: str) -> VerifierKey:
    """Read a verifier key (space around it dropped: a key read from a file on Windows may end
    in a carriage return). Anything but a key of type 0x01, 0x04 or 0x06 whose key ID is the one
    its name, type and key give raises ``ValueError``."""
    name, plus, rest = text.strip().partition("+")
    hex_id, plus_too, blob = rest.partition("+")
    if not plus or not plus_too:
        raise ValueError("a verifier key is a key name, a key ID and a key, joined by '+'")
    _origin(name, "the key name")
    if not _KEY_ID.fullmatch(hex_id):
        raise ValueError("the key ID is not 8 lowercase hex digits")
    raw = _canonical_b64(blob, "the key")
    if not raw or raw[0] not in _PUBLIC:
        kind = f"0x{raw[0]:02x}" if raw else "none"
        raise ValueError(f"the signature type is {kind}; recusal checks 0x01, 0x04 and 0x06")
    type_, public = raw[0], raw[1:]
    if len(public) != _PUBLIC[type_]:
        raise ValueError(f"a type 0x{type_:02x} key is {_PUBLIC[type_]} bytes, not {len(public)}")
    if key_id(name, type_, public).hex() != hex_id:
        raise ValueError(
            "the key ID is not SHA-256(key name || 0x0A || signature type || public key)[:4]"
        )
    return VerifierKey(name, bytes.fromhex(hex_id), type_, public)


def _cosigned_subtree(name: str, when: int, origin: str, size: int, root: bytes) -> bytes:
    """tlog-cosignature's ``CosignedSubtree`` for a checkpoint: "struct { uint8 label[12] =
    "subtree/v1\\n\\0"; opaque cosigner_name<1..2^8-1>; uint64 timestamp; opaque
    log_origin<1..2^8-1>; uint64 start; uint64 end; uint8 hash[32]; }", with "start to zero and
    end to the tree size". Both names are at most 255 bytes (:func:`recusal.tlog._origin`)."""
    signer, log = name.encode("utf-8"), origin.encode("utf-8")
    return (
        _LABEL
        + bytes([len(signer)])
        + signer
        + struct.pack(">Q", when)
        + bytes([len(log)])
        + log
        + struct.pack(">QQ", 0, size)
        + root
    )


def _message(type_: int, name: str, text: str, head: TreeHead, when: Optional[int]) -> bytes:
    """What a signature of ``type_`` by ``name`` covers, for the note ``text``."""
    if type_ == ML_DSA_44:
        assert when is not None
        return _cosigned_subtree(name, when, head.origin, head.size, head.root)
    if type_ == ED25519_COSIGNATURE:
        # tlog-cosignature: "cosignature/v1", "time" and the time, then the checkpoint's lines
        return f"cosignature/v1\ntime {when}\n".encode("ascii") + text.encode("utf-8")
    return text.encode("utf-8")  # signed-note: "generated according to RFC 8032 over the note text"


def _line(line: str) -> Tuple[str, bytes, bytes]:
    """A signature line's key name, key ID and the bytes after the key ID. The line's form
    was checked by :func:`recusal.tlog.split_note`."""
    name, _, signature = line[2:].partition(" ")
    raw = base64.b64decode(signature)
    return name, raw[:4], raw[4:]


def _time(type_: int, payload: bytes) -> Optional[int]:
    """The time a signature of ``type_`` carries ("The timestamp as an eight-byte, big-endian
    integer", before the signature), or ``None`` for a type that carries none."""
    return int.from_bytes(payload[:8], "big") if type_ in _TIMESTAMPED else None


def _verify(c: Any, key: VerifierKey, text: str, head: TreeHead, payload: bytes) -> bool:
    """Whether one signature (``payload``: what follows its key ID) verifies under ``key``,
    over what its type covers in the note ``text``."""
    when = _time(key.type, payload)
    signature = payload[8:] if key.type in _TIMESTAMPED else payload
    if len(signature) != _SIGNED[key.type]:  # a timestamped payload under 8 bytes has none
        return False
    message = _message(key.type, key.name, text, head, when)
    try:
        if key.type == ML_DSA_44:
            public = c.mldsa.MLDSA44PublicKey.from_public_bytes(key.public)
        else:
            public = c.ed25519.Ed25519PublicKey.from_public_bytes(key.public)
        public.verify(signature, message)
    except c.exceptions.UnsupportedAlgorithm:
        raise _unsupported() from None
    except (c.exceptions.InvalidSignature, ValueError):
        return False
    return True


def read_keys(keys: Sequence[str]) -> Dict[Tuple[str, bytes], VerifierKey]:
    """The verifier key strings ``keys``, read (:func:`parse_key`) and found by name and key
    ID. A string given as ``keys`` itself, a key that is not one, or two keys with one name
    and key ID but different keys, raises ``ValueError``; the same key given twice is one."""
    if isinstance(keys, str):
        raise ValueError("keys are a list of verifier key strings, not one string")
    known: Dict[Tuple[str, bytes], VerifierKey] = {}
    for given in keys:
        key = parse_key(given)
        if known.setdefault((key.name, key.key_id), key) != key:
            raise ValueError(f"two keys given for {key.name} share the key ID {key.key_id.hex()}")
    return known


def check_note(text: str, lines: Sequence[str], keys: Sequence[str]) -> Tuple[Signature, ...]:
    """Each signature line of a checkpoint note (``text`` and the ``lines`` of
    :func:`recusal.tlog.split_note`), checked against the verifier key strings ``keys``, as the
    module describes. ``cryptography`` is needed only where a line's name and key ID match a
    key given. A note with more than :data:`MAX_SIGNATURES` lines, two lines with one name and
    key ID (tlog-checkpoint: "there MUST NOT be multiple signature lines with both the same key
    name and the same key id"), a key that is not one, or two keys given with one name and key
    ID but different keys, raises ``ValueError``."""
    known = read_keys(keys)
    head = parse_checkpoint(text)
    if len(lines) > MAX_SIGNATURES:
        raise ValueError(f"the note carries {len(lines)} signatures; at most {MAX_SIGNATURES}")
    seen = set()
    out: List[Signature] = []
    crypto: Any = None
    for line in lines:
        name, kid, payload = _line(line)
        if (name, kid) in seen:
            raise ValueError(f"two signature lines by {name} carry the key ID {kid.hex()}")
        seen.add((name, kid))
        role = "log" if name == head.origin else "cosigner"
        key = known.get((name, kid))
        if key is None:
            status = "unknown_key" if known else "not_checked"
            out.append(Signature(name, kid.hex(), None, "unknown", role, status, None))
            continue
        crypto = crypto or _crypto()
        good = _verify(crypto, key, text, head, payload)
        status, when = ("verified", _time(key.type, payload)) if good else ("failed", None)
        out.append(Signature(name, kid.hex(), key.type, ALGORITHMS[key.type], role, status, when))
    return tuple(out)


def trusts(keys: Sequence[str]) -> Callable[[str, Tuple[str, ...]], bool]:
    """What a witness asks of a submitted note, for one log's entry in
    ``recusal.tlog_witness``'s ``logs``, given the verifier keys it trusts for that log.
    tlog-witness (c2sp.org, read 2026-12-13): "The witness MUST verify the checkpoint's
    signatures against the public key(s) it trusts for the checkpoint origin, and it MUST
    ignore signatures from unknown keys." It answers 403 "if either no signature from a trusted
    key for the origin is present, or a signature line's key name and ID match a trusted key
    but the signature itself fails to verify". So: true where a line by a key in ``keys``
    verifies and none fails. A note that is not one (:func:`check_note`'s ``ValueError``) is
    false. The keys are read now: one that is not a verifier key raises ``ValueError`` here,
    not at the first request."""
    read_keys(keys)
    keys = tuple(keys)

    def trusted(text: str, lines: Tuple[str, ...]) -> bool:
        try:
            found = check_note(text, lines, keys)
        except ValueError:
            return False
        if any(s.status == "failed" for s in found):
            return False
        return any(s.status == "verified" for s in found)

    return trusted


# ---- private keys ----------------------------------------------------------------------------


class Signer:
    """A private key, loaded by :func:`load_key`: ``name``, signature ``type``, ``key_id`` and
    ``vkey`` (its verifier key text). :meth:`sign` writes its signature line for a checkpoint;
    ``now`` gives the time a timestamped line carries (POSIX seconds)."""

    def __init__(
        self, name: str, type_: int, private: Any, public: bytes, now: Callable[[], float]
    ) -> None:
        self.name = name
        self.type = type_
        self.algorithm = ALGORITHMS[type_]
        self.key_id = key_id(name, type_, public)
        self.vkey = verifier_key(name, type_, public)
        self._private = private
        self._now = now

    def sign(self, text: bytes) -> str:
        """The signature line (with its newline) for the checkpoint note text ``text``. A text
        that is not a checkpoint, or carries extension lines (an ML-DSA-44 signature would not
        cover them; recusal writes none), raises ``ValueError``; so does an Ed25519 log key
        asked to sign another origin's checkpoint (tlog-checkpoint: "This signature type only
        supports the log itself")."""
        head = parse_checkpoint(text.decode("utf-8"))
        if head.extensions:
            raise ValueError("recusal signs no checkpoint with extension lines")
        if self.type == ED25519 and head.origin != self.name:
            raise ValueError(f"the Ed25519 log key of {self.name} signs no other log's checkpoint")
        if self.type == ML_DSA_44:
            when = int(self._now())
            message = _cosigned_subtree(self.name, when, head.origin, head.size, head.root)
            payload = struct.pack(">Q", when) + self._private.sign(message)
        else:
            payload = self._private.sign(text)
        signature = base64.b64encode(self.key_id + payload).decode("ascii")
        return f"{_DASH} {self.name} {signature}\n"


def _keypair(c: Any, type_: int, seed: Optional[bytes]) -> Tuple[Any, bytes, bytes]:
    """The private key of ``type_`` from ``seed`` (a new one where ``seed`` is ``None``), its
    seed and its public key."""
    try:
        if type_ == ML_DSA_44:
            cls = c.mldsa.MLDSA44PrivateKey
            private = cls.generate() if seed is None else cls.from_seed_bytes(seed)
        else:
            cls = c.ed25519.Ed25519PrivateKey
            private = cls.generate() if seed is None else cls.from_private_bytes(seed)
    except c.exceptions.UnsupportedAlgorithm:
        raise _unsupported() from None
    return private, private.private_bytes_raw(), private.public_key().public_bytes_raw()


def available() -> bool:
    """Whether signing and checking signatures work here: ``cryptography`` is installed and
    its build has ML-DSA-44."""
    try:
        _keypair(_crypto(), ML_DSA_44, bytes(_SEED))
    except SigningUnavailable:
        return False
    return True


def generate_key(name: str, path: str, *, algorithm: str = "ML-DSA-44") -> str:
    """Make a new private key named ``name`` (for a log key, its origin), write it to a new
    file at ``path`` as the module describes, and return its verifier key text. ``algorithm``
    is ``ML-DSA-44`` (the default) or ``Ed25519`` (a log's opt-in second line). An existing
    ``path`` raises ``FileExistsError`` and is left as it was."""
    if algorithm not in _SIGNS:
        raise ValueError(f"recusal makes ML-DSA-44 and Ed25519 keys, not {algorithm!r}")
    _origin(name, "the key name")
    type_ = _SIGNS[algorithm]
    _, seed, public = _keypair(_crypto(), type_, None)
    blob = base64.b64encode(bytes([type_]) + seed).decode("ascii")
    line = f"{_PRIVATE}{name}+{key_id(name, type_, public).hex()}+{blob}\n"
    fd = create_new(path)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(line.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        os.remove(path)  # this call made the file: no part of a key is left behind
        raise
    return verifier_key(name, type_, public)


def _owner_only(mode: int) -> bool:
    """Whether a file's mode grants its group and others nothing. Not asked on Windows, where
    the mode does not say who may read a file (its access list does)."""
    return os.name == "nt" or not mode & 0o077


def load_key(path: str, *, now: Callable[[], float] = time.time) -> Signer:
    """The private key in the file at ``path`` (as :func:`generate_key` writes it). A file that
    is not one, a key whose key ID is not its own, or on POSIX a file its group or others may
    open, raises ``ValueError``; no message carries key material."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        if not _owner_only(os.fstat(fd).st_mode):
            raise ValueError(
                f"{os.path.basename(path)!r} may be read by others than its owner; a key file "
                "is owner-only (chmod 600)"
            )
        data = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not a recusal key file") from None
    text = text.rstrip("\r\n")
    if not text.startswith(_PRIVATE):
        raise ValueError("not a recusal key file: PRIVATE+KEY+, a name, a key ID and a key")
    name, plus, rest = text[len(_PRIVATE) :].partition("+")
    hex_id, plus_too, blob = rest.partition("+")
    if not plus or not plus_too:
        raise ValueError("not a recusal key file: PRIVATE+KEY+, a name, a key ID and a key")
    _origin(name, "the key name")
    raw = _canonical_b64(blob, "the key")
    if len(raw) != 1 + _SEED or raw[0] not in _SIGNS.values():
        raise ValueError("the key is not an ML-DSA-44 or Ed25519 seed of 32 bytes")
    type_ = raw[0]
    private, _, public = _keypair(_crypto(), type_, raw[1:])
    if not _KEY_ID.fullmatch(hex_id) or key_id(name, type_, public).hex() != hex_id:
        raise ValueError("the key ID in the key file is not the key's own")
    return Signer(name, type_, private, public, now)


def load_log_keys(
    paths: Sequence[str], origin: str, *, now: Callable[[], float] = time.time
) -> List[Signer]:
    """The log's keys from the files at ``paths``, to sign checkpoints of ``origin``: each
    named after ``origin`` (one key per origin), one of them ML-DSA-44 (Ed25519 is only a
    second line beside it), and no key twice; ML-DSA-44 keys first, so they sign the first
    lines. Anything else raises ``ValueError``."""
    signers = sorted((load_key(path, now=now) for path in paths), key=lambda s: s.type != ML_DSA_44)
    for signer in signers:
        if signer.name != origin:
            raise ValueError(f"a log key for {signer.name} signs no checkpoint of {origin}")
    if not any(signer.type == ML_DSA_44 for signer in signers):
        raise ValueError("a log signs with an ML-DSA-44 key; Ed25519 is only a second line")
    if len({signer.key_id for signer in signers}) != len(signers):
        raise ValueError("the same log key is given twice")
    return signers


def sign_lines(text: bytes, signers: Sequence[Signer]) -> str:
    """Every signer's line for the checkpoint note text ``text``, in order."""
    return "".join(signer.sign(text) for signer in signers)
