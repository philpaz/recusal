"""Signing and checking C2SP checkpoint notes (recusal._signing; 0.23 rulings D-S1 and D-S2).

Every signature check here is held to an answer made outside this code:

- the signed-note specification's own example key and signed note (c2sp.org/signed-note,
  "The following verifier key ... verifies the following signed note");
- real notes from the 0.23 spike (``tests/fixtures/tlog_spike_*``): omniwitness, the Go
  reference witness, cosigned them with its Ed25519 (type 0x04) and ML-DSA-44 (0x06) keys, and
  torchwood.VerifyCheckpoint accepted both. The spike's pq transcript: "[PASS]
  torchwood.VerifyCheckpoint(C31.cosigned): origin="acme.example/recusal-audit/v1/agents-pq"
  N=31, 2 verified signatures: acme.example/recusal-audit/v1/agents-pq (time 1797121126)
  customer.example/witness-mldsa (time 1797121126)"; the cosignature times the spike's
  verifier read from C65.cosigned: 1797120300;
- the byte layout of the spike's ML-DSA-44 log signature, which omniwitness accepted (HTTP
  200) and torchwood verified: key ID, 8-byte time, then a signature over tlog-cosignature's
  CosignedSubtree. The layout test rebuilds it from the specification, independently of the
  module, and checks a line the module signs with cryptography's own verifier.

The tests that sign or verify need ``recusal[witness]`` (cryptography 48.0.0 or later, with
ML-DSA-44); those that do not run without it, with cryptography blocked."""

import base64
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

import pytest

from recusal import _signing
from recusal._signing import (
    INSTALL,
    MAX_SIGNATURES,
    Signature,
    SigningUnavailable,
    check_note,
    generate_key,
    key_id,
    load_key,
    load_log_keys,
    parse_key,
    read_keys,
    sign_lines,
    trusts,
    verifier_key,
)
from recusal.tlog import checkpoint_text, split_note

FIXTURES = Path(__file__).parent / "fixtures"
KEYS = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
C65 = (FIXTURES / "tlog_spike_C65.cosigned").read_text(encoding="utf-8")
C31 = (FIXTURES / "tlog_spike_pq_C31.cosigned").read_text(encoding="utf-8")
EU1 = "acme.example/recusal-audit/v1/agents-eu1"
PQ = "acme.example/recusal-audit/v1/agents-pq"
W_ED, W_ML = "customer.example/witness-ed25519", "customer.example/witness-mldsa"
DASH = chr(0x2014)

# c2sp.org/signed-note, "Test vectors"
SPEC_VKEY = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"
SPEC_TEXT = "This is an example message.\n"
SPEC_LINE = (
    f"{DASH} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3"
    "mFXmRKuwHjG1Yu72IneyaQM="
)

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {INSTALL}")
NOW = 1797200000  # a fixed signing time, so a line's bytes are known


@pytest.fixture
def no_cryptography(monkeypatch):
    """cryptography made unimportable, as on an install without the witness extra."""
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "cryptography", None)


def _split(note):
    return split_note(note)


# ---- verifier keys: read with the standard library alone ------------------------------------


def test_the_spec_s_example_key_reads_and_its_key_id_is_the_one_computed():
    key = parse_key(SPEC_VKEY)
    assert (key.name, key.key_id.hex(), key.type, len(key.public)) == (
        "example.com/foo",
        "530d903a",
        0x01,
        32,
    )
    assert key_id(key.name, key.type, key.public).hex() == "530d903a"
    assert verifier_key(key.name, key.type, key.public) == SPEC_VKEY


def test_the_spike_s_real_keys_read_and_write_back_byte_for_byte():
    for name in ("log_eu1", "w_ed25519", "w_mldsa", "log_pq"):
        key = parse_key(KEYS[name])
        assert verifier_key(key.name, key.type, key.public) == KEYS[name]
    assert [parse_key(KEYS[n]).type for n in ("log_eu1", "w_ed25519", "w_mldsa", "log_pq")] == [
        0x01,
        0x04,
        0x06,
        0x06,
    ]
    assert len(parse_key(KEYS["log_pq"]).public) == 1312


def _with_blob(vkey, raw):
    name, hex_id, _ = vkey.split("+", 2)
    return f"{name}+{hex_id}+{base64.b64encode(raw).decode('ascii')}"


@pytest.mark.parametrize(
    "text, why",
    [
        ("example.com/foo+530d903b+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k", "key ID is not"),
        ("example.com/foo+530D903A+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k", "8 lowercase"),
        ("example.com/foo+530d903a", "joined by"),
        ("example.com/foo", "joined by"),
        ("example.com/foo+530d903a+Aekye Rrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k", "canonical"),
        ("example.com/foo+530d903a+Aeky!Rrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k", "not base64"),
        ("example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2l", "key ID is not"),
        ("+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k", "empty"),
    ],
)
def test_a_key_that_is_not_one_is_refused(text, why):
    with pytest.raises(ValueError, match=why):
        parse_key(text)


def _blob(vkey):
    """The key bytes (type, then key) of a verifier key; base64 may itself hold a plus."""
    return base64.b64decode(vkey.split("+", 2)[2])


def test_a_key_of_another_type_or_length_is_refused():
    raw = _blob(SPEC_VKEY)
    with pytest.raises(ValueError, match="type is 0x02"):
        parse_key(_with_blob(SPEC_VKEY, b"\x02" + raw[1:]))
    with pytest.raises(ValueError, match="32 bytes, not 31"):
        parse_key(_with_blob(SPEC_VKEY, raw[:-1]))
    with pytest.raises(ValueError, match="1312 bytes, not 32"):
        parse_key(_with_blob(SPEC_VKEY, b"\x06" + raw[1:]))
    with pytest.raises(ValueError, match="type is none"):
        parse_key(_with_blob(SPEC_VKEY, b""))


def test_a_key_read_from_a_file_may_end_in_a_line_break():
    assert parse_key(SPEC_VKEY + "\r\n") == parse_key(SPEC_VKEY)


def test_keys_are_a_list_and_two_different_keys_cannot_share_a_name_and_id(monkeypatch):
    with pytest.raises(ValueError, match="not one string"):
        read_keys(SPEC_VKEY)
    assert len(read_keys([SPEC_VKEY, SPEC_VKEY])) == 1  # the same key twice is one key
    # signed-note: an attacker "can easily compute a public key that will collide a target key
    # hash"; such a pair, given together, is refused rather than either one picked
    monkeypatch.setattr(_signing, "key_id", lambda *args: bytes.fromhex("530d903a"))
    raw = _blob(SPEC_VKEY)
    other = _with_blob(SPEC_VKEY, raw[:-1] + bytes([raw[-1] ^ 1]))
    with pytest.raises(ValueError, match="share the key ID 530d903a"):
        read_keys([SPEC_VKEY, other])


# ---- checking a note without cryptography ----------------------------------------------------


def test_without_keys_every_line_is_named_not_checked_and_cryptography_is_not_needed(
    no_cryptography,
):
    text, lines = _split(C65)
    assert check_note(text, lines, ()) == (
        Signature(EU1, "fb83e628", None, "unknown", "log", "not_checked", None),
        Signature(W_ED, "62143b3b", None, "unknown", "cosigner", "not_checked", None),
        Signature(W_ML, "37cfd0b3", None, "unknown", "cosigner", "not_checked", None),
    )


def test_a_line_by_no_key_given_is_unknown_and_needs_no_cryptography(no_cryptography):
    text, lines = _split(C65)
    found = check_note(text, lines, [SPEC_VKEY])
    assert [s.status for s in found] == ["unknown_key"] * 3
    # same name, other key ID: still unknown (signed-note: "even if they share a name or ID")
    key = parse_key(KEYS["log_eu1"])
    other = verifier_key(EU1, 0x01, bytes(32))
    assert parse_key(other).key_id != key.key_id
    assert check_note(text, lines, [other])[0].status == "unknown_key"


def test_signing_or_checking_a_known_key_needs_the_extra_and_says_how(no_cryptography, tmp_path):
    assert not _signing.available()
    text, lines = _split(C65)
    with pytest.raises(SigningUnavailable, match=r'pip install "recusal\[witness\]"'):
        check_note(text, lines, [KEYS["log_eu1"]])
    target = tmp_path / "log.key"
    with pytest.raises(SigningUnavailable, match="cryptography 48.0.0 or later"):
        generate_key(EU1, str(target))
    assert not target.exists()  # nothing is written where nothing could be signed


def test_two_lines_by_one_key_and_more_than_sixteen_lines_are_refused():
    text, lines = _split(C65)
    with pytest.raises(ValueError, match="two signature lines by .*agents-eu1 carry the key ID"):
        check_note(text, lines + lines[:1], ())
    many = tuple(f"{DASH} w{i}.example {base64.b64encode(bytes(8)).decode()}" for i in range(17))
    with pytest.raises(ValueError, match="carries 17 signatures; at most 16"):
        check_note(text, many, ())
    assert len(check_note(text, many[:MAX_SIGNATURES], ())) == 16


# ---- the outside answers --------------------------------------------------------------------


@needs_signing
def test_the_spec_s_example_signature_verifies_and_a_changed_text_does_not():
    key = parse_key(SPEC_VKEY)
    payload = base64.b64decode(SPEC_LINE.split(" ")[2])[4:]
    c = _signing._crypto()
    assert _signing._verify(c, key, SPEC_TEXT, None, payload)
    assert not _signing._verify(c, key, SPEC_TEXT.replace("example", "Example"), None, payload)


@needs_signing
def test_the_spike_s_real_cosigned_notes_verify_line_by_line():
    text, lines = _split(C65)
    keys = [KEYS["log_eu1"], KEYS["w_ed25519"], KEYS["w_mldsa"]]
    assert check_note(text, lines, keys) == (
        Signature(EU1, "fb83e628", 0x01, "Ed25519", "log", "verified", None),
        Signature(W_ED, "62143b3b", 0x04, "Ed25519", "cosigner", "verified", 1797120300),
        Signature(W_ML, "37cfd0b3", 0x06, "ML-DSA-44", "cosigner", "verified", 1797120300),
    )
    # an ML-DSA-44 log signature and omniwitness's ML-DSA-44 cosignature: torchwood's times
    text, lines = _split(C31)
    assert check_note(text, lines, [KEYS["log_pq"], KEYS["w_mldsa"]]) == (
        Signature(PQ, "690e874c", 0x06, "ML-DSA-44", "log", "verified", 1797121126),
        Signature(W_ML, "37cfd0b3", 0x06, "ML-DSA-44", "cosigner", "verified", 1797121126),
    )


def _flip(line, at):
    """``line`` with one byte of its signature changed, ``at`` bytes after the key ID."""
    name = line.split(" ")[1]
    raw = bytearray(base64.b64decode(line.split(" ")[2]))
    raw[4 + at] ^= 1
    return f"{DASH} {name} {base64.b64encode(bytes(raw)).decode('ascii')}"


@needs_signing
@pytest.mark.parametrize("at", [0, 7, 8, 100], ids=["time", "time-low", "signature", "mid"])
def test_one_changed_byte_of_an_ml_dsa_line_fails_under_its_key(at):
    text, lines = _split(C31)
    changed = (_flip(lines[0], at), lines[1])
    found = check_note(text, changed, [KEYS["log_pq"], KEYS["w_mldsa"]])
    assert [s.status for s in found] == ["failed", "verified"]
    assert found[0].time is None  # a time is shown only from a line that verified


@needs_signing
def test_a_checkpoint_changed_under_its_signatures_fails_every_line():
    text, lines = _split(C31)
    other = text.replace("\n31\n", "\n30\n")
    found = check_note(other, lines, [KEYS["log_pq"], KEYS["w_mldsa"]])
    assert [s.status for s in found] == ["failed", "failed"]
    text, lines = _split(C65)
    keys = [KEYS["log_eu1"], KEYS["w_ed25519"], KEYS["w_mldsa"]]
    found = check_note(text.replace("\n65\n", "\n64\n"), lines, keys)
    assert [s.status for s in found] == ["failed", "failed", "failed"]


@needs_signing
def test_a_signature_cut_short_or_lengthened_fails_and_never_raises():
    text, lines = _split(C31)
    name, signature = lines[0].split(" ")[1:]
    raw = base64.b64decode(signature)
    for cut in (raw[:4] + raw[4:10], raw + b"\x00", raw[:-1]):
        line = f"{DASH} {name} {base64.b64encode(cut).decode('ascii')}"
        assert check_note(text, (line,), [KEYS["log_pq"]])[0].status == "failed"


# ---- what recusal signs: the layout the spike's outside verifiers accepted ------------------


def _cosigned_subtree(name, when, origin, size, root):
    """tlog-cosignature's CosignedSubtree, rebuilt here from the specification text (not
    from the module): "subtree/v1\\n\\0", the cosigner name with a 1-byte length, the 8-byte
    timestamp, the log origin with a 1-byte length, start 0 and end the size, the hash."""
    return (
        b"subtree/v1\n\x00"
        + bytes([len(name.encode())])
        + name.encode()
        + when.to_bytes(8, "big")
        + bytes([len(origin.encode())])
        + origin.encode()
        + struct.pack(">QQ", 0, size)
        + root
    )


@needs_signing
def test_the_rebuilt_layout_is_the_one_torchwood_accepted():
    """The independent rebuild checked against the real ML-DSA-44 log line of C31, which
    torchwood verified: if the rebuild were wrong, this would fail."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    text, lines = _split(C31)
    origin, size, root_b64 = text.splitlines()
    raw = base64.b64decode(lines[0].split(" ")[2])
    key = parse_key(KEYS["log_pq"])
    assert raw[:4] == hashlib.sha256(PQ.encode() + b"\n\x06" + key.public).digest()[:4]
    when = int.from_bytes(raw[4:12], "big")
    message = _cosigned_subtree(PQ, when, origin, int(size), base64.b64decode(root_b64))
    mldsa.MLDSA44PublicKey.from_public_bytes(key.public).verify(raw[12:], message)
    assert (when, len(raw)) == (1797121126, 4 + 8 + 2420)


@needs_signing
def test_an_ml_dsa_log_line_recusal_signs_has_that_layout_byte_for_byte(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    origin = "example.org/recusal-audit/v1/layout"
    vkey = generate_key(origin, str(tmp_path / "log.key"))
    public = _blob(vkey)[1:]
    root = hashlib.sha256(b"a root").digest()
    text = checkpoint_text(origin, 7, root)
    line = load_key(str(tmp_path / "log.key"), now=lambda: NOW).sign(text.encode())
    # signed-note: "em dash (U+2014), space (U+0020), key name, space, base64-encoded signature"
    assert line.startswith(f"{DASH} {origin} ") and line.endswith("\n") and line.count(" ") == 2
    raw = base64.b64decode(line[:-1].split(" ")[2])
    expected_id = hashlib.sha256(origin.encode() + b"\n" + b"\x06" + public).digest()[:4]
    typed = base64.b64encode(b"\x06" + public).decode("ascii")
    assert vkey == f"{origin}+{expected_id.hex()}+{typed}"
    assert raw[:4] == expected_id and raw[4:12] == NOW.to_bytes(8, "big")
    assert len(raw) == 4 + 8 + 2420 == len(base64.b64decode(_split(C31)[1][0].split(" ")[2]))
    message = _cosigned_subtree(origin, NOW, origin, 7, root)
    mldsa.MLDSA44PublicKey.from_public_bytes(public).verify(raw[12:], message)
    assert check_note(text, (line[:-1],), [vkey])[0] == Signature(
        origin, expected_id.hex(), 0x06, "ML-DSA-44", "log", "verified", NOW
    )


#: An origin outside ASCII: a name is "a non-empty UTF-8 string" (tlog-cosignature), so what
#: is signed, and the 1-byte lengths of the CosignedSubtree, are counted in UTF-8 bytes.
UTF8_ORIGIN = "bücher.example/recusal-audit/v1/日本"


@needs_signing
@pytest.mark.parametrize("origin", ["example.org/recusal-audit/v1/classic", UTF8_ORIGIN])
def test_an_opt_in_ed25519_log_line_is_a_signed_note_signature_over_the_text(tmp_path, origin):
    from cryptography.hazmat.primitives.asymmetric import ed25519

    vkey = generate_key(origin, str(tmp_path / "ed.key"), algorithm="Ed25519")
    public = _blob(vkey)[1:]
    text = checkpoint_text(origin, 3, bytes(32))
    line = load_key(str(tmp_path / "ed.key")).sign(text.encode())
    raw = base64.b64decode(line[:-1].split(" ")[2])
    assert raw[:4] == hashlib.sha256(origin.encode() + b"\n\x01" + public).digest()[:4]
    assert len(raw) == 4 + 64  # signed-note 0x01: no time
    ed25519.Ed25519PublicKey.from_public_bytes(public).verify(raw[4:], text.encode("utf-8"))
    assert check_note(text, (line[:-1],), [vkey])[0] == Signature(
        origin, raw[:4].hex(), 0x01, "Ed25519", "log", "verified", None
    )


@needs_signing
def test_an_ml_dsa_line_counts_a_name_s_length_in_utf_8_bytes(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    vkey = generate_key(UTF8_ORIGIN, str(tmp_path / "log.key"))
    public = _blob(vkey)[1:]
    text = checkpoint_text(UTF8_ORIGIN, 5, bytes(32))
    line = load_key(str(tmp_path / "log.key"), now=lambda: NOW).sign(text.encode("utf-8"))
    raw = base64.b64decode(line[:-1].split(" ")[2])
    assert len(UTF8_ORIGIN.encode("utf-8")) == len(UTF8_ORIGIN) + 5
    message = _cosigned_subtree(UTF8_ORIGIN, NOW, UTF8_ORIGIN, 5, bytes(32))
    mldsa.MLDSA44PublicKey.from_public_bytes(public).verify(raw[12:], message)
    assert check_note(text, (line[:-1],), [vkey])[0].status == "verified"


class _AcceptsAnything:
    """A stand-in public key whose ``verify`` never refuses: what is left to refuse a
    signature of the wrong length is recusal's own rule, not the backend."""

    @classmethod
    def from_public_bytes(cls, public):
        return cls()

    def verify(self, signature, message):
        return None


@needs_signing
def test_a_signature_of_the_wrong_length_fails_by_recusal_s_own_rule(monkeypatch):
    from cryptography import exceptions

    fake = _signing._Crypto(
        exceptions,
        type("ed25519", (), {"Ed25519PublicKey": _AcceptsAnything}),
        type("mldsa", (), {"MLDSA44PublicKey": _AcceptsAnything}),
    )
    monkeypatch.setattr(_signing, "_crypto", lambda: fake)
    text, lines = _split(C65)
    keys = [KEYS["log_eu1"], KEYS["w_ed25519"], KEYS["w_mldsa"]]
    assert [s.status for s in check_note(text, lines, keys)] == ["verified"] * 3
    for line in lines:
        name, signature = line.split(" ")[1:]
        raw = base64.b64decode(signature)
        for changed in (raw + b"\x00", raw[:-1], raw[:4] + raw[4:10]):
            cut = f"{DASH} {name} {base64.b64encode(changed).decode('ascii')}"
            assert check_note(text, (cut,), keys)[0].status == "failed", (name, len(changed))


# ---- a log's keys, and a witness's ----------------------------------------------------------


@needs_signing
def test_a_log_signs_with_ml_dsa_first_and_ed25519_only_as_a_second_line(tmp_path):
    origin = "example.org/recusal-audit/v1/two"
    ml = generate_key(origin, str(tmp_path / "ml.key"))
    ed = generate_key(origin, str(tmp_path / "ed.key"), algorithm="Ed25519")
    signers = load_log_keys([str(tmp_path / "ed.key"), str(tmp_path / "ml.key")], origin)
    text = checkpoint_text(origin, 2, bytes(32))
    note = text + "\n" + sign_lines(text.encode(), signers)
    found = check_note(*_split(note), [ml, ed])
    assert [(s.algorithm, s.role, s.status) for s in found] == [
        ("ML-DSA-44", "log", "verified"),
        ("Ed25519", "log", "verified"),
    ]  # ML-DSA-44 first, whatever order the key files were given in
    with pytest.raises(ValueError, match="ML-DSA-44 key; Ed25519 is only a second line"):
        load_log_keys([str(tmp_path / "ed.key")], origin)
    with pytest.raises(ValueError, match="signs no checkpoint of example.org/other"):
        load_log_keys([str(tmp_path / "ml.key")], "example.org/other")
    with pytest.raises(ValueError, match="the same log key is given twice"):
        load_log_keys([str(tmp_path / "ml.key")] * 2, origin)


@needs_signing
def test_an_ed25519_log_key_signs_only_its_own_log_and_a_witness_key_cosigns_any(tmp_path):
    generate_key("example.org/a", str(tmp_path / "ed.key"), algorithm="Ed25519")
    text = checkpoint_text("example.org/b", 1, bytes(32))
    with pytest.raises(ValueError, match="signs no other log's checkpoint"):
        load_key(str(tmp_path / "ed.key")).sign(text.encode())
    w = generate_key("witness.example/w1", str(tmp_path / "w.key"))
    line = load_key(str(tmp_path / "w.key")).sign(text.encode())
    found = check_note(text, (line[:-1],), [w])
    assert (found[0].role, found[0].status) == ("cosigner", "verified")


@needs_signing
def test_extension_lines_are_never_signed(tmp_path):
    generate_key("example.org/a", str(tmp_path / "ml.key"))
    text = checkpoint_text("example.org/a", 1, bytes(32)) + "an extension\n"
    with pytest.raises(ValueError, match="extension lines"):
        load_key(str(tmp_path / "ml.key")).sign(text.encode())


@needs_signing
def test_a_witness_trusts_a_note_only_where_a_key_it_holds_verifies_and_none_fails():
    text, lines = _split(C31)
    assert trusts([KEYS["log_pq"]])(text, lines)
    assert trusts([KEYS["w_mldsa"]])(text, lines)  # a key it trusts for this origin
    assert not trusts([SPEC_VKEY])(text, lines)  # no line by a key it holds
    assert not trusts([KEYS["log_pq"]])(text, (_flip(lines[0], 50), lines[1]))
    assert not trusts([KEYS["log_pq"], KEYS["w_mldsa"]])(text, (lines[0], _flip(lines[1], 50)))
    assert not trusts([KEYS["log_pq"]])(text, lines + lines[:1])  # not a note: two lines, one key
    with pytest.raises(ValueError):
        trusts(["not a key"])


# ---- key files ------------------------------------------------------------------------------


@needs_signing
def test_a_key_file_is_one_line_made_new_and_never_overwritten(tmp_path):
    path = tmp_path / "log.key"
    vkey = generate_key("example.org/a", str(path))
    data = path.read_bytes()
    name, hex_id = vkey.split("+")[:2]
    assert data.startswith(f"PRIVATE+KEY+{name}+{hex_id}+".encode()) and data.endswith(b"\n")
    seed = base64.b64decode(data[:-1].split(b"+", 4)[4])
    assert data.count(b"\n") == 1 and len(seed) == 33 and seed[0] == 0x06
    with pytest.raises(FileExistsError):
        generate_key("example.org/a", str(path))
    assert path.read_bytes() == data
    assert load_key(str(path)).vkey == vkey


@needs_signing
@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes; Windows is said in the docs")
def test_on_posix_a_key_file_is_owner_only_and_a_shared_one_is_refused(tmp_path):
    path = tmp_path / "log.key"
    generate_key("example.org/a", str(path))
    assert path.stat().st_mode & 0o777 == 0o600
    os.chmod(path, 0o640)
    with pytest.raises(ValueError, match="owner-only"):
        load_key(str(path))


@needs_signing
def test_a_key_file_that_is_not_one_is_refused_and_no_message_carries_the_key(tmp_path):
    path = tmp_path / "log.key"
    generate_key("example.org/a", str(path))
    good = path.read_text(encoding="ascii")
    parts = good.rstrip("\n").split("+", 4)  # PRIVATE, KEY, name, key ID, key (may hold "+")
    head, blob = "+".join(parts[:4]), parts[4]
    raw = base64.b64decode(blob)
    not_a_seed = "the key is not an ML-DSA-44 or Ed25519 seed of 32 bytes"
    cases = {
        "id": ("+".join(parts[:3] + ["00000000", blob]) + "\n", "the key ID in the key file is "),
        "prefix": (good.replace("PRIVATE+KEY+", "PUBLIC+KEY+", 1), "not a recusal key file: "),
        "seed": (f"{head}+{base64.b64encode(raw[:-1]).decode()}\n", not_a_seed),
        "long": (f"{head}+{base64.b64encode(raw + b'0').decode()}\n", not_a_seed),
        "type": (f"{head}+{base64.b64encode(bytes([0x04]) + raw[1:]).decode()}\n", not_a_seed),
    }
    for case, (text, why) in cases.items():
        bad = tmp_path / f"{case}.key"
        fd = os.open(bad, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        os.write(fd, text.encode("ascii"))
        os.close(fd)
        with pytest.raises(ValueError) as caught:
            load_key(str(bad))
        assert str(caught.value).startswith(why), (case, str(caught.value))
        assert blob not in str(caught.value) and blob[:12] not in str(caught.value), case
    bad = tmp_path / "binary.key"
    fd = os.open(bad, os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    os.write(fd, b"\xff\xfe")
    os.close(fd)
    with pytest.raises(ValueError, match="not a recusal key file"):
        load_key(str(bad))


def test_an_unknown_algorithm_is_refused_before_any_file_is_made(tmp_path):
    with pytest.raises(ValueError, match="not 'RSA'"):
        generate_key("example.org/a", str(tmp_path / "k"), algorithm="RSA")
    with pytest.raises(ValueError, match="holds ' '"):
        generate_key("example.org/a b", str(tmp_path / "k"))
    assert list(tmp_path.iterdir()) == []


def test_the_owner_only_rule_reads_the_mode_on_posix_and_nothing_on_windows(monkeypatch):
    """The rule itself, on any machine: on POSIX a key file whose group or others may do
    anything is refused; on Windows the mode says nothing of who may read, so it is not read
    (the module's docstring says so)."""
    monkeypatch.setattr(_signing.os, "name", "posix")
    assert [_signing._owner_only(m) for m in (0o600, 0o400, 0o700, 0o640, 0o604, 0o610)] == [
        True,
        True,
        True,
        False,
        False,
        False,
    ]
    monkeypatch.setattr(_signing.os, "name", "nt")
    assert _signing._owner_only(0o666)


@needs_signing
def test_a_key_file_that_cannot_be_written_whole_is_removed(monkeypatch, tmp_path):
    def full_disk(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_signing.os, "fsync", full_disk)
    with pytest.raises(OSError, match="No space left"):
        generate_key("example.org/a", str(tmp_path / "log.key"))
    assert list(tmp_path.iterdir()) == []


@needs_signing
def test_a_build_without_ml_dsa_says_so(monkeypatch, tmp_path):
    from cryptography import exceptions

    real = _signing._crypto()

    class _NoMLDSA:
        class MLDSA44PrivateKey:
            @staticmethod
            def generate():
                raise exceptions.UnsupportedAlgorithm("no ML-DSA here")

            @staticmethod
            def from_seed_bytes(seed):
                raise exceptions.UnsupportedAlgorithm("no ML-DSA here")

        class MLDSA44PublicKey:
            @staticmethod
            def from_public_bytes(data):
                raise exceptions.UnsupportedAlgorithm("no ML-DSA here")

    fake = real._replace(mldsa=_NoMLDSA)
    monkeypatch.setattr(_signing, "_crypto", lambda: fake)
    assert not _signing.available()
    with pytest.raises(SigningUnavailable, match="OpenSSL 3.5.0 or later"):
        generate_key("example.org/a", str(tmp_path / "k"))
    text, lines = _split(C31)
    with pytest.raises(SigningUnavailable, match="OpenSSL 3.5.0 or later"):
        check_note(text, lines, [KEYS["log_pq"]])


# ---- key files in the layout of Go's note package --------------------------------------------
#
# golang.org/x/mod/sumdb/note, read 2026-12-13 (github.com/golang/mod, master):
#
# note.go, the package documentation: a signer key is "a plain text string of the form
# "PRIVATE+KEY+<name>+<hash>+<keydata>"", and its example pair is the one below.
# note.go, the algorithms: "algEd25519 = 1", "algMLDSA44 = 6".
# note.go, GenerateKey (Ed25519):
#     pubkey := append([]byte{algEd25519}, pub...)
#     privkey := append([]byte{algEd25519}, priv.Seed()...)
#     h := keyHash(name, pubkey)
#     skey = fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, h, base64.StdEncoding.EncodeToString(privkey))
#     vkey = fmt.Sprintf("%s+%08x+%s", name, h, base64.StdEncoding.EncodeToString(pubkey))
# note.go, keyHash: h := sha256.New(); h.Write([]byte(name)); h.Write([]byte("\n"));
#     h.Write(key); sum := h.Sum(nil); return binary.BigEndian.Uint32(sum)
# mldsa.go ("//go:build go1.27 && !fips140v1.0"), generateMLDSA44Key:
#     seed := make([]byte, mldsa.PrivateKeySize)
#     pubkey := append([]byte{algMLDSA44}, priv.PublicKey().Bytes()...)
#     privkey := append([]byte{algMLDSA44}, seed...)
#     h := keyHash(name, pubkey)
#     and the same two fmt.Sprintf lines.
# crypto/mldsa (github.com/golang/go, master): "PrivateKeySize = 32".

GO_SKEY = "PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz"
GO_VKEY = "PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW"


def _go_key_hash(name, key):
    """keyHash, line for line."""
    return struct.unpack(">I", hashlib.sha256(name.encode("utf-8") + b"\n" + key).digest()[:4])[0]


def _go_keys(name, alg, seed, public):
    """The signer and verifier keys GenerateKey and generateMLDSA44Key build, line for line."""
    pubkey, privkey = bytes([alg]) + public, bytes([alg]) + seed
    h = _go_key_hash(name, pubkey)
    skey = f"PRIVATE+KEY+{name}+{h:08x}+{base64.b64encode(privkey).decode('ascii')}"
    return skey, f"{name}+{h:08x}+{base64.b64encode(pubkey).decode('ascii')}"


def test_go_s_documented_key_pair_is_what_its_code_builds_and_its_verifier_key_reads():
    """The example pair, taken apart and built again by Go's own lines: the type byte and a
    32-byte seed. recusal reads the verifier key with the standard library alone."""
    privkey = base64.b64decode(GO_SKEY.split("+", 4)[4], validate=True)
    pubkey = base64.b64decode(GO_VKEY.split("+", 2)[2], validate=True)
    assert (privkey[0], len(privkey), pubkey[0], len(pubkey)) == (0x01, 33, 0x01, 33)
    assert _go_keys("PeterNeumann", 0x01, privkey[1:], pubkey[1:]) == (GO_SKEY, GO_VKEY)
    key = parse_key(GO_VKEY)
    assert (key.name, key.key_id.hex(), key.type, key.public) == (
        "PeterNeumann",
        "c74f20a3",
        0x01,
        pubkey[1:],
    )


@needs_signing
@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_a_key_file_holding_go_s_documented_signer_key_reads(tmp_path, ending):
    """Go's documented signer key in a file, as a program would write the string
    GenerateKey returns (with or without a line end): recusal loads the key the documented
    verifier key names, and what it signs verifies under that verifier key."""
    path = tmp_path / "go.key"
    path.write_bytes((GO_SKEY + ending).encode("ascii"))
    os.chmod(path, 0o600)
    signer = load_key(str(path), now=lambda: NOW)
    assert (signer.name, signer.algorithm, signer.vkey) == ("PeterNeumann", "Ed25519", GO_VKEY)
    text = checkpoint_text("PeterNeumann", 0, hashlib.sha256(b"").digest())
    note = text + "\n" + signer.sign(text.encode("utf-8"))
    found = check_note(*split_note(note), [GO_VKEY])
    assert [(s.name, s.algorithm, s.role, s.status) for s in found] == [
        ("PeterNeumann", "Ed25519", "log", "verified")
    ]


@needs_signing
@pytest.mark.parametrize("algorithm, alg", [("ML-DSA-44", 0x06), ("Ed25519", 0x01)])
def test_a_key_file_recusal_writes_is_the_line_go_s_code_builds_from_its_seed(
    tmp_path, algorithm, alg
):
    path = tmp_path / "log.key"
    vkey = generate_key(EU1, str(path), algorithm=algorithm)
    line = path.read_bytes().decode("utf-8")
    seed = base64.b64decode(line.rstrip("\n").split("+", 4)[4], validate=True)[1:]
    assert len(seed) == 32 and line.count("\n") == 1 and line.endswith("\n")
    assert _go_keys(EU1, alg, seed, parse_key(vkey).public) == (line[:-1], vkey)
