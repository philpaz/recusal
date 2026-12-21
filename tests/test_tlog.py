"""The Merkle tree beside the audit log (recusal.tlog), checked against answers that are not
our own: transparency-dev/merkle's published RFC 6962 test data, and the roots an outside
implementation computed for a real recusal log in the 0.23 spike."""

import base64
import hashlib
import json
import random
from pathlib import Path

import pytest

from recusal.audit import load
from recusal.tlog import (
    EMPTY_ROOT,
    Tree,
    TreeHead,
    checkpoint_text,
    entry_leaves,
    leaf_hash,
    node_hash,
    parse_checkpoint,
    verify_consistency,
    verify_inclusion,
)

FIXTURES = Path(__file__).parent / "fixtures"
VECTORS = json.loads((FIXTURES / "tlog_reference_vectors.json").read_text(encoding="utf-8"))
LEAVES = [bytes.fromhex(h) for h in VECTORS["leaf_inputs_hex"]]
ROOTS = [bytes.fromhex(h) for h in VECTORS["root_hashes_hex"]]

# The spike (2026-12-12) wrote 68 entries with recusal's own AuditLog, then checked
# checkpoints over its first 65 and all 68 with transparency-dev/merkle and torchwood.
SPIKE_LOG = FIXTURES / "tlog_spike_audit.jsonl"
SPIKE_ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
SPIKE_ROOT_65 = "xVWoopsW7GDoF7fieAX1e8JUg+6mnRLs2s/KstYuuyI="
SPIKE_ROOT_68 = "kBW+CtN7ea8MPBnBfE3XdmK3oZWQrzKQDanK8sIHTwQ="


def _b(s):
    return base64.b64decode(s) if s is not None else b""


def _proof(row):
    return [_b(p) for p in (row["proof"] or [])]


def _id(row):
    return row["file"]


def _on_the_reference_tree(row):
    """The numbered probes are over the reference's eight leaves; the others are edge cases
    with their own made-up hashes."""
    return not row["wantErr"] and row["file"].split("/")[1].isdigit()


# ---- the hashing itself -------------------------------------------------------------------


def test_leaf_and_node_hashes_carry_the_rfc_6962_prefixes():
    assert leaf_hash(b"x") == hashlib.sha256(b"\x00x").digest()
    assert node_hash(b"a", b"b") == hashlib.sha256(b"\x01ab").digest()
    assert EMPTY_ROOT == hashlib.sha256(b"").digest()


@pytest.mark.parametrize("size", range(len(ROOTS)))
def test_roots_match_the_reference_for_every_size(size):
    assert Tree(LEAVES).root(size) == ROOTS[size]


def test_a_span_that_is_a_power_of_two_but_not_aligned_is_computed_not_looked_up():
    tree = Tree(LEAVES)
    left, right = leaf_hash(LEAVES[1]), leaf_hash(LEAVES[2])
    assert tree._mth(1, 3) == node_hash(left, right)


def test_a_tree_built_from_fewer_leaves_has_the_same_root():
    for n in range(len(LEAVES) + 1):
        assert Tree(LEAVES[:n]).root() == ROOTS[n]


# ---- the verifiers against the reference's own probes (happy and tampered) -----------------


@pytest.mark.parametrize("row", VECTORS["inclusion"], ids=_id)
def test_inclusion_verifier_agrees_with_every_reference_probe(row):
    ok = verify_inclusion(
        _b(row["leafHash"]), row["leafIdx"], row["treeSize"], _proof(row), _b(row["root"])
    )
    assert ok is (not row["wantErr"])


# One deliberate difference: the reference accepts equal sizes with equal roots of any
# length; recusal refuses a root that is not 32 bytes, so it can only refuse more.
STRICTER = "consistency/additional/sizes-are-equal-one-and-proof-is-empty.json"


@pytest.mark.parametrize("row", VECTORS["consistency"], ids=_id)
def test_consistency_verifier_agrees_with_every_reference_probe(row):
    ok = verify_consistency(
        row["size1"], row["size2"], _proof(row), _b(row["root1"]), _b(row["root2"])
    )
    if row["file"] == STRICTER:
        assert len(_b(row["root1"])) != 32 and ok is False
    else:
        assert ok is (not row["wantErr"])


def test_the_one_stricter_probe_passes_with_32_byte_roots():
    root = ROOTS[1]
    assert verify_consistency(1, 1, [], root, root)


def test_equal_sizes_with_different_roots_are_refused():
    assert not verify_consistency(1, 1, [], ROOTS[1], ROOTS[2])
    assert not verify_consistency(8, 8, [], ROOTS[8], ROOTS[7])


def test_the_reference_probes_include_both_answers():
    for kind in ("inclusion", "consistency"):
        wants = {r["wantErr"] for r in VECTORS[kind]}
        assert wants == {True, False}, kind


# ---- our proofs equal the reference's where it has one ------------------------------------


@pytest.mark.parametrize(
    "row", [r for r in VECTORS["inclusion"] if _on_the_reference_tree(r)], ids=_id
)
def test_our_inclusion_proofs_are_the_reference_proofs(row):
    tree = Tree(LEAVES)
    assert tree.root(row["treeSize"]) == _b(row["root"])
    assert leaf_hash(LEAVES[row["leafIdx"]]) == _b(row["leafHash"])
    assert tree.inclusion_proof(row["leafIdx"], row["treeSize"]) == _proof(row)


@pytest.mark.parametrize(
    "row", [r for r in VECTORS["consistency"] if _on_the_reference_tree(r)], ids=_id
)
def test_our_consistency_proofs_are_the_reference_proofs(row):
    tree = Tree(LEAVES)
    assert tree.root(row["size1"]) == _b(row["root1"])
    assert tree.root(row["size2"]) == _b(row["root2"])
    assert tree.consistency_proof(row["size1"], row["size2"]) == _proof(row)


# ---- every proof for every size, and every one-byte change refused ------------------------


def _random_tree(n, seed=2026):
    rng = random.Random(seed)
    return Tree([rng.randbytes(32) for _ in range(n)])


def test_every_inclusion_proof_verifies_and_no_other_index_or_size_does():
    tree = _random_tree(33)
    for n in range(1, tree.size + 1):
        root = tree.root(n)
        for i in range(n):
            leaf = tree._levels[0][i]
            proof = tree.inclusion_proof(i, n)
            assert verify_inclusion(leaf, i, n, proof, root), (i, n)
            for j in range(n):
                if j != i:
                    assert not verify_inclusion(leaf, j, n, proof, root), (i, j, n)
            if n < tree.size:
                assert not verify_inclusion(leaf, i, n + 1, proof, tree.root(n + 1)), (i, n)


def test_every_consistency_proof_verifies_and_no_other_pair_of_sizes_does():
    tree = _random_tree(33)
    for n in range(tree.size + 1):
        for m in range(n + 1):
            proof = tree.consistency_proof(m, n)
            ok = verify_consistency(m, n, proof, tree.root(m), tree.root(n))
            assert ok is (m > 0), (m, n)
            if 0 < m < n:
                assert not verify_consistency(m - 1, n, proof, tree.root(m - 1), tree.root(n))
                assert not verify_consistency(m, n, proof, tree.root(m), tree.root(n - 1))


def test_any_changed_byte_in_a_proof_or_root_is_refused():
    tree = _random_tree(21, seed=7)
    m, n = 13, 21
    proof = tree.consistency_proof(m, n)
    old, new = tree.root(m), tree.root(n)
    for k in range(len(proof)):
        bad = list(proof)
        bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
        assert not verify_consistency(m, n, bad, old, new), k
    flip = bytes([old[0] ^ 1]) + old[1:]
    assert not verify_consistency(m, n, proof, flip, new)
    assert not verify_consistency(m, n, proof[:-1], old, new)
    assert not verify_consistency(m, n, proof + [proof[0]], old, new)
    ipath = tree.inclusion_proof(5, n)
    for k in range(len(ipath)):
        bad = list(ipath)
        bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
        assert not verify_inclusion(tree._levels[0][5], 5, n, bad, new), k


def test_a_hash_of_the_wrong_length_is_refused_not_compared():
    tree = _random_tree(4)
    proof = tree.inclusion_proof(1, 4)
    leaf, root = tree._levels[0][1], tree.root()
    assert verify_inclusion(leaf, 1, 4, proof, root)
    assert not verify_inclusion(leaf, 1, 4, [proof[0] + b"\x00", proof[1]], root)
    assert not verify_inclusion(leaf[:31], 1, 4, proof, root)
    assert not verify_consistency(4, 4, [], root + b"\x00", root + b"\x00")


def test_proofs_outside_the_tree_are_refused():
    tree = _random_tree(5)
    with pytest.raises(ValueError):
        tree.root(6)
    with pytest.raises(ValueError):
        tree.inclusion_proof(5, 5)
    with pytest.raises(ValueError):
        tree.inclusion_proof(-1)
    with pytest.raises(ValueError, match="old size 6 outside 0..5"):
        tree.consistency_proof(6, 5)
    with pytest.raises(ValueError, match="old size 4 outside 0..3"):
        tree.consistency_proof(4, 3)
    assert not verify_inclusion(EMPTY_ROOT, 0, 0, [], EMPTY_ROOT)
    assert not verify_consistency(3, 2, [], EMPTY_ROOT, EMPTY_ROOT)
    assert not verify_consistency(0, 5, [], EMPTY_ROOT, tree.root())
    assert not verify_consistency(0, 0, [], EMPTY_ROOT, EMPTY_ROOT)


# ---- a real recusal log, and the roots an outside implementation computed for it ---------


def test_the_spike_log_has_the_roots_transparency_dev_computed():
    tree = Tree(entry_leaves(load(str(SPIKE_LOG))))
    assert tree.size == 68
    assert base64.b64encode(tree.root(65)).decode() == SPIKE_ROOT_65
    assert base64.b64encode(tree.root(68)).decode() == SPIKE_ROOT_68
    proof = tree.consistency_proof(65, 68)
    assert verify_consistency(65, 68, proof, tree.root(65), tree.root(68))


def test_entry_leaves_take_the_raw_entry_hash_and_refuse_a_malformed_one():
    h = "ab" * 32
    assert entry_leaves([{"hash": h}]) == [bytes.fromhex(h)]
    for bad in ({}, {"hash": None}, {"hash": "AB" * 32}, {"hash": "ab" * 31}, {"hash": h + "0"}):
        with pytest.raises(ValueError):
            entry_leaves([bad])


# ---- the C2SP checkpoint body --------------------------------------------------------------


def test_checkpoint_text_is_the_body_the_spike_witness_cosigned():
    root = base64.b64decode(SPIKE_ROOT_65)
    text = checkpoint_text(SPIKE_ORIGIN, 65, root)
    assert text == f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}\n"
    assert parse_checkpoint(text) == TreeHead(SPIKE_ORIGIN, 65, root, ())


def test_parse_keeps_extension_lines():
    root = base64.b64decode(SPIKE_ROOT_65)
    text = checkpoint_text(SPIKE_ORIGIN, 65, root) + "ext one\next two\n"
    assert parse_checkpoint(text).extensions == ("ext one", "ext two")


@pytest.mark.parametrize(
    "text",
    [
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}",  # no final newline
        f"{SPIKE_ORIGIN}\n65\n",  # no root
        f"\n65\n{SPIKE_ROOT_65}\n",  # empty origin
        f" {SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}\n",  # blank around the origin
        f"{SPIKE_ORIGIN}\n065\n{SPIKE_ROOT_65}\n",  # leading zero
        f"{SPIKE_ORIGIN}\n-1\n{SPIKE_ROOT_65}\n",  # negative
        f"{SPIKE_ORIGIN}\n6 5\n{SPIKE_ROOT_65}\n",  # not a number
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65[:-2]}\n",  # not base64
        f"{SPIKE_ORIGIN}\n65\n{base64.b64encode(bytes(31)).decode()}\n",  # 31 bytes
        f"{SPIKE_ORIGIN}\n65\n{base64.urlsafe_b64encode(bytes([251] * 32)).decode()}\n",
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}\n\nsig\n",  # a signed note, not a body
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}\next",  # an extension, no final newline
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65[:42]}J=\n",  # padding bits not zero
        f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65[:20]}*{SPIKE_ROOT_65[20:]}\n",  # junk character
    ],
)
def test_parse_refuses_anything_but_a_well_formed_body(text):
    with pytest.raises(ValueError):
        parse_checkpoint(text)


# c2sp.org/tlog-cosignature: "A cosigner name is a non-empty UTF-8 string, at most 255 bytes
# long and containing no Unicode spaces, plus (U+002B) characters, or control characters (those
# below U+0020)." "Logs are also identified by strings following the above construction."
# (0.23 sign-off, 4.11: each of these was accepted before.)
NOT_NAMES = [
    "acme corp/log",  # a space
    "acme+x/log",  # a plus
    "acme\tx",  # a tab
    "acme\rx",  # a carriage return
    "acme\x1fx",  # the last control character below U+0020
    "acme\x1bx",  # an escape: a control character that is not a space
    "acme\x00x",  # a null
    "acme\u00a0x",  # a no-break space
    "acme\u2028x",  # a line separator
    "acme\u3000x",  # an ideographic space
    "acme\u0085x",  # a next-line character
    "a" * 256,  # 256 bytes
    "\u00e9" * 128,  # 128 characters, 256 bytes
    "acme\ud800x",  # not UTF-8: a lone surrogate
]


@pytest.mark.parametrize("origin", NOT_NAMES)
def test_an_origin_that_is_not_a_name_is_neither_written_nor_read(origin):
    root = base64.b64decode(SPIKE_ROOT_65)
    with pytest.raises(ValueError, match="the origin"):
        checkpoint_text(origin, 65, root)
    with pytest.raises(ValueError, match="the origin line"):
        parse_checkpoint(f"{origin}\n65\n{SPIKE_ROOT_65}\n")


@pytest.mark.parametrize("origin", ["a" * 255, "\u00e9" * 127 + "a", "x", "a.example/b-c_d~e!"])
def test_a_name_up_to_255_bytes_without_spaces_or_plus_is_an_origin(origin):
    root = base64.b64decode(SPIKE_ROOT_65)
    text = checkpoint_text(origin, 65, root)
    assert parse_checkpoint(text) == TreeHead(origin, 65, root, ())


def test_a_size_is_a_whole_number_never_a_truth_value():
    root = base64.b64decode(SPIKE_ROOT_65)
    for size in (True, False, 1.0, "1", None):
        with pytest.raises(ValueError, match="the size"):
            checkpoint_text(SPIKE_ORIGIN, size, root)
    assert checkpoint_text(SPIKE_ORIGIN, 0, root).split("\n")[1] == "0"


def test_what_recusal_writes_has_no_extension_line():
    # tlog-checkpoint: "Extension lines are ignored and not covered by the signature" (4.12)
    for size in (0, 1, 65):
        text = checkpoint_text(SPIKE_ORIGIN, size, base64.b64decode(SPIKE_ROOT_65))
        assert text.count("\n") == 3 and parse_checkpoint(text).extensions == ()


def test_checkpoint_text_refuses_what_parse_would_refuse():
    root = base64.b64decode(SPIKE_ROOT_65)
    for origin in ("", " a", "a\nb"):
        with pytest.raises(ValueError):
            checkpoint_text(origin, 1, root)
    with pytest.raises(ValueError):
        checkpoint_text("a", -1, root)
    with pytest.raises(ValueError):
        checkpoint_text("a", 1, root[:31])
