"""The texts of a C2SP witness exchange (recusal.tlog): the signed-note envelope, the
``add-checkpoint`` request body and the ``409`` size answer. Checked against answers that are
not our own: the example request in c2sp.org/tlog-witness@v1.1.0 (byte for byte), the example
notes in c2sp.org/signed-note and tlog-witness, and the request an unmodified omniwitness
accepted in the 0.23 spike (``T1 old 0 -> C40: HTTP 200``, its checkpoint's root equal to the
one recusal computes over the same entries)."""

import base64
from pathlib import Path

import pytest

from recusal.audit import load
from recusal.tlog import (
    MAX_PROOF_LINES,
    SIZE_CONTENT_TYPE,
    Tree,
    add_checkpoint_body,
    entry_leaves,
    parse_add_checkpoint,
    parse_checkpoint,
    parse_size_body,
    size_body,
    split_note,
)

# The spike's log and the root transparency-dev/merkle computed for its first 65 entries (as in
# tests/test_tlog.py).
SPIKE_LOG = Path(__file__).parent / "fixtures" / "tlog_spike_audit.jsonl"
SPIKE_ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
SPIKE_ROOT_65 = "xVWoopsW7GDoF7fieAX1e8JUg+6mnRLs2s/KstYuuyI="

DASH = "\u2014"  # the signature line's first character, as an escape (no dash in this file)

# c2sp.org/tlog-witness@v1.1.0, "Example request body" (the specification's own text).
SPEC_PROOF = [
    "PlRNCrwHpqhGrupue0L7gxbjbMiKA9temvuZZDDpkaw=",
    "jrJZDmY8Y7SyJE0MWLpLozkIVMSMZcD5kvuKxPC3swk=",
    "5+pKlUdi2LeF/BcMHBn+Ku6yhPGNCswZZD1X/6QgPd8=",
    "/6WVhPs2CwSsb5rYBH5cjHV/wSmA79abXAwhXw3Kj/0=",
]
SPEC_TEXT = "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
SPEC_SIGNATURES = (
    f"{DASH} example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5"
    "/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=",
    f"{DASH} example.com/behind-the-sofa opLqBQsREYCgu6xQkYQwJr9fo45a62DN9EdmHXnZdXNqlcVGlCum2Wks"
    "+49/V6267UEjw6QUXTS5Rovnzv++qbSzm9Q=",
)
SPEC_NOTE = SPEC_TEXT + "\n" + "".join(s + "\n" for s in SPEC_SIGNATURES)
SPEC_REQUEST = (
    "old 20852014\n" + "".join(p + "\n" for p in SPEC_PROOF) + "\n" + SPEC_NOTE
).encode()

# tlog-witness@v1.1.0, "Example response body": three cosignature lines.
SPEC_RESPONSE = (
    f"{DASH} witness.example/w1 CMp+6LWBU0anHGH5aNDTJkH/gj79sG+T6+iP2ThYN5krrDJbR1HDnucjL39QsZTS"
    "vVjyQLrdk3DXDqI5G2HgLatVs0pWh6Up69HVOw==\n"
    f"{DASH} witness.example/w1 I7rEps0pvK2UqkS2gSpVUDhrhVtQV9lgF6pRrWAvjJHjyWpW7VcE3SiOlVlbQNt6"
    "4vWhO+DlkL0+UfzuOBMh9ChdMkP1vi/lCAsmlw==\n"
    f"{DASH} witness.example/w2 AWui8Sk55XjYLOijihBjhqEH6nS1ndDymE0a+6idX7pLcnoB+dhnz0854aLZgrrK"
    "bYKA7nC3HNJhm/kWl7oJlqU3rXXvpysAdyP3wQ==\n"
)

# c2sp.org/signed-note: the specification's example note, a poem whose text is not a checkpoint
# and holds an empty line of its own.
POEM = (
    "Ognuno sta solo sul cuor della terra\ntrafitto da un raggio di sole:\n\n"
    "ed \u00e8 subito sera.\n"
)
POEM_NOTE = (
    POEM
    + f"\n{DASH} quasimodo.example/salvatore NnugSzTjtVAewIS+Z/iJhUPeFDkO/5QQ2i5ddnGITLlC+EhfLW9"
    "oJKONrMouFSQU0xMcXxj99ihAQwaqP3ZekRwNtIc=\n"
)

# The 0.23 spike's transcript: checkpoint C40 as the log signed it; omniwitness answered
# "T1 old 0 -> C40: HTTP 200" to the body old 0, an empty line, then this note.
SPIKE_ROOT_40 = "BR5I18mf23WbHYyHgH6SEKliCJeiw+ezkx1bOWq8F8w="
SPIKE_C40 = (
    f"{SPIKE_ORIGIN}\n40\n{SPIKE_ROOT_40}\n\n{DASH} {SPIKE_ORIGIN} +4PmKLMOQ5q1xWYt9OPBV+5JLIQM6I"
    "3CH5yxCclc8Wc7F4Hj72ZkKi8LrfmscmBsxcnWBMpTkm6kw7sXl6NBdBYn6AY=\n"
)


def _spike_tree():
    return Tree(entry_leaves(load(str(SPIKE_LOG))))


# ---- the signed-note envelope ---------------------------------------------------------------


def test_the_spec_checkpoint_note_splits_into_its_text_and_two_signatures():
    assert split_note(SPEC_NOTE) == (SPEC_TEXT, SPEC_SIGNATURES)


def test_the_signed_note_example_splits_at_its_one_signature():
    # its text has an empty line too: only the last one separates the signatures
    text, signatures = split_note(POEM_NOTE)
    assert text == POEM and len(signatures) == 1
    assert signatures[0].startswith(f"{DASH} quasimodo.example/salvatore ")


def test_the_spec_response_body_reads_as_three_signature_lines():
    _, signatures = split_note(SPEC_TEXT + "\n" + SPEC_RESPONSE)
    assert [s.split(" ")[1] for s in signatures] == [
        "witness.example/w1",
        "witness.example/w1",
        "witness.example/w2",
    ]


def test_the_text_ends_at_the_last_empty_line():
    # signed-note: "The note text MAY contain empty lines"
    note = "one\n\ntwo\n\n" + SPEC_SIGNATURES[0] + "\n"
    assert split_note(note) == ("one\n\ntwo\n", (SPEC_SIGNATURES[0],))


GOOD_SIG = SPEC_SIGNATURES[0]
NAME, SIG = GOOD_SIG.split(" ")[1:]


@pytest.mark.parametrize(
    "note",
    [
        SPEC_TEXT,  # no signatures
        SPEC_TEXT + "\n",  # an empty line and nothing after it
        SPEC_TEXT + "\n" + GOOD_SIG,  # the signature line has no newline
        # no newline, and what is left without the last character is a good signature line
        SPEC_TEXT + "\n" + f"{DASH} {NAME} {base64.b64encode(bytes(6)).decode()}X",
        SPEC_TEXT + "\n" + GOOD_SIG + "\n\n",  # an empty line after the signatures
        SPEC_TEXT + GOOD_SIG + "\n",  # no empty line before the signature
        "x" + GOOD_SIG + "\n",  # no empty line at all, one character before a signature
        SPEC_TEXT + "\n-- " + NAME + " " + SIG + "\n",  # two hyphens, not U+2014
        SPEC_TEXT + "\n" + DASH + NAME + " " + SIG + "\n",  # no space after the dash
        SPEC_TEXT + f"\n{DASH} {NAME}\n",  # no signature
        SPEC_TEXT + f"\n{DASH}  {SIG}\n",  # an empty key name
        SPEC_TEXT + f"\n{DASH} a+b {SIG}\n",  # a plus in the key name
        SPEC_TEXT + f"\n{DASH} a\u00a0b {SIG}\n",  # a Unicode space in the key name
        SPEC_TEXT + f"\n{DASH} {NAME} {SIG[:-2]}\n",  # not base64
        SPEC_TEXT + f"\n{DASH} {NAME} {SIG.replace('+', '-')}\n",  # the URL-safe alphabet
        SPEC_TEXT + f"\n{DASH} {NAME} {base64.b64encode(bytes(4)).decode()}\n",  # key ID only
        SPEC_TEXT + f"\n{DASH} {NAME} {SIG} extra\n",  # a third field
        SPEC_TEXT.replace("sofa", "so\tfa") + "\n" + GOOD_SIG + "\n",  # a control character
        SPEC_TEXT.replace("\n", "\r\n") + "\n" + GOOD_SIG + "\n",  # carriage returns
    ],
)
def test_split_note_refuses_what_signed_note_does_not_allow(note):
    with pytest.raises(ValueError):
        split_note(note)


def test_the_refusals_say_what_is_missing():
    with pytest.raises(ValueError, match="one or more signature lines"):
        split_note(SPEC_TEXT + "\n")
    with pytest.raises(ValueError, match="no empty line"):
        parse_add_checkpoint(b"old 0\n")


def test_a_signature_of_five_bytes_is_the_shortest_accepted():
    five = base64.b64encode(bytes(5)).decode()
    assert split_note(SPEC_TEXT + f"\n{DASH} {NAME} {five}\n")[1] == (f"{DASH} {NAME} {five}",)


# ---- the add-checkpoint request body -------------------------------------------------------


def test_the_spec_example_request_reads_as_the_spec_describes_it():
    request = parse_add_checkpoint(SPEC_REQUEST)
    assert request.old_size == 20852014
    assert request.proof == tuple(base64.b64decode(p) for p in SPEC_PROOF)
    assert request.checkpoint == parse_checkpoint(SPEC_TEXT)
    assert request.checkpoint.size == 20852163
    assert (request.text, request.signatures) == (SPEC_TEXT, SPEC_SIGNATURES)


def test_the_body_written_is_the_spec_example_byte_for_byte():
    proof = [base64.b64decode(p) for p in SPEC_PROOF]
    assert add_checkpoint_body(20852014, proof, SPEC_NOTE) == SPEC_REQUEST


def test_the_spike_first_request_is_the_one_omniwitness_accepted():
    body = add_checkpoint_body(0, [], SPIKE_C40)
    assert body == b"old 0\n\n" + SPIKE_C40.encode()
    request = parse_add_checkpoint(body)
    assert (request.old_size, request.proof) == (0, ())
    # the checkpoint the witness cosigned holds the root recusal computes for those entries
    assert request.checkpoint.root == _spike_tree().root(40)
    assert base64.b64encode(request.checkpoint.root).decode() == SPIKE_ROOT_40


def test_the_spike_extension_carries_its_five_hash_proof():
    # the transcript: "consistency proof 40->65: 5 hashes", then "T2 ... HTTP 200"
    tree = _spike_tree()
    proof = tree.consistency_proof(40, 65)
    root = tree.root(65)
    assert base64.b64encode(root).decode() == SPIKE_ROOT_65
    note = f"{SPIKE_ORIGIN}\n65\n{SPIKE_ROOT_65}\n\n" + GOOD_SIG + "\n"
    request = parse_add_checkpoint(add_checkpoint_body(40, proof, note))
    assert len(request.proof) == 5 and list(request.proof) == proof
    assert request.old_size == 40 and request.checkpoint.root == root


def _request(old="old 0", proof=(), note=SPEC_NOTE):
    return (old + "\n" + "".join(p + "\n" for p in proof) + "\n" + note).encode()


def test_sixty_three_proof_lines_are_read_and_sixty_four_are_not():
    assert len(parse_add_checkpoint(_request("old 1", SPEC_PROOF[:1] * 63)).proof) == 63
    with pytest.raises(ValueError, match="more than 63"):
        parse_add_checkpoint(_request("old 1", SPEC_PROOF[:1] * 64))


@pytest.mark.parametrize(
    "body",
    [
        _request("old 01"),  # a leading zero
        _request("old -1"),
        _request("old"),
        _request("old  1"),  # two spaces
        _request("Old 1"),
        _request("old 1 "),
        _request("old \u0661"),  # an Arabic-Indic one: not an ASCII decimal
        _request("old 1", [SPEC_PROOF[0][:-2]]),  # not base64
        _request("old 1", [base64.b64encode(bytes(31)).decode()]),  # 31 bytes
        _request("old 1", [base64.urlsafe_b64encode(bytes([251] * 32)).decode()]),
        _request("old 1", [SPEC_PROOF[0][:42] + "J="]),  # padding bits not zero
        _request("old 1", [""]),  # an empty proof line ends the block early
        _request(note=SPEC_TEXT),  # a checkpoint without signatures
        _request(note="not\na\ncheckpoint\n\n" + GOOD_SIG + "\n"),
        b"old 0\n" + SPEC_NOTE.encode(),  # no empty line
        _request().replace(b"\n", b"\r\n"),
        b"old 0\n\n" + SPEC_NOTE.encode().replace(b"sofa", b"sof\xff"),  # not UTF-8
    ],
)
def test_a_body_that_is_not_an_add_checkpoint_request_is_refused(body):
    with pytest.raises(ValueError):
        parse_add_checkpoint(body)


def test_the_writer_refuses_a_request_the_witness_must_refuse():
    proof = [base64.b64decode(p) for p in SPEC_PROOF]
    for old in (-1, True, "1", 20852164):
        with pytest.raises(ValueError):
            add_checkpoint_body(old, proof, SPEC_NOTE)
    with pytest.raises(ValueError):
        add_checkpoint_body(1, [proof[0][:31]], SPEC_NOTE)
    with pytest.raises(ValueError):
        add_checkpoint_body(1, [proof[0]] * 64, SPEC_NOTE)
    with pytest.raises(ValueError):
        add_checkpoint_body(1, [], SPEC_TEXT)  # an unsigned body is not a checkpoint note
    assert parse_add_checkpoint(add_checkpoint_body(1, [proof[0]] * 63, SPEC_NOTE)).old_size == 1
    assert parse_add_checkpoint(add_checkpoint_body(20852163, [], SPEC_NOTE)).old_size == 20852163


def test_the_writer_refuses_a_checkpoint_with_extension_lines():
    # recusal writes no extension line (0.23 sign-off, 4.12); the reader still reads one, so a
    # witness can answer a log that sends one
    note = SPEC_TEXT + "ext\n\n" + "".join(s + "\n" for s in SPEC_SIGNATURES)
    with pytest.raises(ValueError, match="extension lines"):
        add_checkpoint_body(20852163, [], note)
    body = f"old 20852163\n\n{note}".encode()
    assert parse_add_checkpoint(body).checkpoint.extensions == ("ext",)


# ---- the 409 size answer --------------------------------------------------------------------


def test_the_size_answer_is_the_decimal_size_and_a_newline():
    # the spike's T3c, T4b, T4c and T4d: HTTP 409, Content-Type 'text/x.tlog.size', body 65
    assert SIZE_CONTENT_TYPE == "text/x.tlog.size"
    assert size_body(65) == b"65\n" and size_body(0) == b"0\n"
    assert parse_size_body("text/x.tlog.size", b"65\n") == 65
    assert parse_size_body("text/x.tlog.size", b"0\n") == 0
    assert parse_size_body("Text/X.Tlog.Size; charset=utf-8", b"65\n") == 65
    assert parse_size_body(" text/x.tlog.size ; charset=utf-8", b"65\n") == 65


@pytest.mark.parametrize(
    "content_type, body",
    [
        ("text/plain", b"65\n"),
        (None, b"65\n"),
        ("text/x.tlog.sizes", b"65\n"),
        ("text/x.tlog.size", b"65"),
        ("text/x.tlog.size", b"065\n"),
        ("text/x.tlog.size", b"6 5\n"),
        ("text/x.tlog.size", b"\n"),
        ("text/x.tlog.size", b"-1\n"),
        ("text/x.tlog.size", b"65\n\n"),
        ("text/x.tlog.size", b"65\r\n"),
        ("text/x.tlog.size", "\u0666\u0665\n".encode()),
    ],
)
def test_anything_but_a_size_answer_is_refused(content_type, body):
    with pytest.raises(ValueError):
        parse_size_body(content_type, body)


def test_size_body_refuses_what_is_not_a_size():
    for bad in (-1, True, 1.0, "1"):
        with pytest.raises(ValueError):
            size_body(bad)


def test_the_proof_line_limit_is_the_spec_s():
    assert MAX_PROOF_LINES == 63
