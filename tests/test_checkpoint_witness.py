"""``recusal audit check --witness KEYSTRING``: the witnesses a customer requires (0.23 ruling
D-W1), and the age they give (ruling D-F1), as tests.

D-W1: "with only the log key, `audit check` exits 0, `authenticated`, green, while the
cosigner is `unknown_key`. The log operator's own key is the operator vouching for itself; the
customer's question is 'did MY witness sign it'." So: with ``--witness``, every named witness's
cosignature must verify, by its name and key ID: ``witnessed``, exit 0, and only then is the
history box green. A named witness with no such line: ``witness_missing``, exit 2. One whose
cosignature fails: ``signature_failed``, exit 1. Without ``--witness``, an authenticated log
key stays exit 0 but neutral, and the words say no witness was required.

D-F1: with ``--witness``, the age is the required witness's cosignature time, never the log's.
Its decisive scenario is the last test here, through the command and the page with the clock
given. The signed checkpoints are made in each test's folder with test-only keys
(:mod:`recusal._signing`), each signer given its own clock."""

import base64
import html
import io
import json
import sys
from pathlib import Path

import pytest

from recusal import _signing
from recusal.__main__ import audit_check_command
from recusal.audit import AuditLog, load
from recusal.checkpoint import Anchor, NotAWitness, Required, check_log
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import Tree, checkpoint_text, entry_leaves

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
NOW = 1797200000  # a fixed clock reading, POSIX seconds (2026-12-13T22:13:20Z)
FIXTURES = Path(__file__).parent / "fixtures"
SPIKE_KEYS = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
PQ_LOG = str(FIXTURES / "tlog_spike_pq_audit.jsonl")
C31 = str(FIXTURES / "tlog_spike_pq_C31.cosigned")
W_ML = "customer.example/witness-mldsa"

needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")


def _log(folder, decisions):
    path = folder / "audit.jsonl"
    log = AuditLog(str(path))
    for i, verdict in enumerate(decisions):
        log.append(verdict, action={"tool": "Bash", "n": i})
    return str(path), load(str(path))


def _text(entries, origin=ORIGIN):
    return checkpoint_text(origin, len(entries), Tree(entry_leaves(entries)).root())


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Test-only keys made here: the log's, two witnesses', and a second key under the first
    witness's name (another key ID), as file paths and verifier key strings."""
    if not _signing.available():
        pytest.skip(f"needs {_signing.INSTALL}")
    folder = tmp_path_factory.mktemp("keys")
    made = {}
    for role, name, algorithm in (
        ("log", ORIGIN, "ML-DSA-44"),
        ("w1", "customer.example/w1", "ML-DSA-44"),
        ("w2", "customer.example/w2", "ML-DSA-44"),
        ("w1_other", "customer.example/w1", "ML-DSA-44"),
    ):
        path = str(folder / f"{role}.key")
        made[role] = (path, _signing.generate_key(name, path, algorithm=algorithm))
    return made


def _sign(keys, text, **times):
    """The note: ``text`` and a line by each key in ``times``, signed at its own time."""
    lines = ""
    for role, when in times.items():
        signer = _signing.load_key(keys[role][0], now=lambda when=when: when)
        lines += signer.sign(text.encode("utf-8"))
    return text + "\n" + lines


def _vkeys(keys, *roles):
    return [keys[role][1] for role in roles]


def _run(path, cp, *, keys=(), witnesses=(), as_json=False, html_path=None, **more):
    out = io.StringIO()
    code = audit_check_command(path, checkpoint_file=str(cp), keys=list(keys),
                               witnesses=list(witnesses), as_json=as_json,
                               html=None if html_path is None else str(html_path),
                               stdout=out, **more)  # fmt: skip
    return code, out.getvalue()


def _box(page, state, tag):
    return f'<div class="verdict" data-state="{state}"><span class="tag">{tag}' in page


# ---- the finding D-W1 reproduces, and the rule that answers it --------------------------------


@needs_signing
def test_the_log_s_own_key_alone_is_authenticated_exit_0_neutral_and_says_no_witness(tmp_path):
    """D-W1's reproduction: the committed 31-entry ML-DSA-44 note with only the log's key
    exits 0, authenticated, the cosigner unknown_key; the page is neutral and says why."""
    page = tmp_path / "page.html"
    code, out = _run(PQ_LOG, C31, keys=[SPIKE_KEYS["log_pq"]], html_path=page)
    lines = out.splitlines()
    assert code == 0
    assert lines[0] == (
        "VERIFIED: the first 31 of 31 entries (seq 0 to 30); checkpoint authenticated (checked "
        "against a checkpoint you supplied with no witness required (--witness), so nothing "
        "shows a witness of yours saw it; its log's signature verifies under a key you gave "
        "(ML-DSA-44))"
    )
    assert lines[3] == f"signature by {W_ML}, key ID 37cfd0b3: unknown, cosigner, unknown_key"
    text = page.read_text(encoding="utf-8")
    assert _box(text, "pending", "VERIFIED") and _box(text, "pending", "checkpoint authenticated")
    assert _box(text, "pending", "age no_limit")


@needs_signing
def test_the_customer_s_witness_required_and_present_is_witnessed_exit_0_green(tmp_path):
    page = tmp_path / "page.html"
    given = {"keys": [SPIKE_KEYS["log_pq"]], "witnesses": [SPIKE_KEYS["w_mldsa"]]}
    code, out = _run(PQ_LOG, C31, html_path=page, now=1797121126 + 600, **given)
    lines = out.splitlines()
    assert code == 0
    assert lines[0] == (
        "VERIFIED: the first 31 of 31 entries (seq 0 to 30); checkpoint witnessed (checked "
        "against a checkpoint you supplied; every witness you required (--witness) cosigned it "
        "under the key you gave, and its log's signature verifies under a key you gave "
        "(ML-DSA-44))"
    )
    assert lines[3] == (
        f"signature by {W_ML}, key ID 37cfd0b3: ML-DSA-44, cosigner, verified, "
        "time 1797121126 (2026-12-13T00:18:46Z)"
    )
    assert lines[4] == (
        f"witness required, {W_ML}, key ID 37cfd0b3: cosigned it, verified under the key you "
        "gave, time 1797121126 (2026-12-13T00:18:46Z)"
    )
    assert lines[5] == (
        f"age: {W_ML}, the witness you required, cosigned the checkpoint of the first 31 entries (seq 0 to 30) "
        "at time 1797121126 (2026-12-13T00:18:46Z) in its cosignature: 10 minutes (600 "
        "seconds) old by the time given, which read time 1797121726 (2026-12-13T00:28:46Z); no "
        "freshness limit configured"
    )
    text = page.read_text(encoding="utf-8")
    assert _box(text, "pass", "VERIFIED") and _box(text, "pass", "checkpoint witnessed")
    assert _box(text, "pass", "witness required verified")


@needs_signing
def test_a_witness_required_and_absent_is_witness_missing_exit_2(tmp_path):
    """The spike's Ed25519 witness signed none of C31: required, it is missing. The history
    is still checked and said; who saw it is not established."""
    code, out = _run(PQ_LOG, C31, keys=[SPIKE_KEYS["log_pq"]],
                     witnesses=[SPIKE_KEYS["w_ed25519"]], as_json=True)  # fmt: skip
    payload = json.loads(out)
    assert code == 2 and payload["exit_code"] == 2
    assert (payload["status"], payload["through"]) == ("verified", 31)
    assert payload["anchor"]["status"] == "witness_missing"
    assert payload["anchor"]["required"] == [
        {
            "name": "customer.example/witness-ed25519",
            "key_id": "62143b3b",
            "status": "missing",
            "time": None,
        }
    ]
    assert payload["age"]["source"] is None


@needs_signing
def test_a_witness_s_line_under_another_key_is_missing_and_that_line_unknown(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_sign(keys, _text(entries), log=NOW, w1_other=NOW).encode("utf-8"))
    check = check_log(
        path, Anchor.c2sp(cp.read_text("utf-8"), _vkeys(keys, "log"), witnesses=_vkeys(keys, "w1"))
    )
    assert check.anchor.status == "witness_missing" and check.exit_code == 2
    assert [(s.name, s.status) for s in check.anchor.signatures] == [
        (ORIGIN, "verified"),
        ("customer.example/w1", "unknown_key"),
    ]
    w1 = _signing.parse_key(keys["w1"][1])
    assert check.anchor.required == (
        Required("customer.example/w1", w1.key_id.hex(), "missing", None),
    )
    assert check.words().required == (
        f"witness required, customer.example/w1, key ID {w1.key_id.hex()}: missing: the "
        "checkpoint carries no signature line by that name and key ID",
    )


@needs_signing
def test_a_witness_required_whose_cosignature_fails_is_signature_failed_exit_1(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW, w1=NOW)
    text, _, block = note.partition("\n\n")
    first, second = block.rstrip("\n").split("\n")
    bad = second[:-8] + ("A" if second[-8] != "A" else "B") + second[-7:]
    anchor = Anchor.c2sp(f"{text}\n\n{first}\n{bad}\n", _vkeys(keys, "log"),
                         witnesses=_vkeys(keys, "w1"))  # fmt: skip
    assert anchor.status == "signature_failed"
    assert [r.status for r in anchor.required] == ["failed"]
    check = check_log(path, anchor)
    assert (check.history.status, check.exit_code) == ("signature_failed", 1)
    assert (
        check.words()
        .required[0]
        .endswith(": its cosignature does not verify under the key you gave")
    )


@needs_signing
def test_a_witness_required_without_the_log_s_key_is_not_checked_exit_2(tmp_path, keys):
    """The witness verified, but the log's own signature was not checked (ruling D-A7)."""
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW, w1=NOW)
    check = check_log(path, Anchor.c2sp(note, witnesses=_vkeys(keys, "w1")))
    assert (check.anchor.status, check.exit_code) == ("not_checked", 2)
    assert [r.status for r in check.anchor.required] == ["verified"]


@needs_signing
def test_the_page_gives_back_a_witness_given_alone_without_a_key(tmp_path, keys):
    """Every other line reads unknown_key once a witness's key is given: that is not a --key."""
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_sign(keys, _text(entries), log=NOW, w1=NOW).encode("utf-8"))
    page = tmp_path / "page.html"
    code, _ = _run(path, cp, witnesses=_vkeys(keys, "w1"), html_path=page, now=NOW)
    text = page.read_text(encoding="utf-8")
    assert code == 2
    assert "YOUR-CHECKPOINT-FILE --witness YOUR-WITNESS-KEY-STRING --json" in text
    code, _ = _run(path, cp, keys=_vkeys(keys, "log"), witnesses=_vkeys(keys, "w1"),
                   html_path=tmp_path / "both.html", now=NOW)  # fmt: skip
    both = (tmp_path / "both.html").read_text(encoding="utf-8")
    assert code == 0
    assert "--key YOUR-KEY-STRING --witness YOUR-WITNESS-KEY-STRING --json" in both


@needs_signing
def test_a_key_given_both_ways_is_one_key(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW, w1=NOW)
    anchor = Anchor.c2sp(note, _vkeys(keys, "log", "w1"), witnesses=_vkeys(keys, "w1"))
    assert anchor.status == "witnessed"


@needs_signing
def test_every_witness_required_must_cosign(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW, w1=NOW)
    anchor = Anchor.c2sp(note, _vkeys(keys, "log"), witnesses=_vkeys(keys, "w1", "w2"))
    assert anchor.status == "witness_missing"
    assert [(r.name, r.status) for r in anchor.required] == [
        ("customer.example/w1", "verified"),
        ("customer.example/w2", "missing"),
    ]
    # a witness missing is said before a log signature not checked: both exit 2
    assert Anchor.c2sp(note, witnesses=_vkeys(keys, "w2")).status == "witness_missing"


def test_the_log_s_own_key_is_no_witness(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    log_key = SPIKE_KEYS["log_eu1"]
    with pytest.raises(NotAWitness, match="it is the log's own key"):
        Anchor.c2sp(_text(entries), witnesses=[log_key])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, out = _run(path, cp, witnesses=[log_key])
    assert code == 2
    assert out.startswith(
        "FAIL (failed closed) - --witness is refused: the key "
        f"{ORIGIN}+fb83e628 is named after the checkpoint's origin: it is the log's own key, "
        "the operator vouching for itself, not a witness (give it with --key)"
    )


@needs_signing
def test_an_ed25519_log_key_is_refused_as_a_witness(tmp_path):
    """Sign-off review 2, section 6, item 1 (its run P7): a key of type 0x01, plain Ed25519,
    given with --witness, beside a line it made over the note, read as witnessed, while the age
    line said no witness had a cosignature that verifies. Type 0x01 "only supports the log
    itself" (C2SP tlog-checkpoint) and carries no time: it is refused, exit 2, before anything
    is checked. Given with --key, its line is still checked as any key's is."""
    path, entries = _log(tmp_path, [PASS])
    folder = tmp_path / "keys"
    folder.mkdir()
    log_v = _signing.generate_key(ORIGIN, str(folder / "log.key"))
    name = "customer.example/edwitness"
    ed_v = _signing.generate_key(name, str(folder / "ed.key"), algorithm="Ed25519")
    ed = _signing.load_key(str(folder / "ed.key"))
    text = _text(entries)
    # recusal's signer makes a 0x01 line for its own origin only: this one is made as P7 made
    # it, the key's Ed25519 signature over the note text
    raw = ed.key_id + ed._private.sign(text.encode("utf-8"))
    line = f"{chr(0x2014)} {name} {base64.b64encode(raw).decode('ascii')}\n"
    note = text + "\n" + _signing.load_key(str(folder / "log.key")).sign(text.encode()) + line
    with pytest.raises(NotAWitness, match="is of type 0x01, an Ed25519 log signature"):
        Anchor.c2sp(note, [log_v], witnesses=[ed_v])
    cp = tmp_path / "cp"
    cp.write_bytes(note.encode("utf-8"))
    for limit in (None, "1h"):
        code, out = _run(path, cp, keys=[log_v], witnesses=[ed_v], max_age=limit)
        assert code == 2, out
        assert out == (
            f"FAIL (failed closed) - --witness is refused: the key {name}+{ed_v.split('+')[1]} is "
            'of type 0x01, an Ed25519 log signature, which "only supports the log itself" (C2SP '
            "tlog-checkpoint) and carries no time: a witness cosigns with type 0x04 (Ed25519) "
            "or 0x06 (ML-DSA-44)\n"
        )
    # the control: given with --key, the line is checked, and no witness is required
    anchor = Anchor.c2sp(note, [log_v, ed_v])
    assert anchor.status == "authenticated" and anchor.required == ()
    assert [(s.name, s.type, s.status) for s in anchor.signatures][1] == (name, 1, "verified")


def test_a_witness_on_a_checkpoint_with_no_signature_checks_nothing(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, out = _run(path, cp, witnesses=[SPIKE_KEYS["w_mldsa"]])
    assert code == 2 and "--witness checks nothing: --checkpoint-file carries no signature" in out


def test_a_count_hash_takes_no_witness_and_a_bad_key_is_refused(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    out = io.StringIO()
    code = audit_check_command(path, checkpoint=f"1:{entries[0]['hash']}",
                               witnesses=[SPIKE_KEYS["w_mldsa"]], stdout=out)  # fmt: skip
    assert code == 2 and "--witness requires a cosignature on a C2SP checkpoint" in out.getvalue()
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, text = _run(path, cp, witnesses=["not+a+key"])
    assert code == 2
    assert text.startswith("FAIL (failed closed) - --witness is not a verifier key you can use")


def test_without_the_extra_a_witness_is_an_error_naming_the_install(tmp_path, monkeypatch):
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    code, text = _run(PQ_LOG, C31, witnesses=[SPIKE_KEYS["w_mldsa"]])
    assert code == 2 and "--witness cannot be checked here" in text
    assert 'pip install "recusal[witness]"' in text


# ---- the age a required witness gives (D-F1) ------------------------------------------------


@needs_signing
def test_with_a_witness_required_its_time_dates_it_never_the_log_s(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - 10, w1=NOW - 3660)
    anchor = Anchor.c2sp(note, _vkeys(keys, "log"), witnesses=_vkeys(keys, "w1"))
    check = check_log(path, anchor, max_age=3600, now=NOW)
    assert (check.age.source, check.age.signer, check.age.seconds, check.age.status) == (
        "witness",
        "customer.example/w1",
        3660,
        "overdue",
    )
    # the same note, no witness required: the log's own time, fresh
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=3600, now=NOW)
    assert (check.age.source, check.age.seconds, check.age.status) == ("log", 10, "fresh")


@needs_signing
def test_a_checkpoint_that_covers_no_entry_of_a_log_that_holds_some_says_so(tmp_path, keys):
    """0.23 sign-off review 2, section 6, item 3 (its runs P6 and P15): a checkpoint of size
    0, cosigned by the witness required, over a log of 5 entries read "VERIFIED: the first 0
    of 5 entries; 5 later entries (seq 0 to 4) unwitnessed; checkpoint witnessed", fresh, exit
    0: every word true, and the headline a pass over a log of which nothing is covered. It now
    says NOTHING COVERED, in the words, the JSON's headline, the page's title and the
    history's box, and neither the history nor the age is green. The exit code is as for any
    history that verified: 0 with no call listed. An empty log against the same checkpoint is
    VERIFIED, green, as before."""
    path, _ = _log(tmp_path, [PASS] * 5)
    cp = tmp_path / "c0"
    cp.write_bytes(_sign(keys, _text([]), log=NOW - 60, w1=NOW - 60).encode("utf-8"))
    given = {"keys": _vkeys(keys, "log"), "witnesses": _vkeys(keys, "w1")}
    given.update(max_age="1h", now=NOW)
    page = tmp_path / "page.html"
    code, out = _run(path, cp, html_path=page, **given)
    lines = out.splitlines()
    assert code == 0, out
    assert lines[0].startswith(
        "NOTHING COVERED: the first 0 of 5 entries; 5 later entries (seq 0 to 4) unwitnessed; "
        "checkpoint witnessed ("
    )
    assert not any(line.startswith(("VERIFIED", "OVERDUE")) for line in lines)
    assert any(line.startswith("age: ") and line.endswith(": fresh") for line in lines)
    code, raw = _run(path, cp, as_json=True, **given)
    result = json.loads(raw)
    assert (result["headline"], result["status"], result["through"], code) == (
        "nothing_covered",
        "verified",
        0,
        0,
    )
    text = page.read_text(encoding="utf-8")
    assert "<title>recusal audit check: NOTHING COVERED, checkpoint witnessed</title>" in text
    assert _box(text, "pending", "NOTHING COVERED") and _box(text, "pending", "age fresh")
    assert '<b data-field="headline">nothing_covered</b>' in text
    # past the limit, OVERDUE leads (ruling D-B1), exit 2, and the history follows as before
    later = dict(given, now=NOW + 7200)
    code, out = _run(path, cp, **later)
    lines = out.splitlines()
    assert code == 2 and lines[0].startswith("OVERDUE: customer.example/w1, ")
    assert lines[1].startswith("NOTHING COVERED: the first 0 of 5 entries; ")
    code, raw = _run(path, cp, as_json=True, **later)
    assert (json.loads(raw)["headline"], code) == ("overdue", 2)
    # the control: an empty log against the same checkpoint covers all it holds: VERIFIED
    empty = tmp_path / "empty.jsonl"
    empty.write_bytes(b"")
    page = tmp_path / "empty.html"
    code, out = _run(str(empty), cp, html_path=page, **given)
    assert code == 0
    assert out.startswith("VERIFIED: the first 0 of 0 entries; checkpoint witnessed (")
    text = page.read_text(encoding="utf-8")
    assert _box(text, "pass", "VERIFIED") and _box(text, "pass", "age fresh")


@needs_signing
def test_with_two_witnesses_required_the_oldest_cosignature_dates_it(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    for w1, w2, signer, seconds in [
        (NOW - 100, NOW - 5000, "customer.example/w2", 5000),
        (NOW - 5000, NOW - 100, "customer.example/w1", 5000),
    ]:
        note = _sign(keys, _text(entries), log=NOW, w1=w1, w2=w2)
        anchor = Anchor.c2sp(note, _vkeys(keys, "log"), witnesses=_vkeys(keys, "w1", "w2"))
        check = check_log(path, anchor, now=NOW)
        assert anchor.status == "witnessed"
        assert (check.age.signer, check.age.seconds) == (signer, seconds)
        assert check.words().age.startswith(
            f"age: {signer}, the oldest cosignature of the 2 witnesses you required, "
            "cosigned the checkpoint of the first entry (seq 0) at "
        )


@needs_signing
def test_with_two_witnesses_required_one_dated_ahead_of_the_clock_is_overdue(tmp_path, keys):
    """Sign-off review 3, change 1 (its probe E3): two witnesses required, one cosignature 20
    seconds old and the other 30 days ahead of the clock, --max-age 60m, read fresh, exit 0:
    the oldest was the only one judged. Every witness required must be within the limit, and
    a time ahead of the clock establishes no age: overdue, exit 2, the witness that is ahead
    named, whichever of the two it is. Where neither is ahead, the oldest dates it, as
    before."""
    path, entries = _log(tmp_path, [PASS] * 5)
    for w1, w2, ahead in [
        (NOW - 20, NOW + 30 * 86400, "customer.example/w2"),
        (NOW + 30 * 86400, NOW - 20, "customer.example/w1"),
    ]:
        cp = tmp_path / f"cp-{ahead[-2:]}"
        cp.write_bytes(_sign(keys, _text(entries), log=NOW - 20, w1=w1, w2=w2).encode("utf-8"))
        given = {"keys": _vkeys(keys, "log"), "witnesses": _vkeys(keys, "w1", "w2"), "now": NOW}
        code, out = _run(path, cp, max_age="60m", **given)
        lines = out.splitlines()
        assert code == 2, out
        assert lines[0] == (
            f"OVERDUE: {ahead}, one of the 2 witnesses you required, its cosignature dated "
            "ahead of the clock, cosigned the checkpoint of the first 5 entries (seq 0 to 4), 30 days (2592000 "
            "seconds) ahead of the time given, so no age within the limit you set (--max-age), "
            "60 minutes (3600 seconds) is established: freshness not established"
        )
        assert lines[1].startswith("VERIFIED: the first 5 of 5 entries (seq 0 to 4); ")
        assert lines[-1].endswith(
            "OVERDUE, freshness not established: a signed time ahead of the clock establishes "
            "no age"
        )
        code, raw = _run(path, cp, max_age="60m", as_json=True, **given)
        age = json.loads(raw)["age"]
        assert (age["status"], age["signer"], age["seconds"], code) == (
            "overdue",
            ahead,
            -30 * 86400,
            2,
        )
        # without a limit nothing is judged; the age says which witness is ahead
        code, out = _run(path, cp, **given)
        assert code == 0 and out.splitlines()[-1].startswith(f"age: {ahead}, one of the 2 ")
    # the control: both in the past, within the limit: the oldest dates it, fresh
    cp = tmp_path / "cp-past"
    cp.write_bytes(_sign(keys, _text(entries), log=NOW, w1=NOW - 20, w2=NOW - 40).encode())
    code, out = _run(path, cp, max_age="60m", **given)
    assert code == 0 and out.splitlines()[-1].startswith(
        "age: customer.example/w2, the oldest cosignature of the 2 witnesses you required, "
    )
    assert out.splitlines()[-1].endswith(": fresh")


@needs_signing
def test_a_missing_witness_dates_nothing_even_where_another_verified(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW, w1=NOW)
    anchor = Anchor.c2sp(note, _vkeys(keys, "log"), witnesses=_vkeys(keys, "w1", "w2"))
    check = check_log(path, anchor, max_age=60, now=NOW)
    assert (check.age.source, check.age.status, check.exit_code) == (None, "overdue", 2)
    assert check.words().age == (
        "age: no signed time dates the first entry (seq 0): a witness you required (--witness) "
        "has no cosignature that verifies; the limit you set (--max-age), 1 minute (60 "
        "seconds): OVERDUE, freshness not established"
    )


# ---- the decisive sign-off scenario (D-F1) --------------------------------------------------


@needs_signing
def test_the_witness_offline_61_minutes_against_a_60_minute_limit(tmp_path, keys):
    """D-F1: "one-hour limit, witness offline, last checkpoint 61 minutes old, CLI and page
    both say the witness confirmed through entry 100, age 61 minutes, customer limit 60
    minutes, overdue; entry 101 holds a correcting refusal, so the earlier permit stays
    provisional until a new checkpoint covers 101." Entries are counted from 1 there; seq
    counts from 0, so entry 100 is seq 99 and entry 101 is seq 100."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    for i in range(99):
        log.append(PASS, action={"tool": "Bash", "n": i})
    log.append(PASS, action={"tool": "Bash", "n": 99})  # the disputed permit, entry 100
    permit = load(str(path))[99]["hash"]
    log.append(FAIL, action={"tool": "Bash", "supersedes_hash": permit})  # entry 101
    entries = load(str(path))
    assert len(entries) == 101
    cp = tmp_path / "c100"
    cp.write_bytes(_sign(keys, _text(entries[:100]), log=NOW - 3660, w1=NOW - 3660).encode())
    given = {"keys": _vkeys(keys, "log"), "witnesses": _vkeys(keys, "w1"), "call": permit}
    given.update(max_age="1h", now=NOW)
    page = tmp_path / "page.html"
    code, out = _run(str(path), cp, html_path=page, **given)
    lines = out.splitlines()
    assert code == 2  # freshness not established
    # D-B1: the first line says OVERDUE, in the scenario's order; the history follows it
    overdue = (
        "OVERDUE: customer.example/w1, the witness you required, cosigned the checkpoint of "
        "the first 100 entries (seq 0 to 99), 61 minutes (3660 seconds) old by the time "
        "given, past the limit you set (--max-age), 60 minutes (3600 seconds): freshness not "
        "established"
    )
    assert lines[0] == overdue
    assert lines[1].startswith(
        "VERIFIED: the first 100 of 101 entries (seq 0 to 99); 1 later entry (seq 100) "
        "unwitnessed; checkpoint witnessed ("
    )
    age = (
        "age: customer.example/w1, the witness you required, cosigned the checkpoint of the first 100 entries "
        "(seq 0 to 99) at time 1797196340 (2026-12-13T21:12:20Z) in its cosignature: 61 "
        "minutes (3660 seconds) old by the time given, which read time 1797200000 "
        "(2026-12-13T22:13:20Z); the limit you set (--max-age), 60 minutes (3600 seconds): "
        "OVERDUE, freshness not established"
    )
    assert age in lines
    call = next(line for line in lines if line.startswith(f"call {permit}: "))
    assert call == (
        f"call {permit}: provisional: the checkpoint covers this PASS decision; seq 100, past "
        "the checkpoint and so unwitnessed, refuses it: the final authorization is not "
        "established"
    )
    text = page.read_text(encoding="utf-8")
    for line in (overdue, age, call):
        assert f'<p class="words">{html.escape(line)}</p>' in text
    assert _box(text, "retry", "age overdue") and _box(text, "pending", "VERIFIED")
    # the page leads as the command does: OVERDUE in its title and in the first box
    first = text.index('<div class="verdict"')
    assert "<title>recusal audit check: OVERDUE, VERIFIED, checkpoint witnessed</title>" in text
    assert text[first:].startswith(
        '<div class="verdict" data-state="retry"><span class="tag">OVERDUE</span>'
        f'<p class="words">{html.escape(overdue)}</p></div>'
    )
    assert '<details class="call" data-state="retry"' in text
    code, printed = _run(str(path), cp, as_json=True, **given)
    payload = json.loads(printed)
    assert (code, payload["status"], payload["through"], payload["unwitnessed"]) == (
        2,
        "verified",
        100,
        1,
    )
    assert payload["headline"] == "overdue"  # and the history's own status stays verified
    assert payload["age"] == {
        "status": "overdue",
        "source": "witness",
        "signer": "customer.example/w1",
        "signed": NOW - 3660,
        "limit": 3600,
        "clock": "given",
        "now": NOW,
        "seconds": 3660,
    }
    assert [(c["status"], c["corrected_by"]) for c in payload["calls"]] == [("provisional", 100)]
    # the witness back: a new checkpoint covers entry 101, a minute old; the permit superseded
    cp101 = tmp_path / "c101"
    cp101.write_bytes(_sign(keys, _text(entries), log=NOW - 60, w1=NOW - 60).encode())
    page = tmp_path / "page101.html"
    code, out = _run(str(path), cp101, html_path=page, **given)
    assert code == 0
    assert out.startswith("VERIFIED: the first 101 of 101 entries (seq 0 to 100); ")  # fresh
    assert next(line for line in out.splitlines() if line.startswith("call ")).startswith(
        f"call {permit}: superseded: "
    )
    text = page.read_text(encoding="utf-8")
    assert _box(text, "pass", "VERIFIED") and _box(text, "pass", "age fresh")
    assert "OVERDUE, " not in text and ">OVERDUE<" not in text
