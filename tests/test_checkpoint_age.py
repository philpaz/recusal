"""A checkpoint's age and deployment (0.23 sign-off, blocker 4.4; rulings D-F1 and D-S1), as
tests.

- The age is measured from a signed time that verifies under a key the reader gave, and the
  words say whose: here the log's own signature, called its operator's claim (sign-off, ruling
  1: "The log's own ``0x06`` signature carries a timestamp from the operator's clock. It is the
  operator's claim."). A witness's cosignature checked with ``--key`` is shown in its signature
  line and does not date the checkpoint: only a witness the reader requires does (D-F1).
- A freshness limit is the reader's (``--max-age``), with no default ("no freshness limit
  configured"). With one, a checkpoint is ``fresh`` or ``overdue``; overdue still verifies the
  history and exits 2, freshness not established (D-F1). The clock is named and given in
  tests (``now``), and read only where a signed time verified.
- The deployment is the last part of an origin in the form recusal writes
  (``<domain>/recusal-audit/v1/<deployment>``, D-S1); ``--origin`` pins the whole origin, and a
  checkpoint of another deployment is refused, exit 2 (sign-off, section 6, item 8).

The signed checkpoints are made in each test's folder with test-only keys
(:mod:`recusal._signing`), each signer given its own clock, so the log's time and a
witness's time can differ as an operator could make them."""

import contextlib
import io
import json
import types

import pytest

import recusal.checkpoint as checkpoint
from recusal import _signing
from recusal.__main__ import audit_check_command, main
from recusal.audit import AuditLog, load
from recusal.checkpoint import NO_AGE, Age, Anchor, OtherOrigin, check_log
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import Tree, checkpoint_text, entry_leaves

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
ORIGIN = "acme.example/recusal-audit/v1/agents-eu1"
STAGING = "acme.example/recusal-audit/v1/staging"
NOW = 1797200000  # a fixed clock reading, POSIX seconds (2026-12-13T22:13:20Z)
DAY = 86400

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
    """Test-only keys made here: the log's (ML-DSA-44, and a second ML-DSA-44 key and an
    Ed25519 key, both named after its origin) and a witness's (ML-DSA-44), as file paths and
    verifier key strings."""
    if not _signing.available():
        pytest.skip(f"needs {_signing.INSTALL}")
    folder = tmp_path_factory.mktemp("keys")
    made = {}
    for role, name, algorithm in (
        ("log", ORIGIN, "ML-DSA-44"),
        ("log2", ORIGIN, "ML-DSA-44"),
        ("log_ed", ORIGIN, "Ed25519"),
        ("w1", "customer.example/w1", "ML-DSA-44"),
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


def _cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(["audit", "check", *args])
    return code, out.getvalue()


# ---- the deployment ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin, deployment",
    [
        (ORIGIN, "agents-eu1"),
        ("acme.example/recusal-audit/v1/prod", "prod"),
        ("a.example/x/recusal-audit/v1/eu", "eu"),  # a longer name before the form
        ("acme.example/recusal-audit/v1", None),  # no deployment part
        ("acme.example/recusal-audit/v1/", None),  # an empty one
        ("acme.example/recusal-audit/v1/eu/2", None),  # two parts after the version
        ("acme.example/recusal-audit/v2/eu", None),  # another version of the form
        ("acme.example/audit/v1/eu", None),
        ("recusal-audit/v1/eu", None),  # no name before it
    ],
)
def test_the_deployment_is_the_origin_s_last_part_in_recusal_s_form(origin, deployment):
    anchor = Anchor.c2sp(checkpoint_text(origin, 0, Tree([]).root()))
    assert anchor.deployment == deployment
    assert anchor.origin == origin


def test_the_deployment_is_in_the_words_and_the_json(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    check = check_log(path, Anchor.c2sp(_text(entries)))
    assert check.lines()[1].endswith(", deployment agents-eu1")
    assert check.to_dict()["anchor"]["deployment"] == "agents-eu1"
    other = check_log(path, Anchor.c2sp(_text(entries, "acme.example/recusal-audit/v1")))
    assert other.lines()[1].endswith(
        ", no deployment (the origin is not in the form NAME/recusal-audit/v1/DEPLOYMENT)"
    )
    assert other.to_dict()["anchor"]["deployment"] is None


def test_a_count_hash_names_no_deployment_and_carries_no_age(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    check = check_log(path, Anchor.count_hash(1, entries[0]["hash"]))
    assert check.anchor.deployment is None and check.to_dict()["anchor"]["deployment"] is None
    assert check.age == NO_AGE and check.words().age is None
    assert not any(line.startswith("age: ") for line in check.lines())


# ---- another deployment's checkpoint ---------------------------------------------------------


def test_a_pinned_origin_refuses_another_deployment_s_checkpoint(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    text = _text(entries, STAGING)
    with pytest.raises(OtherOrigin) as refused:
        Anchor.c2sp(text, origin=ORIGIN)
    assert (refused.value.origin, refused.value.pinned) == (STAGING, ORIGIN)
    assert str(refused.value) == (
        f"it is the checkpoint of origin {STAGING} (deployment staging), not of origin "
        f"{ORIGIN} (deployment agents-eu1), the origin you pinned: a checkpoint of another "
        "deployment verifies nothing here"
    )
    assert Anchor.c2sp(text, origin=STAGING).origin == STAGING
    assert Anchor.c2sp(text).origin == STAGING  # no pin: read, and named


def test_the_pin_is_the_whole_origin_not_its_deployment(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    # the same deployment name under another operator's name is another log
    with pytest.raises(OtherOrigin):
        Anchor.c2sp(_text(entries, "other.example/recusal-audit/v1/agents-eu1"), origin=ORIGIN)


def test_the_command_refuses_another_deployment_s_checkpoint_and_writes_no_page(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "staging.checkpoint"
    cp.write_bytes(_text(entries, STAGING).encode("utf-8"))
    page = tmp_path / "page.html"
    code, out = _cli(path, "--checkpoint-file", str(cp), "--origin", ORIGIN, "--html", str(page))
    assert code == 2 and not page.exists()
    assert out == (
        f"FAIL (failed closed) - --checkpoint-file is refused: it is the checkpoint of origin "
        f"{STAGING} (deployment staging), not of origin {ORIGIN} (deployment agents-eu1), the "
        "origin you pinned: a checkpoint of another deployment verifies nothing here\n"
    )
    code, out = _cli(path, "--checkpoint-file", str(cp), "--origin", ORIGIN, "--json")
    assert code == 2 and json.loads(out)["failed_closed"] is True
    code, out = _cli(path, "--checkpoint-file", str(cp), "--origin", STAGING)
    assert code == 0 and "deployment staging" in out


@pytest.mark.parametrize("origin", ["", "acme example/x", "acme+x/y", "a\tb", "x" * 256])
def test_an_origin_that_is_not_one_is_refused(tmp_path, origin):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, out = _cli(path, "--checkpoint-file", str(cp), f"--origin={origin}")
    assert code == 2 and out.startswith("FAIL (failed closed) - --origin is not a log's origin: ")


def test_a_count_hash_takes_no_origin_and_no_limit(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    head = f"1:{entries[0]['hash']}"
    code, out = _cli(path, "--checkpoint", head, "--origin", ORIGIN)
    assert code == 2 and "--origin pins a C2SP checkpoint's origin" in out
    code, out = _cli(path, "--checkpoint", head, "--max-age", "1h")
    assert code == 2 and "--max-age judges a C2SP checkpoint's signed time" in out
    with pytest.raises(ValueError, match="carries no time"):
        check_log(path, Anchor.count_hash(1, entries[0]["hash"]), max_age=3600)


# ---- --max-age: how a limit is written, and that none is set by default ---------------------


@pytest.mark.parametrize(
    "given, seconds",
    [("1s", 1), ("90s", 90), ("15m", 900), ("2h", 7200), ("7d", 604800), ("007m", 420)],
)
def test_a_limit_is_digits_and_one_unit(tmp_path, given, seconds):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, out = _cli(path, "--checkpoint-file", str(cp), "--max-age", given, "--json")
    assert code == 2 and json.loads(out)["age"]["limit"] == seconds


@pytest.mark.parametrize(
    "given",
    ["0s", "0d", "24", "h", "", "1.5h", "-1h", "+1h", " 1h", "1h ", "1H", "1hh", "1w", "1 h",
     "٣h", "１h", "1h1m"],
)  # fmt: skip
def test_a_limit_that_is_not_one_is_refused(tmp_path, given):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    code, out = _cli(path, "--checkpoint-file", str(cp), f"--max-age={given}")
    assert code == 2 and out.startswith("FAIL (failed closed) - --max-age is a whole number")


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "60"])
def test_the_library_refuses_a_limit_that_is_not_seconds(tmp_path, limit):
    path, entries = _log(tmp_path, [PASS])
    with pytest.raises(ValueError, match="a freshness limit is a whole number of seconds"):
        check_log(path, Anchor.c2sp(_text(entries)), max_age=limit)


def test_no_limit_is_set_unless_the_reader_sets_one(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    check = check_log(path, Anchor.c2sp(_text(entries)))
    assert check.age == Age("no_limit", None, None, None, None, None, None, None)
    assert check.exit_code == 0 and check.words().age.endswith("; no freshness limit configured")


def test_an_unsigned_checkpoint_under_a_limit_is_overdue_and_reads_no_clock(tmp_path, monkeypatch):
    path, entries = _log(tmp_path, [PASS])
    monkeypatch.setattr(checkpoint, "time", None)  # reading the clock here would raise
    check = check_log(path, Anchor.c2sp(_text(entries)), max_age=DAY)
    assert check.age == Age("overdue", None, None, None, DAY, None, None, None)
    assert check.exit_code == 2 and check.history.status == "verified"
    assert check.words().age == (
        "age: no signed time dates the first entry (seq 0): no log signature with a time "
        "verifies under a key you gave; the limit you set (--max-age), 1 day (86400 seconds): "
        "OVERDUE, freshness not established"
    )


def test_the_page_shows_the_age_and_gives_the_limit_back(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_text(entries).encode("utf-8"))
    page = tmp_path / "page.html"
    code, out = _cli(path, "--checkpoint-file", str(cp), "--max-age", "1d", "--html", str(page))
    text = page.read_text(encoding="utf-8")
    assert code == 2
    assert "--checkpoint-file YOUR-CHECKPOINT-FILE --max-age 86400s --json" in text
    assert '<span class="tag">age overdue</span>' in text
    assert '<dd data-field="age.limit">86400</dd>' in text
    assert '<dd data-field="anchor.deployment">agents-eu1</dd>' in text
    assert 'class="verdict" data-state="pass"' not in text  # overdue is never green


@pytest.mark.parametrize(
    "seconds, words",
    [
        (0, "0 seconds"),
        (1, "1 second"),
        (59, "59 seconds"),
        (60, "1 minute (60 seconds)"),
        (3600, "60 minutes (3600 seconds)"),
        (3660, "61 minutes (3660 seconds)"),
        (7199, "119 minutes 59 seconds (7199 seconds)"),
        (7200, "2 hours (7200 seconds)"),
        (86400, "1 day (86400 seconds)"),
        (90061, "1 day 1 hour 1 minute 1 second (90061 seconds)"),
        (2 * DAY + 120, "2 days 2 minutes (172920 seconds)"),
    ],
)
def test_a_duration_is_said_exactly(seconds, words):
    assert checkpoint._duration(seconds) == words


# ---- the signed time: the log's own, and named so --------------------------------------------


@needs_signing
def test_the_log_s_own_time_dates_it_and_is_called_the_operator_s_claim(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS, PASS])
    note = _sign(keys, _text(entries), log=NOW - 3660)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=3600, now=NOW)
    assert check.anchor.status == "authenticated" and check.history.status == "verified"
    assert check.age == Age("overdue", "log", ORIGIN, NOW - 3660, 3600, "given", NOW, 3660)
    assert check.exit_code == 2
    assert check.words().age == (
        f"age: {ORIGIN} signed the first 2 entries (seq 0 to 1) at time 1797196340 "
        "(2026-12-13T21:12:20Z), in the log's own signature, its operator's claim: 61 minutes "
        "(3660 seconds) old by the time given, which read time 1797200000 "
        "(2026-12-13T22:13:20Z); the limit you set (--max-age), 60 minutes (3600 seconds): "
        "OVERDUE, freshness not established"
    )


@needs_signing
def test_a_witness_checked_with_key_alone_does_not_date_the_checkpoint(tmp_path, keys):
    """Only a witness the reader requires dates it (D-F1); a cosignature checked with
    ``--key`` is shown in its own line, verified, with its time."""
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - 2 * DAY, w1=NOW - 60)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log", "w1")), max_age=DAY, now=NOW)
    assert [(s.role, s.status, s.time) for s in check.anchor.signatures] == [
        ("log", "verified", NOW - 2 * DAY),
        ("cosigner", "verified", NOW - 60),
    ]
    assert (check.age.source, check.age.signed, check.age.status) == (
        "log",
        NOW - 2 * DAY,
        "overdue",
    )


@pytest.mark.parametrize("seconds, status, code", [(3600, "fresh", 0), (3601, "overdue", 2)])
@needs_signing
def test_the_limit_itself_is_fresh(tmp_path, keys, seconds, status, code):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - seconds)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=3600, now=NOW)
    assert (check.age.status, check.age.seconds, check.exit_code) == (status, seconds, code)


@needs_signing
def test_of_two_log_lines_the_newest_time_is_used(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    for first, second, newest in [(NOW - 500, NOW - 20, 20), (NOW - 20, NOW - 500, 20)]:
        note = _sign(keys, _text(entries), log=first, log2=second)
        anchor = Anchor.c2sp(note, _vkeys(keys, "log", "log2"))
        check = check_log(path, anchor, max_age=60, now=NOW)
        assert (check.age.seconds, check.age.status) == (newest, "fresh")


@needs_signing
def test_an_ed25519_log_line_alone_carries_no_time(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log_ed=NOW)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log_ed")), max_age=DAY, now=NOW)
    assert check.anchor.status == "authenticated" and check.anchor.signatures[0].time is None
    assert check.age == Age("overdue", None, None, None, DAY, None, None, None)
    assert check.exit_code == 2


@needs_signing
def test_a_log_line_by_a_key_not_given_gives_no_time(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - 10, w1=NOW - 10)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "w1")), max_age=DAY, now=NOW)
    assert check.anchor.status == "not_checked"
    assert check.age.status == "overdue" and check.age.signed is None and check.exit_code == 2


@needs_signing
def test_a_time_ahead_of_the_clock_is_said_to_be(tmp_path, keys):
    """A signed time ahead of the clock shows that one of the two clocks is wrong, so no age
    is established: under a limit it is overdue, exit 2, never fresh (0.23 sign-off review 2,
    section 6, item 2: its run P10 read a cosignature 30 days ahead as fresh, exit 0). No
    allowance is made; a time equal to the clock's reading is 0 seconds old, and fresh."""
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW + 5)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=60, now=NOW)
    assert (check.age.status, check.age.seconds, check.exit_code) == ("overdue", -5, 2)
    assert (check.headline, check.history.status) == ("overdue", "verified")
    assert check.words().age.endswith(
        ": 5 seconds ahead of the time given, which read time 1797200000 (2026-12-13T22:13:20Z); "
        "the limit you set (--max-age), 1 minute (60 seconds): OVERDUE, freshness not "
        "established: a signed time ahead of the clock establishes no age"
    )
    assert check.lines()[0] == (
        f"OVERDUE: {ORIGIN} signed the first entry (seq 0) in the log's own signature (its "
        "operator's claim), 5 seconds ahead of the time given, so no age within the limit you "
        "set (--max-age), 1 minute (60 seconds) is established: freshness not established"
    )
    # without a limit, the age is said and nothing is judged
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), now=NOW)
    assert (check.age.status, check.exit_code) == ("no_limit", 0)
    # a time equal to the clock's reading: 0 seconds old, within the limit
    note = _sign(keys, _text(entries), log=NOW)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=60, now=NOW)
    assert (check.age.status, check.age.seconds, check.exit_code) == ("fresh", 0, 0)


@needs_signing
def test_this_computer_s_clock_is_named_and_read_once(tmp_path, keys, monkeypatch):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - 1)
    reads = []
    clock = types.SimpleNamespace(time=lambda: reads.append(1) or NOW + 0.9)
    monkeypatch.setattr(checkpoint, "time", clock)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=60)
    assert (check.age.clock, check.age.now, check.age.seconds) == ("system", NOW, 1)
    assert reads == [1]
    assert ": 1 second old by this computer's clock, which read time 1797200000 " in (
        check.words().age
    )


@needs_signing
def test_a_checkpoint_refused_whole_gives_no_time(tmp_path, keys):
    """Even from a log line that verified beside the one that failed."""
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW - 1, log2=NOW - 1)
    text, _, block = note.partition("\n\n")
    first, second = block.rstrip("\n").split("\n")
    bad = second[:-8] + ("A" if second[-8] != "A" else "B") + second[-7:]
    anchor = Anchor.c2sp(f"{text}\n\n{first}\n{bad}\n", _vkeys(keys, "log", "log2"))
    assert anchor.status == "signature_failed"
    assert [(s.status, s.time) for s in anchor.signatures] == [
        ("verified", NOW - 1),
        ("failed", None),
    ]
    check = check_log(path, anchor, max_age=60, now=NOW)
    assert check.age == Age("overdue", None, None, None, 60, None, None, None)
    assert check.exit_code == 1  # the history verifies nothing first
    assert check.words().age.startswith(
        "age: no signed time dates the first entry (seq 0): the checkpoint is refused whole; "
    )


@needs_signing
def test_a_line_that_did_not_verify_never_dates_it_whatever_it_carries(tmp_path, keys):
    """An anchor built by hand: a log line marked failed, with a time, dates nothing."""
    path, entries = _log(tmp_path, [PASS])
    anchor = Anchor.c2sp(_sign(keys, _text(entries), log=NOW - 1), _vkeys(keys, "log"))
    line = anchor.signatures[0]
    for status in ("failed", "unknown_key", "not_checked"):
        hand = anchor._replace(signatures=(line._replace(status=status),))
        check = check_log(path, hand, max_age=60, now=NOW)
        assert (check.age.source, check.age.signed, check.age.status) == (None, None, "overdue")


@needs_signing
def test_a_clock_given_is_read_as_whole_seconds_and_an_age_of_0_is_old_not_ahead(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS])
    note = _sign(keys, _text(entries), log=NOW)
    check = check_log(path, Anchor.c2sp(note, _vkeys(keys, "log")), max_age=1, now=NOW + 0.99)
    assert (check.age.clock, check.age.now, check.age.seconds) == ("given", NOW, 0)
    assert ": 0 seconds old by the time given, which read time 1797200000 " in check.words().age


@needs_signing
def test_a_history_is_green_only_while_witnessed_and_fresh(tmp_path, keys):
    """Green beside a witnessed checkpoint within the limit (D-W1); beside one authenticated by
    the log's own key alone, neutral however fresh; past the limit, neutral."""
    path, entries = _log(tmp_path, [PASS])
    cp = tmp_path / "cp"
    cp.write_bytes(_sign(keys, _text(entries), log=NOW - 3660, w1=NOW - 3660).encode("utf-8"))
    cases = [
        ("2h", (), 0, "pending", "pending"),
        ("2h", ("w1",), 0, "pass", "pass"),
        ("1h", ("w1",), 2, "retry", "pending"),
    ]
    for i, (limit, required, code, age, history) in enumerate(cases):
        page = tmp_path / f"{i}.html"
        got = audit_check_command(path, checkpoint_file=str(cp), keys=_vkeys(keys, "log"),
                                  witnesses=_vkeys(keys, *required), max_age=limit,
                                  html=str(page), now=NOW, stdout=io.StringIO())  # fmt: skip
        text = page.read_text(encoding="utf-8")
        assert got == code
        assert f'<div class="verdict" data-state="{history}"><span class="tag">VERIFIED' in text
        assert f'<div class="verdict" data-state="{age}"><span class="tag">age ' in text


# ---- the exit code: 1, then 2, then 3 --------------------------------------------------------


@needs_signing
def test_overdue_exits_2_before_an_unsettled_call_and_after_a_failed_history(tmp_path, keys):
    path, entries = _log(tmp_path, [PASS, PASS])
    note = _sign(keys, _text(entries[:1]), log=NOW - 2 * DAY)
    anchor = Anchor.c2sp(note, _vkeys(keys, "log"))
    # authenticated and overdue, with a call past the checkpoint: 2, not 3
    check = check_log(path, anchor, calls=entries[1]["hash"], max_age=DAY, now=NOW)
    assert (check.calls[0].status, check.age.status, check.exit_code) == (
        "not_established",
        "overdue",
        2,
    )
    # fresh, the same call: 3
    check = check_log(path, anchor, calls=entries[1]["hash"], max_age=3 * DAY, now=NOW)
    assert (check.age.status, check.exit_code) == ("fresh", 3)
    # a history short of the checkpoint: 1, whatever the age
    short = tmp_path / "short.jsonl"
    short.write_text("", encoding="utf-8")
    check = check_log(str(short), anchor, max_age=DAY, now=NOW)
    assert (check.history.status, check.age.status, check.exit_code) == ("short", "overdue", 1)


@needs_signing
def test_the_command_takes_a_clock_given_and_otherwise_reads_this_computer_s(tmp_path, keys):
    import time

    path, entries = _log(tmp_path, [PASS])
    now = int(time.time())
    cp = tmp_path / "cp"
    cp.write_bytes(_sign(keys, _text(entries), log=now - 3 * DAY).encode("utf-8"))
    out = io.StringIO()
    code = audit_check_command(path, checkpoint_file=str(cp), keys=_vkeys(keys, "log"),
                               max_age="1d", as_json=True, now=now, stdout=out)  # fmt: skip
    age = json.loads(out.getvalue())["age"]
    assert code == 2 and (age["status"], age["clock"], age["seconds"]) == (
        "overdue",
        "given",
        3 * DAY,
    )
    given = ["--checkpoint-file", str(cp), "--key", _vkeys(keys, "log")[0]]
    code, printed = _cli(path, *given, "--max-age", "4d", "--json")
    age = json.loads(printed)["age"]
    assert code == 0 and (age["status"], age["clock"]) == ("fresh", "system")
    assert 3 * DAY <= age["seconds"] < 3 * DAY + 60
    code, printed = _cli(path, *given)
    assert code == 0 and printed.splitlines()[-1].endswith("; no freshness limit configured")
