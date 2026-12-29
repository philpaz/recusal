"""The page and the command agree, because both render one result (the 0.23 architecture
review: the agreement test).

``recusal audit check`` prints a :class:`recusal.checkpoint.Check` as words or JSON, and
``--html`` writes the same check as a page; neither computes anything. So:

- for logs that reach every history status and every call status, one run with ``--json``
  and ``--html``: the JSON embedded in the page equals the JSON printed, and the process's
  exit code is the ``exit_code`` of both; the same run in words prints lines that each appear
  in the page's own sections, outside the two copies of the result it ends with, and the
  lines the page shows as the command's (class ``words``) are those lines, in order;
- every value the page shows as a field (``data-field``, named by its place in the JSON)
  reads back as that JSON value;
- a hand-built check no log can give (a conflict that counts 7 verified entries, a call
  superseded at no place) renders verbatim in both: neither renderer recomputes a field;
- ``recusal._audit_html`` imports no reader and names none of the functions that judge;
- the statuses these runs reach are exactly the declared ones, and each table of words or
  colours has exactly those keys. The statuses only a key can reach (authenticated, a failed
  signature) come from runs over the 0.23 spike's real ML-DSA-44 note, with the witness
  extra installed;
- one headline leads the words, the JSON and the page: NOT WITNESSED or SIGNATURE FAILED where
  a witness required did not confirm the checkpoint (ruling D-H1), then OVERDUE (ruling D-B1),
  then the history, never VERIFIED beside an unconfirmed witness, with no call allowed or
  refused and nothing green on the page."""

import ast
import base64
import contextlib
import html
import io
import json
import os
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

import recusal
import recusal.checkpoint as checkpoint
from recusal import _audit_html, _signing
from recusal.__main__ import audit_check_command, main
from recusal._signing import SIGNATURE_STATUSES, Signature
from recusal.audit import AuditLog, load
from recusal.checkpoint import (
    AGE_SOURCES,
    AGE_STATUSES,
    ANCHOR_STATUSES,
    CALL_STATUSES,
    HEADLINE_STATUSES,
    HISTORY_STATUSES,
    REQUIRED_STATUSES,
    RESULT_FORMAT,
    Age,
    Anchor,
    Call,
    Check,
    History,
    Required,
    Source,
    check_log,
)
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import Tree, checkpoint_text, entry_leaves

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
RETRY = compute_verdict([Finding.fail("flaky", severity="ERROR", message="try again")])
ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "acme.example/recusal-audit/v1"


class _Text(HTMLParser):
    """A page's text, a line per block, outside ``<style>``, ``<title>`` and the two copies of
    the result (``<pre id="recusal-words">``, ``<pre id="recusal-check">``); and those two."""

    BLOCKS = {"p", "li", "dt", "dd", "summary", "h1", "h2", "div", "section", "pre", "header"}

    def __init__(self, page):
        super().__init__(convert_charrefs=True)
        self.parts, self.copies, self.fields, self.words = [], {}, {}, []
        self._skip, self._pre, self._field, self._words = 0, None, None, None
        self.feed(page)
        self.text = "".join(self.parts)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in self.BLOCKS:
            self.parts.append("\n")
        if tag in ("style", "title"):
            self._skip += 1
        if tag == "pre" and attrs.get("id"):
            self._pre = attrs["id"]
            self.copies[self._pre] = ""
        if "words" in (attrs.get("class") or "").split():
            self._words = tag
            self.words.append("")
        if "data-field" in attrs:
            assert attrs["data-field"] not in self.fields, "a field shown twice"
            self._field = attrs["data-field"]
            self.fields[self._field] = ""

    def handle_endtag(self, tag):
        if tag in ("style", "title"):
            self._skip -= 1
        if tag == "pre":
            self._pre = None
        if tag in ("dd", "li", "b"):
            self._field = None
        if tag == self._words:
            self._words = None
        if tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._pre is not None:
            self.copies[self._pre] += data
        elif not self._skip:
            self.parts.append(data)
        if self._field is not None:
            self.fields[self._field] += data
        if self._words is not None:
            self.words[-1] += data


def _shown_as(value):
    """A JSON value as the page shows a field: none, yes and no, a shown field's JSON text."""
    if value is None or value == []:
        return "none"
    if value is True or value is False:
        return "yes" if value else "no"
    return str(value)


def _json_fields(result):
    """The JSON as the page names its fields: a dotted place for each value, a list's items
    by index, and each shown field under ``calls.N.shown.`` with its JSON text."""
    out = {}
    for key, value in result.items():
        if key in ("source", "anchor", "age"):
            for k, v in value.items():
                if k in ("signatures", "required") and v:  # each item's fields, by index
                    out.update(
                        {
                            f"{key}.{k}.{i}.{name}": _shown_as(field)
                            for i, line in enumerate(v)
                            for name, field in line.items()
                        }
                    )
                else:
                    out[f"{key}.{k}"] = _shown_as(v)
        elif key == "problems":
            out.update({f"problems.{i}": problem for i, problem in enumerate(value)})
        elif key == "calls":
            for i, call in enumerate(value):
                for k, v in call.items():
                    if k == "shown":
                        out.update(
                            {
                                f"calls.{i}.shown.{name}": json.dumps(
                                    shown, ensure_ascii=True, sort_keys=True
                                )
                                for name, shown in v.items()
                            }
                        )
                    else:
                        out[f"calls.{i}.{k}"] = _shown_as(v)
        else:
            out[key] = _shown_as(value)
    return out


#: Fields the JSON has that the page shows otherwise: the entries the log holds once, as
#: ``source.entries``, and each call's detail in the command's own line for the call.
SAID_OTHERWISE = {"entries"}


def _assert_fields_read_back(page, result):
    expected = _json_fields(result)
    shown = _Text(page).fields
    for name, text in shown.items():
        assert text == expected[name], name
    details = {f"calls.{i}.detail" for i in range(len(result["calls"]))}
    assert set(expected) - set(shown) == SAID_OTHERWISE | details


def _log(folder, steps):
    folder.mkdir()
    path = folder / "audit.jsonl"
    log = AuditLog(str(path))
    for i, step in enumerate(steps):
        verdict, action = step if isinstance(step, tuple) else (step, {"tool": "Bash", "n": i})
        log.append(verdict, action=action)
    return path, load(str(path))


def _cases(tmp_path):
    """``(name, log, checkpoint arguments, call arguments)``: between them, every history
    status, every call status and every checkpoint status but those only a key can reach
    (:func:`_signed_cases`)."""
    mixed, entries = _log(tmp_path / "mixed", [PASS, FAIL, RETRY, PASS, PASS])
    log = AuditLog(str(mixed))
    log.append(FAIL, action={"tool": "Bash", "supersedes_hash": entries[3]["hash"]})
    log.append(FAIL, action={"tool": "Bash", "supersedes_hash": entries[4]["hash"]})
    log.append(PASS, action={"tool": "Bash", "n": 7})
    entries = load(str(mixed))
    at6 = ["--checkpoint", f"6:{entries[5]['hash']}"]
    text = checkpoint_text(ORIGIN, 7, Tree(entry_leaves(entries[:7])).root())
    plain = tmp_path / "plain.checkpoint"
    plain.write_bytes(text.encode("utf-8"))
    signed = tmp_path / "signed.checkpoint"
    signature = base64.b64encode(bytes(range(4)) + bytes(64)).decode("ascii")  # not checked
    signed.write_bytes(f"{text}\n{chr(0x2014)} {ORIGIN} {signature}\n".encode("utf-8"))
    broken, broken_entries = _log(tmp_path / "broken", [PASS, FAIL])
    with open(broken, "a", encoding="utf-8") as fh:
        fh.write("not json\n")
    return [
        # verified; allowed, refused, retry, superseded, provisional, refused, all listed
        ("every covered call", mixed, at6, []),
        ("a call past the checkpoint", mixed, at6, ["--call", entries[7]["hash"]]),
        ("a call no entry has", mixed, at6, ["--call", "f" * 64]),
        ("short", mixed, ["--checkpoint", f"9:{'a' * 64}"], []),
        ("conflict", mixed, ["--checkpoint", f"6:{'0' * 64}"], ["--call", entries[0]["hash"]]),
        ("broken", broken, ["--checkpoint", f"2:{broken_entries[1]['hash']}"], []),
        # verified at 7, so both corrections are inside: every call settled, exit 0
        ("a C2SP checkpoint", mixed, ["--checkpoint-file", str(plain)], []),
        ("a signed C2SP checkpoint", mixed, ["--checkpoint-file", str(signed)], []),
        # a limit, and no signed time verified: overdue, exit 2, no clock read
        (
            "overdue",
            mixed,
            ["--checkpoint-file", str(plain), "--max-age", "24h", "--origin", ORIGIN],
            [],
        ),
        # the genesis checkpoint over a log that holds entries: nothing covered, exit 0
        ("nothing covered", mixed, ["--checkpoint", f"0:{'0' * 64}"], []),
    ]


FIXTURES = ROOT / "tests" / "fixtures"
SIGNING = _signing.available()
#: The statuses only a checkpoint checked against a key reaches (recusal[witness]).
KEYED = {
    "history": {"signature_failed"},
    "anchor": {"authenticated", "witnessed", "witness_missing", "signature_failed"},
    "signature": {"verified", "failed", "unknown_key"},
    "required": set(REQUIRED_STATUSES),
    "age": {"fresh"},
    "headline": {"signature_failed", "witness_missing"},
}


def _signed_cases(tmp_path):
    """The spike's real ML-DSA-44 note C31 over its own log, checked against keys given:
    authenticated (the log's key; the witness's line by a key not given), and the same note
    with one byte of the log's signature changed; with the witness required (--witness):
    witnessed, a witness the note has no line by (the spike's Ed25519 witness), and the note
    with one byte of the witness's cosignature changed."""
    keys = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
    log = FIXTURES / "tlog_spike_pq_audit.jsonl"
    note = (FIXTURES / "tlog_spike_pq_C31.cosigned").read_text(encoding="utf-8")
    text, _, block = note.partition("\n\n")
    first, rest = block.split("\n", 1)
    name, signature = first.split(" ")[1:]
    raw = bytearray(base64.b64decode(signature))
    raw[300] ^= 1
    bad = tmp_path / "failed.cosigned"
    bad.write_bytes(
        f"{text}\n\n{chr(0x2014)} {name} {base64.b64encode(raw).decode()}\n{rest}".encode()
    )
    name, signature = rest.rstrip("\n").split(" ")[1:]
    raw = bytearray(base64.b64decode(signature))
    raw[300] ^= 1
    bad_witness = tmp_path / "witness-failed.cosigned"
    bad_witness.write_bytes(
        f"{text}\n\n{first}\n{chr(0x2014)} {name} {base64.b64encode(raw).decode()}\n".encode()
    )
    good = ["--checkpoint-file", str(FIXTURES / "tlog_spike_pq_C31.cosigned")]
    log_key = ["--key", keys["log_pq"]]
    entry = load(str(log))[5]["hash"]
    return [
        ("authenticated", log, [*good, *log_key], ["--call", entry]),
        ("signature failed", log, ["--checkpoint-file", str(bad), *log_key], []),
        ("witnessed", log, [*good, *log_key, "--witness", keys["w_mldsa"]], ["--call", entry]),
        ("witness missing", log, [*good, *log_key, "--witness", keys["w_ed25519"]], []),
        (
            "witness failed",
            log,
            ["--checkpoint-file", str(bad_witness), *log_key, "--witness", keys["w_mldsa"]],
            [],
        ),
        # ruling D-H1: each way a witness required does not confirm the checkpoint
        (
            "witness missing, past a limit",
            log,
            [*good, *log_key, "--witness", keys["w_ed25519"], "--max-age", "1h"],
            [],
        ),
        (
            "one of two witnesses missing",
            log,
            [*good, *log_key, "--witness", keys["w_mldsa"], "--witness", keys["w_ed25519"]],
            ["--call", entry],
        ),
        ("witness missing, no log key", log, [*good, "--witness", keys["w_ed25519"]], []),
        (
            "log signature failed, witness missing",
            log,
            ["--checkpoint-file", str(bad), *log_key, "--witness", keys["w_ed25519"]],
            [],
        ),
    ]


#: The cases whose checkpoint carries a signed time that verifies: their two processes read
#: the age against one clock held still (two processes a second apart would read two ages).
HELD = {"authenticated", "witnessed"}
#: ``recusal audit check ...`` as ``python -m recusal`` runs it, with the clock it reads held
#: at a time given (ruling D-F1: "The clock must be injectable for tests").
_HELD_CLOCK = (
    "import sys, types\n"
    "import recusal.checkpoint\n"
    "recusal.checkpoint.time = types.SimpleNamespace(time=lambda: {now})\n"
    "from recusal.__main__ import main\n"
    "sys.exit(main())\n"
)


def _cli(home, *args, now=None):
    """``python -m recusal audit check ...`` as its own process: its output and exit code;
    with ``now``, the clock it reads held there."""
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home))
    env["PYTHONPATH"] = str(ROOT)
    run = ["-m", "recusal"] if now is None else ["-c", _HELD_CLOCK.format(now=now)]
    done = subprocess.run(
        [sys.executable, *run, "audit", "check", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(home),
        timeout=120,
    )
    assert done.stderr == ""
    return done.returncode, done.stdout


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    """Each case, run twice as its own process: ``--json --html`` and words ``--html``."""
    tmp_path = tmp_path_factory.mktemp("agreement")
    home = tmp_path / "home"
    home.mkdir()
    out = []
    cases = [(case, False) for case in _cases(tmp_path)]
    cases += [(case, True) for case in (_signed_cases(tmp_path) if SIGNING else [])]
    for i, ((name, log, anchor, call), keyed) in enumerate(cases):
        as_json, as_words = tmp_path / f"{i}-json.html", tmp_path / f"{i}-words.html"
        now = C31_TIME + 600.5 if name in HELD else None
        given = (str(log), *anchor, *call)
        code, printed = _cli(home, *given, "--json", "--html", str(as_json), now=now)
        words_code, words = _cli(home, *given, "--html", str(as_words), now=now)
        out.append(
            {
                "name": name,
                "keyed": keyed,
                "code": code,
                "json": json.loads(printed),
                "words_code": words_code,
                "words": words.splitlines(),
                "page": as_json.read_text(encoding="utf-8"),
                "words_page": as_words.read_text(encoding="utf-8"),
            }
        )
    return out


def test_the_page_embeds_the_json_the_command_prints_and_its_exit_code(runs):
    for run in runs:
        embedded = json.loads(_Text(run["page"]).copies["recusal-check"])
        assert embedded == run["json"], run["name"]
        assert run["code"] == run["json"]["exit_code"] == embedded["exit_code"], run["name"]
        assert run["words_code"] == run["code"], run["name"]
        assert run["words_page"] == run["page"], run["name"]  # --json changes the output only


def test_every_field_the_page_shows_reads_back_as_the_json(runs):
    for run in runs:
        _assert_fields_read_back(run["page"], run["json"])


def test_a_run_that_fails_closed_writes_no_page_and_says_exit_2(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    path, _ = _log(tmp_path / "log", [PASS])
    target = tmp_path / "page.html"
    code, printed = _cli(home, str(path), "--checkpoint", "not a checkpoint", "--json",
                         "--html", str(target))  # fmt: skip
    assert code == 2 == json.loads(printed)["exit_code"] and not target.exists()


def test_every_line_the_command_prints_is_in_the_page_s_own_sections(runs):
    for run in runs:
        page = _Text(run["page"])
        assert page.copies["recusal-words"] == "\n".join(run["words"]), run["name"]
        for line in run["words"]:
            assert line.strip() in page.text, (run["name"], line)
        assert page.words == [line.strip() for line in run["words"]], run["name"]


def _reached(runs):
    return {
        "history": {run["json"]["status"] for run in runs},
        "calls": {call["status"] for run in runs for call in run["json"]["calls"]},
        "anchor": {run["json"]["anchor"]["status"] for run in runs},
        "signature": {s["status"] for run in runs for s in run["json"]["anchor"]["signatures"]},
        "required": {r["status"] for run in runs for r in run["json"]["anchor"]["required"]},
        "age": {run["json"]["age"]["status"] for run in runs},
        "headline": {run["json"]["headline"] for run in runs},
        "exits": {run["code"] for run in runs},
    }


def test_the_runs_reach_every_status_and_the_tables_name_exactly_those(runs):
    """Without the witness extra, every status but those only a key reaches (``KEYED``);
    with it, every one (the test below)."""
    reached = _reached([run for run in runs if not run["keyed"]])
    assert reached["history"] == set(HISTORY_STATUSES) - KEYED["history"]
    assert reached["calls"] == set(CALL_STATUSES)
    assert reached["anchor"] == set(ANCHOR_STATUSES) - KEYED["anchor"]
    assert reached["signature"] == set(SIGNATURE_STATUSES) - KEYED["signature"]
    assert reached["required"] == set(REQUIRED_STATUSES) - KEYED["required"]
    assert reached["age"] == set(AGE_STATUSES) - KEYED["age"]
    assert reached["headline"] == set(HEADLINE_STATUSES) - KEYED["headline"]
    assert reached["exits"] == {0, 1, 2, 3}
    assert set(HEADLINE_STATUSES) == set(HISTORY_STATUSES) | {
        "witness_missing",
        "overdue",
        "nothing_covered",
    }
    assert set(HEADLINE_STATUSES) <= set(_audit_html.STATES)
    assert set(_audit_html.STATES) == set(
        HISTORY_STATUSES
        + CALL_STATUSES
        + ANCHOR_STATUSES
        + SIGNATURE_STATUSES
        + REQUIRED_STATUSES
        + AGE_STATUSES
        + HEADLINE_STATUSES
    )
    assert set(checkpoint._REQUIRED_WORDS) == set(REQUIRED_STATUSES)
    assert set(checkpoint._LABELS) == set(HISTORY_STATUSES)
    assert set(checkpoint._LEADS) == {"witness_missing", "signature_failed"}
    assert set(checkpoint._UNCONFIRMED_WORDS) == set(REQUIRED_STATUSES) - {"verified"}
    assert set(checkpoint._ANCHOR_WORDS) == set(ANCHOR_STATUSES)
    assert set(checkpoint._EXIT_WORDS) == {0, 1, 2, 3}
    assert set(checkpoint._SOURCE_WORDS) == set(AGE_SOURCES)


@pytest.mark.skipif(not SIGNING, reason=f"needs {_signing.INSTALL}")
def test_with_keys_the_runs_reach_every_status(runs, frozen_runs):
    reached = _reached(runs + frozen_runs)
    assert reached["history"] == set(HISTORY_STATUSES)
    assert reached["calls"] == set(CALL_STATUSES)
    assert reached["anchor"] == set(ANCHOR_STATUSES)
    assert reached["signature"] == set(SIGNATURE_STATUSES)
    assert reached["required"] == set(REQUIRED_STATUSES)
    assert reached["age"] == set(AGE_STATUSES)
    assert reached["headline"] == set(HEADLINE_STATUSES)
    assert {run["json"]["age"]["source"] for run in runs + frozen_runs} == {None, *AGE_SOURCES}
    assert reached["exits"] == {0, 1, 2, 3}
    # the process run with the log's key: dated by the log's own time, its clock held still
    held = next(run for run in runs if run["name"] == "authenticated")
    assert held["json"]["age"] == {
        "status": "no_limit",
        "source": "log",
        "signer": "acme.example/recusal-audit/v1/agents-pq",
        "signed": C31_TIME,
        "limit": None,
        "clock": "system",
        "now": C31_TIME + 600,
        "seconds": 600,
    }


# ---- the age, read against a clock given -----------------------------------------------------

#: The time the 0.23 spike's witness and log signed C31 (both ML-DSA-44 lines carry it).
C31_TIME = 1797121126


@pytest.fixture(scope="module")
def frozen_runs(tmp_path_factory):
    """The ages a key reaches, from the command with its clock given (ruling D-F1: "The clock
    must be injectable for tests"): ten minutes after C31 was signed, so two runs a second
    apart read one age. The log's key: within a limit, past one, and with none. Each run
    twice, as :func:`runs` does: ``--json --html`` and words ``--html``."""
    if not SIGNING:
        return []
    tmp_path = tmp_path_factory.mktemp("frozen")
    keys = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
    log = str(FIXTURES / "tlog_spike_pq_audit.jsonl")
    given = {"checkpoint_file": str(FIXTURES / "tlog_spike_pq_C31.cosigned")}
    given["keys"] = [keys["log_pq"]]
    cases = [("within", "1h"), ("past", "5m"), ("none", None)]
    out = []
    for i, (name, limit) in enumerate(cases):
        runs = []
        for as_json in (True, False):
            page = tmp_path / f"{i}-{as_json}.html"
            printed = io.StringIO()
            code = audit_check_command(log, **given, max_age=limit, as_json=as_json,
                                       html=str(page), now=C31_TIME + 600, stdout=printed)  # fmt: skip
            runs.append((code, printed.getvalue(), page.read_text(encoding="utf-8")))
        (code, printed, page), (words_code, words, words_page) = runs
        out.append(
            {
                "name": name,
                "keyed": True,
                "code": code,
                "json": json.loads(printed),
                "words_code": words_code,
                "words": words.splitlines(),
                "page": page,
                "words_page": words_page,
            }
        )
    return out


@pytest.mark.skipif(not SIGNING, reason=f"needs {_signing.INSTALL}")
def test_the_age_runs_agree_as_every_other_run_does(frozen_runs):
    for run in frozen_runs:
        page = _Text(run["page"])
        embedded = json.loads(page.copies["recusal-check"])
        assert embedded == run["json"], run["name"]
        assert run["code"] == run["json"]["exit_code"] == run["words_code"], run["name"]
        assert run["words_page"] == run["page"], run["name"]
        _assert_fields_read_back(run["page"], run["json"])
        assert page.copies["recusal-words"] == "\n".join(run["words"]), run["name"]
        assert page.words == [line.strip() for line in run["words"]], run["name"]
    ages = [run["json"]["age"] for run in frozen_runs]
    # overdue still verifies the history, and exits 2: freshness not established (D-F1)
    assert [(a["status"], a["limit"], run["code"]) for a, run in zip(ages, frozen_runs)] == [
        ("fresh", 3600, 0),
        ("overdue", 300, 2),
        ("no_limit", None, 0),
    ]
    assert {run["json"]["status"] for run in frozen_runs} == {"verified"}
    for age in ages:
        assert (age["clock"], age["now"], age["seconds"]) == ("given", C31_TIME + 600, 600)
        assert (age["source"], age["signer"], age["signed"]) == (
            "log",
            "acme.example/recusal-audit/v1/agents-pq",
            C31_TIME,
        )
    said = [next(w for w in run["words"] if w.startswith("age: ")) for run in frozen_runs]
    for line in said:
        assert line.startswith(
            "age: acme.example/recusal-audit/v1/agents-pq signed the first 31 entries (seq 0 to "
            "30) at time 1797121126 (2026-12-13T00:18:46Z), in the log's own signature, its "
            "operator's claim: 10 minutes (600 seconds) old by the time given, which read time "
            "1797121726 (2026-12-13T00:28:46Z); "
        )
    assert said[0].endswith("; the limit you set (--max-age), 60 minutes (3600 seconds): fresh")
    assert said[1].endswith(
        "; the limit you set (--max-age), 5 minutes (300 seconds): OVERDUE, freshness not "
        "established"
    )
    assert said[2].endswith("; no freshness limit configured")
    # past the limit the first line says OVERDUE, and the history's own line follows (D-B1)
    assert [run["json"]["headline"] for run in frozen_runs] == ["verified", "overdue", "verified"]
    assert frozen_runs[1]["words"][0] == (
        "OVERDUE: acme.example/recusal-audit/v1/agents-pq signed the first 31 entries (seq 0 to "
        "30) in the log's own signature (its operator's claim), 10 minutes (600 seconds) old by "
        "the time given, past the limit you set (--max-age), 5 minutes (300 seconds): freshness "
        "not established"
    )
    history = "VERIFIED: the first 31 of 31 entries (seq 0 to 30); checkpoint authenticated ("
    assert frozen_runs[1]["words"][1].startswith(history)
    assert [run["words"][0] for run in frozen_runs[::2]] == [frozen_runs[1]["words"][1]] * 2


def test_the_overdue_run_reads_no_clock_and_names_the_deployment(runs):
    run = next(run for run in runs if run["name"] == "overdue")
    assert run["code"] == 2 and run["json"]["status"] == "verified"
    assert run["json"]["age"] == {
        "status": "overdue",
        "source": None,
        "signer": None,
        "signed": None,
        "limit": 86400,
        "clock": None,
        "now": None,
        "seconds": None,
    }
    assert run["json"]["anchor"]["deployment"] is None  # ORIGIN is not in recusal's form
    assert run["json"]["headline"] == "overdue"
    assert run["words"][0] == (
        "OVERDUE: no signed time dates the first 7 entries (seq 0 to 6): no log signature with "
        "a time verifies under a key you gave, so nothing shows the checkpoint within the limit "
        "you set (--max-age), 1 day (86400 seconds): freshness not established"
    )
    assert run["words"][1].startswith(
        "VERIFIED: the first 7 of 8 entries (seq 0 to 6); 1 later entry (seq 7) unwitnessed; "
        "checkpoint as_given ("
    )
    assert run["words"][3] == (
        "age: no signed time dates the first 7 entries (seq 0 to 6): no log signature with a "
        "time verifies under a key you gave; the limit you set (--max-age), 1 day (86400 "
        "seconds): OVERDUE, freshness not established"
    )


# ---- the headline: OVERDUE leads where the history verified (ruling D-B1) --------------------

_BOX = re.compile(
    r'<div class="verdict" data-state="([^"]*)"><span class="tag">([^<]*)</span>'
    r'<p(?: class="words")?>([^<]*)</p></div>'
)


def _boxes(page):
    """Each verdict box on the page, in order: its state, its tag and its words."""
    return _BOX.findall(page)


def _title(page):
    return re.search(r"<title>([^<]*)</title>", page).group(1)


#: What the first line leads with where a witness required did not confirm the checkpoint
#: (ruling D-H1), by the headline; and the history's label then, where it verified.
LEADS = {"witness_missing": "NOT WITNESSED", "signature_failed": "SIGNATURE FAILED"}
MATCHED = "MATCHES CHECKPOINT"
#: The history's label where it verified against a checkpoint that covers no entry of a log
#: that holds some (0.23 sign-off review 2, section 6, item 3).
NOTHING = "NOTHING COVERED"


def _body(page):
    """The page after its style sheet, whose rules name every colour."""
    return page.split("</style>", 1)[1]


def test_the_words_the_json_and_the_page_lead_with_one_headline(runs, frozen_runs):
    """D-H1: "When `--witness` is given and a required witness is missing or failed, the FIRST
    line leads with it", the history's line follows, "reworded so it never reads as the
    customer's verdict", each call is not established, the JSON's ``headline`` is
    ``witness_missing`` or ``signature_failed``, and the page leads with that box, with
    nothing on it green. D-B1: "when `--max-age` is exceeded, the FIRST line must say OVERDUE":
    where the history verified and the checkpoint is overdue, OVERDUE comes next, in the
    words, the title and a box of its own. Then the history's own line, in its own box. The
    exit codes are as they were: 2 where a witness is missing, 1 where a signature failed."""
    reached = set()
    for run in runs + frozen_runs:
        result, words, page, name = run["json"], run["words"], run["page"], run["name"]
        unconfirmed = [r for r in result["anchor"]["required"] if r["status"] != "verified"]
        anchor = result["anchor"]["status"]
        led = (
            (anchor if anchor == "signature_failed" else "witness_missing") if unconfirmed else None
        )
        overdue = result["status"] == "verified" and result["age"]["status"] == "overdue"
        nothing = result["status"] == "verified" and result["through"] == 0 < result["entries"]
        expected = led or ("overdue" if overdue else "nothing_covered" if nothing else None)
        assert result["headline"] == (expected or result["status"]), name
        assert _Text(page).fields["headline"] == result["headline"], name
        matched = led is not None and result["status"] == "verified"
        label = MATCHED if matched else NOTHING if nothing else checkpoint._LABELS[result["status"]]
        boxes, at, heads = _boxes(page), (led is not None) + overdue, []
        assert words[at].startswith(f"{label}: ") and "OVERDUE" not in words[at], name
        assert boxes[at][1:] == (label, html.escape(words[at])), name
        if nothing:  # every word true, none of it a pass: no line says VERIFIED, nor green
            reached.add("nothing_covered")
            assert not any(line.startswith("VERIFIED") for line in words), name
            assert boxes[at][0] == "pending", name
            assert result["exit_code"] == (3 if result["calls"] else 0), name
        else:
            assert NOTHING not in [tag for _, tag, _ in boxes], name
        assert not any(line.startswith("VERIFIED") for line in words) or led is None, name
        if led is not None:
            reached.add(led)
            assert words[0].startswith(f"{LEADS[led]}: "), name
            for r in unconfirmed:
                assert f": {r['name']} (key ID {r['key_id']}) has " in words[0], name
            assert boxes[0] == (_audit_html.STATES[led], LEADS[led], html.escape(words[0])), name
            assert 'data-state="pass"' not in _body(page), name  # nothing on it green
            assert result["exit_code"] == (1 if anchor == "signature_failed" else 2), name
            heads.append(LEADS[led])
            every = len(unconfirmed) == len(result["anchor"]["required"])
            reason = "no witness" if every else "not every witness"
            for call in result["calls"]:
                assert call["status"] == "not_established", name
                assert call["detail"].startswith(f"{reason} you required confirmed this "), name
        else:
            assert not any(line.startswith(("NOT WITNESSED", MATCHED)) for line in words), name
            assert {tag for _, tag, _ in boxes} & {"NOT WITNESSED", MATCHED} == set(), name
        if overdue:
            assert words[at - 1].startswith("OVERDUE: "), name
            assert words[at - 1].endswith(": freshness not established"), name
            assert boxes[at - 1] == ("retry", "OVERDUE", html.escape(words[at - 1])), name
            heads.append("OVERDUE")
        else:
            assert not any(line.startswith("OVERDUE") for line in words), name
            assert "OVERDUE" not in [tag for _, tag, _ in boxes], name
        heads += [] if label in heads else [label]
        assert _title(page) == f"recusal audit check: {', '.join(heads)}, checkpoint {anchor}", name
    keyed = {"witness_missing", "signature_failed"} if SIGNING else set()
    assert reached == {"nothing_covered"} | keyed


def _run(runs, name):
    return next(run for run in runs if run["name"] == name)


#: The spike's witnesses, by the name and key ID of their keys (tlog_spike_keys.json).
ED25519_WITNESS = "customer.example/witness-ed25519 (key ID 62143b3b)"
MLDSA_WITNESS = "customer.example/witness-mldsa (key ID 37cfd0b3)"
_MISSING = "has no cosignature on it under the key you gave (--witness)"
_ONLY_THE_LOG = "the entries are checked only against the operator's own signature (the log's key)"
_REFUSED = (
    "a signature on it fails under the key you gave for it, so the checkpoint is refused whole "
    "and no entry is checked against it"
)


@pytest.mark.skipif(not SIGNING, reason=f"needs {_signing.INSTALL}")
def test_a_witness_you_required_that_did_not_confirm_leads_in_these_words(runs):
    """Ruling D-H1, word for word, over the spike's real note: who did not confirm it, what the
    entries are then checked against, and the history's line after it."""
    none = "NOT WITNESSED: no witness you required confirmed this checkpoint: "
    matched = "MATCHES CHECKPOINT: the first 31 of 31 entries (seq 0 to 30) match the checkpoint "
    missing = _run(runs, "witness missing")
    assert missing["words"][0] == f"{none}{ED25519_WITNESS} {_MISSING}; {_ONLY_THE_LOG}"
    assert missing["words"][1].startswith(
        f"{matched}the log's own key signed; checkpoint witness_missing ("
    )
    # every call the checkpoint covers, listed on the page: 31 permits, none of them allowed
    calls = missing["json"]["calls"]
    assert len(calls) == 31 and {c["recorded"] for c in calls} == {"PASS"}
    witnessed = _run(runs, "witnessed")["json"]["calls"]
    assert [c["status"] for c in witnessed] == ["allowed"]  # the control: witnessed, allowed
    assert {(c["status"], c["detail"]) for c in calls} == {
        ("not_established", "no witness you required confirmed this checkpoint")
    }
    assert missing["words"][-1].endswith(
        ": not_established: no witness you required confirmed this checkpoint"
    )
    aged = _run(runs, "witness missing, past a limit")
    assert [aged["words"][0], aged["words"][2]] == missing["words"][:2]
    assert aged["words"][1] == (
        "OVERDUE: no signed time dates the first 31 entries (seq 0 to 30): a witness you required "
        "(--witness) has no cosignature that verifies, so nothing shows the checkpoint within the "
        "limit you set (--max-age), 60 minutes (3600 seconds): freshness not established"
    )
    assert (aged["json"]["headline"], aged["code"]) == ("witness_missing", 2)
    one = _run(runs, "one of two witnesses missing")
    assert one["words"][0] == (
        "NOT WITNESSED: not every witness you required confirmed this checkpoint: "
        f"{ED25519_WITNESS} {_MISSING}; {_ONLY_THE_LOG} and the cosignature of "
        "customer.example/witness-mldsa"
    )
    assert [(c["status"], c["detail"]) for c in one["json"]["calls"]] == [
        ("not_established", "not every witness you required confirmed this checkpoint")
    ]
    assert '<span class="tag">witness required verified</span>' in one["page"]
    keyless = _run(runs, "witness missing, no log key")
    assert keyless["words"][0] == (
        f"{none}{ED25519_WITNESS} {_MISSING}; no signature on it verifies under a key you gave, "
        "so nothing shows who made the checkpoint the entries are checked against"
    )
    assert keyless["words"][1].startswith(
        f"{matched}you supplied, on which no signature by its log verifies under a key you gave "
        "(--key); checkpoint witness_missing ("
    )
    failed = _run(runs, "witness failed")
    assert failed["words"][0] == (
        "SIGNATURE FAILED: no witness you required confirmed this checkpoint: "
        f"{MLDSA_WITNESS} has a cosignature on it that does not verify under the key you gave "
        f"(--witness); {_REFUSED}"
    )
    assert failed["words"][1].startswith("SIGNATURE FAILED: nothing verified; checkpoint ")
    both = _run(runs, "log signature failed, witness missing")
    assert both["words"][0] == (
        "SIGNATURE FAILED: no witness you required confirmed this checkpoint: "
        f"{ED25519_WITNESS} {_MISSING}; {_REFUSED}"
    )
    assert [run["code"] for run in (missing, aged, one, keyless, failed, both)] == [
        2,
        2,
        2,
        2,
        1,
        1,
    ]
    # with no witness required, a failed log signature leads with the history, as before
    alone = _run(runs, "signature failed")
    assert alone["words"][0].startswith("SIGNATURE FAILED: nothing verified; checkpoint ")
    assert (
        _title(alone["page"])
        == "recusal audit check: SIGNATURE FAILED, checkpoint signature_failed"
    )


ORIGIN_PQ = "acme.example/recusal-audit/v1/dh1"
LOG_LINE = Signature(ORIGIN_PQ, "0a0b0c0d", 6, "ML-DSA-44", "log", "verified", 1797121126)
WITNESS_LINE = Signature("customer.example/w1", "01020304", 6, "ML-DSA-44", "cosigner", "verified",
                         1797121100)  # fmt: skip
W1_VERIFIED = Required("customer.example/w1", "01020304", "verified", 1797121100)
W2_MISSING = Required("customer.example/w2", "05060708", "missing", None)


def _decided(tmp_path):
    """A log whose first six entries hold a permit, a refusal, a retry, a permit a refusal
    inside the checkpoint names, that refusal and a permit; a seventh past it; and the root
    of the first six."""
    path, entries = _log(tmp_path / "decided", [PASS, FAIL, RETRY, PASS])
    log = AuditLog(str(path))
    log.append(FAIL, action={"tool": "Bash", "supersedes_hash": entries[3]["hash"]})
    log.append(PASS, action={"tool": "Bash", "n": 5})
    log.append(PASS, action={"tool": "Bash", "n": 6})
    entries = load(str(path))
    return path, entries, Tree(entry_leaves(entries[:6])).root().hex()


def _anchor(head, status, signatures, required, size=6):
    return Anchor("c2sp", size, head, ORIGIN_PQ, status, signatures, required)


def test_each_call_beside_a_witness_that_did_not_confirm_is_not_established(tmp_path):
    """D-H1: "Each call's status reads 'not established (no witness you required confirmed
    this checkpoint)', never 'allowed' or 'refused'": what the log records is kept beside it,
    and a call not established anyway keeps its own reason after that one. The control: the
    same log against the same checkpoint, witnessed."""
    path, entries, head = _decided(tmp_path)
    asked = [e["hash"] for e in entries] + ["f" * 64]
    witnessed = _anchor(head, "witnessed", (LOG_LINE, WITNESS_LINE), (W1_VERIFIED,))
    control = check_log(str(path), witnessed, calls=asked)
    assert [c.status for c in control.calls] == [
        "allowed", "refused", "retry", "superseded", "refused", "allowed", "not_established",
        "not_established",
    ]  # fmt: skip
    missing = witnessed._replace(status="witness_missing", signatures=(LOG_LINE,),
                                 required=(W2_MISSING,))  # fmt: skip
    check = check_log(str(path), missing, calls=asked)
    reason = "no witness you required confirmed this checkpoint"
    assert [(c.status, c.detail) for c in check.calls] == [("not_established", reason)] * 6 + [
        ("not_established", f"{reason}, and the call is seq 6, past the checkpoint, which covers "
                            "seq 0 to 5"),
        ("not_established", f"{reason}, and no entry in this log has that hash"),
    ]  # fmt: skip
    kept = ("position", "recorded", "covered", "corrected_by", "shown")
    for found, held in zip(check.calls, control.calls):
        assert [getattr(found, k) for k in kept] == [getattr(held, k) for k in kept]
    assert (check.headline, check.exit_code, control.exit_code) == ("witness_missing", 2, 3)
    some = witnessed._replace(status="witness_missing", required=(W1_VERIFIED, W2_MISSING))
    partly = check_log(str(path), some, calls=asked[:1])
    assert [(c.status, c.detail) for c in partly.calls] == [
        ("not_established", "not every witness you required confirmed this checkpoint")
    ]
    # a history that did not verify: the witness first, then that
    conflict = check_log(str(path), missing._replace(head="0" * 64), calls=asked[:1])
    assert [(c.status, c.detail) for c in conflict.calls] == [
        ("not_established", f"{reason}, and the history did not verify")
    ]


def test_a_history_that_did_not_verify_follows_the_witness_s_line(tmp_path):
    """D-H1 leads whatever the history: a conflict with a checkpoint no witness required
    confirmed says NOT WITNESSED first, then CONFLICT, and still exits 1."""
    path, _, _ = _decided(tmp_path)
    check = check_log(str(path), _anchor("0" * 64, "witness_missing", (LOG_LINE,), (W2_MISSING,)))
    lines, page = check.lines(), _audit_html.render(check)
    assert (check.headline, check.history.status, check.exit_code) == (
        "witness_missing",
        "conflict",
        1,
    )
    assert lines[0] == (
        "NOT WITNESSED: no witness you required confirmed this checkpoint: customer.example/w2 "
        f"(key ID 05060708) {_MISSING}; {_ONLY_THE_LOG}"
    )
    assert lines[1].startswith("CONFLICT: nothing verified; checkpoint witness_missing (")
    assert [tag for _, tag, _ in _boxes(page)[:2]] == ["NOT WITNESSED", "CONFLICT"]
    assert (
        _title(page) == "recusal audit check: NOT WITNESSED, CONFLICT, checkpoint witness_missing"
    )
    assert 'data-state="pass"' not in _body(page)
    text = _Text(page)
    assert text.copies["recusal-words"] == "\n".join(lines)
    assert text.words == [line.strip() for line in lines]
    _assert_fields_read_back(page, check.to_dict())


def _verified_boxes(page):
    """The colour and tag of each box for a signature line or a witness required that
    verified."""
    return re.findall(
        r'data-state="([^"]*)"><span class="tag">(verified|witness required verified)</span>', page
    )


def test_one_entry_matches_and_the_page_shows_nothing_green(tmp_path):
    """The history's line for one entry, and a page beside a witness that did not confirm the
    checkpoint where every signature box and the witness that did confirm it would otherwise
    be green."""
    path, entries, _ = _decided(tmp_path)
    head = Tree(entry_leaves(entries[:1])).root().hex()
    some = _anchor(head, "witness_missing", (LOG_LINE, WITNESS_LINE), (W1_VERIFIED, W2_MISSING), 1)
    check = check_log(str(path), some, covered=True)
    lines, page = check.lines(), _audit_html.render(check)
    assert lines[1].startswith(
        "MATCHES CHECKPOINT: the first 1 of 7 entries (seq 0) matches the checkpoint the log's own "
        "key signed; 6 later entries (seq 1 to 6) unwitnessed; checkpoint witness_missing ("
    )
    assert 'data-state="pass"' not in _body(page)
    # each signature line that verified, and the witness that confirmed it, in a neutral box
    assert _verified_boxes(page) == [("pending", "verified")] * 2 + [
        ("pending", "witness required verified")
    ]
    # the control: the same boxes beside a witnessed checkpoint are green
    witnessed = some._replace(status="witnessed", required=(W1_VERIFIED,))
    green = _audit_html.render(check._replace(anchor=witnessed))
    assert _verified_boxes(green) == [("pass", "verified")] * 2 + [
        ("pass", "witness required verified")
    ]


def _aged(path, status, exit_code):
    """A check over a C2SP checkpoint of 3 entries that no signed time dates, past a limit of
    a minute, its history ``status``, and the exit code given."""
    verified = status == "verified"
    return Check(
        RESULT_FORMAT,
        recusal.__version__,
        Source(path, "ab" * 32, 12, 3),
        Anchor("c2sp", 3, "cd" * 32, ORIGIN, "as_given", ()),
        History(status, 3 if verified else 0, 0, [] if verified else ["made up"]),
        (),
        exit_code,
        Age("overdue", None, None, None, 60, None, None, None),
    )


@pytest.mark.parametrize("status", HISTORY_STATUSES)
def test_overdue_leads_only_a_history_that_verified(tmp_path, status):
    """A history that did not verify exits 1 whatever the age, and its own line leads; the age
    line still says OVERDUE. The verified one is rendered with exit 0, which no log gives
    (overdue exits 2), so the words and the page are seen to follow the headline, not the
    exit code."""
    verified = status == "verified"
    check = _aged(str(tmp_path / "audit.jsonl"), status, 0 if verified else 1)
    lines, page = check.lines(), _audit_html.render(check)
    label = checkpoint._LABELS[status]
    assert check.headline == check.to_dict()["headline"] == ("overdue" if verified else status)
    assert check.to_dict()["status"] == status and check.to_dict()["age"]["status"] == "overdue"
    assert lines[-1] == (
        "age: no signed time dates the first 3 entries (seq 0 to 2): no log signature with a "
        "time verifies under a key you gave; the limit you set (--max-age), 1 minute (60 "
        "seconds): OVERDUE, freshness not established"
    )
    boxes = _boxes(page)
    if verified:
        assert lines[0] == (
            "OVERDUE: no signed time dates the first 3 entries (seq 0 to 2): no log signature "
            "with a time verifies under a key you gave, so nothing shows the checkpoint within "
            "the limit you set (--max-age), 1 minute (60 seconds): freshness not established"
        )
        assert lines[1].startswith("VERIFIED: the first 3 of 3 entries (seq 0 to 2); ")
        assert [tag for _, tag, _ in boxes[:2]] == ["OVERDUE", "VERIFIED"]
        assert 'Exit code <b data-field="exit_code">0</b>' in page
    else:
        assert lines[0].startswith(f"{label}: nothing verified; checkpoint as_given (")
        assert not any(line.startswith("OVERDUE") for line in lines)
        assert boxes[0][1] == label and "OVERDUE" not in [tag for _, tag, _ in boxes]
        assert _title(page).startswith(f"recusal audit check: {label}, ")
    text = _Text(page)
    assert text.copies["recusal-words"] == "\n".join(lines)
    assert text.words == [line.strip() for line in lines]
    _assert_fields_read_back(page, check.to_dict())


# ---- a check no log can give, rendered verbatim -----------------------------------------------


def _impossible(path):
    """A conflict that counts 7 verified entries and exits 3, a call superseded at no place
    yet covered, and a refusal at seq 5 of a log of none."""
    return Check(
        RESULT_FORMAT,
        recusal.__version__,
        Source(path, "ab" * 32, 12, None),
        Anchor("count_hash", 9, "cd" * 32, None, "as_given", ()),
        History("conflict", 7, 3, ["made up <here>", "and & here"]),
        (
            Call(
                "ef" * 32,
                None,
                None,
                "superseded",
                "says <who> & why",
                True,
                5,
                (("tool", '"<Write>"'),),
            ),
            Call("01" * 32, 4, "PASS", "allowed", "said as given", False, None, ()),
        ),  # fmt: skip
        3,
    )


@pytest.mark.parametrize("as_json", [False, True], ids=["words", "json"])
def test_a_check_no_log_can_give_renders_verbatim_in_both(tmp_path, monkeypatch, as_json):
    log = tmp_path / "audit.jsonl"
    log.write_text("", encoding="utf-8")
    check = _impossible(str(log))
    monkeypatch.setattr(checkpoint, "check_log", lambda *args, **kwargs: check)
    target = tmp_path / "page.html"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(["audit", "check", str(log), "--checkpoint", f"9:{'cd' * 32}",
                     *(["--json"] if as_json else []), "--html", str(target)])  # fmt: skip
    assert code == 3
    page = _Text(target.read_text(encoding="utf-8"))
    assert json.loads(page.copies["recusal-check"]) == check.to_dict()
    assert page.copies["recusal-words"] == "\n".join(check.lines())
    if as_json:
        assert json.loads(out.getvalue()) == check.to_dict()
    else:
        assert out.getvalue() == "".join(line + "\n" for line in check.lines())
    for line in check.lines():
        assert line.strip() in page.text, line
    assert page.words == [line.strip() for line in check.lines()]
    assert f"Exit code 3: {check.words().exit}." in page.text
    _assert_fields_read_back(target.read_text(encoding="utf-8"), check.to_dict())
    assert check.to_dict()["through"] == 7 and check.to_dict()["calls"][0]["position"] is None


# ---- the renderer reads and judges nothing --------------------------------------------------

#: What judges a log, or reads one: none of it may be named in the renderer.
JUDGES = {
    "disposition", "verify_through", "check_file", "check_log", "open", "load", "verify",
    "verify_file", "_read_strict", "_against", "_covered", "_book", "_dispose", "_call",
    "_exit_code", "Tree", "entry_leaves", "parse_checkpoint", "_age", "_deployment",
}  # fmt: skip


def _module_tree():
    source = (ROOT / "recusal" / "_audit_html.py").read_text(encoding="utf-8")
    return ast.parse(source)


def test_the_renderer_imports_no_reader_and_names_nothing_that_judges():
    tree = _module_tree()
    runtime, typing_only = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and getattr(node.test, "id", None) == "TYPE_CHECKING":
            for inner in ast.walk(node):
                if isinstance(inner, ast.ImportFrom):
                    typing_only.add((inner.level, inner.module))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            runtime.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and (node.level, node.module) not in typing_only:
            runtime.add(("." * node.level) + (node.module or ""))
    assert runtime == {"html", "json", "typing"}
    assert typing_only == {(1, "checkpoint")}
    named = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    named |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    named |= {a.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
              for a in node.names}  # fmt: skip
    assert named & JUDGES == set()


def test_the_names_that_judge_are_the_package_s_own():
    # one the package gives another name would be looked for above and found nowhere. `open`
    # is Python's, and `check_file` was taken out of the package and is not to come back
    defined = {
        node.name
        for path in (ROOT / "recusal").glob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, (ast.FunctionDef, ast.ClassDef))
    }
    assert JUDGES - defined == {"open", "check_file"}


def test_the_ast_check_sees_a_reader_import_and_a_judging_name():
    """Negative control: the check above turns red on the very things it forbids."""
    planted = ast.parse(
        "from .checkpoint import check_log\nimport os\nresult = disposition([], 'h', 0)\n"
    )
    imports = {("." * n.level) + (n.module or "") for n in ast.walk(planted)
               if isinstance(n, ast.ImportFrom)}  # fmt: skip
    imports |= {a.name for n in ast.walk(planted) if isinstance(n, ast.Import) for a in n.names}
    assert imports - {"html", "json", "typing"} == {".checkpoint", "os"}
    names = {n.id for n in ast.walk(planted) if isinstance(n, ast.Name)}
    assert names & JUDGES == {"disposition"}


def test_a_witness_that_confirmed_it_is_not_the_operator_s_signature(tmp_path):
    """Witnesses required with no log key given: one cosignature verifies and the log's line is
    by no key given. The words credit that witness alone, never the operator's own signature,
    and the history matches the checkpoint as supplied, not one the log's key signed."""
    path, _, head = _decided(tmp_path)
    unchecked = LOG_LINE._replace(status="unknown_key", type=None, algorithm="unknown", time=None)
    lines_on_it, required = (unchecked, WITNESS_LINE), (W1_VERIFIED, W2_MISSING)
    assert checkpoint._anchor_status(lines_on_it, required) == "witness_missing"
    check = check_log(str(path), _anchor(head, "witness_missing", lines_on_it, required))
    lines = check.lines()
    assert lines[0] == (
        "NOT WITNESSED: not every witness you required confirmed this checkpoint: "
        f"customer.example/w2 (key ID 05060708) {_MISSING}; the entries are checked only against "
        "the cosignature of customer.example/w1"
    )
    assert lines[1].startswith(
        "MATCHES CHECKPOINT: the first 6 of 7 entries (seq 0 to 5) match the checkpoint you "
        "supplied, on which no signature by its log verifies under a key you gave (--key); 1 "
        "later entry (seq 6) unwitnessed; checkpoint witness_missing ("
    )
