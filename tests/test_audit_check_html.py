"""``recusal audit check LOG ... --html FILE``: one offline page, written only from the check.

The 0.23 viewer, as the architecture review rules it: ``recusal._audit_html.render(check)``
takes the :class:`recusal.checkpoint.Check` the command prints and nothing else, escapes every
value, carries no script and fetches nothing, and embeds the command's own JSON in
``<pre id="recusal-check">``. The page is written to a new file only. Without ``--call`` the
one result lists every entry the checkpoint covers, in the page and in what is printed alike,
and that listing judges each entry as the one-call API does, in one pass. Beside a call the
page shows only the fields ``SHOWN_FIELDS`` names, never the call's arguments."""

import base64
import builtins
import contextlib
import html
import io
import json
import os
import time
from html.parser import HTMLParser
from pathlib import Path

import pytest

from recusal import __main__ as cli
from recusal import _audit_html, _signing
from recusal.__main__ import main
from recusal.audit import GENESIS, AuditLog, load
from recusal.checkpoint import SHOWN_FIELDS, Anchor, check_log, disposition
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import Tree, checkpoint_text, entry_leaves

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
RETRY = compute_verdict([Finding.fail("flaky", severity="ERROR", message="try again")])
CSP = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
#: Every element a page may hold. Escaping that failed would add one (a script, an image).
ELEMENTS = {
    "html", "head", "meta", "title", "style", "body", "header", "div", "svg", "rect", "path",
    "b", "span", "main", "h1", "h2", "p", "code", "section", "ul", "li", "dl", "dt", "dd",
    "details", "summary", "pre", "footer",
}  # fmt: skip


def _log(tmp_path, steps, name="audit.jsonl"):
    """A log of ``steps``: a verdict, or ``(verdict, action)``."""
    path = tmp_path / name
    log = AuditLog(str(path))
    for i, step in enumerate(steps):
        verdict, action = step if isinstance(step, tuple) else (step, {"call": i})
        log.append(verdict, action=action)
    return str(path), load(str(path))


def _head(entries, n):
    return f"{n}:{entries[n - 1]['hash'] if n else GENESIS}"


def _run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(["audit", "check", *args])
    return code, out.getvalue()


class _Page(HTMLParser):
    """The elements of a page, the text of each ``pre`` by id, every ``data-field`` with its
    text, and each coloured box with the words of its tag."""

    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.elements, self.pre, self.fields, self.states = set(), {}, {}, []
        self._pre = self._field = self._tag = None
        self._states = []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.add(tag)
        if tag == "pre":
            self._pre = attrs.get("id")
            self.pre[self._pre] = ""
        if "data-field" in attrs:
            self._field = attrs["data-field"]
            self.fields[self._field] = ""
        if "data-state" in attrs:
            self.states.append([attrs["data-state"], None])
        if attrs.get("class") == "tag":
            self._tag = ""

    def handle_endtag(self, tag):
        if tag == "pre":
            self._pre = None
        if tag in ("dd", "b", "li") and self._field is not None:
            self._field = None
        if tag == "span" and self._tag is not None:
            if self.states and self.states[-1][1] is None:
                self.states[-1][1] = self._tag
            self._tag = None

    def handle_data(self, data):
        if self._pre is not None:
            self.pre[self._pre] += data
        if self._field is not None:
            self.fields[self._field] += data
        if self._tag is not None:
            self._tag += data


def _page(tmp_path, *args, name="page.html"):
    target = tmp_path / name
    code, out = _run(*args, "--html", str(target))
    return code, out, target.read_text(encoding="utf-8")


# ---- one offline file, every value escaped ----------------------------------------------------


def test_the_page_is_one_offline_file_that_fetches_nothing(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, RETRY])
    code, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 3))
    assert code == 0
    assert page.startswith("<!DOCTYPE html>\n") and page.count(CSP) == 1
    lowered = page.lower()
    for absent in ("<script", "<link", "<img", "<iframe", "<object", "<embed", "<form", "<base"):
        assert absent not in lowered
    for absent in ("http:", "https:", "src=", "href=", "url(", "@import", "xmlns", "@font-face"):
        assert absent not in lowered
    assert _Page(page).elements <= ELEMENTS


def test_every_value_is_escaped_and_no_argument_is_shown(tmp_path):
    folder = tmp_path / "x&y"
    folder.mkdir()
    hostile = {
        "tool": "<script>alert(1)</script>",
        "arguments": {"path": "private argument"},
        "control": {"settings_entries": ["<rule>"], "secret": "private control"},
    }
    path, entries = _log(folder, [(PASS, hostile)], name="a&b.jsonl")
    code, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 1))
    assert code == 0
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "&lt;rule&gt;" in page
    assert "<script" not in page and "<rule>" not in page
    assert "a&amp;b.jsonl" in page and "a&b" not in page
    # the log's folder is named nowhere, escaped or not (D-V1)
    assert "x&amp;y" not in page and "x&y" not in page
    assert "private argument" not in page and "private control" not in page
    parsed = _Page(page)
    assert parsed.elements <= ELEMENTS
    assert parsed.fields["calls.0.shown.tool"] == '"<script>alert(1)</script>"'
    assert parsed.fields["calls.0.shown.control.settings_entries"] == '["<rule>"]'
    assert json.loads(parsed.pre["recusal-check"])["calls"][0]["shown"] == {
        "tool": "<script>alert(1)</script>",
        "control.settings_entries": ["<rule>"],
    }


def test_a_call_carries_only_the_fields_shown_fields_names(tmp_path):
    action = {
        "tool": "Bash",
        "supersedes_hash": "f" * 64,
        "input_sha256": "e" * 64,
        "reason": "the gate's reason",
        "control": {
            "recusal_version": "0.23.0",
            "manifest_sha256": "a" * 64,
            "settings_sha256": "b" * 64,
            "settings_sources": ["user"],
            "settings_entries": 3,
            "policy_id": "p",
        },
    }
    path, entries = _log(tmp_path, [(FAIL, action), (PASS, {"control": "not a mapping"})])
    check = check_log(path, Anchor.count_hash(2, entries[1]["hash"]), covered=True)
    assert [name for name, _ in check.calls[0].shown] == list(SHOWN_FIELDS)
    assert check.calls[1].shown == ()
    assert check.to_dict()["calls"][0]["shown"] == {
        "tool": "Bash",
        "supersedes_hash": "f" * 64,
        "control.recusal_version": "0.23.0",
        "control.manifest_sha256": "a" * 64,
        "control.settings_sha256": "b" * 64,
        "control.settings_sources": ["user"],
        "control.settings_entries": 3,
    }
    page = _audit_html.render(check)
    assert "the gate&#x27;s reason" not in page and "the gate's reason" not in page
    assert "policy_id" not in page and "e" * 64 not in page


def test_render_reads_nothing_and_writes_the_same_page_twice(tmp_path, monkeypatch):
    path, entries = _log(tmp_path, [PASS, FAIL])
    check = check_log(path, Anchor.count_hash(2, entries[1]["hash"]), covered=True)

    def no_file(*args, **kwargs):
        raise AssertionError("the page reads nothing")

    monkeypatch.setattr(builtins, "open", no_file)
    monkeypatch.setattr(os, "stat", no_file)
    first = _audit_html.render(check)
    assert first == _audit_html.render(check)


# ---- the file: new only, never half written ---------------------------------------------------


def test_an_existing_file_is_refused_and_left_as_it_was(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    target = tmp_path / "page.html"
    target.write_text("keep", encoding="utf-8")
    code, out = _run(path, "--checkpoint", _head(entries, 1), "--html", str(target))
    assert code == 2 and out.startswith("FAIL (failed closed) - cannot write --html ")
    assert out.rstrip().endswith("nothing written") and target.read_text("utf-8") == "keep"
    log_bytes = Path(path).read_bytes()
    code, out = _run(path, "--checkpoint", _head(entries, 1), "--html", path, "--json")
    assert code == 2 and Path(path).read_bytes() == log_bytes
    payload = json.loads(out)
    assert payload["failed_closed"] is True and payload["exit_code"] == 2


def test_a_folder_that_does_not_exist_writes_nothing(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    target = tmp_path / "missing" / "page.html"
    code, out = _run(path, "--checkpoint", _head(entries, 1), "--html", str(target))
    assert code == 2 and out.startswith("FAIL (failed closed) - cannot write --html ")
    assert not target.parent.exists()


def test_a_page_that_cannot_be_written_leaves_no_file(tmp_path, monkeypatch):
    path, entries = _log(tmp_path, [PASS])
    target = tmp_path / "page.html"

    def disk_full(check):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_audit_html, "render", disk_full)
    code, out = _run(path, "--checkpoint", _head(entries, 1), "--html", str(target))
    assert code == 2 and "No space left on device" in out and "nothing written" in out
    assert not target.exists()

    def broken(check):
        raise RuntimeError("a bug in the page")

    monkeypatch.setattr(_audit_html, "render", broken)  # main fails closed on any exception
    code, out = _run(path, "--checkpoint", _head(entries, 1), "--html", str(target))
    assert code == 2 and out == "FAIL (failed closed) - RuntimeError: a bug in the page\n"
    assert not target.exists()


def test_past_the_limit_nothing_is_written_and_one_call_still_is(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "HTML_CALLS", 2)
    path, entries = _log(tmp_path, [PASS, PASS, PASS])
    target = tmp_path / "page.html"
    code, out = _run(path, "--checkpoint", _head(entries, 3), "--html", str(target))
    assert code == 2 and not target.exists()
    assert out == (
        "FAIL (failed closed) - --html lists every entry the checkpoint covers, up to 2; this "
        "checkpoint covers 3. Give --call HASH to write one call's page; nothing written\n"
    )
    code, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 2), name="two.html")
    assert code == 0 and len(json.loads(_Page(page).pre["recusal-check"])["calls"]) == 2
    code, _ = _run(path, "--checkpoint", _head(entries, 3), "--call", entries[0]["hash"],
                   "--html", str(target))  # fmt: skip
    assert code == 0 and target.exists()


def test_the_shipped_limit_is_the_one_the_help_and_docs_name():
    assert cli.HTML_CALLS == 5000
    docs = (Path(__file__).parents[1] / "docs" / "CLI.md").read_text(encoding="utf-8")
    assert "up to 5,000 (a page of about 11 MB)" in docs
    help_text = io.StringIO()
    with contextlib.redirect_stdout(help_text), pytest.raises(SystemExit):
        main(["audit", "check", "--help"])
    assert "covers, up to 5000" in " ".join(help_text.getvalue().split())


# ---- what is listed: every covered entry, judged as the one-call API judges it ---------------


def test_without_call_every_entry_the_checkpoint_covers_is_listed(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, RETRY, PASS, PASS])
    log = AuditLog(path)
    log.append(FAIL, action={"supersedes_hash": entries[3]["hash"]})
    entries = load(path)
    code, out, page = _page(tmp_path, path, "--checkpoint", _head(entries, 4), "--json")
    assert code == 3  # seq 3 is provisional: its correction, seq 5, lies past the checkpoint
    printed = json.loads(out)
    assert printed == json.loads(_Page(page).pre["recusal-check"])
    assert [c["position"] for c in printed["calls"]] == [0, 1, 2, 3]
    assert [c["status"] for c in printed["calls"]] == ["allowed", "refused", "retry", "provisional"]
    check = check_log(path, Anchor.count_hash(4, entries[3]["hash"]), covered=True)
    for call in check.calls:  # the listing's one pass agrees with the one-call API
        assert tuple(disposition(entries, call.hash, check.history)) == (call.status, call.detail)
        one = check_log(path, check.anchor, calls=call.hash).calls
        assert one == (call,)


def test_one_call_lists_that_call_alone(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, PASS])
    code, out, page = _page(
        tmp_path, path, "--checkpoint", _head(entries, 3), "--call", entries[1]["hash"], "--json"
    )
    assert code == 0
    assert [c["hash"] for c in json.loads(out)["calls"]] == [entries[1]["hash"]]
    assert json.loads(_Page(page).pre["recusal-check"]) == json.loads(out)


@pytest.mark.parametrize("word", ["covered", "all", "*", ""])
def test_no_call_hash_asks_for_the_listing(tmp_path, word):
    """The listing is asked for by leaving out --call, never by a word given as a hash."""
    path, entries = _log(tmp_path, [PASS, FAIL])
    code, out, page = _page(tmp_path, path, "--checkpoint", _head(entries, 2), "--call", word,
                            "--json")  # fmt: skip
    assert code == 3
    calls = json.loads(out)["calls"]
    assert [(c["hash"], c["status"], c["position"]) for c in calls] == [
        (word, "not_established", None)
    ]
    with pytest.raises(ValueError, match="calls or covered, not both"):
        check_log(path, Anchor.count_hash(2, entries[1]["hash"]), calls=word, covered=True)


@pytest.mark.parametrize("given", ["short", "conflict", "broken"])
def test_a_history_that_did_not_verify_lists_no_call(tmp_path, given):
    path, entries = _log(tmp_path, [PASS, FAIL])
    checkpoint = {
        "short": f"3:{'a' * 64}",
        "conflict": f"2:{'0' * 64}",
        "broken": _head(entries, 2),
    }[given]
    if given == "broken":
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("not json\n")
    code, out, page = _page(tmp_path, path, "--checkpoint", checkpoint, "--json")
    printed = json.loads(out)
    assert code == 1 and printed["status"] == given and printed["calls"] == []
    assert "No call is listed. A call is judged only from a history that verified" in page
    fields = _Page(page).fields
    assert (
        printed["problems"]
        and [fields[f"problems.{i}"] for i in range(len(printed["problems"]))]
        == printed["problems"]
    )


def test_listing_every_covered_entry_is_one_pass(tmp_path):
    """Judging each of 20,000 entries scans the log once, not once per entry. Measured on
    2026-12-13: a scan per entry (the code before the one-pass index) took 59 seconds, the one
    pass 0.3."""
    log = AuditLog()
    for i in range(20000):
        log.append(PASS if i % 7 else FAIL, action={"tool": "Bash", "call": i})
    path = tmp_path / "big.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in log.entries), encoding="utf-8")
    started = time.perf_counter()
    check = check_log(str(path), Anchor.count_hash(20000, log.entries[-1]["hash"]), covered=True)
    assert len(check.calls) == 20000 and check.exit_code == 0
    assert time.perf_counter() - started < 20


# ---- each status in words, beside its colour --------------------------------------------------


def test_each_coloured_box_says_its_status_in_words(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL, RETRY, PASS, PASS])
    log = AuditLog(path)
    log.append(FAIL, action={"supersedes_hash": entries[3]["hash"]})
    log.append(FAIL, action={"supersedes_hash": entries[4]["hash"]})
    entries = load(path)
    code, out, page = _page(tmp_path, path, "--checkpoint", _head(entries, 6), "--json")
    printed = json.loads(out)
    statuses = [c["status"] for c in printed["calls"]]
    assert statuses == ["allowed", "refused", "retry", "superseded", "provisional", "refused"]
    boxes = _Page(page).states
    # never a green VERIFIED beside a checkpoint taken as given (D-V1): neutral, same words
    assert boxes[:2] == [["pending", "VERIFIED"], ["pending", "checkpoint as_given"]]
    assert boxes[2:] == [[_audit_html.STATES[s], s] for s in statuses]
    assert code == 3 and _Page(page).fields["exit_code"] == "3"
    assert (
        '<p>Exit code <b data-field="exit_code">3</b>: the history verified, and a call listed '
        "is provisional or not established.</p>"
    ) in page


def test_the_colours_are_the_sites_verdict_colours():
    """Presentation, pinned: green for what passed, rose for a refusal or a broken history,
    amber for what waits on more (a retry, a short history, a provisional call), blue for
    what is not established or taken as given."""
    assert _audit_html.STATES == {
        "verified": "pass",
        "short": "retry",
        "conflict": "refused",
        "broken": "refused",
        "allowed": "pass",
        "refused": "refused",
        "retry": "retry",
        "superseded": "refused",
        "provisional": "retry",
        "not_established": "pending",
        "as_given": "pending",
        "not_checked": "pending",
        "authenticated": "pending",
        "witnessed": "pass",
        "witness_missing": "retry",
        "signature_failed": "refused",
        "failed": "refused",
        "unknown_key": "pending",
        "missing": "retry",
        "no_limit": "pending",
        "fresh": "pass",
        "overdue": "retry",
        "nothing_covered": "pending",
    }


@pytest.mark.parametrize("count, opened", [(20, True), (21, False)])
def test_calls_open_up_to_twenty(tmp_path, count, opened):
    path, entries = _log(tmp_path, [PASS] * count)
    _, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, count))
    assert page.count('<details class="call"') == count
    assert page.count('<details class="call" data-state="pass" open>') == (count if opened else 0)


def test_a_hostile_checkpoint_origin_is_escaped_everywhere(tmp_path):
    """A C2SP origin may hold any character but a space, a control character or "+", so
    markup is a valid origin: the words, the fields and the JSON escape it alike."""
    path, entries = _log(tmp_path, [PASS])
    origin = "<script>alert(1)</script>&<img>"
    cp = tmp_path / "cp"
    cp.write_bytes(checkpoint_text(origin, 1, Tree(entry_leaves(entries)).root()).encode())
    code, out, page = _page(tmp_path, path, "--checkpoint-file", str(cp))
    assert code == 0 and origin in out
    assert "<script" not in page and "<img" not in page and "&<" not in page
    parsed = _Page(page)
    assert parsed.elements <= ELEMENTS and parsed.fields["anchor.origin"] == origin
    assert origin in parsed.pre["recusal-words"]
    assert json.loads(parsed.pre["recusal-check"])["anchor"]["origin"] == origin


def test_a_shown_value_is_ascii_so_no_character_can_disguise_it(tmp_path):
    """A tool name holding a right-to-left override would show reversed; the page shows its
    escape instead."""
    tool = "Bash" + chr(0x202E) + "txt.exe"
    path, entries = _log(tmp_path, [(PASS, {"tool": tool})])
    code, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 1))
    assert code == 0 and chr(0x202E) not in page.split('<pre id="recusal-check">')[0]
    assert _Page(page).fields["calls.0.shown.tool"] == '"Bash\\u202etxt.exe"'


def test_the_page_names_the_command_that_gives_the_result_again(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL])
    _, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 2))
    # the log by its file name: the reader runs it beside their own copy (D-V1)
    again = f"recusal audit check audit.jsonl --checkpoint {_head(entries, 2)} --json"
    assert f"<code>{html.escape(again)}</code>" in page


# ---- green only beside a witnessed checkpoint (D-W1, superseding D-V1); no folder named -----


def test_the_history_is_green_only_beside_a_witnessed_checkpoint():
    state = _audit_html._history_state
    assert state("verified", "witnessed") == "pass"
    for anchor in (
        "as_given",
        "not_checked",
        "authenticated",  # the log vouching for itself: no witness was required
        "witness_missing",
        "signature_failed",
        "anything else",
    ):
        assert state("verified", anchor) == "pending"
        # what is not green keeps its colour: a failed history is never made neutral
        assert [state(s, anchor) for s in ("short", "conflict", "broken", "signature_failed")] == [
            "retry",
            "refused",
            "refused",
            "refused",
        ]
    assert _audit_html.WITNESSED == "witnessed"


def test_an_overdue_checkpoint_is_never_green():
    state = _audit_html._history_state
    assert state("verified", "witnessed", "fresh") == "pass"
    assert state("verified", "witnessed", "no_limit") == "pass"
    assert state("verified", "witnessed", "overdue") == "pending"
    assert state("verified", "authenticated", "fresh") == "pending"
    # the age box itself: green within the limit beside a witnessed checkpoint only
    assert state("fresh", "witnessed") == "pass"
    assert state("fresh", "authenticated") == "pending"
    assert state("fresh", "not_checked") == "pending"
    assert state("overdue", "witnessed") == "retry"
    assert state("overdue", "authenticated") == "retry"
    # a checkpoint that covers no entry of a log that holds some: neither box green
    assert state("verified", "witnessed", "fresh", "nothing_covered") == "pending"
    assert state("fresh", "witnessed", headline="nothing_covered") == "pending"
    assert state("verified", "witnessed", "fresh", "verified") == "pass"


# ---- signatures checked against a key given (recusal[witness]) --------------------------------

FIXTURES = Path(__file__).parent / "fixtures"
needs_signing = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")


@needs_signing
def test_beside_an_authenticated_checkpoint_the_history_is_neutral_and_each_line_shown(tmp_path):
    keys = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
    log = str(FIXTURES / "tlog_spike_pq_audit.jsonl")
    cp = str(FIXTURES / "tlog_spike_pq_C31.cosigned")
    code, out, page = _page(
        tmp_path, log, "--checkpoint-file", cp, "--key", keys["log_pq"], "--key", keys["w_mldsa"]
    )
    assert code == 0
    parsed = _Page(page)
    # the log's own key and a witness's given with --key: no witness was required (D-W1)
    assert parsed.states[:2] == [
        ["pending", "VERIFIED"],
        ["pending", "checkpoint authenticated"],
    ]
    assert [["pass", "verified"]] * 2 == [s for s in parsed.states if s[1] == "verified"]
    assert parsed.fields["anchor.signatures.0.algorithm"] == "ML-DSA-44"
    assert parsed.fields["anchor.signatures.1.role"] == "cosigner"
    assert parsed.fields["anchor.signatures.0.time"] == "1797121126"
    for line in out.splitlines()[2:4]:
        assert f'<p class="words">{html.escape(line)}</p>' in page
    assert "YOUR-CHECKPOINT-FILE --key YOUR-KEY-STRING --json" in page
    assert parsed.elements <= ELEMENTS


@needs_signing
def test_beside_a_witnessed_checkpoint_the_history_is_green_and_the_witness_named(tmp_path):
    keys = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
    log = str(FIXTURES / "tlog_spike_pq_audit.jsonl")
    cp = str(FIXTURES / "tlog_spike_pq_C31.cosigned")
    given = ["--checkpoint-file", cp, "--key", keys["log_pq"], "--witness", keys["w_mldsa"]]
    code, out, page = _page(tmp_path, log, *given)
    assert code == 0
    parsed = _Page(page)
    assert parsed.states[:2] == [["pass", "VERIFIED"], ["pass", "checkpoint witnessed"]]
    assert ["pass", "witness required verified"] in parsed.states
    assert parsed.fields["anchor.required.0.name"] == "customer.example/witness-mldsa"
    assert parsed.fields["anchor.required.0.status"] == "verified"
    assert parsed.fields["age.source"] == "witness"
    witness = next(line for line in out.splitlines() if line.startswith("witness required, "))
    assert f'<p class="words">{html.escape(witness)}</p>' in page
    assert "YOUR-CHECKPOINT-FILE --key YOUR-KEY-STRING --witness YOUR-WITNESS-KEY-STRING" in page
    assert parsed.elements <= ELEMENTS


@needs_signing
def test_a_failed_signature_is_red_and_lists_no_call(tmp_path):
    keys = json.loads((FIXTURES / "tlog_spike_keys.json").read_text(encoding="utf-8"))
    note = (FIXTURES / "tlog_spike_pq_C31.cosigned").read_text(encoding="utf-8")
    text, _, block = note.partition("\n\n")
    first, rest = block.split("\n", 1)
    name, signature = first.split(" ")[1:]
    raw = bytearray(base64.b64decode(signature))
    raw[200] ^= 1
    cp = tmp_path / "bad.cosigned"
    cp.write_bytes(
        f"{text}\n\n{chr(0x2014)} {name} {base64.b64encode(raw).decode()}\n{rest}".encode()
    )
    log = str(FIXTURES / "tlog_spike_pq_audit.jsonl")
    code, out, page = _page(tmp_path, log, "--checkpoint-file", str(cp), "--key", keys["log_pq"])
    assert code == 1 and out.startswith("SIGNATURE FAILED: nothing verified")
    parsed = _Page(page)
    assert parsed.states[:2] == [
        ["refused", "SIGNATURE FAILED"],
        ["refused", "checkpoint signature_failed"],
    ]
    assert ["refused", "failed"] in parsed.states and ["pending", "unknown_key"] in parsed.states
    assert "No call is listed" in page and parsed.fields["through"] == "0"


def test_a_verified_history_beside_a_signed_checkpoint_not_checked_is_neutral(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL])
    root = Tree(entry_leaves(entries)).root()
    origin = "acme.example/recusal-audit/v1"
    signature = base64.b64encode(bytes(range(4)) + bytes(64)).decode("ascii")
    cp = tmp_path / "signed"
    text = checkpoint_text(origin, 2, root)
    cp.write_bytes(f"{text}\n{chr(0x2014)} {origin} {signature}\n".encode("utf-8"))
    _, out, page = _page(tmp_path, path, "--checkpoint-file", str(cp))
    boxes = _Page(page).states
    assert boxes[:2] == [["pending", "VERIFIED"], ["pending", "checkpoint not_checked"]]
    assert out.startswith("VERIFIED: the first 2 of 2 entries")  # the words unchanged
    assert 'data-state="pass"><span class="tag">VERIFIED' not in page


def test_no_part_of_the_page_names_the_log_s_folders(tmp_path):
    folder = tmp_path / "operator-private-folder"
    folder.mkdir()
    path, entries = _log(folder, [PASS, FAIL])
    for checkpoint, name in ((_head(entries, 2), "ok.html"), (f"5:{'a' * 64}", "short.html")):
        code, out, page = _page(tmp_path, path, "--checkpoint", checkpoint, "--json", name=name)
        for said in (page, out):
            assert "operator-private-folder" not in said and str(tmp_path) not in said
        assert _Page(page).fields["source.name"] == "audit.jsonl"
        assert json.loads(out)["source"]["name"] == "audit.jsonl"
    missing = str(folder / "gone" / "page.html")
    code, out = _run(path, "--checkpoint", _head(entries, 2), "--html", missing)
    assert code == 2 and "cannot write --html 'page.html', a new file: " in out
    assert "operator-private-folder" not in out


def test_a_history_that_did_not_verify_lists_no_call_whatever_it_counts(tmp_path, monkeypatch):
    """A history that is not verified lists no call even were it to count entries (none
    does: a conflict, short or broken history verifies nothing)."""
    import recusal.checkpoint as checkpoint

    path, entries = _log(tmp_path, [PASS, PASS])
    impossible = checkpoint.History("conflict", 2, 0, ["made up"])
    monkeypatch.setattr(checkpoint, "_against", lambda entries, anchor: impossible)
    check = check_log(path, Anchor.count_hash(2, entries[1]["hash"]), covered=True)
    assert check.history == impossible and check.calls == () and check.exit_code == 1


def test_one_call_is_judged_at_the_first_entry_with_its_hash():
    """``disposition`` takes any list of entries; where two hold one hash (no verified chain
    can), the first is the call, as before the listing shared its index."""
    first = {"hash": "h", "decision": "PASS", "action": {}}
    later = {"hash": "h", "decision": "FAIL", "action": {}}
    assert disposition([first, later], "h", 2).status == "allowed"
    named = {"hash": "r", "decision": "FAIL", "action": {"supersedes_hash": "h"}}
    assert disposition([first, named, later], "h", 3).status == "superseded"
    assert disposition([named, first], "h", 2).status == "allowed"  # a refusal before it


def test_a_c2sp_checkpoint_shows_its_line_and_what_is_not_checked(tmp_path):
    path, entries = _log(tmp_path, [PASS, FAIL])
    root = Tree(entry_leaves(entries)).root()
    origin = "acme.example/recusal-audit/v1"
    text = checkpoint_text(origin, 2, root)
    signature = base64.b64encode(bytes(range(4)) + bytes(64)).decode("ascii")
    signed = f"{text}\n{chr(0x2014)} {origin} {signature}\n"  # a signature line, not checked
    folder = tmp_path / "cp"
    folder.mkdir()
    (folder / "plain").write_bytes(text.encode("utf-8"))
    (folder / "signed").write_bytes(signed.encode("utf-8"))
    code, out, page = _page(tmp_path, path, "--checkpoint-file", str(folder / "plain"))
    assert code == 0
    lines = out.splitlines()  # the history, the checkpoint, its age, then each call
    assert lines[1].startswith("checkpoint: C2SP, origin acme.example/recusal-audit/v1, size 2")
    # an origin not in recusal's form names no deployment, and says so
    assert lines[1].endswith(
        ", no deployment (the origin is not in the form NAME/recusal-audit/v1/DEPLOYMENT)"
    )
    assert lines[2] == (
        "age: no signed time dates the first 2 entries (seq 0 to 1): no log signature with a "
        "time verifies under a key you gave; no freshness limit configured"
    )
    assert f'<p class="words">{lines[2]}</p>' in page and ["pending", "age no_limit"] in (
        _Page(page).states
    )
    assert [x.split(":")[0] for x in lines[3:]] == [f"call {e['hash']}" for e in entries]
    assert f'<p class="mono words">{lines[1]}</p>' in page
    assert "checkpoint as_given" in page and "nothing shows who made it" in page
    code, out, page = _page(
        tmp_path, path, "--checkpoint-file", str(folder / "signed"), name="signed.html"
    )
    assert code == 2 and "none by its log was checked against a key you gave (--key)" in out
    line = f"signature by {origin}, key ID 00010203: unknown, log, not_checked"
    assert out.splitlines()[2] == line and f'<p class="words">{line}</p>' in page
    assert ["pending", "checkpoint not_checked"] in _Page(page).states
    assert ["pending", "not_checked"] in _Page(page).states  # the signature line's own box
    assert "YOUR-CHECKPOINT-FILE --json" in page  # no key was given, so none is asked for


def test_the_page_says_what_the_check_does_not_cover(tmp_path):
    path, entries = _log(tmp_path, [PASS])
    _, _, page = _page(tmp_path, path, "--checkpoint", _head(entries, 1))
    words = check_log(path, Anchor.count_hash(1, entries[0]["hash"])).words()
    assert len(words.limits) == 7
    for limit in words.limits:
        assert f"<li>{html.escape(limit)}</li>" in page


# ---- the example --------------------------------------------------------------------------


def test_the_example_writes_its_three_pages(tmp_path):
    from examples import audit_check_html_demo

    folder = tmp_path / "pages"
    assert audit_check_html_demo.generate(folder) == {
        "provisional": 3,
        "covered": 0,
        "conflict": 1,
    }
    titles = {
        name: (folder / f"{name}.html").read_text(encoding="utf-8").split("<title>")[1]
        for name in ("provisional", "covered", "conflict")
    }
    assert titles["provisional"].startswith("recusal audit check: VERIFIED, checkpoint as_given")
    assert titles["conflict"].startswith("recusal audit check: CONFLICT, checkpoint as_given")
    with pytest.raises(FileExistsError):
        audit_check_html_demo.generate(folder)
