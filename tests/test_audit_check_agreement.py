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
  extra installed."""

import ast
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

import recusal
import recusal.checkpoint as checkpoint
from recusal import _audit_html, _signing
from recusal.__main__ import main
from recusal._signing import SIGNATURE_STATUSES
from recusal.audit import AuditLog, load
from recusal.checkpoint import (
    ANCHOR_STATUSES,
    CALL_STATUSES,
    HISTORY_STATUSES,
    RESULT_FORMAT,
    Anchor,
    Call,
    Check,
    History,
    Source,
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
        if key in ("source", "anchor"):
            for k, v in value.items():
                if k == "signatures" and v:  # each line's fields, by index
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
    ]


FIXTURES = ROOT / "tests" / "fixtures"
SIGNING = _signing.available()
#: The statuses only a checkpoint checked against a key reaches (recusal[witness]).
KEYED = {
    "history": {"signature_failed"},
    "anchor": {"authenticated", "signature_failed"},
    "signature": {"verified", "failed", "unknown_key"},
}


def _signed_cases(tmp_path):
    """The spike's real ML-DSA-44 note C31 over its own log, checked against keys given:
    authenticated (the log's key; the witness's line by a key not given), and the same note
    with one byte of the log's signature changed."""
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
    good = ["--checkpoint-file", str(FIXTURES / "tlog_spike_pq_C31.cosigned")]
    entry = load(str(log))[5]["hash"]
    return [
        ("authenticated", log, [*good, "--key", keys["log_pq"]], ["--call", entry]),
        ("signature failed", log, ["--checkpoint-file", str(bad), "--key", keys["log_pq"]], []),
    ]


def _cli(home, *args):
    """``python -m recusal audit check ...`` as its own process: its output and exit code."""
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), CODEX_HOME=str(home))
    env["PYTHONPATH"] = str(ROOT)
    done = subprocess.run(
        [sys.executable, "-m", "recusal", "audit", "check", *args],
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
        code, printed = _cli(home, str(log), *anchor, *call, "--json", "--html", str(as_json))
        words_code, words = _cli(home, str(log), *anchor, *call, "--html", str(as_words))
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
    assert reached["exits"] == {0, 1, 2, 3}
    assert set(_audit_html.STATES) == set(
        HISTORY_STATUSES + CALL_STATUSES + ANCHOR_STATUSES + SIGNATURE_STATUSES
    )
    assert set(checkpoint._LABELS) == set(HISTORY_STATUSES)
    assert set(checkpoint._ANCHOR_WORDS) == set(ANCHOR_STATUSES)
    assert set(checkpoint._EXIT_WORDS) == {0, 1, 2, 3}


@pytest.mark.skipif(not SIGNING, reason=f"needs {_signing.INSTALL}")
def test_with_keys_the_runs_reach_every_status(runs):
    reached = _reached(runs)
    assert reached["history"] == set(HISTORY_STATUSES)
    assert reached["calls"] == set(CALL_STATUSES)
    assert reached["anchor"] == set(ANCHOR_STATUSES)
    assert reached["signature"] == set(SIGNATURE_STATUSES)
    assert reached["exits"] == {0, 1, 2, 3}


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
    "_exit_code", "Tree", "entry_leaves", "parse_checkpoint",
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
