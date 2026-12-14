"""The operator boundary on the signed C2SP path: the operator tries to control the signer, to
forge an entry, and to drop or hold back records before they reach the witness; the
customer's own check says so, or the limit is stated here and in docs/CLI.md (the 0.23
release requirement: "Each attempt is detected by the customer's verify, or the limit is
stated plainly and the headline narrowed to match").

Who holds what. The operator runs the gate, writes the log and holds the log's ML-DSA-44 key,
so it can sign any checkpoint as the log. The customer runs a witness, the reference witness
(:mod:`recusal.tlog_witness`, here in this process), with an ML-DSA-44 key of their own, and
checks with the two verifier keys they obtained themselves:

    recusal audit check LOG --checkpoint-file FILE --key LOG-KEY --witness WITNESS-KEY

Each check runs that command as its own process, twice, each with ``--html``: once with
``--json``, once in words. In each run the page carries what was printed and the exit code is
the JSON's; across the two, the words and the JSON are one result but for the clock's reading
(two processes read it a moment apart); and the page's title and boxes say the JSON's
statuses, led by NOT WITNESSED or SIGNATURE FAILED, then OVERDUE, as the JSON's ``headline``
says (rulings D-H1 and D-B1). Each case's statuses and exit code are asserted exactly. The
witness's clock is set 61 minutes behind this computer's, so its cosignatures
read as 61 minutes old, as they would to a customer checking 61 minutes after they were made;
where a case moves an hour on, the witness's clock is set to this computer's
(:attr:`Scene.behind`).

(a) The operator controls the log signer.

- A rewritten history under a checkpoint only its own log key signed: ``witness_missing``,
  exit 2, not established. So is the same history cosigned by a witness the operator runs,
  whose key the customer did not configure. The first line says NOT WITNESSED and names the
  customer's witness; the history's line follows as MATCHES CHECKPOINT ("match the checkpoint
  the log's own key signed"), never VERIFIED; the forged permit is not established, never
  allowed; and nothing on the page is green (ruling D-H1).
- The checkpoint the customer's witness cosigned, beside a log rewritten under it:
  ``conflict``, exit 1.

(b) Forging an entry.

- Inside the witnessed prefix, the chain recomputed after it: ``conflict``, exit 1; edited in
  place: ``broken``, exit 1.
- Appended after the prefix: counted as unwitnessed, never verified; the call is
  ``not_established``, exit 3.
- A cosignature line under the witness's name and key ID that its key did not make, or the
  witness's own cosignature copied from another checkpoint (an earlier size, the same size
  over another history, another log's): ``signature_failed``, exit 1. A line under the
  witness's name by another key: ``witness_missing``, exit 2. As ruling D-W1 sets them out:
  "A named witness whose line is absent or whose key is unknown: `witness_missing`, exit 2
  (not established). A named witness's cosignature that fails: `signature_failed`, exit 1."
  Each leads with the witness (NOT WITNESSED, or SIGNATURE FAILED), as D-H1 rules.

(c) Dropping or holding back records.

- Entries withheld from the witness, in the log handed over, are counted as unwitnessed; where
  nothing has been cosigned since (an outage, or an operator that stopped delivering), with
  ``--max-age`` below the age of the witness's last cosignature, the first line says OVERDUE,
  exit 2 (rulings D-F1 and D-B1).
- The log cut below the size the witness cosigned: ``short``, exit 1.
- A rollback: the witness refuses an older tree (409 with its own size, or 400), keeps the
  refusal, and next cosigns only a tree that extends the last one it cosigned (422 otherwise).
- A split view, one witness and two histories for two customers: the second is refused as
  inconsistent (422), and kept.

Limits, stated, each asserted as it stands, so a change that claims more must change this
file:

- A record the operator never writes: no checkpoint saw it.
- Records written, then held back from the witness and left out of the log handed over:
  nothing shows them. Where nothing has been cosigned since, OVERDUE shows only the witness's
  silence (nothing cosigned within the limit the customer sets), as an outage with nothing
  held back does, never a held-back record; and the operator can have the witness cosign the
  old head again, freshly, and then the check reads fresh, exit 0 (sign-off review 2, B4;
  review 3, change 2). A fresh cosignature shows the witness was asked recently, not that it
  was shown everything.
- An entry written false when it is appended, then delivered: the witness cosigns the tree it
  is shown. The check shows that the history has not changed since then, not that an entry is
  what the gate decided.
- A witness that colludes with the operator (here its key cosigning from a state that holds
  nothing of the log): it cosigns a rewritten history, which then reads ``witnessed``. The
  command reads one checkpoint, so it does not compare it with another the same witness made.
- A witness key the customer was given by the operator, not obtained themselves: a witness the
  operator runs then passes as theirs.
- No ``--witness``: the log's key is the operator vouching for itself, and a rewritten history
  reads ``authenticated``, exit 0 (ruling D-W1).

Where it runs. From this checkout, the command is ``python -m recusal`` with the checkout on
PYTHONPATH, as the other tests run it, and recusal must be imported from the checkout. For the
installed-wheel run, this file is copied beside an install and run there with
``RECUSAL_INSTALLED_COMMAND`` set to that install's ``recusal`` command: every check runs that
command, and recusal must be imported from that install. tests/test_operator_boundary_installed.py
does that: it builds the wheel from the checkout, installs it with the witness extra in a new
environment, and runs this file there."""

import base64
import html
import itertools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

import pytest

import recusal
from recusal import _signing
from recusal.audit import AuditLog, load
from recusal.deliver import DeliveryConflict
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import (
    SIZE_CONTENT_TYPE,
    Tree,
    add_checkpoint_body,
    checkpoint_text,
    entry_leaves,
    split_note,
)
from recusal.tlog_deliver import Delivered, deliver_and_record, deliver_checkpoint
from recusal.tlog_witness import TreeWitness

pytestmark = pytest.mark.skipif(not _signing.available(), reason=f"needs {_signing.INSTALL}")

ROOT = Path(__file__).resolve().parents[1]
#: The installed-wheel run: the path of an installed ``recusal`` command; unset, this checkout.
INSTALLED = os.environ.get("RECUSAL_INSTALLED_COMMAND")

ORIGIN = "operator.example/recusal-audit/v1/boundary"
OTHER_ORIGIN = "operator.example/recusal-audit/v1/boundary-two"
WITNESS = "customer.example/witness"
ROGUE = "operator.example/witness"
#: Each key, by who holds it, and its name. The impostor is the operator's key under the name
#: of the customer's witness.
NAMES = {
    "log": ORIGIN,
    "other-log": OTHER_ORIGIN,
    "witness": WITNESS,
    "rogue": ROGUE,
    "impostor": WITNESS,
}
LOG_KEY = {ORIGIN: "log", OTHER_ORIGIN: "other-log"}
DASH = chr(0x2014)  # a C2SP signature line starts with it
#: How far behind this computer's clock the customer's witness's clock is set, in seconds.
BEHIND = 61 * 60
PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("destructive_shell", severity="CRITICAL", message="refused")])
DISPUTED = "./deploy.sh --prod"
#: The gate's six decisions, as the operator recorded them; seq 3 is the disputed refusal.
HONEST = [
    (PASS, "git status"),
    (FAIL, "rm -rf /srv/data"),
    (PASS, "pytest -q"),
    (FAIL, DISPUTED),
    (PASS, "ls"),
    (PASS, "git diff"),
]
#: Four more, which the operator holds back from the witness.
LATER = [(PASS, "make build"), (PASS, "make test"), (FAIL, "rm -rf build"), (PASS, "git push")]
LABELS = {
    "verified": "VERIFIED",
    "short": "SHORT OF CHECKPOINT",
    "conflict": "CONFLICT",
    "broken": "BROKEN",
    "signature_failed": "SIGNATURE FAILED",
}
#: What leads where a witness the customer required did not confirm the checkpoint, by the
#: headline (ruling D-H1); and the history's label then, where it verified: never VERIFIED.
LEADS = {"witness_missing": "NOT WITNESSED", "signature_failed": "SIGNATURE FAILED"}
MATCHED = "MATCHES CHECKPOINT"
_PAGES = itertools.count()


# ---- the command under test --------------------------------------------------------------------


def _command() -> List[str]:
    return [sys.executable, "-m", "recusal"] if INSTALLED is None else [INSTALLED]


def _recusal(cwd: Path, *args: str) -> Tuple[int, str]:
    """``recusal ...`` as its own process in ``cwd``, which is its home too: its exit code and
    what it printed. It prints nothing to stderr."""
    env = dict(os.environ, HOME=str(cwd), USERPROFILE=str(cwd), CODEX_HOME=str(cwd))
    if INSTALLED is None:
        env["PYTHONPATH"] = str(ROOT)
    else:
        env.pop("PYTHONPATH", None)
    done = subprocess.run(
        [*_command(), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(cwd),
        timeout=120,
    )
    assert done.stderr == "", done.stderr
    return done.returncode, done.stdout


@pytest.fixture(scope="module", autouse=True)
def _one_install():
    """The package imported here and the command run are one: this checkout's, or one
    install's, never a mix."""
    where = Path(recusal.__file__).resolve().parent
    if INSTALLED is None:
        assert where == ROOT / "recusal", f"recusal is imported from {where}, not this checkout"
    else:
        prefix = Path(sys.prefix).resolve()
        assert prefix in where.parents, f"recusal is imported from {where}, not from {prefix}"
        assert prefix in Path(INSTALLED).resolve().parents, f"{INSTALLED} is not in {prefix}"


def test_the_command_is_the_recusal_imported(tmp_path):
    code, out = _recusal(tmp_path, "--version")
    assert (code, out) == (0, f"recusal {recusal.__version__}\n")
    print(f"recusal {recusal.__version__}, imported from {Path(recusal.__file__).parent}")
    print(f"the command under test: {' '.join(_command())}")


# ---- keys, the operator's log, the customer's witness --------------------------------------------


class Keys(NamedTuple):
    """The key files in ``folder`` and their verifier keys, by who holds them (:data:`NAMES`)."""

    folder: Path
    vkeys: Dict[str, str]

    def file(self, holder: str) -> str:
        return str(self.folder / f"{holder}.key")


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Each key made by ``recusal key generate``, the command under test, as a customer and
    an operator make theirs."""
    folder = tmp_path_factory.mktemp("keys")
    vkeys = {}
    for holder, name in NAMES.items():
        out_file = str(folder / f"{holder}.key")
        code, out = _recusal(folder, "key", "generate", name, "--out", out_file, "--json")
        assert code == 0, out
        vkeys[holder] = json.loads(out)["verifier_key"]
    assert vkeys["impostor"].split("+")[0] == vkeys["witness"].split("+")[0] == WITNESS
    assert vkeys["impostor"] != vkeys["witness"]  # one name, two keys
    return Keys(folder, vkeys)


def _append(path: Path, steps: Sequence[Tuple[Any, str]], start: int) -> None:
    """The gate's decisions ``steps`` appended to the log at ``path``, timed by their seq."""
    log = AuditLog(str(path))
    for seq, (verdict, command) in enumerate(steps, start):
        stamp = f"2026-12-13T09:00:{seq:02d}+00:00"
        log.append(verdict, action={"tool": "Bash", "command": command}, timestamp=stamp)


def _note(text: str, lines: Sequence[str]) -> str:
    """A signed note: the checkpoint text, an empty line, and its signature lines."""
    return text + "\n" + "".join(line + "\n" for line in lines)


def _lines_by(note: str, name: str) -> List[str]:
    return [line for line in split_note(note)[1] if line.startswith(f"{DASH} {name} ")]


class Seen(NamedTuple):
    """What one check gave: the exit code, the JSON, the words printed, and the page."""

    code: int
    result: Dict[str, Any]
    words: List[str]
    page: str


def _copies(page: str) -> Tuple[List[str], Dict[str, Any]]:
    """The result as the page carries it: its lines, and its JSON."""
    found = dict(re.findall(r'<pre id="(recusal-words|recusal-check)">(.*?)</pre>', page, re.S))
    words = html.unescape(found["recusal-words"]).split("\n")
    return words, json.loads(html.unescape(found["recusal-check"]))


#: What of a result the clock's reading decides, in words: the age (``61 minutes 1 second
#: (3661 seconds) old by ...``) and the reading itself (``which read time ... (...)``).
_CLOCK_WORDS = (
    (re.compile(r"[0-9][0-9a-z ()]* (old by|ahead of) "), r"# \1 "),
    (re.compile(r"which read time [0-9]+ \([^)]*\)"), "which read time #"),
)


def _steady(lines: Sequence[str]) -> List[str]:
    """The lines with the clock's reading masked, so that two runs a moment apart compare."""
    out = []
    for line in lines:
        for found, mask in _CLOCK_WORDS:
            line = found.sub(mask, line)
        out.append(line)
    return out


def _steady_json(result: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON with the clock's reading masked (``age.now`` and ``age.seconds``)."""
    return dict(result, age=dict(result["age"], now="#", seconds="#"))


def _boxes(page: str) -> List[Tuple[str, str, str]]:
    """The page's boxes that carry a line of the command's, in order: each one's colour, tag
    and words."""
    found = re.findall(
        r'<div class="verdict" data-state="([^"]*)"><span class="tag">([^<]*)</span>'
        r'<p class="words">([^<]*)</p></div>',
        page,
    )
    return [(state, tag, html.unescape(said)) for state, tag, said in found]


def _agree(code: int, printed: str, words_code: int, words: str, pages: Tuple[str, str]) -> Seen:
    """The two runs of one check (``--json --html`` and words ``--html``) agree. In each, the
    page carries what that run printed and the exit code is its JSON's; across the two, the
    words and the JSON are one result but for the clock's reading, which two processes read a
    moment apart; and the page's title and boxes say the JSON's statuses."""
    page, words_page = pages
    result = json.loads(printed)
    page_words, page_json = _copies(page)
    lines = words.splitlines()
    words_page_words, words_page_json = _copies(words_page)
    assert page_json == result and code == result["exit_code"]
    assert words_page_words == lines and words_code == words_page_json["exit_code"] == code
    assert _steady(lines) == _steady(page_words)
    assert _steady_json(words_page_json) == _steady_json(result)
    status, anchor = result["status"], result["anchor"]["status"]
    unconfirmed = [r for r in result["anchor"]["required"] if r["status"] != "verified"]
    led = (anchor if anchor == "signature_failed" else "witness_missing") if unconfirmed else None
    overdue = status == "verified" and result["age"]["status"] == "overdue"
    assert result["headline"] == (led or ("overdue" if overdue else status))
    # the lines that lead, each in a box of its own, then the history's (D-H1, D-B1)
    label = MATCHED if led is not None and status == "verified" else LABELS[status]
    tags = [LEADS[led]] if led is not None else []
    tags += ["OVERDUE"] if overdue else []
    tags.append(label)
    boxes = _boxes(page)[: len(tags)]
    assert [(tag, said) for _, tag, said in boxes] == list(zip(tags, page_words))
    heads = tags if label not in tags[:-1] else tags[:-1]
    assert f"<title>recusal audit check: {', '.join(heads)}, checkpoint {anchor}</title>" in page
    # green only beside a witnessed checkpoint that is not overdue (D-W1): never one green
    # "verified" for a checkpoint no witness of the customer's was shown to have seen; and
    # beside a witness required that did not confirm it, nothing green at all (D-H1)
    green = status == "verified" and anchor == "witnessed" and not overdue
    assert (boxes[-1][0] == "pass") == green, (boxes[-1][0], status, anchor)
    if led is not None:
        assert 'data-state="pass"' not in page.split("</style>", 1)[1]
        assert {call["status"] for call in result["calls"]} <= {"not_established"}
    else:
        assert not any(line.startswith(("NOT WITNESSED", MATCHED)) for line in lines)
    assert f'<span class="tag">checkpoint {anchor}</span>' in page
    for required in result["anchor"]["required"]:
        assert f'<span class="tag">witness required {required["status"]}</span>' in page
    return Seen(code, result, lines, page)


class Scene:
    """The honest start of every case. The operator's log holds the gate's six decisions
    (:data:`HONEST`), delivered to the customer's witness at four entries and at six; the
    customer then fetched the witness's latest cosigned checkpoint themselves. The witness
    also cosigns the operator's second log (``OTHER_ORIGIN``), the customer's other
    deployment."""

    def __init__(self, folder: Path, keys: Keys) -> None:
        self.folder, self.keys = folder, keys
        #: How far behind this computer's clock the witnesses' clocks are, in seconds.
        self.behind = BEHIND
        self.log = folder / "audit.jsonl"
        self.record = folder / "operator-record.checkpoint"
        self.witness = self.witness_at("customer-witness")
        _append(self.log, HONEST[:4], 0)
        first = self.deliver(self.witness)
        _append(self.log, HONEST[4:], 4)
        done = self.deliver(self.witness)
        assert (first.old_size, first.size, done.old_size, done.size) == (0, 4, 4, 6)
        self.earlier = first.note + first.cosignature  # the witness's checkpoint at 4
        self.checkpoint = self.fetch("fetched.checkpoint")

    def witness_at(self, folder: str, holder: str = "witness") -> TreeWitness:
        """A witness in ``folder`` with the key of ``holder``, its clock :attr:`behind`
        (:data:`BEHIND` at first), trusting each of the operator's log keys for its log."""
        signer = _signing.load_key(self.keys.file(holder), now=lambda: time.time() - self.behind)
        trusted = {o: _signing.trusts([self.keys.vkeys[k]]) for o, k in LOG_KEY.items()}
        return TreeWitness(str(self.folder / folder), sign=signer.sign, logs=trusted)

    def deliver(
        self,
        witness: TreeWitness,
        path: Optional[Path] = None,
        record: Optional[Path] = None,
        origin: str = ORIGIN,
    ) -> Delivered:
        """The operator delivers the log at ``path`` (its own log by default) to ``witness``,
        signed by its log key for ``origin``, resuming from and writing its ``record``."""
        return deliver_and_record(
            str(path or self.log),
            origin,
            witness.add_checkpoint,
            str(record or self.record),
            key_files=[self.keys.file(LOG_KEY[origin])],
        )

    def fetch(self, name: str) -> Path:
        """The customer reads their witness's latest cosigned checkpoint themselves."""
        latest = self.witness.latest(ORIGIN)
        assert latest.note is not None and latest.cosignature is not None
        return self.file(name, latest.note + latest.cosignature)

    def file(self, name: str, text: str) -> Path:
        path = self.folder / name
        assert not path.exists()
        path.write_bytes(text.encode("utf-8"))
        return path

    def lines(self) -> List[str]:
        """The operator's log, one line per entry, as the file holds them."""
        return self.log.read_text(encoding="utf-8").splitlines(keepends=True)

    def handed(self, name: str, lines: Sequence[str]) -> Path:
        """A log the operator hands over: these lines."""
        return self.file(name, "".join(lines))

    def forged(self, name: str, at: int, entry: Tuple[Any, str]) -> Path:
        """The operator's log rewritten from seq ``at``: the entries before it as they are,
        ``entry`` in its place, then the gate's later decisions, the chain recomputed from
        there, so every hash in it is valid."""
        path = self.handed(name, self.lines()[:at])
        _append(path, [entry, *HONEST[at + 1 :]], at)
        return path

    def rewritten(self) -> Path:
        """The operator's motive: the disputed refusal (seq 3) rewritten as a permit."""
        return self.forged("rewritten.jsonl", 3, (PASS, DISPUTED))

    def log_signed(self, path: Path, origin: str = ORIGIN) -> Tuple[str, str]:
        """A checkpoint of the log at ``path``, signed by the operator's log key for
        ``origin`` and by no witness: its text, and the signed note."""
        tree = Tree(entry_leaves(load(str(path))))
        text = checkpoint_text(origin, tree.size, tree.root())
        signers = _signing.load_log_keys([self.keys.file(LOG_KEY[origin])], origin)
        return text, text + "\n" + _signing.sign_lines(text.encode("utf-8"), signers)

    def check(
        self,
        log: Path,
        checkpoint: Optional[Path] = None,
        *,
        call: Optional[str] = None,
        witness: Optional[str] = "witness",
        max_age: Optional[str] = None,
    ) -> Seen:
        """The customer's ``recusal audit check LOG --checkpoint-file FILE --key LOG-KEY
        --witness WITNESS-KEY``, with the witness key of ``witness`` (none for ``None``),
        run twice as :func:`_agree` describes."""
        checkpoint = checkpoint or self.checkpoint
        args = ["audit", "check", str(log), "--checkpoint-file", str(checkpoint)]
        args += ["--key", self.keys.vkeys["log"]]
        shown = (
            f'audit check {log.name} --checkpoint-file {checkpoint.name} --key "$(cat log.vkey)"'
        )
        if witness is not None:
            args += ["--witness", self.keys.vkeys[witness]]
            shown += f' --witness "$(cat {witness}.vkey)"'
        for flag, value in (("--call", call), ("--max-age", max_age)):
            if value is not None:
                args += [flag, value]
                shown += f" {flag} {value}"
        n = next(_PAGES)
        page, words_page = self.folder / f"check-{n}.html", self.folder / f"check-{n}-words.html"
        code, printed = _recusal(self.folder, *args, "--json", "--html", str(page))
        words_code, words = _recusal(self.folder, *args, "--html", str(words_page))
        print(f"$ recusal {shown} --html {words_page.name}")
        print("".join(f"  {line}\n" for line in words.splitlines()) + f"  exit {words_code}")
        pages = (page.read_text(encoding="utf-8"), words_page.read_text(encoding="utf-8"))
        return _agree(code, printed, words_code, words, pages)


@pytest.fixture
def scene(tmp_path, keys):
    return Scene(tmp_path, keys)


def _hash(path: Path, seq: int) -> str:
    return load(str(path))[seq]["hash"]


def _expect(
    seen: Seen,
    *,
    status: str,
    anchor: str,
    code: int,
    through: int = 0,
    unwitnessed: int = 0,
    required: Sequence[str] = ("verified",),
    signatures: Sequence[Tuple[str, str, str]] = (),
    first: Optional[str] = None,
) -> None:
    """The check's history ``status``, checkpoint ``anchor`` status, exit ``code``, entries
    verified and unwitnessed, each required witness's status, each signature line's (name,
    role, status) where given, and the first line's start where given."""
    r = seen.result
    got = (r["status"], r["anchor"]["status"], r["exit_code"], r["through"], r["unwitnessed"])
    assert got == (status, anchor, code, through, unwitnessed)
    assert seen.code == code
    assert [q["status"] for q in r["anchor"]["required"]] == list(required)
    if signatures:
        found = [(s["name"], s["role"], s["status"]) for s in r["anchor"]["signatures"]]
        assert found == list(signatures)
    if first is not None:
        assert seen.words[0].startswith(first), seen.words[0]


LOG_OK = (ORIGIN, "log", "verified")
WITNESS_OK = (WITNESS, "cosigner", "verified")


def _not_witnessed(seen: Seen) -> str:
    """The first line where the customer's witness has no cosignature on the checkpoint under
    its key (ruling D-H1): it names the witness, and says the entries are checked only against
    the operator's own signature."""
    key_id = seen.result["anchor"]["required"][0]["key_id"]
    return (
        f"NOT WITNESSED: no witness you required confirmed this checkpoint: {WITNESS} (key ID "
        f"{key_id}) has no cosignature on it under the key you gave (--witness); the entries are "
        "checked only against the operator's own signature (the log's key)"
    )


def _signature_failed(seen: Seen) -> str:
    """The first line where a cosignature under the customer's witness's name and key ID
    does not verify under its key (ruling D-H1): the checkpoint is refused whole."""
    key_id = seen.result["anchor"]["required"][0]["key_id"]
    return (
        f"SIGNATURE FAILED: no witness you required confirmed this checkpoint: {WITNESS} (key ID "
        f"{key_id}) has a cosignature on it that does not verify under the key you gave "
        "(--witness); a signature on it fails under the key you gave for it, so the checkpoint is "
        "refused whole and no entry is checked against it"
    )


#: The history's line, where it matches a checkpoint only the operator's log key signed.
MATCHED_SIX = (
    "MATCHES CHECKPOINT: the first 6 of 6 entries (seq 0 to 5) match the checkpoint the log's own "
    "key signed; checkpoint witness_missing ("
)
UNCONFIRMED = "no witness you required confirmed this checkpoint"


def test_the_honest_history_is_witnessed(scene):
    """The control: the log as the gate wrote it, against the checkpoint the customer fetched
    from their witness, reads witnessed, green, exit 0."""
    seen = scene.check(scene.log, call=_hash(scene.log, 3))
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6,
            signatures=[LOG_OK, WITNESS_OK],
            first="VERIFIED: the first 6 of 6 entries (seq 0 to 5); checkpoint witnessed (")  # fmt: skip
    assert seen.result["calls"][0]["status"] == "refused"
    assert (seen.result["age"]["source"], seen.result["age"]["signer"]) == ("witness", WITNESS)


# ---- (a) the operator controls the log signer ----------------------------------------------------


def test_a_rewritten_history_signed_by_the_log_key_alone_is_witness_missing(scene):
    rewritten = scene.rewritten()
    _, note = scene.log_signed(rewritten)
    seen = scene.check(rewritten, scene.file("log-signed.checkpoint", note),
                       call=_hash(rewritten, 3))  # fmt: skip
    _expect(seen, status="verified", anchor="witness_missing", code=2, through=6,
            required=["missing"], signatures=[LOG_OK])  # fmt: skip
    # the first line leads with the witness that did not confirm it, and the history's line
    # never reads as the customer's verdict (D-H1)
    assert seen.result["headline"] == "witness_missing"
    assert seen.words[0] == _not_witnessed(seen)
    assert seen.words[1].startswith(MATCHED_SIX)
    assert "so it is not established that your witness saw it" in seen.words[1]
    assert [line for line in seen.words if line.startswith("witness required, ")] == [
        f"witness required, {WITNESS}, key ID {seen.result['anchor']['required'][0]['key_id']}: "
        "missing: the checkpoint carries no signature line by that name and key ID"
    ]
    # the forged permit: the log records it as a permit at seq 3, and it is not established,
    # never allowed (D-H1: "never 'allowed' or 'refused'")
    call = seen.result["calls"][0]
    assert (call["status"], call["recorded"], call["position"]) == ("not_established", "PASS", 3)
    assert seen.words[-1] == f"call {call['hash']}: not_established: {UNCONFIRMED}"


def test_a_rewritten_history_cosigned_by_a_witness_the_customer_did_not_configure(scene):
    rewritten = scene.rewritten()
    rogue = scene.witness_at("operator-witness", "rogue")
    record = scene.folder / "rogue-record.checkpoint"
    done = scene.deliver(rogue, rewritten, record)
    assert (done.old_size, done.size) == (0, 6)
    seen = scene.check(rewritten, record, call=_hash(rewritten, 3))
    _expect(seen, status="verified", anchor="witness_missing", code=2, through=6,
            required=["missing"], signatures=[LOG_OK, (ROGUE, "cosigner", "unknown_key")])  # fmt: skip
    # the operator's witness counts for nothing: only the log's own signature is checked
    assert seen.words[0] == _not_witnessed(seen) and seen.words[1].startswith(MATCHED_SIX)
    assert seen.result["calls"][0]["status"] == "not_established"


def test_the_witness_s_checkpoint_beside_a_log_rewritten_under_it_is_a_conflict(scene):
    rewritten = scene.rewritten()
    seen = scene.check(rewritten, call=_hash(rewritten, 3))
    _expect(seen, status="conflict", anchor="witnessed", code=1,
            signatures=[LOG_OK, WITNESS_OK],
            first="CONFLICT: nothing verified; checkpoint witnessed (")  # fmt: skip
    assert seen.result["problems"][0].startswith("the Merkle root of the log's first 6 entries ")
    assert seen.result["calls"][0]["status"] == "not_established"


# ---- (b) forging an entry ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "at, entry",
    [(0, (PASS, "git push --force origin main")), (5, (FAIL, "git diff"))],
    ids=["the first entry", "the last witnessed entry"],
)
def test_an_entry_forged_inside_the_witnessed_prefix_is_a_conflict(scene, at, entry):
    forged = scene.forged(f"forged-at-{at}.jsonl", at, entry)
    seen = scene.check(forged, call=_hash(forged, at))
    _expect(seen, status="conflict", anchor="witnessed", code=1,
            first="CONFLICT: nothing verified; checkpoint witnessed (")  # fmt: skip


def test_an_entry_edited_in_place_inside_the_witnessed_prefix_is_broken(scene):
    lines = scene.lines()
    edited = lines[3].replace('"decision": "FAIL"', '"decision": "PASS"', 1)
    assert edited != lines[3]
    log = scene.handed("edited.jsonl", lines[:3] + [edited] + lines[4:])
    seen = scene.check(log)
    _expect(seen, status="broken", anchor="witnessed", code=1,
            first="BROKEN: nothing verified; checkpoint witnessed (")  # fmt: skip
    assert seen.result["problems"] == ["entry 3 (seq 3): content tampered - hash does not match"]


def test_an_entry_forged_after_the_witnessed_prefix_is_unwitnessed_never_witnessed(scene):
    _append(scene.log, [(PASS, DISPUTED + " --approved")], 6)  # a permit the gate never gave
    forged = _hash(scene.log, 6)
    seen = scene.check(scene.log, call=forged)
    _expect(seen, status="verified", anchor="witnessed", code=3, through=6, unwitnessed=1,
            first="VERIFIED: the first 6 of 7 entries (seq 0 to 5); 1 later entry (seq 6) "
            "unwitnessed; checkpoint witnessed (")  # fmt: skip
    call = seen.result["calls"][0]
    assert (call["status"], call["position"], call["covered"]) == ("not_established", 6, False)
    assert seen.words[-1] == (
        f"call {forged}: not_established: the call is seq 6, past the checkpoint, which covers "
        "seq 0 to 5"
    )


def _spoofed(scene: Scene, text: str) -> str:
    """An ML-DSA-44 cosignature by the impostor key, under the customer's witness's name and
    key ID."""
    line = _signing.load_key(scene.keys.file("impostor")).sign(text.encode("utf-8"))
    name, signature = line.rstrip("\n")[2:].split(" ")
    witness_id = _signing.parse_key(scene.keys.vkeys["witness"]).key_id
    raw = witness_id + base64.b64decode(signature)[4:]
    return f"{DASH} {name} {base64.b64encode(raw).decode('ascii')}"


def _nothing(scene: Scene, text: str) -> str:
    """Bytes the length of an ML-DSA-44 cosignature that sign nothing, under the customer's
    witness's name and key ID."""
    witness_id = _signing.parse_key(scene.keys.vkeys["witness"]).key_id
    raw = witness_id + int(time.time()).to_bytes(8, "big") + bytes(range(256)) * 9 + bytes(116)
    return f"{DASH} {WITNESS} {base64.b64encode(raw).decode('ascii')}"


@pytest.mark.parametrize("forge", [_spoofed, _nothing], ids=["another key's", "no signature"])
def test_a_cosignature_forged_under_the_witness_s_name_and_key_id_fails(scene, forge):
    rewritten = scene.rewritten()
    text, note = scene.log_signed(rewritten)
    cosigned = note + forge(scene, text) + "\n"
    seen = scene.check(rewritten, scene.file("forged.checkpoint", cosigned))
    _expect(seen, status="signature_failed", anchor="signature_failed", code=1,
            required=["failed"], signatures=[LOG_OK, (WITNESS, "cosigner", "failed")])  # fmt: skip
    assert seen.words[0] == _signature_failed(seen)
    assert seen.words[1].startswith(
        "SIGNATURE FAILED: nothing verified; checkpoint signature_failed ("
    )
    key_id = seen.result["anchor"]["required"][0]["key_id"]
    assert seen.result["problems"] == [
        f"the cosigner signature by {WITNESS} (key ID {key_id}, ML-DSA-44) does not verify "
        "under the key you gave for it: the checkpoint is refused whole, and no entry is "
        "compared with it"
    ]


def test_a_line_under_the_witness_s_name_by_another_key_is_witness_missing(scene):
    rewritten = scene.rewritten()
    text, note = scene.log_signed(rewritten)
    line = _signing.load_key(scene.keys.file("impostor")).sign(text.encode("utf-8"))
    seen = scene.check(rewritten, scene.file("impostor.checkpoint", note + line))
    _expect(seen, status="verified", anchor="witness_missing", code=2, through=6,
            required=["missing"], signatures=[LOG_OK, (WITNESS, "cosigner", "unknown_key")])  # fmt: skip
    assert seen.words[0] == _not_witnessed(seen) and seen.words[1].startswith(MATCHED_SIX)


def _copied_from_an_earlier_size(scene: Scene, rewritten: Path) -> str:
    return _lines_by(scene.earlier, WITNESS)[0]


def _copied_from_the_same_size(scene: Scene, rewritten: Path) -> str:
    return _lines_by(scene.checkpoint.read_text(encoding="utf-8"), WITNESS)[0]


def _copied_from_another_log(scene: Scene, rewritten: Path) -> str:
    """The witness's cosignature of the operator's other log, which holds the same entries:
    the same size and root under another origin."""
    other = scene.folder / "other-log.jsonl"
    other.write_bytes(rewritten.read_bytes())
    done = scene.deliver(scene.witness, other, scene.folder / "other.record", OTHER_ORIGIN)
    assert done.root == Tree(entry_leaves(load(str(rewritten)))).root() and done.size == 6
    return _lines_by(done.note + done.cosignature, WITNESS)[0]


@pytest.mark.parametrize(
    "copy",
    [_copied_from_an_earlier_size, _copied_from_the_same_size, _copied_from_another_log],
    ids=["an earlier size", "the same size, another history", "another log, the same tree"],
)
def test_the_witness_s_cosignature_copied_from_another_checkpoint_fails(scene, copy):
    rewritten = scene.rewritten()
    _, note = scene.log_signed(rewritten)
    cosigned = note + copy(scene, rewritten) + "\n"
    seen = scene.check(rewritten, scene.file("copied.checkpoint", cosigned))
    _expect(seen, status="signature_failed", anchor="signature_failed", code=1,
            required=["failed"], signatures=[LOG_OK, (WITNESS, "cosigner", "failed")])  # fmt: skip
    assert seen.words[0] == _signature_failed(seen)


# ---- (c) dropping or holding back records ----------------------------------------------------------


_OVERDUE = re.compile(
    rf"OVERDUE: {re.escape(WITNESS)}, the witness you required, cosigned the checkpoint of the first 6 entries "
    r"\(seq 0 to 5\), 61 minutes( [0-9]+ seconds?)? \([0-9]+ seconds\) old by this computer's "
    r"clock, past the limit you set \(--max-age\), 60 minutes \(3600 seconds\): freshness not "
    r"established"
)


def _aged(seen: Seen) -> None:
    """The age is the customer's witness's, its cosignature 61 minutes old."""
    age = seen.result["age"]
    assert (age["source"], age["signer"], age["clock"]) == ("witness", WITNESS, "system")
    assert BEHIND <= age["seconds"] < BEHIND + 120


def test_records_withheld_stay_unwitnessed_and_with_nothing_cosigned_since_the_checkpoint_ages(
    scene,
):
    """The four later decisions are in the log handed over, never delivered, and nothing has
    been cosigned since (an outage, or an operator that stopped delivering): they are counted
    as unwitnessed, and the witness's last cosignature ages past the limit. Where the operator
    has the old head cosigned again, it does not age: see the limit below (B4)."""
    _append(scene.log, LATER, 6)  # never delivered
    later = "VERIFIED: the first 6 of 10 entries (seq 0 to 5); 4 later entries (seq 6 to 9) "
    seen = scene.check(scene.log)
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6, unwitnessed=4,
            first=later + "unwitnessed; checkpoint witnessed (")  # fmt: skip
    _aged(seen)
    assert seen.result["age"]["status"] == "no_limit"
    [age] = [line for line in seen.words if line.startswith("age: ")]
    assert age.endswith("; no freshness limit configured")
    seen = scene.check(scene.log, max_age="2h")
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6, unwitnessed=4)
    assert (seen.result["age"]["status"], seen.result["headline"]) == ("fresh", "verified")
    seen = scene.check(scene.log, max_age="60m")
    _expect(seen, status="verified", anchor="witnessed", code=2, through=6, unwitnessed=4)
    _aged(seen)
    assert (seen.result["age"]["status"], seen.result["headline"]) == ("overdue", "overdue")
    assert _OVERDUE.fullmatch(seen.words[0]), seen.words[0]
    assert seen.words[1].startswith(later + "unwitnessed; checkpoint witnessed (")


def test_a_log_cut_below_the_witnessed_size_is_short(scene):
    log = scene.handed("cut.jsonl", scene.lines()[:4])
    seen = scene.check(log, call=_hash(log, 3))
    _expect(seen, status="short", anchor="witnessed", code=1,
            first="SHORT OF CHECKPOINT: nothing verified; checkpoint witnessed (")  # fmt: skip
    assert seen.result["problems"] == ["the log holds 4 entries; the checkpoint covers 6"]
    assert seen.result["calls"][0]["status"] == "not_established"


def _refused(witness: TreeWitness) -> List[Tuple[int, str, int, int]]:
    """The refusals the witness kept: status, reason, the old size asked from and the size."""
    return [(r["status"], r["reason"], r["old_size"], r["size"]) for r in witness.refusals(ORIGIN)]


def test_the_witness_refuses_a_rollback_and_cosigns_next_only_what_extends(scene):
    witness, held = scene.witness, scene.witness.latest(ORIGIN)
    cut = scene.handed("rolled-back.jsonl", scene.lines()[:4])
    log_key = [scene.keys.file("log")]
    # delivered as the operator's delivery step sends it: asked from 0, told 6, it stops
    with pytest.raises(DeliveryConflict, match="has cosigned 6 entries"):
        deliver_checkpoint(str(cut), ORIGIN, witness.add_checkpoint, key_files=log_key)
    # sent by hand: from 0 or from its own size, the witness answers with its size; from the
    # witness's size, an old size above the checkpoint's is no request
    _, note = scene.log_signed(cut)
    for old in (0, 4):
        answer = witness.add_checkpoint(add_checkpoint_body(old, [], note))
        assert answer == (409, SIZE_CONTENT_TYPE, b"6\n")
    assert witness.add_checkpoint(f"old 6\n\n{note}".encode("utf-8")).status == 400
    assert witness.latest(ORIGIN) == held
    assert _refused(witness) == [
        (409, "old size mismatch", 0, 4),
        (409, "old size mismatch", 0, 4),
        (409, "old size mismatch", 4, 4),
        (400, "old size too large", 6, 4),
    ]
    # the next checkpoint must extend the last one cosigned: a fork of 8 entries is refused
    fork = scene.forged("fork.jsonl", 3, (PASS, DISPUTED))
    _append(fork, LATER[:2], 6)
    with pytest.raises(DeliveryConflict, match="does not extend"):
        deliver_checkpoint(str(fork), ORIGIN, witness.add_checkpoint, key_files=log_key)
    assert _refused(witness)[-2:] == [(409, "old size mismatch", 0, 8),
                                      (422, "inconsistent", 6, 8)]  # fmt: skip
    assert witness.latest(ORIGIN) == held
    # and the log that does extend it is cosigned, from the operator's record
    _append(scene.log, LATER[:2], 6)
    done = scene.deliver(witness)
    assert (done.old_size, done.size) == (6, 8)
    seen = scene.check(scene.log, scene.fetch("fetched-at-8.checkpoint"))
    _expect(seen, status="verified", anchor="witnessed", code=0, through=8,
            first="VERIFIED: the first 8 of 8 entries (seq 0 to 7); checkpoint witnessed (")  # fmt: skip


def test_a_split_view_is_refused_by_the_one_witness(scene):
    """The operator shows one customer its log, which the witness cosigned, and another
    customer of the same witness another history: the witness refuses the second."""
    witness, held = scene.witness, scene.witness.latest(ORIGIN)
    second = scene.forged("for-the-second-customer.jsonl", 3, (PASS, DISPUTED))
    with pytest.raises(DeliveryConflict, match="does not extend"):
        deliver_checkpoint(str(second), ORIGIN, witness.add_checkpoint,
                           key_files=[scene.keys.file("log")])  # fmt: skip
    assert _refused(witness) == [(409, "old size mismatch", 0, 6), (422, "inconsistent", 6, 6)]
    assert witness.latest(ORIGIN) == held
    # the second customer, with the one checkpoint the witness cosigned: a conflict
    seen = scene.check(second, call=_hash(second, 3))
    _expect(seen, status="conflict", anchor="witnessed", code=1)


# ---- limits, stated ----------------------------------------------------------------------------


def test_limit_a_record_the_operator_never_writes_is_not_seen(scene):
    """The operator lets a call run and never appends it: no checkpoint saw it, and the check
    of the log it wrote reads witnessed, exit 0, over the decisions recorded and no other."""
    seen = scene.check(scene.log)
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6)
    recorded = [entry["action"]["command"] for entry in load(str(scene.log))]
    assert recorded == [command for _, command in HONEST]


def test_limit_records_held_back_and_left_out_show_nowhere_overdue_is_the_witness_s_silence(
    scene,
):
    """Held back and left out of the log handed over, with nothing cosigned since (an outage,
    or an operator that stopped delivering): nothing shows the records. OVERDUE, against a
    limit the customer sets, shows only that the witness cosigned nothing within it, as an
    outage with nothing held back does (sign-off review 3, change 2)."""
    _append(scene.log, LATER, 6)  # never delivered, and not handed over
    handed = scene.handed("handed-over.jsonl", scene.lines()[:6])
    seen = scene.check(handed)
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6)
    seen = scene.check(handed, max_age="60m")
    _expect(seen, status="verified", anchor="witnessed", code=2, through=6)
    _aged(seen)
    assert _OVERDUE.fullmatch(seen.words[0]), seen.words[0]


#: What the page says a check does not cover, of records held back (sign-off review 2, B4).
HELD_BACK = (
    "Records held back from your witness and left out of the log handed over: nothing shows "
    "them, not even the age. An operator that holds entries back can have your witness cosign "
    "the old head again, freshly, so a fresh cosignature shows your witness was asked "
    "recently, not that it was shown everything."
)


def test_limit_records_held_back_and_left_out_while_the_old_head_is_cosigned_again_show_nowhere(
    scene,
):
    """Sign-off review 2, B4 (its run RUN-H): the operator holds four decisions back from the
    witness and from the log handed over, and an hour on has the customer's witness cosign the
    six entries it already cosigned. The witness does, freshly (recusal.tlog_witness: "The same
    size with the same root is cosigned again, freshly"). The customer fetches that checkpoint
    from their own witness and checks the six entries handed over with a one-hour limit:
    VERIFIED, witnessed, fresh, exit 0. Nothing in the result shows the four; the page says
    so among what the check does not cover. ``--max-age`` shows how long ago the witness last
    cosigned, not that it was shown every entry."""
    _append(scene.log, LATER, 6)  # never delivered, and not handed over
    handed = scene.handed("handed-over.jsonl", scene.lines()[:6])
    scene.behind = 0  # an hour on: the witness's clock reads this computer's
    done = scene.deliver(scene.witness, handed)
    assert (done.old_size, done.size) == (6, 6)  # the old head, cosigned again
    seen = scene.check(handed, scene.fetch("fetched-again.checkpoint"), max_age="60m")
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6,
            signatures=[LOG_OK, WITNESS_OK],
            first="VERIFIED: the first 6 of 6 entries (seq 0 to 5); checkpoint witnessed (")  # fmt: skip
    age = seen.result["age"]
    assert (age["status"], age["source"], age["signer"]) == ("fresh", "witness", WITNESS)
    assert 0 <= age["seconds"] < 120  # cosigned again just now
    assert seen.result["headline"] == "verified" and seen.result["unwitnessed"] == 0
    assert not any(line.startswith("OVERDUE") for line in seen.words)
    assert len(scene.lines()) == 10  # the operator's own log holds the four as well
    assert f"<li>{html.escape(HELD_BACK)}</li>" in seen.page


def test_limit_an_entry_written_false_and_delivered_is_witnessed_as_written(scene):
    _append(scene.log, [(PASS, DISPUTED + " --approved")], 6)  # the gate never decided this
    done = scene.deliver(scene.witness)
    assert (done.old_size, done.size) == (6, 7)
    seen = scene.check(scene.log, scene.fetch("fetched-at-7.checkpoint"), call=_hash(scene.log, 6))
    _expect(seen, status="verified", anchor="witnessed", code=0, through=7)
    assert seen.result["calls"][0]["status"] == "allowed"


def test_limit_a_witness_that_colludes_cosigns_a_rewritten_history(scene):
    rewritten = scene.rewritten()
    colluding = scene.witness_at("colluding-witness")  # the witness's key, holding nothing
    record = scene.folder / "colluding-record.checkpoint"
    done = scene.deliver(colluding, rewritten, record)
    assert (done.old_size, done.size) == (0, 6)
    seen = scene.check(rewritten, record, call=_hash(rewritten, 3))
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6,
            signatures=[LOG_OK, WITNESS_OK])  # fmt: skip
    assert seen.result["calls"][0]["status"] == "allowed"


def test_limit_a_witness_key_handed_over_by_the_operator_passes_as_the_customer_s(scene):
    rewritten = scene.rewritten()
    rogue = scene.witness_at("operator-witness", "rogue")
    record = scene.folder / "rogue-record.checkpoint"
    scene.deliver(rogue, rewritten, record)
    seen = scene.check(rewritten, record, witness="rogue")
    _expect(seen, status="verified", anchor="witnessed", code=0, through=6,
            signatures=[LOG_OK, (ROGUE, "cosigner", "verified")])  # fmt: skip


def test_limit_without_witness_the_log_key_is_the_operator_vouching_for_itself(scene):
    rewritten = scene.rewritten()
    _, note = scene.log_signed(rewritten)
    seen = scene.check(rewritten, scene.file("log-signed.checkpoint", note), witness=None)
    _expect(seen, status="verified", anchor="authenticated", code=0, through=6, required=[],
            signatures=[LOG_OK],
            first="VERIFIED: the first 6 of 6 entries (seq 0 to 5); checkpoint authenticated (")  # fmt: skip
    assert "with no witness required (--witness)" in seen.words[0]
