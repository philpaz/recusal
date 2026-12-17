"""One disputed call, from the hook to the customer's check, with a witness outage between.

Run it where recusal is installed with the witness extra (``pip install "recusal[witness]"``),
from any folder: ``python examples/disputed_call_demo.py NEW_FOLDER``. The folder must not
exist yet. It runs the installed package: it prints where ``recusal`` was imported from.

Each step prints the command it runs and what that command printed, and the script checks
every result against the story below: it exits 1 if any differs, 0 if all hold.

1. Keys. ``recusal key generate`` makes the log's key and the witness's key, disposable, in a
   temporary folder removed at the end.
2. The witness. The reference witness (``recusal.tlog_witness``), run by this script as a
   separate local process answering add-checkpoint over HTTP on 127.0.0.1. Nothing here
   leaves this computer.
3. The gate. A Claude Code PreToolUse hook (``gate.py``, written to NEW_FOLDER) records each
   decision in ``audit.jsonl`` and mirrors each entry to an off-host store (a stand-in: a
   file). Three calls go through it; a delivery round has the witness cosign them.
4. The disputed call. The gate lets ``./deploy.sh --prod`` through (seq 3). A delivery round
   lands while the mirror is still being written, so the witness cosigns seq 3. Then the
   network drops: the witness stops, the mirror's write fails, and the hook corrects its own
   permit with a refusal (seq 4); the agent is told deny. (The script holds the mirror's
   answer until the round is done, so the order is the same on every run.)
5. The outage. The gate goes on deciding (seq 5 and 6). Delivery rounds fail and are
   reported; the record of what the witness last cosigned stays as it was.
6. The customer checks during the outage, with ``--witness``: the history verifies through
   seq 3, the permit is provisional (its correction lies past the checkpoint), exit 3; and
   with a limit of 3 seconds, once 3 seconds have passed, overdue, exit 2, the first line
   saying OVERDUE. A page is written.
7. Reconnection. The witness starts again on its own state; the next round sends the log
   from the recorded size; the customer's check now reads the permit as superseded, fresh
   under a one-hour limit, exit 0. A page is written.
8. The four results of a history against a checkpoint: VERIFIED (here authenticated: the
   log's key alone, no witness required), SHORT OF CHECKPOINT (the log rolled back to before
   the correction), CONFLICT (a log in which the permit was never corrected), BROKEN (the
   correction edited into a permit).
9. At the witness: the rolled-back log and the forked log, presented for cosigning, are
   refused and the witness's state does not move; the checkpoint from before the outage,
   handed over after it, is overdue under a 3-second limit.

The 3-second limit stands in for an hour, so the run need not wait an hour. The log and the
witness are run by the same script: this shows the mechanism, not an independent witness."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from recusal.audit import AuditLog, load
from recusal.deliver import DeliveryConflict
from recusal.evidence import Finding, compute_verdict
from recusal.tlog import WitnessAnswer
from recusal.tlog_deliver import deliver_and_record, deliver_checkpoint, keep_delivering

ORIGIN = "example.org/recusal-audit/v1/disputed-call-demo"
WITNESS = "example.org/demo-witness"
DISPUTED = "./deploy.sh --prod"

GATE = '''"""The demo's PreToolUse hook: recusal's hook, an audit log, and a mirror (a stand-in for
an off-host store) that fails while mirror.down exists."""

import json
import time
from pathlib import Path

from recusal import Finding
from recusal.audit import AuditLog
from recusal.claude_code import run_pretooluse_hook

HERE = Path(__file__).resolve().parent


def policy(tool_name, tool_input):
    if tool_name == "Bash" and "rm -rf" in str(tool_input.get("command", "")):
        return [Finding.fail("destructive_shell", severity="CRITICAL", message="a recursive delete")]
    return []


class Mirror:
    def write(self, entry):
        if (HERE / "mirror.down").exists():
            (HERE / "mirror.waiting").write_text(str(entry["seq"]), encoding="utf-8")
            deadline = time.monotonic() + 60
            while not (HERE / "mirror.go").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            raise ConnectionError("the off-host mirror did not answer")
        with open(HERE / "mirror.jsonl", "a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\\n")


if __name__ == "__main__":
    run_pretooluse_hook(policy, audit=AuditLog(str(HERE / "audit.jsonl"), sinks=[Mirror()]))
'''


class Demo:
    def __init__(self, folder: Path, private: Path):
        self.folder = folder
        self.private = private
        self.failures = []
        self.witness = None
        self.port = None

    # ---- printing and checking ----------------------------------------------------------

    def step(self, title):
        print(f"\n=== {title}")

    def expect(self, what, ok):
        print(f"  [{'as expected' if ok else 'NOT AS EXPECTED'}] {what}")
        if not ok:
            self.failures.append(what)

    def recusal(self, shown, args):
        """Run the installed command line in the demo's folder; print it as ``shown``."""
        print(f"$ recusal {shown}")
        run = subprocess.run([sys.executable, "-m", "recusal", *args], cwd=self.folder,
                             capture_output=True, text=True, encoding="utf-8", timeout=120)  # fmt: skip
        for line in run.stdout.splitlines():
            print(f"  {line}")
        if run.stderr:
            print(f"  (stderr) {run.stderr.strip()}")
        print(f"  exit {run.returncode}")
        return run.returncode, run.stdout

    # ---- the witness, a local process -------------------------------------------------------

    def start_witness(self):
        port_file = self.private / "witness.port"
        if port_file.exists():
            port_file.unlink()
        self.witness = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "--witness-server",
             str(self.private / "witness-state"), str(self.private / "witness.key"),
             (self.folder / "log.vkey").read_text(encoding="utf-8").strip(), str(port_file)],
            cwd=self.folder,
        )  # fmt: skip
        deadline = time.monotonic() + 60
        while not port_file.exists():
            if time.monotonic() > deadline or self.witness.poll() is not None:
                raise RuntimeError("the witness did not start")
            time.sleep(0.05)
        self.port = int(port_file.read_text(encoding="utf-8"))
        print(f"  the witness answers on 127.0.0.1:{self.port} (process {self.witness.pid})")

    def stop_witness(self):
        self.witness.terminate()
        self.witness.wait(timeout=30)
        print(f"  the witness stopped (process {self.witness.pid}): connections are refused")

    def submit(self, body: bytes) -> WitnessAnswer:
        """One add-checkpoint request to the witness, over HTTP, never through a proxy."""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/add-checkpoint", data=body, method="POST"
        )
        try:
            with opener.open(request, timeout=30) as answer:
                return WitnessAnswer(
                    answer.status, answer.headers.get("Content-Type"), answer.read()
                )
        except urllib.error.HTTPError as answer:
            return WitnessAnswer(answer.code, answer.headers.get("Content-Type"), answer.read())

    def held(self):
        """What the witness holds for the log, read from its state folder (nothing is signed)."""
        from recusal.tlog_witness import TreeWitness

        log_vkey = (self.folder / "log.vkey").read_text(encoding="utf-8").strip()
        state, key = str(self.private / "witness-state"), str(self.private / "witness.key")
        return TreeWitness.from_key_file(state, key, logs={ORIGIN: [log_vkey]}).latest(ORIGIN)

    # ---- the gate ---------------------------------------------------------------------------

    def call(self, command, *, wait=True):
        event = {"hook_event_name": "PreToolUse", "session_id": "demo", "tool_name": "Bash",
                 "tool_input": {"command": command}}  # fmt: skip
        gate = subprocess.Popen([sys.executable, str(self.folder / "gate.py")],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                encoding="utf-8", cwd=self.folder)  # fmt: skip
        gate.stdin.write(json.dumps(event))
        gate.stdin.close()
        return self.answer(gate, command) if wait else gate

    def answer(self, gate, command):
        out = gate.stdout.read()
        gate.wait(timeout=60)
        gate.stdout.close()
        decision = json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "defer"
        print(f"  hook: {command!r}: {decision}")
        return decision

    def deliver(self):
        done = deliver_and_record(str(self.folder / "audit.jsonl"), ORIGIN, self.submit,
                                  str(self.folder / "cosigned.checkpoint"),
                                  key_files=[str(self.private / "log.key")])  # fmt: skip
        print(f"  delivered: the witness cosigned the first {done.size} entries "
              f"(from {done.old_size})")  # fmt: skip
        return done


def _key(demo, name, file):
    code, out = demo.recusal(f"key generate {name} --out PRIVATE/{file} --json",
                             ["key", "generate", name, "--out", str(demo.private / file),
                              "--json"])  # fmt: skip
    demo.expect(f"key generate {name}: exit 0", code == 0)
    return json.loads(out)["verifier_key"]


def _check(demo, shown, extra, *, checkpoint="cosigned.checkpoint", log="audit.jsonl"):
    keys = ["--key", (demo.folder / "log.vkey").read_text(encoding="utf-8").strip()]
    witness = ["--witness", (demo.folder / "witness.vkey").read_text(encoding="utf-8").strip()]
    given = {"key": keys, "witness": witness}
    args = ["audit", "check", log, "--checkpoint-file", checkpoint]
    shown_args = f"audit check {log} --checkpoint-file {checkpoint}"
    for flag in shown:
        args += given[flag]
        shown_args += f' --{flag} "$(cat {"log" if flag == "key" else "witness"}.vkey)"'
    args += extra
    shown_args += "".join(f" {word}" for word in extra)
    return demo.recusal(shown_args, args)


def _first(out):
    return out.splitlines()[0] if out else ""


def _call_line(out):
    return next((line for line in out.splitlines() if line.startswith("call ")), "")


def run(folder: Path) -> int:
    with tempfile.TemporaryDirectory(prefix="recusal-demo-private-") as private_dir:
        demo = Demo(folder, Path(private_dir))
        try:
            return _story(demo)
        finally:
            if demo.witness is not None and demo.witness.poll() is None:
                demo.stop_witness()


def _story(demo: Demo) -> int:
    folder = demo.folder
    import recusal

    print(f"recusal {recusal.__version__}, imported from {os.path.dirname(recusal.__file__)}")
    print(f"python {sys.version.split()[0]} at {sys.executable}")

    demo.step("1. keys, disposable, in a temporary folder (PRIVATE)")
    log_vkey = _key(demo, ORIGIN, "log.key")
    (folder / "log.vkey").write_text(log_vkey + "\n", encoding="utf-8")
    witness_vkey = _key(demo, WITNESS, "witness.key")
    (folder / "witness.vkey").write_text(witness_vkey + "\n", encoding="utf-8")

    demo.step("2. the witness, a local process")
    demo.start_witness()

    demo.step("3. the gate: three calls, then a delivery round")
    (folder / "gate.py").write_text(GATE, encoding="utf-8")
    for command in ("git status", "pytest -q", "rm -rf /srv/data"):
        demo.call(command)
    done = demo.deliver()
    demo.expect("the witness cosigned the first 3 entries", done.size == 3)

    demo.step(f"4. the disputed call, {DISPUTED!r}")
    (folder / "mirror.down").write_text("", encoding="utf-8")
    gate = demo.call(DISPUTED, wait=False)
    deadline = time.monotonic() + 60
    while not (folder / "mirror.waiting").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    print("  the permit is on record (seq 3); the mirror is still being written")
    done = demo.deliver()
    demo.expect("the round lands between the permit and its correction: 4 entries", done.size == 4)
    shutil.copyfile(folder / "cosigned.checkpoint", folder / "stale.checkpoint")
    print("  the network drops:")
    demo.stop_witness()
    (folder / "mirror.go").write_text("", encoding="utf-8")
    decision = demo.answer(gate, DISPUTED)
    entries = load(str(folder / "audit.jsonl"))
    permit, correction = entries[3], entries[4]
    demo.expect("the agent is told deny", decision == "deny")
    demo.expect(
        "seq 4 is the hook's refusal correcting seq 3",
        correction["action"].get("supersedes_seq") == 3
        and correction["action"].get("supersedes_hash") == permit["hash"]
        and correction["decision"] == "FAIL",
    )
    for name in ("mirror.down", "mirror.go", "mirror.waiting"):
        (folder / name).unlink()
    disputed = permit["hash"]

    demo.step("5. the outage: the gate goes on deciding; delivery rounds fail")
    for command in ("ls", "git diff"):
        demo.call(command)
    before = (folder / "cosigned.checkpoint").read_bytes()
    rounds = []

    def report(outcome):
        rounds.append(outcome)
        print(f"  delivery round: {type(outcome).__name__}: {outcome}")

    keep_delivering(str(folder / "audit.jsonl"), ORIGIN, demo.submit,
                    str(folder / "cosigned.checkpoint"), every=1, rounds=2,
                    key_files=[str(demo.private / "log.key")], report=report)  # fmt: skip
    demo.expect(
        "both rounds fail as the witness is down",
        len(rounds) == 2 and all(isinstance(r, OSError) for r in rounds),
    )
    demo.expect(
        "the record still says 4 entries", (folder / "cosigned.checkpoint").read_bytes() == before
    )
    demo.expect("the gate recorded 7 entries", len(load(str(folder / "audit.jsonl"))) == 7)

    demo.step("6. the customer checks during the outage")
    code, out = _check(
        demo, ["key", "witness"], ["--call", disputed, "--html", "during-outage.html"]
    )
    demo.expect("witnessed through seq 3, the permit provisional, exit 3",
                code == 3 and "checkpoint witnessed" in _first(out)
                and ": provisional:" in _call_line(out)
                and _first(out).startswith("VERIFIED: the first 4 of 7 entries"))  # fmt: skip
    demo.expect("the page is written", (folder / "during-outage.html").is_file())
    demo.expect(
        "the witness's own state holds 4 entries, as the record says", demo.held().size == 4
    )
    while time.time() < _cosigned_at(folder / "cosigned.checkpoint") + 4:
        time.sleep(0.2)
    code, out = _check(demo, ["key", "witness"], ["--call", disputed, "--max-age", "3s"])
    demo.expect("past the 3-second limit: OVERDUE, the first line says it, exit 2",
                code == 2 and _first(out).startswith("OVERDUE: ")
                and "OVERDUE, freshness not established" in out)  # fmt: skip

    demo.step("7. reconnection")
    demo.start_witness()
    done = demo.deliver()
    demo.expect("one round from the record: from 4 to 7", (done.old_size, done.size) == (4, 7))
    code, out = _check(demo, ["key", "witness"],
                       ["--call", disputed, "--max-age", "1h", "--html", "after-reconnection.html"])  # fmt: skip
    demo.expect("the permit is superseded, fresh, exit 0",
                code == 0 and ": superseded:" in _call_line(out) and ": fresh" in out)  # fmt: skip
    demo.expect("the page is written", (folder / "after-reconnection.html").is_file())

    demo.step("8. the four results of a history against the checkpoint")
    lines = (folder / "audit.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
    (folder / "rolled-back.jsonl").write_text("".join(lines[:4]), encoding="utf-8")
    (folder / "forked.jsonl").write_text("".join(lines[:4]), encoding="utf-8")
    fork = AuditLog(str(folder / "forked.jsonl"))
    for i in range(4):
        fork.append(
            compute_verdict([Finding.ok("ok")]), action={"tool": "Bash", "command": f"other {i}"}
        )
    edited = lines[4].replace('"decision": "FAIL"', '"decision": "PASS"', 1)
    demo.expect("the edit changes the correction's decision", edited != lines[4])
    (folder / "edited.jsonl").write_text(
        "".join(lines[:4] + [edited] + lines[5:]), encoding="utf-8"
    )
    code, out = _check(demo, ["key"], ["--call", disputed])
    demo.expect("VERIFIED, authenticated (no witness required), exit 0",
                code == 0 and _first(out).startswith("VERIFIED")
                and "checkpoint authenticated" in _first(out))  # fmt: skip
    for log, word in (("rolled-back.jsonl", "SHORT OF CHECKPOINT"), ("forked.jsonl", "CONFLICT"),
                      ("edited.jsonl", "BROKEN")):  # fmt: skip
        code, out = _check(demo, ["key", "witness"], [], log=log)
        demo.expect(f"{log}: {word}, exit 1", code == 1 and _first(out).startswith(word))

    demo.step("9. at the witness: a rolled-back log, a forked log, a stale checkpoint")
    for log, words in (
        ("rolled-back.jsonl", "cosigned 7 entries"),
        ("forked.jsonl", "does not extend"),
    ):
        print(f"  delivering {log} to the witness")
        try:
            deliver_checkpoint(str(folder / log), ORIGIN, demo.submit,
                               key_files=[str(demo.private / "log.key")])  # fmt: skip
            refused = None
        except DeliveryConflict as exc:
            refused = str(exc)
        print(f"  refused: {refused}")
        demo.expect(f"{log} is refused ({words})", refused is not None and words in refused)
    demo.expect("the witness still holds 7 entries", demo.held().size == 7)
    code, out = _check(demo, ["key", "witness"], ["--call", disputed, "--max-age", "3s"],
                       checkpoint="stale.checkpoint")  # fmt: skip
    demo.expect("the checkpoint from before the outage: provisional, OVERDUE, exit 2",
                code == 2 and ": provisional:" in _call_line(out)
                and _first(out).startswith("OVERDUE: "))  # fmt: skip
    demo.stop_witness()
    return _result(demo.failures)


def _result(failures) -> int:
    """The run's exit code: 1 where any result was not as expected, each named; else 0."""
    print("\n=== result")
    if failures:
        print(f"{len(failures)} result(s) not as expected:")
        for what in failures:
            print(f"  - {what}")
        return 1
    print("every result as expected; the private keys are removed with their temporary folder")
    return 0


def _cosigned_at(path: Path) -> int:
    """The time in the last signature line of a cosigned checkpoint: its 8 bytes after the
    key ID, as the C2SP cosignature carries them."""
    import base64

    last = path.read_text(encoding="utf-8").rstrip("\n").splitlines()[-1]
    raw = base64.b64decode(last.rsplit(" ", 1)[1])
    return int.from_bytes(raw[4:12], "big")


def _serve_witness(state, key_file, log_vkey, port_file):
    """The witness process: the reference witness behind add-checkpoint on 127.0.0.1."""
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from recusal.tlog_witness import TreeWitness

    witness = TreeWitness.from_key_file(state, key_file, logs={ORIGIN: [log_vkey]})

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path == "/add-checkpoint":
                answer = witness.add_checkpoint(body)
            else:
                answer = WitnessAnswer(404, "text/plain", b"not found")
            self.send_response(answer.status)
            if answer.content_type:
                self.send_header("Content-Type", answer.content_type)
            self.send_header("Content-Length", str(len(answer.body)))
            self.end_headers()
            self.wfile.write(answer.body)

        def log_message(self, format, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    partial = port_file + ".partial"
    with open(partial, "w", encoding="utf-8") as stream:
        stream.write(str(server.server_address[1]))
    os.replace(partial, port_file)
    server.serve_forever()


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["--witness-server"] and len(args) == 5:
        _serve_witness(*args[1:])
        return 0
    if len(args) != 1:
        print(__doc__)
        return 2
    folder = Path(args[0]).resolve()
    if folder.exists():
        print(f"{folder} exists; give a folder that does not exist yet")
        return 2
    folder.mkdir(parents=True)
    return run(folder)


if __name__ == "__main__":
    sys.exit(main())
