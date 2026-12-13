"""Sign a proof vector of your own, with keys made here and thrown away.

Run from a checkout, with the witness extra installed (``pip install ".[witness]"`` at the
repository root): ``python examples/proof-vector/sign_your_own.py NEW_FOLDER``. The folder
must not exist yet.

It makes two disposable ML-DSA-44 keys with ``recusal key generate``, a log's and a test
witness's, in a temporary folder; records five gate decisions in ``NEW_FOLDER/audit.jsonl``;
signs the log's checkpoint with the log's key and has the reference witness, run here in
this process, cosign it with the witness's key; and writes ``checkpoint.cosigned``,
``log.vkey`` and ``witness.vkey`` beside the log. The temporary folder, with both private
keys and the witness's state, is removed before it exits, so nothing in NEW_FOLDER can sign
again. It then checks the new vector as the README checks the published one, naming the
new keys, and exits with that check's code.

The witness here is a stand-in run by the same process as the log: the files and the check
are the real ones, but nothing here is independent. A witness someone else runs is what
makes a cosignature evidence."""

import io
import json
import os
import sys
import tempfile
from pathlib import Path

# the checkout's recusal, not an installed one: key generate is new in this release
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from recusal import AuditLog, Finding, decide  # noqa: E402
from recusal.__main__ import audit_check_command, key_generate_command  # noqa: E402
from recusal._signing import load_key, trusts  # noqa: E402
from recusal.tlog_deliver import deliver_checkpoint  # noqa: E402
from recusal.tlog_witness import TreeWitness  # noqa: E402

ORIGIN = "example.org/recusal-audit/v1/your-own"
WITNESS = "example.org/your-test-witness"


def _policy(tool, arguments):
    if tool == "Bash" and "rm -rf" in str(arguments.get("command", "")):
        return [Finding.fail("destructive_shell", severity="CRITICAL", message="refused")]
    return []


def _key(name, path):
    """A new key file at ``path`` and its verifier key, or ``None`` with the reason printed."""
    out = io.StringIO()
    if key_generate_command(name, path, as_json=True, stdout=out) != 0:
        print(json.loads(out.getvalue())["message"])
        return None
    return json.loads(out.getvalue())["verifier_key"]


def sign_your_own(folder: Path) -> int:
    if folder.exists():
        print(f"{folder} exists; give a folder that does not exist yet")
        return 2
    with tempfile.TemporaryDirectory(prefix="recusal-disposable-keys-") as private:
        log_file, witness_file = os.path.join(private, "log.key"), os.path.join(private, "w.key")
        log_vkey, witness_vkey = _key(ORIGIN, log_file), _key(WITNESS, witness_file)
        if log_vkey is None or witness_vkey is None:
            return 2
        folder.mkdir()
        path = str(folder / "audit.jsonl")
        log = AuditLog(path)
        for tool, arguments in (
            ("Read", {"path": "README.md"}),
            ("Bash", {"command": "pytest -q"}),
            ("Bash", {"command": "rm -rf /srv/data"}),
            ("Write", {"path": "notes.txt"}),
            ("Bash", {"command": "git status"}),
        ):
            decide(tool, arguments, _policy, audit=log, surface="demo")
        witness = TreeWitness(
            os.path.join(private, "witness"),
            sign=load_key(witness_file).sign,
            logs={ORIGIN: trusts([log_vkey])},
        )
        done = deliver_checkpoint(path, ORIGIN, witness.add_checkpoint, key_files=[log_file])
    cosigned = folder / "checkpoint.cosigned"
    cosigned.write_text(done.note + done.cosignature, encoding="utf-8", newline="\n")
    (folder / "log.vkey").write_text(log_vkey + "\n", encoding="utf-8", newline="\n")
    (folder / "witness.vkey").write_text(witness_vkey + "\n", encoding="utf-8", newline="\n")
    print(
        f"wrote {folder}: audit.jsonl ({done.size} gate decisions), checkpoint.cosigned, "
        "log.vkey, witness.vkey"
    )
    print("the private keys were made in a temporary folder, now removed: nothing here can sign")
    print("Check it as you checked the published one:")
    print(f"  recusal audit check {path} --checkpoint-file {cosigned} \\")
    print(f'    --key "$(cat {folder / "log.vkey"})" --witness "$(cat {folder / "witness.vkey"})"')
    print("The same check, run here:")
    return audit_check_command(
        path, checkpoint_file=str(cosigned), keys=[log_vkey], witnesses=[witness_vkey]
    )


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print(__doc__)
        return 2
    return sign_your_own(Path(args[0]))


if __name__ == "__main__":
    sys.exit(main())
