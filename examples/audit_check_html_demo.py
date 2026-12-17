"""Write offline HTML pages of ``recusal audit check`` from a synthetic audit log.

Run from a checkout: ``python examples/audit_check_html_demo.py NEW_FOLDER``. The folder
must not exist yet. It gets ``audit.jsonl``, four gate decisions recorded by recusal itself,
and three pages, each written by one ``recusal audit check ... --html``:

- ``provisional.html``: a checkpoint covers a deferral (seq 2), and the refusal that corrects
  it (seq 3) lies past the checkpoint, unwitnessed. The deferral reads ``provisional``: the
  final authorization is not established, and the command exits 3.
- ``covered.html``: a checkpoint that covers the correction too: the deferral reads
  ``superseded``, and the command exits 0.
- ``conflict.html``: a checkpoint this log is not: nothing is verified, and it exits 1.

The log is made here and is not anyone's real history. Open a page in any browser: it is one
file, with no script, and it fetches nothing."""

import contextlib
import io
import os
import sys
from pathlib import Path

# the checkout's recusal, not an installed one: --html is new in this release
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recusal import AuditLog, Finding, compute_verdict, decide  # noqa: E402
from recusal.__main__ import main  # noqa: E402
from recusal.audit import load  # noqa: E402

ZERO = "0" * 64


def _policy(tool, arguments):
    if tool == "Write" and str(arguments.get("path", "")).startswith("/srv/customers"):
        return [Finding.fail("protected_path", severity="CRITICAL", message="customer data")]
    return []


def generate(folder: Path) -> dict:
    """Write the log and the three pages into the new ``folder``; return each page's exit
    code, which the module docstring states."""
    folder.mkdir()
    path = folder / "audit.jsonl"
    log = AuditLog(str(path))
    decide("Write", {"path": "/srv/customers/export.csv"}, _policy, audit=log, surface="demo")
    decide("Write", {"path": "/tmp/report.txt"}, _policy, audit=log, surface="demo")
    decide("Bash", {"command": "./deploy.sh --prod"}, _policy, audit=log, surface="demo")
    deferral = load(str(path))[-1]
    refusal = compute_verdict(
        [Finding.fail("record_incomplete", severity="CRITICAL", message="not on record")]
    )
    log.append(
        refusal,
        action={
            "tool": "Bash",
            "supersedes_seq": deferral["seq"],
            "supersedes_hash": deferral["hash"],
        },
    )
    entries = load(str(path))
    codes = {}
    for name, checkpoint in (
        ("provisional", f"3:{entries[2]['hash']}"),
        ("covered", f"4:{entries[3]['hash']}"),
        ("conflict", f"3:{ZERO}"),
    ):
        args = ["audit", "check", str(path), "--checkpoint", checkpoint]
        with contextlib.redirect_stdout(io.StringIO()):
            codes[name] = main(args + ["--html", str(folder / f"{name}.html")])
    return codes


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python examples/audit_check_html_demo.py NEW_FOLDER")
    for page, code in generate(Path(sys.argv[1])).items():
        print(f"{page}.html: audit check exited {code}")
