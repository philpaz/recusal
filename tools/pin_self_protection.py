"""Pin how a commit ruled on the gate's own protection lines, check by check.

Reads ``tests/fixtures/self_protection_inputs.json`` (a commit and shell lines: the inputs
of ``tests/test_deny_list_package_protection.py`` and lines that start a Codex with its
hooks off or point it at another folder) and has the deny-list AT THAT COMMIT rule on each,
as the default policy and as the Codex gate builds it. Writes
``tests/fixtures/self_protection_rulings.json``: for each line, the checks that refused it.
``tests/test_deny_list_protected_tools.py`` replays every line against the working tree and
holds it to the same checks, no more and no fewer.

A ruling changed on purpose is named in the inputs file's ``added``: the line, the checks
each policy now refuses it with, and why. It may only add checks to the commit's: this tool
stops if one would drop a check the commit's code refused with. Its row in the rulings keeps
the commit's own checks under ``was``, so the change stays visible.

Run from the repository root, with git on PATH: ``python tools/pin_self_protection.py``.
Deterministic: the same inputs and commit give the same file.
"""

import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
INPUTS = ROOT / "tests" / "fixtures" / "self_protection_inputs.json"
RULINGS = ROOT / "tests" / "fixtures" / "self_protection_rulings.json"

#: Run by the commit's own code, in a fresh interpreter and an empty folder.
RULE = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import CODEX_READ_ONLY_TOOLS, deny_list_policy
os.chdir(sys.argv[2])
policies = {
    "default": deny_list_policy(),
    "codex": deny_list_policy(patch_tool=True, read_only_tools=CODEX_READ_ONLY_TOOLS),
}
out = []
for text in json.loads(sys.stdin.read()):
    row = {"input": text}
    for name, policy in policies.items():
        row[name] = sorted({f.check for f in policy("Bash", {"command": text})})
    out.append(row)
print(json.dumps(out))
"""


def main() -> int:
    pinned = json.loads(INPUTS.read_text(encoding="utf-8"))
    commit, named = pinned["commit"], list(dict.fromkeys(pinned["inputs"]))
    with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as scratch:
        archive = pathlib.Path(src) / "commit.tar"
        subprocess.run(
            ["git", "-C", str(ROOT), "archive", "-o", str(archive), commit, "recusal"],
            check=True,
        )
        with tarfile.open(archive) as tar:
            if hasattr(tarfile, "data_filter"):  # Python 3.12 and the 3.8+ security releases
                tar.extractall(src, filter="data")
            else:
                tar.extractall(src)  # noqa: S202 - the repository's own commit
        ran = subprocess.run(
            [sys.executable, "-I", "-c", RULE, src, scratch],
            input=json.dumps(named),
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    rows = sorted(json.loads(ran.stdout), key=lambda r: r["input"])
    added = pinned.get("added", {})
    for row in rows:
        change = added.get(row["input"])
        if change is None:
            continue
        was = {name: row[name] for name in ("default", "codex")}
        for name in was:
            if not set(was[name]) <= set(change[name]):
                raise SystemExit(f"{row['input']!r}: the {name} change drops {was[name]}")
            row[name] = sorted(change[name])
        row["was"] = was
        row["why"] = change["why"]
    text = json.dumps({"commit": commit, "rulings": rows}, separators=(",", ":"))
    with open(RULINGS, "w", encoding="utf-8", newline="\n") as f:
        f.write(text.replace('},{"input"', '},\n{"input"') + "\n")
    refused = sum(1 for r in rows if r["default"] or r["codex"])
    print(f"{len(rows)} lines pinned at {commit[:7]}, {refused} of them refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())
