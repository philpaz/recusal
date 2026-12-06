"""Pin what a released main refused, so a change can be held to it.

Reads ``tests/fixtures/deny_list_main_inputs.json`` (the commit and the inputs a review
named), adds each input as it is spelled another way (``FAMILIES``, applied once), and has
the deny-list AT THAT COMMIT rule on every input in every shape (``SHAPES``). Writes
``tests/fixtures/deny_list_main_rulings.json``; a generated input is kept only where main
refused it in some shape. ``tests/test_deny_list_never_narrower.py`` replays every refusal
against the working tree.

Run from the repository root, with git on PATH: ``python tools/pin_main_rulings.py``.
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
INPUTS = ROOT / "tests" / "fixtures" / "deny_list_main_inputs.json"
RULINGS = ROOT / "tests" / "fixtures" / "deny_list_main_rulings.json"

SHAPES = ("bash", "mcp_path", "write", "edit", "apply_patch", "view_image")

#: Each a way a later change might read a line differently from main: a reading that
#: replaces main's own would narrow it, and these find that.
FAMILIES = (
    lambda t: "echo '$'; " + t,  # a `$'` anywhere before the line
    lambda t: t + "/..",  # a `..` ending it
    lambda t: "echo '$'; " + t.replace("/", "\\"),  # Windows separators behind a `$'`
    lambda t: t.replace(".", "^."),  # cmd.exe's `^.` is `.`
    lambda t: t + "^",  # a caret glued to a word's end
)

#: Run by main's own code, in a fresh interpreter and an empty folder.
RULE = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
from recusal.deny_list import deny_list_policy
os.chdir(sys.argv[2])
policy = deny_list_policy()
shapes = {
    "bash": lambda t: ("Bash", {"command": t}),
    "mcp_path": lambda t: ("mcp__fs__write_file", {"path": t, "content": "x"}),
    "write": lambda t: ("Write", {"file_path": t, "content": "x"}),
    "edit": lambda t: ("Edit", {"file_path": t, "old_string": "a", "new_string": "b"}),
    "apply_patch": lambda t: ("apply_patch", {"command": t}),
    "view_image": lambda t: ("view_image", {"path": t}),
}
out = []
for text in json.loads(sys.stdin.read()):
    row = {"input": text}
    for name, shape in shapes.items():
        tool, tool_input = shape(text)
        row[name] = bool(policy(tool, tool_input))
    out.append(row)
print(json.dumps(out))
"""


def main() -> int:
    pinned = json.loads(INPUTS.read_text(encoding="utf-8"))
    commit, named = pinned["main"], list(dict.fromkeys(pinned["inputs"]))
    generated = sorted({f(t) for t in named for f in FAMILIES} - set(named))
    with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as scratch:
        archive = pathlib.Path(src) / "main.tar"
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
            input=json.dumps(named + generated),
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    keep = set(named)
    rows = [r for r in json.loads(ran.stdout) if r["input"] in keep or any(r[k] for k in SHAPES)]
    rows.sort(key=lambda r: r["input"])
    text = json.dumps({"main": commit, "rulings": rows}, separators=(",", ":"), ensure_ascii=False)
    with open(RULINGS, "w", encoding="utf-8", newline="\n") as f:
        f.write(text.replace('},{"input"', '},\n{"input"') + "\n")
    print(f"{len(named)} named, {len(generated)} generated, {len(rows)} pinned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
