"""Many calls asked of one installed gate, in one start of its interpreter.

A gate file is run as its host starts it, with the options ``init`` registers, once down to its
``if __name__ == "__main__":``; that last part is then run again for each event, with the event on
stdin and the folder of the call as the working folder. So a list of several hundred lines costs
one start, and every line is still judged by the gate file as it was written. No line is run."""

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from recusal.__main__ import NO_SITE

#: What each event is judged with, given as ``-c``: the gate file, then a file of events.
_ASK = r"""
import ast, io, json, os, sys

gate, events = sys.argv[1:3]
sys.argv[1:] = []
with open(gate, encoding="utf-8") as fh:
    tree = ast.parse(fh.read(), gate)
last = tree.body.pop()
assert isinstance(last, ast.If) and "__main__" in ast.dump(last.test), ast.dump(last)
names = {"__name__": "the gate", "__file__": gate}
exec(compile(tree, gate, "exec"), names)
judge = compile(ast.Module(last.body, []), gate, "exec")
with open(events, encoding="utf-8") as fh:
    asked = json.load(fh)
streams, answers = (sys.stdin, sys.stdout, sys.stderr), []
for event in asked:
    if os.path.isdir(event["cwd"]):
        os.chdir(event["cwd"])
    sys.stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode("utf-8")), encoding="utf-8")
    raw = io.BytesIO(), io.BytesIO()
    sys.stdout, sys.stderr = [io.TextIOWrapper(r, encoding="utf-8") for r in raw]
    code = 0
    try:
        exec(judge, names)
    except SystemExit as ended:
        code = ended.code or 0
    sys.stdout.flush()
    sys.stderr.flush()
    answers.append([code, *[r.getvalue().decode("utf-8") for r in raw]])
    sys.stdin, sys.stdout, sys.stderr = streams
print(json.dumps(answers))
"""

#: (folder of the call, tool, its input)
Call = Tuple[Path, str, dict]


def ask(
    python: Path,
    gate: Path,
    calls: Sequence[Call],
    env: Dict[str, str],
    options: Sequence[str] = tuple(NO_SITE.split()),
) -> List[str]:
    """For each call the words it is refused with, or "" where the gate lets it through. An
    answer no host reads as either fails."""
    events = [
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s",
            "turn_id": "t",
            "transcript_path": None,
            "model": "m",
            "permission_mode": "default",
            "tool_use_id": "u",
            "cwd": str(cwd),
            "tool_name": tool,
            "tool_input": what,
        }
        for cwd, tool, what in calls
    ]
    with tempfile.TemporaryDirectory() as folder:
        file = Path(folder) / "events.json"
        file.write_text(json.dumps(events), encoding="utf-8")
        ran = subprocess.run(
            [str(python), *options, "-c", _ASK, str(gate), str(file)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=600,
            env=env,
            cwd=str(calls[0][0]),
        )
    assert ran.returncode == 0, ran.stderr[-2000:]
    answers = json.loads(ran.stdout.splitlines()[-1])
    assert len(answers) == len(calls)
    return [_words(call, *answer) for call, answer in zip(calls, answers)]


def _words(call: Call, code: int, out: str, err: str) -> str:
    shown = (call, code, out, err)
    assert "gate failed" not in err and "could not start" not in err, shown
    if code == 2:
        assert err.strip(), ("refused with no words", shown)
        return err.strip()
    assert code == 0, ("an exit the host does not refuse on", shown)
    if not out.strip():
        return ""
    said = json.loads(out)["hookSpecificOutput"]
    assert said["permissionDecision"] == "deny", shown
    return said["permissionDecisionReason"]
