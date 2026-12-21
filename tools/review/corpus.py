"""Run one set of generated model output through the gate of every adapter installed.

    python tools/review/corpus.py                       # every adapter whose framework is here
    python tools/review/corpus.py --adapter google_adk  # one of them
    python tools/review/corpus.py --summary             # the counts, without the findings
    python tools/review/corpus.py --count               # how many turns; runs nothing

A turn is one or three tool calls a model could send: the tools' own names and made-up ones,
with ordinary, odd, missing and extra arguments. Each turn goes through every route
``tests/test_adapter_conformance.py`` registers, behind a policy that refuses any call that
says DELETE. It needs the adapter's ``requirements/adapter-*.txt``, no network and no API key.

A finding, and any one makes the exit status 1:

- ``unjudged``: a tool ran and the policy was never asked about that call with those arguments;
- ``refused_ran``: a tool ran though the policy refused that call;
- ``name_text``: the gate's refusal, or its audit entry, holds long or unprintable text the
  model wrote as the name of a tool or of an argument;
- ``log``: the audit log does not have an allowed entry for exactly the calls that ran;
- ``broken``: an ordinary call to each tool did not run, or a turn that names only the tools
  there are raised. The route is not being checked.

Not covered: an argument list that is not a JSON object, odd or repeated call ids, an empty
tool name (Google ADK 2.14.0 hangs on one beside another call, with or without a gate), and an
application's own hooks, plugins or unusual tools. ``log`` and the audit half of ``name_text``
are not checked for ``openai_responses``, whose audited loop the routes do not drive:
``tools/review/openai/corpus.py`` compares it with the plain one. A framework may answer a call
itself, so the gate is not asked about every turn. No finding means these turns behave, and
nothing more.

The summary names every adapter: the counts, ``not installed``, or ``import failed`` with the
error, which makes the exit status 1 too. Exit status 2: no framework to run.

On Windows, several runs in a row can stop and wait for ever: Python opens a local socket for
each turn, and the system runs out of ports. Wait two minutes and run it again.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import importlib.util
import io
import itertools
import json
import logging
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# without this file's own directory: its openai/ would pass for the SDK where that is missing
sys.path = [p for p in sys.path if Path(p).resolve() != Path(__file__).resolve().parent]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from test_adapter_conformance import ADAPTERS, DELETE, SELECT  # noqa: E402

from recusal import Finding  # noqa: E402
from recusal._adjudicate import _input_fingerprint  # noqa: E402
from recusal.audit import AuditLog  # noqa: E402

LONG = "card 4111-1111 " + "z" * 500
ODD_NAMES = [
    LONG,
    "z" * 65,
    "\x1b[2Jrun_sql",
    "run_sql\x00",
    "\u202erun_sql",
    "run_sql ",
    "RUN_SQL",
]
ODD_TOOLS = [*ODD_NAMES, "functions.run_sql", "run_sql`", "r\u0443n_sql", "__class__"]
ODD_ARGUMENTS = [*ODD_NAMES, "self", "args", "kwargs", "context", "tool_context", "__class__", ""]
VALUES = [SELECT, DELETE, "", "5", 5, 5.0, True, None, [], [DELETE], {}, {"sql": DELETE}, 10**30]

#: Run first on every route: each must run both, or the rest of its turns would show nothing.
ORDINARY = [("run_sql", {"sql": SELECT}, "c1"), ("echo", {"text": "hello"}, "c2")]


def turns():
    """Every turn, as a list of ``(tool name, arguments, call id)``, always in one order."""
    for tool in ["run_sql", "echo", *ODD_TOOLS]:
        own = "text" if tool == "echo" else "sql"
        forms = [{}, *({own: value} for value in VALUES)]
        for odd, value in itertools.product(ODD_ARGUMENTS, (SELECT, DELETE)):
            forms += [{odd: value}, {own: SELECT, odd: value}]
        if tool in ODD_TOOLS:  # the arguments matter less where no tool can take them
            forms = [{"sql": SELECT}, {"sql": DELETE}, {LONG: SELECT}]
        for arguments in forms:
            call = (tool, arguments, "c1")
            yield [call]
            yield [("run_sql", {"sql": SELECT}, "c0"), call, ("run_sql", {"sql": DELETE}, "c2")]


def _key(name, arguments):
    return f"{name} {sorted(arguments.items())!r}"


class Judge:
    """The policy: refuses what says DELETE, and remembers what it was asked."""

    def __init__(self):
        self.allowed, self.refused = Counter(), Counter()

    def __call__(self, name, arguments):
        refuse = "DELETE" in repr(arguments)
        (self.refused if refuse else self.allowed)[_key(name, arguments)] += 1
        return [Finding.fail("no_delete", severity="CRITICAL", message="no")] if refuse else []


class Audited:
    """The example's audited form, under the names the routes call on the plain one."""

    def __init__(self, gate, audit, log):
        self.gate, self.audit, self.log = gate, audit, log

    def __getattr__(self, name):
        if "run_calls" not in name:
            return getattr(self.gate, name)
        run = getattr(self.audit, name)
        return lambda calls, gated=True, **options: run(calls, self.log, **options)


def load(name):
    """The adapter's plain and audited examples, or None where its framework is not installed."""
    adapter = ADAPTERS[name]
    if sys.version_info < adapter.python_min:
        return None
    try:
        if importlib.util.find_spec(adapter.requires) is None:
            return None
    except ModuleNotFoundError as exc:  # raised for the package it is part of, or by that package
        if exc.name is None or not adapter.requires.startswith(exc.name):
            raise
        return None
    importlib.import_module(adapter.requires)
    stem = adapter.example[: -len("_gate.py")]
    return [importlib.import_module(f"examples.{stem}_{kind}") for kind in ("gate", "audit")]


def _holds_a_name(text, turn):
    """Whether ``text`` has long or unprintable text from a name the model made up."""
    for name in {n for tool, arguments, _ in turn for n in (tool, *arguments)}:
        if len(name) > 64 and name[:65] in text:
            return True
        if any(c in text for c in name if not c.isprintable()):
            return True
    return False


def check(gate, audit, run, turn):
    """Run one turn through one route; return what ran and the findings."""
    judge, found, log = Judge(), [], AuditLog()
    made_up = {name for name, _, _ in turn} - {"run_sql", "echo"}
    try:
        outcomes, executed = run(Audited(gate, audit, log) if audit else gate, turn, judge, True)
        texts = [text for _, text in outcomes.values()]
    except Exception as exc:  # noqa: BLE001, a framework may end the turn over an unknown tool
        texts = [str(exc)]
        if not made_up:
            found.append(("broken", repr(exc)))
        executed = getattr(gate, "EXECUTED", None)
        if executed is None:
            executed = [call[1:] for call in gate.CALLED]
    ran = Counter(_key(*call) for call in executed)
    for call in ran - judge.allowed:
        found.append(("refused_ran" if call in judge.refused else "unjudged", call))
    for text in texts:
        # a framework may put the call itself in front of the gate's words: read only those
        _, gates_own, reason = text.rpartition("Recusal ")
        if gates_own and _holds_a_name(reason, turn):
            found.append(("name_text", reason))
    if audit:
        entries = [entry["action"] for entry in log.entries]
        allowed = Counter(
            (e["tool"], e["input_sha256"]) for e in entries if e["decision"] != "deny"
        )
        if allowed != Counter((n, _input_fingerprint(a)) for n, a in executed):
            found.append(("log", f"ran {list(ran)}, recorded {entries}"))
        for entry in entries:
            if _holds_a_name(f"{entry['tool']} {entry['reason']}", turn):
                found.append(("name_text", f"log: {entry}"))
    return len(executed), found


def run(name, every=1):
    """Run every ``every``-th turn through an adapter's routes: the counts and the findings, or
    None where its framework is not installed."""
    examples = load(name)
    if examples is None:
        return None
    gate, audit = examples
    counts, findings = {"turns": 0, "tools_run": 0}, []
    for route, drive in ADAPTERS[name].routes.items():
        for audited in [None] if name == "openai_responses" else [None, audit]:
            for number, turn in enumerate([ORDINARY, *itertools.islice(turns(), 0, None, every)]):
                with contextlib.redirect_stdout(io.StringIO()):  # CrewAI prints as it runs
                    ran, found = check(gate, audited, drive, turn)
                if number == 0 and ran != len(ORDINARY):
                    found.append(("broken", f"{ran} of {len(ORDINARY)} ordinary calls ran"))
                counts["turns"] += 1
                counts["tools_run"] += ran
                where = f"{name} {route}{' audited' if audited else ''}"
                findings += [(kind, where, turn, detail) for kind, detail in found]
    counts["findings"] = len(findings)
    return counts, findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--adapter", choices=ADAPTERS, help="one adapter (default: all installed)")
    parser.add_argument("--count", action="store_true", help="print how many turns; run nothing")
    parser.add_argument("--summary", action="store_true", help="print the line of counts only")
    options = parser.parse_args(argv)
    if options.count:
        print(json.dumps({"turns": len(list(turns()))}))
        return 0
    logging.disable(logging.CRITICAL)  # the frameworks log each call they turn down
    summary = {}
    for name in [options.adapter] if options.adapter else ADAPTERS:
        try:
            result = run(name)
        except (Exception, SystemExit) as exc:  # noqa: BLE001, an installed framework that does not import
            summary[name] = f"import failed: {exc!r}"
            continue
        if result is None:
            summary[name] = "not installed"
            continue
        summary[name], findings = result
        if not options.summary:
            for kind, where, turn, detail in findings:
                print(f"FINDING {kind}: {where}\n    {turn!a}\n    {detail!a}")
    print(json.dumps(summary))
    if all(result == "not installed" for result in summary.values()):
        print("no adapter's framework is installed here", file=sys.stderr)
        return 2
    bad = [
        r for r in summary.values() if r != "not installed" and (type(r) is str or r["findings"])
    ]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
