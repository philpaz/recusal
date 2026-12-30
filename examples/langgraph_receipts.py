"""Which of the two failed tool calls actually refunded the order?

Install the same Python 3.10+ dependencies as langgraph_gate.py, then run
python examples/langgraph_receipts.py. All orders are synthetic. The default
run uses a temporary SQLite database and needs no service or model key.

The policy defers to the host for a small refund and denies a large one.
The host permits the small refunds. One raises a timeout after committing.
Both the denied call and the timeout produce an error ToolMessage. Look up
the matching row in the shop before deciding what to tell the caller.

Optional: to compare the same three outcomes from a second process, start
a disposable local Hexagon control plane and install its Python SDK (0.2.0,
https://github.com/NexusFox88/Hexagon/blob/sdk-v0.2.0/docs/agent-sdk.md).
Run with --record, then pass the printed ID to --read. Only the case labels
and outcomes go into the recording. Reading it never invokes the graph.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def run_orders(folder: Path):
    # Reuse the scripted graph and its checks for optional dependencies.
    from examples.amount_limit_policy import make_amount_limit
    from examples.langgraph_audit import audited_tool_node
    from examples.langgraph_gate import run_in_graph, tool
    from recusal.audit import AuditLog

    store = folder / "shop.db"
    with closing(sqlite3.connect(store)) as db:
        db.execute("CREATE TABLE refunds (order_id TEXT PRIMARY KEY, cents INTEGER)")

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order in the test shop."""
        with closing(sqlite3.connect(store)) as shop, shop:
            shop.execute("INSERT INTO refunds VALUES (?, ?)", (order_id, amount_cents))
        if order_id == "late":
            raise TimeoutError("response lost after commit")
        return "done"

    log = AuditLog(path=str(folder / "audit.jsonl"))
    node = audited_tool_node([refund], make_amount_limit(), log, handle_tool_errors=True)
    orders = [("normal", 2500), ("over_limit", 10001), ("late", 2500)]
    calls = [
        {
            "name": "refund",
            "args": {"order_id": key, "amount_cents": cents},
            "id": key,
            "type": "tool_call",
        }
        for key, cents in orders
    ]
    messages = run_in_graph(node, calls)
    # Calls can finish in any order. Join by the call ID, never by row position.
    decisions = {e["action"]["tool_use_id"]: e["action"]["decision"] for e in log.entries}
    replies = {m.tool_call_id: m.status for m in messages}
    with closing(sqlite3.connect(store)) as db:
        rows = dict(db.execute("SELECT order_id, cents FROM refunds"))
    return [
        {
            "case": key,
            "decision": decisions[key],
            "reply": replies[key],
            "committed": rows.get(key) == cents,
        }
        for key, cents in orders
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true", help="save the outcomes in local Hexagon")
    mode.add_argument("--read", metavar="RUN", help="show the saved outcomes without running tools")
    args = parser.parse_args()
    if args.record or args.read is not None:
        try:
            from hexagon import Hexagon
        except ImportError:
            sys.exit("Recording and reading need the optional Hexagon Python SDK 0.2.0.")
        try:
            client = Hexagon.local()
        except RuntimeError:
            sys.exit("Start the local Hexagon control plane before recording or reading.")
        if args.read is not None:
            run = client.external_run(args.read)
            if run["executor"] != "refund-demo" or run["state"] != "completed":
                sys.exit("Expected a completed refund demo.")
            events = client.external_events(args.read)["events"]
            rows = [e["data"] for e in events if e["type"] == "refund.outcome"]
            if len(rows) != 3:
                sys.exit("Incomplete demo.")
            print(json.dumps(rows))
            return
    with TemporaryDirectory() as folder:
        rows = run_orders(Path(folder))
    if args.record:
        # Store only the summary. A completed recording can contain a denial.
        job = client.track("refund-demo", uuid4().hex)
        job.claim()
        for row in rows:
            job.emit(row["case"], "refund.outcome", row)
        job.finish()
        print(job.id)
    else:
        print(json.dumps(rows))


if __name__ == "__main__":
    main()
