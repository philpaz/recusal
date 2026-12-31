"""Which of the two failed tool calls actually refunded the order?

Install the same Python 3.10+ dependencies as langgraph_gate.py, then run
python examples/langgraph_receipts.py. All orders are synthetic. The demo
uses a temporary SQLite database and needs no service or model key.

The policy defers to the host for a small refund and denies a large one.
The host permits the small refunds. One raises a timeout after committing.
Both the denied call and the timeout produce an error ToolMessage. Look up
the matching row in the shop before deciding what to tell the caller.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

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


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        print(json.dumps(run_orders(Path(folder))))
