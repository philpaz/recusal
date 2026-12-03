"""
What the model proposed, what the framework prepared, and what the policy judged.

The model asks for a refund and leaves out the amount. The tool's default is 500, so 500 is
what LlamaIndex would run. The same policy is asked twice: about the proposal as the model wrote
it, and by ``recusal-llamaindex`` about the call that would run.

No model, API key or network is used: the model is scripted and the refund only records.

Run after installing:
    pip install llama-index-core==0.14.25
    python examples/llamaindex_prepared_call.py
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Says which Python and LlamaIndex it needs, and finds the adapter in a checkout.
from examples.llamaindex_gate import FunctionTool, gated_tool, run_agent  # noqa: E402
from recusal import Finding  # noqa: E402

PROPOSED = {"order": "A-17"}
JUDGED: list[dict[str, Any]] = []
REFUNDED: list[tuple[str, int]] = []


def refund(order: str, amount: int = 500) -> str:
    """Refund an order."""
    REFUNDED.append((order, amount))
    return "refunded"


def policy(tool_name: str, args: dict[str, Any]) -> list[Finding]:
    """Refunds over 100 need a person."""
    JUDGED.append(dict(args))
    if args.get("amount", 0) > 100:
        return [
            Finding.fail("refund_limit", severity="CRITICAL", message="over 100 needs a person")
        ]
    return []


def by_hand() -> None:
    """Ask the policy about the proposal, then let the agent run the tool."""
    if not policy("refund", PROPOSED):
        tool = FunctionTool.from_defaults(fn=refund)
        asyncio.run(run_agent([("refund", PROPOSED, "call-1")], [tool]))


def with_the_gate() -> None:
    """Give the agent the gated tool."""
    tool = gated_tool(FunctionTool.from_defaults(fn=refund), policy)
    asyncio.run(run_agent([("refund", PROPOSED, "call-1")], [tool]))


def main() -> int:
    print("model proposed:", PROPOSED)
    for title, run in (("checked by hand", by_hand), ("with recusal-llamaindex", with_the_gate)):
        JUDGED.clear()
        REFUNDED.clear()
        run()
        print(f"\n{title}\n  policy judged: {JUDGED[0]}\n  refunded:      {REFUNDED or 'nothing'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
