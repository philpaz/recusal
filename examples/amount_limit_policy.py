"""Recipe 26: require a person to approve refunds or payments above a limit.

Run: python examples/amount_limit_policy.py

Amounts are whole cents. The policy judges one tool call at a time; a clean
result defers to the host's existing permissions and does not authorize payment.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recusal import Finding, decide


def make_amount_limit(tool="refund", field="amount_cents", limit=10_000):
    """Require human approval when one named tool call exceeds a cents limit."""
    if not isinstance(tool, str) or not tool:
        raise ValueError("tool must be a non-empty string")
    if not isinstance(field, str) or not field:
        raise ValueError("field must be a non-empty string")
    if type(limit) is not int or limit <= 0:
        raise ValueError("limit must be a positive whole number of cents")

    def policy(tool_name, tool_input):
        if tool_name != tool:
            return []

        amount = tool_input.get(field) if isinstance(tool_input, dict) else None
        if type(amount) is not int or amount <= 0:
            return [
                Finding.fail(
                    "amount_unreadable",
                    severity="CRITICAL",
                    message=(
                        f"{tool} amount must be a positive whole number of cents; "
                        "the amount cannot be verified, so a person must approve it"
                    ),
                )
            ]

        if amount > limit:
            return [
                Finding.fail(
                    "amount_limit",
                    severity="CRITICAL",
                    message=(
                        f"{tool} amount {amount} cents exceeds the {limit}-cent limit; "
                        "a person must approve it"
                    ),
                    amount_cents=amount,
                    limit_cents=limit,
                )
            ]
        return []

    return policy


def main():
    policy = make_amount_limit(limit=10_000)
    for label, tool, tool_input in (
        ("at limit", "refund", {"amount_cents": 10_000}),
        ("over limit", "refund", {"amount_cents": 10_001}),
        ("unreadable", "refund", {"amount_cents": "100"}),
        ("other tool", "search_records", {"query": "recent refunds"}),
    ):
        decision, _reason = decide(tool, tool_input, policy)
        print(f"{label}: {decision}")


if __name__ == "__main__":
    main()
