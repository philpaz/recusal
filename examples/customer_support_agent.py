"""A small, offline customer-support tool loop guarded by Recusal.

Run from the repository root:
    python examples/customer_support_agent.py

Customer records are in memory and email is simulated. No real customer data,
database, network request, or email service is used.
"""

import os
import sys
from collections.abc import Callable, Iterable
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from examples.egress_allowlist import make_egress_allowlist  # noqa: E402
from examples.subject_guard import make_subject_guard  # noqa: E402
from recusal import Finding  # noqa: E402
from recusal.claude_code import decide  # noqa: E402

ACTIVE_CUSTOMER_ID = "C1001"
ALLOWED_EMAIL_DOMAINS = frozenset({"example.com"})

# Synthetic records only. A real application would obtain these through its own
# authenticated data-access layer and would enforce authorization there as well.
CUSTOMERS: dict[str, dict[str, Any]] = {
    "C1001": {"id": "C1001", "name": "Taylor Example", "status": "open"},
    "C2002": {"id": "C2002", "name": "Morgan Example", "status": "open"},
}

ToolInput = dict[str, Any]
Policy = Callable[[str, ToolInput], list[Finding]]


def make_support_policy(
    active_customer_id: str = ACTIVE_CUSTOMER_ID,
    allowed_domains: Iterable[str] = ALLOWED_EMAIL_DOMAINS,
) -> Policy:
    """Compose the existing wrong-subject and egress policies."""
    subject_guard = make_subject_guard(active_customer_id)
    egress_guard = make_egress_allowlist(allowed_domains)

    def support_policy(tool_name: str, tool_input: ToolInput) -> list[Finding]:
        return subject_guard(tool_name, tool_input) + egress_guard(tool_name, tool_input)

    return support_policy


def execute_tool(tool_name: str, tool_input: ToolInput) -> Any:
    """Run a local demonstration tool; email is always simulated."""
    if tool_name == "lookup_customer":
        return CUSTOMERS.get(tool_input.get("id"))

    if tool_name == "update_record":
        customer = CUSTOMERS.get(tool_input.get("id"))
        changes = tool_input.get("changes")
        if customer is None:
            return None
        if not isinstance(changes, dict):
            raise ValueError("changes must be a dictionary")
        customer.update(changes)
        return customer

    if tool_name == "send_email":
        recipient = tool_input.get("to")
        if not isinstance(recipient, str) or not recipient.strip():
            raise ValueError("send_email requires one recipient")
        return f"SIMULATED email to {recipient}"

    raise ValueError(f"Unknown tool: {tool_name}")


def run_tool(tool_name: str, tool_input: ToolInput, policy: Policy) -> Any:
    """Ask Recusal first; the demo host runs a call only when Recusal defers."""
    decision, reason = decide(tool_name, tool_input, policy)
    if decision != "defer":
        print(f"REFUSE {tool_name}: Recusal refused this call")
        print(f"  Reason: {reason}")
        return None

    # Recusal's clean result is DEFER, not an authorization grant. This small
    # demonstration host chooses to allow the call after Recusal defers. A real
    # application must still apply its own user, role, and business permissions.
    return execute_tool(tool_name, tool_input)


ToolCall = tuple[str, ToolInput]


def run_support_agent(proposed_calls: Iterable[ToolCall], policy: Policy) -> list[Any]:
    """Run scripted proposals through the gate before dispatching each tool."""
    results = []
    for tool_name, tool_input in proposed_calls:
        result = run_tool(tool_name, tool_input, policy)
        results.append(result)

        if result is None:
            continue
        if tool_name == "lookup_customer":
            print(f"LOOKUP {result['id']}: {result['name']}")
        elif tool_name == "update_record":
            print(f"ALLOW update_record for {result['id']}: status={result['status']}")
        elif tool_name == "send_email":
            print(result)

    return results


def main() -> None:
    policy = make_support_policy()
    proposed_calls = [
        ("lookup_customer", {"id": ACTIVE_CUSTOMER_ID}),
        (
            "update_record",
            {"id": ACTIVE_CUSTOMER_ID, "changes": {"status": "resolved"}},
        ),
        # This write targets a synthetic record, but not the active subject.
        ("update_record", {"id": "C2002", "changes": {"status": "suspended"}}),
        # This domain is outside the allowlist, so the email tool will not run.
        (
            "send_email",
            {
                "to": "customer@outside.test",
                "subject": "Your support request",
                "body": "We have an update on your request.",
            },
        ),
    ]
    run_support_agent(proposed_calls, policy)


if __name__ == "__main__":
    main()
