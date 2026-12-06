"""Recipe 27: refuse one call that would change too many records.

Run: python examples/bulk_change_policy.py

The policy counts the records that a single call names, not the calls made. Use
recipe 7 (action_budget) to count how many actions an agent takes; the two work
together. A clean result defers to the host's existing permissions.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from recusal import Finding, decide


def make_bulk_limit(tools, limit=25):
    """Limit the list each named tool may change in one call.

    ``tools`` maps a tool name to the argument that holds its list of record ids,
    for example ``{"delete_records": "ids", "update_records": "ids"}``.
    """
    if type(limit) is not int or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    if not isinstance(tools, dict) or not tools:
        raise ValueError("tools must be a non-empty mapping of tool name to argument name")
    for name, argument in tools.items():
        if not isinstance(name, str) or not isinstance(argument, str):
            raise ValueError("tool and argument names must be strings")
    limited = dict(tools)

    def policy(tool_name, tool_input):
        if not isinstance(tool_name, str) or tool_name not in limited:
            return []
        value = tool_input.get(limited[tool_name]) if isinstance(tool_input, dict) else None
        if not isinstance(value, list) or not value:
            return [
                Finding.fail(
                    "bulk_unreadable",
                    severity="CRITICAL",
                    message=(
                        f"{tool_name} does not name a non-empty list of records; "
                        "the policy cannot tell how many would change"
                    ),
                )
            ]
        if len(value) > limit:
            return [
                Finding.fail(
                    "bulk_limit",
                    severity="ERROR",
                    message=(
                        f"{tool_name} names {len(value)} records; the limit is {limit} "
                        "per call, so propose fewer records"
                    ),
                    count=len(value),
                    limit=limit,
                )
            ]
        return []

    return policy


def main():
    policy = make_bulk_limit(tools={"delete_records": "ids", "update_records": "ids"}, limit=2)
    for name, tool_input in (
        ("two records", {"ids": ["R1", "R2"]}),
        ("three records", {"ids": ["R1", "R2", "R3"]}),
        ("all records", {"ids": "all"}),
        ("unrelated tool", {"query": "x"}),
    ):
        tool = "search_records" if name == "unrelated tool" else "delete_records"
        decision, _reason = decide(tool, tool_input, policy)
        print(f"{name}: {decision}")


if __name__ == "__main__":
    main()
