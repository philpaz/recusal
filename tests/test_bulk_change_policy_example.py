"""Recipe 27: one call may not change more records than the limit allows."""

import pytest

from examples.bulk_change_policy import make_bulk_limit
from recusal import Decision, compute_verdict
from recusal.claude_code import decide

TOOLS = {"delete_records": "ids", "update_records": "ids"}


@pytest.mark.parametrize(
    ("ids", "expected"),
    [
        (["R1"], Decision.PASS),
        (["R1", "R2"], Decision.PASS),
        (["R1", "R2", "R3"], Decision.RETRY),
        (["R1", "R2", "R3", "R4"], Decision.RETRY),
    ],
)
def test_list_at_under_and_over_the_limit(ids, expected):
    policy = make_bulk_limit(tools=TOOLS, limit=2)
    verdict = compute_verdict(policy("delete_records", {"ids": ids}))
    assert verdict.decision is expected
    if expected is Decision.PASS:
        assert decide("delete_records", {"ids": ids}, policy)[0] == "defer"
    else:
        assert verdict.retryable
        assert decide("delete_records", {"ids": ids}, policy)[0] == "deny"


def test_over_limit_message_names_the_limit():
    findings = make_bulk_limit(tools=TOOLS, limit=25)(
        "update_records", {"ids": [str(i) for i in range(26)]}
    )
    assert findings[0].check == "bulk_limit"
    assert "the limit is 25" in findings[0].message
    assert findings[0].context == {"count": 26, "limit": 25}


@pytest.mark.parametrize(
    "tool_input",
    [
        {},
        {"ids": []},
        {"ids": "all"},
        {"ids": "*"},
        {"ids": None},
        {"ids": 7},
        {"ids": {"R1": True}},
        {"ids": ("R1",)},
    ],
)
def test_unreadable_list_is_refused(tool_input):
    policy = make_bulk_limit(tools=TOOLS, limit=25)
    findings = policy("delete_records", tool_input)
    assert compute_verdict(findings).refused
    assert findings[0].check == "bulk_unreadable"
    decision, reason = decide("delete_records", tool_input, policy)
    assert decision == "deny"
    assert "cannot tell how many would change" in reason


def test_other_tools_defer_to_host_permissions():
    policy = make_bulk_limit(tools=TOOLS, limit=25)
    assert policy("search_records", {"ids": "all"}) == []
    assert decide("search_records", {"ids": "all"}, policy)[0] == "defer"


@pytest.mark.parametrize("limit", [-1, 2.5, True, "25"])
def test_invalid_limit_is_rejected(limit):
    with pytest.raises(ValueError):
        make_bulk_limit(tools=TOOLS, limit=limit)
