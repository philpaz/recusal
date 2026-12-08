"""Recipe 26: refund and payment amounts must be readable and within limit."""

import pytest

from examples.amount_limit_policy import make_amount_limit
from recusal import Decision, compute_verdict
from recusal.claude_code import decide


@pytest.mark.parametrize(
    ("amount", "expected"),
    [
        (1, Decision.PASS),
        (9_999, Decision.PASS),
        (10_000, Decision.PASS),
        (10_001, Decision.FAIL),
    ],
)
def test_amount_limit_boundary(amount, expected):
    findings = make_amount_limit()("refund", {"amount_cents": amount})
    assert compute_verdict(findings).decision is expected
    decision, _ = decide("refund", {"amount_cents": amount}, make_amount_limit())
    assert decision == ("defer" if expected is Decision.PASS else "deny")


@pytest.mark.parametrize("amount", [None, "100", True, 1.5, 0, -1])
def test_unreadable_amount_requires_human_approval(amount):
    findings = make_amount_limit()("refund", {"amount_cents": amount})
    assert compute_verdict(findings).decision is Decision.FAIL
    assert findings[0].check == "amount_unreadable"
    assert "person must approve" in findings[0].message


def test_missing_amount_requires_human_approval():
    findings = make_amount_limit()("refund", {})
    assert compute_verdict(findings).decision is Decision.FAIL
    assert findings[0].check == "amount_unreadable"


def test_non_mapping_tool_input_requires_human_approval():
    findings = make_amount_limit()("refund", None)
    assert compute_verdict(findings).decision is Decision.FAIL
    assert findings[0].check == "amount_unreadable"


def test_over_limit_message_requires_a_person():
    findings = make_amount_limit(limit=10_000)("refund", {"amount_cents": 10_001})
    assert findings[0].check == "amount_limit"
    assert "a person must approve it" in findings[0].message
    assert findings[0].context == {"amount_cents": 10_001, "limit_cents": 10_000}


def test_other_tools_defer_even_with_unreadable_amount():
    policy = make_amount_limit()
    assert policy("search_records", {"amount_cents": "not money"}) == []
    assert decide("search_records", {"amount_cents": "not money"}, policy)[0] == "defer"


@pytest.mark.parametrize(
    ("tool", "field", "limit"),
    [
        ("", "amount_cents", 100),
        ("refund", "", 100),
        ("refund", "amount_cents", True),
        ("refund", "amount_cents", 1.5),
        ("refund", "amount_cents", 0),
        ("refund", "amount_cents", -1),
    ],
)
def test_configuration_must_be_explicit_and_whole_cents(tool, field, limit):
    with pytest.raises(ValueError):
        make_amount_limit(tool=tool, field=field, limit=limit)
