"""Offline tests for the worked customer-support example."""

import runpy
from pathlib import Path

from examples.customer_support_agent import (
    ACTIVE_CUSTOMER_ID,
    execute_tool,
    make_support_policy,
)
from recusal.claude_code import decide

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "customer_support_agent.py"


def test_support_policy_allows_active_customer_and_refuses_wrong_customer():
    policy = make_support_policy()

    assert (
        decide(
            "update_record",
            {"id": ACTIVE_CUSTOMER_ID, "changes": {"status": "resolved"}},
            policy,
        )[0]
        == "defer"
    )
    assert (
        decide(
            "update_record",
            {"id": "C2002", "changes": {"status": "suspended"}},
            policy,
        )[0]
        == "deny"
    )


def test_support_policy_checks_email_domain():
    policy = make_support_policy()

    assert decide("send_email", {"to": "customer@outside.test"}, policy)[0] == "deny"
    assert decide("send_email", {"to": "customer@example.com"}, policy)[0] == "defer"


def test_email_tool_is_only_a_simulation():
    assert (
        execute_tool("send_email", {"to": "customer@example.com"})
        == "SIMULATED email to customer@example.com"
    )


def test_runnable_demo_shows_one_allow_and_two_refusals(capsys):
    runpy.run_path(str(EXAMPLE), run_name="__main__")
    output = capsys.readouterr().out

    assert "LOOKUP C1001: Taylor Example" in output
    assert "ALLOW update_record for C1001: status=resolved" in output
    assert output.count("REFUSE ") == 2
    assert "REFUSE update_record:" in output
    assert "REFUSE send_email:" in output


def test_customer_support_page_is_listed_in_both_documentation_indexes():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    docs_readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")

    assert "docs/EXAMPLE-SUPPORT.md" in readme
    assert "[EXAMPLE-SUPPORT](EXAMPLE-SUPPORT.md)" in docs_readme
