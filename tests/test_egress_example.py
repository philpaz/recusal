"""Literal destination boundaries of the cookbook example; no requests are sent."""

import runpy
from pathlib import Path

import pytest

from recusal import compute_verdict

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "egress_allowlist.py"
make_policy = runpy.run_path(str(EXAMPLE))["make_egress_allowlist"]


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("send_email", {"to": "person@example.com"}),
        ("send_email", {"to": "person@sub.example.com"}),
        ("http_post", {"url": "https://EXAMPLE.COM/path?q=1"}),
        ("webhook", {"url": "http://api.example.com:8080/path"}),
        (
            "send_email",
            {
                "to": "person@example.com",
                "cc": "ops@example.com",
                "bcc": "audit@sub.example.com",
                "reply_to": "me@example.com",
            },
        ),
    ],
)
def test_allowed_destinations_defer(tool, arguments):
    assert make_policy({"example.com"})(tool, arguments) == []


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("send_email", {"to": "person@evil-example.com"}),
        ("send_email", {"to": "attacker@evil.com"}),
        ("send_email", {"to": "a@evil.com,b@example.com"}),
        ("send_email", {"to": "@example.com"}),
        ("webhook", {"url": "https://example.com.evil.com/"}),
        ("webhook", {"url": "https://example.com@evil.com/"}),
        ("http_post", {"url": "https://evil-example.com/"}),
        ("http_post", {"url": "https://[invalid"}),
        ("http_post", {"url": "file://example.com/file"}),
        ("http_post", {"to": "safe@example.com", "url": "https://evil.com/"}),
        ("http_post", {"url": None}),
        ("send_email", {}),
        # Parser differentials (#28): urlparse sees example.com, a WHATWG client evil.com.
        ("http_post", {"url": "https://evil.com\\@example.com/"}),
        ("webhook", {"url": "https:\\\\evil.com\\@example.com/"}),
        ("http_post", {"url": "https://user:pw@example.com/"}),
        ("http_post", {"url": "https://example.com%2F@evil.com/"}),
        # A backslash with no userinfo: urlparse reads a host ending in example.com.
        ("http_post", {"url": "https://evil.test\\.example.com/"}),
        # Every recipient field is governed, not only `to`.
        ("send_email", {"to": "a@example.com", "cc": "x@evil.com"}),
        ("send_email", {"to": "a@example.com", "bcc": "x@evil.com"}),
        ("send_email", {"to": "a@example.com", "reply_to": "x@evil.com"}),
        ("send_email", {"to": "a@example.com", "cc": "a@example.com,x@evil.com"}),
        ("send_email", {"to": "a@example.com", "bcc": ["x@evil.com"]}),
        ("send_email", {"to": "a@example.com", "cc": None}),
        ("send_email", {"cc": "a@example.com"}),
    ],
)
def test_disallowed_or_missing_destinations_refuse(tool, arguments):
    findings = make_policy({"example.com"})(tool, arguments)
    assert compute_verdict(findings).refused
    assert findings[0].check == "egress_allowlist"


def test_runtime_built_destination_is_not_inspected():
    # No shell is launched; checking the literal tool envelope is the whole boundary.
    assert make_policy({"example.com"})("Bash", {"command": "python send.py"}) == []


def test_runnable_demo_states_its_boundary(capsys):
    runpy.run_path(str(EXAMPLE), run_name="__main__")
    output = capsys.readouterr().out
    assert "lookalike host: DENY" in output
    assert "allowed email: DEFER" in output
    assert "NOT INSPECTED" in output
