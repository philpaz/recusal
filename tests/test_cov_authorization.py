"""Receipt refusals of ``recusal.authorization`` left unproven by the main suites.

A decision receipt is only worth its digest if every malformed or inconsistent body
is named by :func:`validate_receipt_body` and refused by :class:`DecisionReceipt`.
Each test below alters one part of a well-formed receipt and asserts the specific
problem is reported (or the construction raises), never that the body passes; a
body that drops a built-in finding is reported, not crashed on.
"""

import copy
import json

import pytest

from recusal.authorization import (
    ActionRequest,
    AuthorizationContext,
    Constraints,
    DecisionReceipt,
    FrozenMapping,
    Supplied,
    certify_authorization,
    run_checks,
    validate_receipt_body,
)

NOW = "2026-08-26T19:00:00+00:00"


def _request():
    return ActionRequest(
        principal="agent:invoice-assistant",
        tool="crm.update_record",
        operation="update",
        resource="customer:456",
        arguments={"status": "resolved"},
        nonce="n-002",
    )


def _context(**overrides):
    base = dict(
        trusted_principals=Supplied({"agent:invoice-assistant": "svc:invoice"}, "operator_config"),
        active_subject=Supplied("customer:456", "session_store"),
        allowed_operations=Supplied({"crm.update_record": ["update"]}, "grant"),
        constraints=Supplied(
            Constraints(fields=("status",), max_calls=3, expires_at="2026-08-26T20:00:00+00:00"),
            "grant",
        ),
        now=Supplied(NOW, "adopter_clock"),
        calls_so_far=Supplied(1, "adopter_counter"),
        used_nonces=Supplied(["n-001"], "nonce_store"),
        approval=Supplied({"policy_version": "v3"}, "grant"),
        policy_version=Supplied("v3", "operator_config"),
    )
    base.update(overrides)
    return AuthorizationContext(**base)


def _receipt(**overrides):
    return DecisionReceipt.build(certify_authorization(_request(), _context(**overrides)))


def _body():
    return copy.deepcopy(_receipt().body)


def test_the_unaltered_body_has_no_problems():
    assert validate_receipt_body(_body()) == []


def _set_finding(field, value):
    def mutate(body):
        body["findings"][0][field] = value

    return mutate


@pytest.mark.parametrize(
    "mutate, problem",
    [
        pytest.param(
            lambda b: b.update(findings="all passed"), "findings is not a list", id="not-list"
        ),
        pytest.param(
            _set_finding("check", ""), "findings[0].check is not a nonempty string", id="check"
        ),
        pytest.param(
            _set_finding("severity", "LOUD"), "findings[0].severity is not a severity", id="sev"
        ),
        pytest.param(_set_finding("message", 5), "findings[0].message is not a string", id="msg"),
        pytest.param(
            _set_finding("passed", "yes"), "findings[0].passed is not a boolean", id="passed-str"
        ),
        pytest.param(
            _set_finding("context", []), "findings[0].context is not an object", id="context-list"
        ),
        pytest.param(
            lambda b: b.update(recusal_version=""),
            "recusal_version is not a nonempty string",
            id="recusal-version-empty",
        ),
        pytest.param(
            _set_finding("context", {"n": float("inf")}),
            "findings[0].context.n: inf is not a finite JSON number",
            id="context-inf",
        ),
        pytest.param(
            lambda b: b.update(receipt_version=True), "receipt_version is not 1", id="version-bool"
        ),
        pytest.param(
            lambda b: b.update(receipt_version=2), "receipt_version is not 1", id="version-2"
        ),
        pytest.param(
            lambda b: b.update(required="principal"),
            "required is not a list of names",
            id="required-str",
        ),
        pytest.param(
            lambda b: b.update(principal="svc:someone-else"),
            "principal does not match the principal finding",
            id="principal",
        ),
    ],
)
def test_a_malformed_or_inconsistent_body_names_its_problem(mutate, problem):
    body = _body()
    mutate(body)
    assert problem in validate_receipt_body(body)


def test_a_body_outside_the_json_domain_is_named():
    body = _body()
    # not a finding record (so not rebuilt), but still part of the body to serialize
    body["findings"].append({"weight": float("nan")})
    problems = validate_receipt_body(body)
    assert any(p.startswith("body is outside the JSON domain") for p in problems)


@pytest.mark.parametrize("dimension", ["principal", "policy_binding"])
def test_a_body_missing_a_built_in_finding_is_named_not_a_crash(dimension):
    # the metadata reconciliation reads the principal and policy findings; a body that
    # dropped one must still come back as a named problem, never an exception
    body = _body()
    body["findings"] = [f for f in body["findings"] if f["check"] != "authorization." + dimension]
    problems = validate_receipt_body(body)
    assert f"built-in dimension {dimension!r} must appear exactly once" in problems


def test_a_receipt_refuses_a_body_that_is_not_frozen():
    receipt = _receipt()
    with pytest.raises(ValueError, match="body must be a FrozenMapping"):
        DecisionReceipt(receipt.body, receipt.digest)


def test_a_receipt_refuses_a_malformed_digest():
    receipt = _receipt()
    assert isinstance(receipt.frozen_body, FrozenMapping)
    with pytest.raises(ValueError, match="receipt digest is not a 64-character"):
        DecisionReceipt(receipt.frozen_body, receipt.digest.upper())


def test_a_receipt_document_whose_body_is_not_an_object_is_refused():
    text = json.dumps({"body": ["not", "an", "object"], "digest": "0" * 64})
    with pytest.raises(ValueError, match="body is not an object"):
        DecisionReceipt.from_json(text)


# --- the built-in checks refuse evidence of the wrong kind ------------------------------


def _by_dimension(request, context):
    return {f.check.split(".", 1)[1]: f for f in run_checks(request, context)}


@pytest.mark.parametrize("dimension", ["arguments", "expiry", "budget"])
def test_constraints_evidence_that_is_not_a_constraints_refuses(dimension):
    context = _context(constraints=Supplied({"max_calls": 3}, "grant"))
    finding = _by_dimension(_request(), context)[dimension]
    assert finding.passed is False
    assert finding.message == "constraints evidence is not a Constraints"


@pytest.mark.parametrize("dimension", ["policy_binding", "manifest_binding"])
def test_approval_evidence_that_is_not_a_mapping_refuses(dimension):
    context = _context(approval=Supplied(["v3"], "grant"))
    finding = _by_dimension(_request(), context)[dimension]
    assert finding.passed is False
    assert finding.message == "approval evidence is not a mapping"


def test_an_approval_naming_no_policy_version_refuses():
    context = _context(approval=Supplied({"policy_version": ""}, "grant"))
    finding = _by_dimension(_request(), context)["policy_binding"]
    assert finding.passed is False
    assert finding.message == "approval names no policy_version"


def test_an_action_without_a_resource_cannot_be_bound_to_the_subject():
    request = ActionRequest(
        principal="agent:invoice-assistant",
        tool="crm.update_record",
        operation="update",
        arguments={"status": "resolved"},
        nonce="n-002",
    )
    finding = _by_dimension(request, _context())["subject"]
    assert finding.passed is False
    assert "names no resource" in finding.message


def test_a_clock_reading_that_is_not_a_string_refuses_expiry():
    finding = _by_dimension(_request(), _context(now=Supplied(1788000000, "clock")))["expiry"]
    assert finding.passed is False
    assert finding.message == "now is not a timezone-aware ISO 8601 instant"


def test_certify_authorization_refuses_a_context_of_the_wrong_type():
    with pytest.raises(ValueError, match="context must be an AuthorizationContext"):
        certify_authorization(_request(), {"trusted_principals": {}})
