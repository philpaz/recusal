"""0.23 design, section 6 (`_internal/recusal-023-design-2026-12-12.md`): the acceptance demo.

The operator's side writes the log (the real AuditLog) and delivers it (recusal.deliver) to
a witness the customer runs (recusal.witness). The customer's side holds only what it
fetched from that witness itself (``latest``) and the history the operator handed over, and
reads each result from recusal.checkpoint without the operator explaining it. Four
histories, then the operator's attempts from the design's adversarial test.

The witness's signature is a stand-in here (the scheme is open for review); what these tests
prove is what the customer can and cannot tell apart from the checkpoint alone."""

import pytest

from recusal.audit import AuditLog, load
from recusal.checkpoint import Checkpoint, disposition, verify_through
from recusal.deliver import DeliveryConflict, deliver
from recusal.evidence import Finding, compute_verdict
from recusal.witness import Witness, WitnessRefusal

PASS = compute_verdict([Finding.ok("ok")])
FAIL = compute_verdict([Finding.fail("rm_rf", severity="CRITICAL", message="refused")])
D = "acme-agents"


def _sign(statement: bytes) -> str:
    return "signed:" + str(len(statement))


class Operator:
    """The gate's log and the delivery step, on the operator's side."""

    def __init__(self, folder, witness):
        self.path = str(folder / "audit.jsonl")
        self.log = AuditLog(self.path)
        self.witness = witness

    def decide(self, verdict, **action):
        return self.log.append(verdict, action={"tool": "Bash", **action})

    def deliver(self):
        return deliver(self.path, D, self.witness)

    def history(self):
        return load(self.path)


def customer_checks(witness, history):
    """The customer: the checkpoint they fetched themselves, and the history they were given."""
    latest = witness.latest(D)
    return verify_through(history, Checkpoint(latest.length, latest.last_hash))


@pytest.fixture
def world(tmp_path):
    witness = Witness(str(tmp_path / "customer-witness"), sign=_sign)
    return Operator(tmp_path, witness), witness


def test_outcome_1_the_history_matching_the_latest_checkpoint_is_verified_through_n(world):
    operator, witness = world
    for i in range(4):
        operator.decide(PASS if i % 2 else FAIL, call=i)
    operator.deliver()
    result = customer_checks(witness, operator.history())
    assert (result.status, result.through, result.unwitnessed) == ("verified", 4, 0)


def test_outcome_2_during_an_outage_the_customer_sees_where_verification_ends(world, tmp_path):
    operator, witness = world
    for i in range(3):
        operator.decide(PASS, call=i)
    operator.deliver()

    class Down(Witness):
        def submit(self, deployment, entries):
            raise ConnectionError("witness unreachable")

    operator.witness = Down(str(tmp_path / "customer-witness"), sign=_sign)
    for i in range(3, 5):
        operator.decide(PASS, call=i)  # the gate keeps deciding
    with pytest.raises(ConnectionError):
        operator.deliver()
    result = customer_checks(witness, operator.history())
    assert (result.status, result.through, result.unwitnessed) == ("verified", 3, 2)
    # what they cannot establish: anything after N
    assert disposition(operator.history(), operator.history()[4]["hash"], 3).status == (
        "not_established"
    )
    # and once the witness is back, the suffix is witnessed
    operator.witness = witness
    operator.deliver()
    assert customer_checks(witness, operator.history()).through == 5


def test_outcome_3_an_older_valid_history_falls_short_of_the_checkpoint(world, tmp_path):
    operator, witness = world
    for i in range(5):
        operator.decide(PASS, call=i)
    operator.deliver()
    older = operator.history()[:3]  # internally valid: today's verify passes it
    result = customer_checks(witness, older)
    # a short history verifies nothing (0.23 sign-off, 4.3): through is 0, the 3 entries
    # held are named in the problem, and no call is judged from it
    assert (result.status, result.through) == ("short", 0)
    assert "3" in result.problems[0] and "5" in result.problems[0]
    assert disposition(older, older[0]["hash"], result).status == "not_established"


def test_outcome_4_a_permit_and_its_correction_across_the_checkpoint(world):
    operator, witness = world
    permit = operator.decide(PASS, call="deploy")
    operator.deliver()  # the checkpoint ends at the permit
    operator.decide(
        FAIL, decision="deny", supersedes_seq=permit["seq"], supersedes_hash=permit["hash"]
    )  # the correction is local only
    history = operator.history()
    result = customer_checks(witness, history)
    assert (result.status, result.through, result.unwitnessed) == ("verified", 1, 1)
    found = disposition(history, permit["hash"], result.through)
    assert found.status == "provisional"  # never "verified approval"
    operator.deliver()
    result = customer_checks(witness, operator.history())
    assert disposition(operator.history(), permit["hash"], result.through).status == "superseded"


# the design's adversarial test of the operator boundary


def test_a_forged_or_rewritten_witnessed_entry_is_a_conflict(world, tmp_path):
    operator, witness = world
    for i in range(3):
        operator.decide(FAIL, call=i)
    operator.deliver()
    forged_folder = tmp_path / "forged"
    forged_folder.mkdir()
    forger = Operator(forged_folder, witness)
    for i in range(3):
        forger.decide(PASS, call=i)  # a whole chain recomputed: every hash valid
    assert customer_checks(witness, forger.history()).status == "conflict"
    # delivery refuses to send it; a forger submitting to the witness directly is refused,
    # and the witness keeps the attempt
    with pytest.raises(DeliveryConflict):
        forger.deliver()
    with pytest.raises(WitnessRefusal):
        witness.submit(D, forger.history())
    assert [r["reason"] for r in witness.refusals(D)] == ["does not extend"]


def test_holding_back_shows_as_a_growing_unwitnessed_suffix(world):
    operator, witness = world
    operator.decide(PASS, call=0)
    operator.deliver()
    for i in range(1, 6):
        operator.decide(PASS, call=i)  # never delivered
    result = customer_checks(witness, operator.history())
    assert (result.through, result.unwitnessed) == (1, 5)


def test_an_event_never_appended_is_not_detectable_the_stated_limit(world):
    # the operator lets a call run and never records it: no checkpoint saw it, so the
    # customer's check passes; this is the limit the design states, asserted so that a
    # change claiming otherwise must change this test too
    operator, witness = world
    operator.decide(PASS, call="recorded")
    operator.deliver()
    assert customer_checks(witness, operator.history()).status == "verified"
