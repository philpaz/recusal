"""
Recusal, separation-of-powers governance for AI agents.

A judge recuses themselves from a case they can't impartially decide. The same
principle governs autonomous agents: the thing that *generates* the work must
never be the thing that *certifies* it. Recusal is that independent authority -
you collect evidence, it adjudicates deterministically into PASS / RETRY / FAIL,
and it can **refuse to certify**. No model call in the decision path. Zero
dependencies. The same normalized evidence and policy inputs, under the same
recusal version, produce the same verdict.

The spine is the evidence contract (see ``evidence`` and docs/EVIDENCE.md):

    Finding   one observation about the work.
    Verdict   the decision those findings add up to.

Everything hangs off it:

- ``evidence``, ``Finding`` / ``Verdict`` / ``Severity`` / ``Decision`` and
                 ``compute_verdict(findings)`` (the typed core), plus the named
                 empty-evidence semantics ``evaluate_policy`` (empty = no
                 objection, PASS) and ``certify_evidence`` (empty = refuse).
- ``checks``, built-in deterministic checks that turn raw data into Findings.
- ``decide``, the neutral evaluator every runtime's gate calls: one policy call, one
                 verdict fold, one audit-record path. ``recusal.claude_code.decide`` is the
                 same function.
- ``claude``, drop the gate in front of a Claude agent's tool calls so it can
                 refuse *before* a tool runs.
- ``gates``, staged release checkpoints (G0-G8) rolled into release evidence.

The constitution it encodes: **builders cannot grade their own work** ;
deterministic before AI ; the judge owns evidence, not progression ; no shadow
authority. (See CONSTITUTION.md.)

Zero runtime dependencies, standard library only.
"""

from ._adjudicate import ErrorEvent, operator_error_handler
from .audit import AuditFramingError, AuditIntegrityError, AuditLog, AuditSink, verify
from .authorization import (
    ActionRequest,
    AuthorizationContext,
    AuthorizationDecision,
    Constraints,
    DecisionReceipt,
    Supplied,
    certify_authorization,
)
from .classify import (
    DEFAULT_TAXONOMY,
    Classification,
    FailureClass,
    classify_failure,
    classify_verdict,
)
from .claude_code import Policy, decide
from .evidence import (
    Decision,
    Finding,
    RuleSeverity,
    Severity,
    Verdict,
    certify_evidence,
    compute_verdict,
    evaluate_policy,
)
from .gates import GateAdjudicator, GateResult, ReleaseEvidence

__all__ = [
    "Severity",
    "RuleSeverity",
    "Finding",
    "Verdict",
    "Decision",
    "compute_verdict",
    "evaluate_policy",
    "certify_evidence",
    "ActionRequest",
    "AuthorizationContext",
    "AuthorizationDecision",
    "Constraints",
    "DecisionReceipt",
    "Supplied",
    "certify_authorization",
    "decide",
    "Policy",
    "GateAdjudicator",
    "GateResult",
    "ReleaseEvidence",
    "AuditLog",
    "AuditSink",
    "AuditFramingError",
    "AuditIntegrityError",
    "verify",
    "classify_failure",
    "classify_verdict",
    "FailureClass",
    "Classification",
    "DEFAULT_TAXONOMY",
    "ErrorEvent",
    "operator_error_handler",
]

__version__ = "0.23.1"
