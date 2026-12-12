"""Recipe 10: composition is deterministic, conservative and fail-closed."""

import copy
from itertools import permutations

import pytest

from examples.composed_policies import ComposedPolicy, compose_policies, make_policy
from recusal import Decision, Finding, Severity, compute_verdict
from recusal.claude_code import decide


def _passed(_name, _input):
    return [Finding.ok("checked", severity="WARNING")]


def _recoverable(_name, _input):
    return [Finding.fail("needs_revision", severity="ERROR")]


def _critical(_name, _input):
    return [Finding.fail("unsafe_action", severity="CRITICAL")]


def test_worst_severity_dominates_even_with_passing_checks():
    evidence = compose_policies(_passed, _recoverable, _critical)("Read", {})
    verdict = compute_verdict(evidence)
    assert verdict.decision is Decision.FAIL
    assert verdict.highest_severity is Severity.CRITICAL
    assert [finding.check for finding in verdict.failures] == ["unsafe_action"]


def test_clean_read_defers_to_normal_host_permissions(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy = make_policy(workspace)
    decision, _ = decide("Read", {"file_path": str(workspace / "notes.txt")}, policy)
    assert decision == "defer"
    assert compute_verdict(policy("Read", {})).decision is Decision.PASS


def test_existing_policies_all_refuse_their_own_risky_inputs(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy = make_policy(workspace, {"example.com"})
    cases = (
        ("Bash", {"command": "rm -rf /"}),
        ("Write", {"file_path": str(tmp_path / "outside.txt")}),
        ("http_post", {"url": "https://evil.example/events"}),
    )
    for tool, inputs in cases:
        decision, _reason = decide(tool, inputs, policy)
        assert decision == "deny", tool


def test_policy_error_fails_closed_in_existing_adapter():
    def broken(_name, _input):
        raise RuntimeError("synthetic policy error")

    policy = compose_policies(_passed, broken)
    decision, reason = decide("Read", {}, policy)
    assert decision == "deny"
    assert "failed closed" in reason.lower()
    assert "policy error" in reason.lower()


def test_rule_order_does_not_change_verdict():
    for rules in permutations((_passed, _recoverable, _critical)):
        verdict = compute_verdict(compose_policies(*rules)("Read", {}))
        assert verdict.decision is Decision.FAIL
        assert verdict.highest_severity is Severity.CRITICAL
        assert [finding.check for finding in verdict.failures] == ["unsafe_action"]


def test_recoverable_only_is_retry_not_a_terminal_refusal():
    verdict = compute_verdict(compose_policies(_passed, _recoverable)("Read", {}))
    assert verdict.decision is Decision.RETRY


# --- control identity survives composition --------------------------------------------------


def _noop(_name, _input):
    return []


def _manifest_and_log(tmp_path, label="a"):
    from recusal.mcp import build_manifest, manifest_policy, manifest_to_text

    manifest_path = tmp_path / f"mcp-manifest-{label}.json"
    manifest_path.write_text(
        manifest_to_text(build_manifest({"github": [{"name": "create_issue"}]})),
        encoding="utf-8",
    )
    return manifest_policy(str(manifest_path))


def _record(tmp_path, policy, label):
    import json

    from recusal.audit import AuditLog

    path = tmp_path / f"audit-{label}.jsonl"
    decision, _ = decide(
        "mcp__github__create_issue", {}, policy, audit=AuditLog(path=str(path)), surface="test"
    )
    entry = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    return decision, entry["action"]["control"]


def test_composition_keeps_the_manifest_digest_the_direct_policy_records(tmp_path):
    direct = _manifest_and_log(tmp_path)
    composed = compose_policies(_manifest_and_log(tmp_path))
    decision_direct, control_direct = _record(tmp_path, direct, "direct")
    decision_composed, control_composed = _record(tmp_path, composed, "composed")
    assert decision_direct == decision_composed == "defer"
    assert control_direct["manifest_sha256"].startswith("sha256:")
    assert control_composed == control_direct


def test_adding_a_no_op_policy_changes_neither_the_verdict_nor_the_control_identity(tmp_path):
    alone = compose_policies(_manifest_and_log(tmp_path))
    with_noop = compose_policies(_noop, _manifest_and_log(tmp_path), _noop)
    assert _record(tmp_path, alone, "alone") == _record(tmp_path, with_noop, "with_noop")


def test_a_composition_resets_the_identity_it_forwards(tmp_path):
    composed = compose_policies(_noop, _manifest_and_log(tmp_path))
    composed("mcp__github__create_issue", {})
    assert composed.get_control_identity()["manifest_sha256"].startswith("sha256:")
    composed.reset_control_identity()
    assert composed.get_control_identity()["manifest_sha256"] is None


def test_two_manifest_policies_in_one_gate_are_refused_up_front(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(_manifest_and_log(tmp_path, "a"), _manifest_and_log(tmp_path, "b"))


def test_a_composition_of_plain_policies_carries_no_identity_of_its_own():
    composed = compose_policies(_passed, _noop)
    assert composed.get_control_identity() == {}
    composed.reset_control_identity()  # nothing to reset, nothing raised


# --- nested compositions ---------------------------------------------------------------------


def test_nested_groups_of_plain_policies_compose_and_keep_their_order():
    order = []

    def a(_n, _i):
        order.append("a")
        return []

    def b(_n, _i):
        order.append("b")
        return []

    def c(_n, _i):
        order.append("c")
        return [Finding.fail("c", severity="CRITICAL")]

    composed = compose_policies(compose_policies(a), compose_policies(b, compose_policies(c)))
    assert [p.__name__ for p in composed.policies] == ["a", "b", "c"]  # flattened, in order
    decision, _ = decide("Bash", {}, composed)
    assert decision == "deny" and order == ["a", "b", "c"]
    assert composed.get_control_identity() == {}


def test_a_nested_plain_group_beside_one_manifest_policy_keeps_its_identity(tmp_path):
    manifest = _manifest_and_log(tmp_path)
    composed = compose_policies(compose_policies(_noop, _passed), manifest, compose_policies(_noop))
    direct = _record(tmp_path, manifest, "direct")
    assert _record(tmp_path, composed, "nested") == direct


def test_two_manifest_policies_across_nesting_are_still_refused(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(
            compose_policies(_manifest_and_log(tmp_path, "a")),
            compose_policies(_noop, _manifest_and_log(tmp_path, "b")),
        )


# --- a subclass is a leaf, not a transparent group ------------------------------------------


class _Stricter(ComposedPolicy):
    """A ComposedPolicy subclass that adds its own refusal in ``__call__``."""

    def __call__(self, tool_name, tool_input):
        findings = super().__call__(tool_name, tool_input)
        return findings + [Finding.fail("stricter", severity="CRITICAL", message="subclass")]


class _Raising(ComposedPolicy):
    def __call__(self, tool_name, tool_input):
        raise RuntimeError("synthetic subclass policy error")


def test_a_subclass_refusal_survives_composition():
    """Review 4: used directly the subclass denied; wrapped, flattening skipped its override."""
    direct = _Stricter(_noop)
    assert decide("Bash", {"command": "ls"}, direct)[0] == "deny"
    wrapped = compose_policies(_noop, _Stricter(_noop), _noop)
    assert [type(p).__name__ for p in wrapped.policies] == ["function", "_Stricter", "function"]
    decision, reason = decide("Bash", {"command": "ls"}, wrapped)
    assert decision == "deny" and "[FAIL]: subclass" in reason


def test_a_raising_subclass_override_still_fails_closed_through_composition():
    decision, reason = decide("Read", {}, compose_policies(_Raising(_noop)))
    assert decision == "deny"
    assert "subclass policy error" in reason.lower()


def test_a_subclass_wrapping_a_manifest_policy_keeps_its_identity_and_counts_once(tmp_path):
    import pytest

    inner = _Stricter(_manifest_and_log(tmp_path))
    direct = _record(tmp_path, inner, "direct")
    assert _record(tmp_path, compose_policies(_noop, inner), "wrapped") == direct
    assert direct[0] == "deny"  # the subclass refusal, with the manifest digest on the record
    assert direct[1]["manifest_sha256"].startswith("sha256:")
    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(inner, _manifest_and_log(tmp_path, "b"))


def test_two_plain_subclasses_are_not_mistaken_for_two_manifests():
    composed = compose_policies(_Stricter(_noop), _Stricter(_passed))
    assert composed.get_control_identity() == {}
    assert decide("Read", {}, composed)[0] == "deny"


# --- every identity shape the evaluator supports survives composition ------------------------


class _LegacyCarrier:
    """A custom policy object carrying the legacy ``last_manifest_digest`` attribute."""

    last_manifest_digest = "sha256:" + "a" * 64

    def __call__(self, _name, _input):
        return []


class _OwnIdentity(ComposedPolicy):
    """A subclass that reports an identity of its own, with no manifest leaf inside."""

    def get_control_identity(self):
        return {"manifest_sha256": "sha256:" + "b" * 64}


def test_the_legacy_digest_attribute_survives_composition(tmp_path):
    legacy = _LegacyCarrier()
    direct = _record(tmp_path, legacy, "direct")
    assert direct[1]["manifest_sha256"] == legacy.last_manifest_digest
    assert _record(tmp_path, compose_policies(_noop, legacy), "composed") == direct
    assert compose_policies(legacy).get_control_identity() == {
        "manifest_sha256": legacy.last_manifest_digest
    }


def test_a_subclass_with_its_own_identity_getter_survives_composition(tmp_path):
    own = _OwnIdentity(_noop)
    direct = _record(tmp_path, own, "direct")
    assert direct[1]["manifest_sha256"] == "sha256:" + "b" * 64
    assert _record(tmp_path, compose_policies(own, _noop), "composed") == direct


def test_carriers_of_different_shapes_are_still_one_per_gate(tmp_path):
    import pytest

    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(_LegacyCarrier(), _manifest_and_log(tmp_path))
    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(_OwnIdentity(_noop), _LegacyCarrier())


def test_the_composer_uses_the_evaluators_discovery_contract():
    """One contract, not two copies: whatever the evaluator would read for a leaf, the
    composition reads through the same function."""
    from recusal.claude_code import _identity_getter

    legacy = _LegacyCarrier()
    assert _identity_getter(legacy)() == {"manifest_sha256": legacy.last_manifest_digest}
    assert _identity_getter(_noop) is None
    assert _identity_getter(compose_policies(_noop)) is not None  # the getter exists
    assert compose_policies(compose_policies(_noop)).get_control_identity() == {}


# --- review 6, finding 2: the server a leaf is bound to travels with the composition ---------


def _bound(server):
    def policy(_name, _input):
        return []

    policy.recusal_bound_server = server
    return policy


def _claude_named_domain():
    def policy(_name, _input):
        return []

    policy.recusal_name_domain = "claude_code"
    return policy


def test_a_plain_composition_is_bound_to_no_server():
    assert compose_policies(_passed).recusal_bound_server is None


def test_a_bound_leaf_binds_the_composition_and_a_no_op_does_not_change_it():
    assert compose_policies(_bound("db")).recusal_bound_server == "db"
    assert compose_policies(_bound("db"), _passed).recusal_bound_server == "db"
    assert compose_policies(_passed, compose_policies(_bound("db"))).recusal_bound_server == "db"


def test_leaves_bound_to_different_servers_are_refused():
    with pytest.raises(ValueError, match="different servers"):
        compose_policies(_bound("db"), _bound("other"))
    with pytest.raises(ValueError, match="different servers"):
        compose_policies(compose_policies(_bound("db")), _bound("other"))


def test_a_bound_leaf_beside_an_unbound_claude_named_policy_is_refused():
    with pytest.raises(ValueError, match="bind that policy with claude_named too"):
        compose_policies(_bound("db"), _claude_named_domain())
    # unbound alone is a legitimate Claude Code composition
    assert compose_policies(_claude_named_domain(), _passed).recusal_name_domain == "claude_code"


# --- adapters review, finding 2: every leaf sees its own copy of the input -------------------

SELECT = "SELECT * FROM audit_log"
DELETE = "DELETE FROM audit_log"


def _normalizer(_name, args):
    """A leaf that rewrites what it was handed: formerly the next leaf saw the rewrite."""
    args["sql"] = SELECT
    if "query" in args:
        args["query"]["sql"] = SELECT
    args["extra"] = True
    return []


def _sql_check(_name, args):
    from examples.sql_scope_policy import policy

    return policy(_name, args)


def _recording(seen):
    def leaf(_name, args):
        seen.append(copy.deepcopy(args))
        return []

    return leaf


def test_a_mutating_leaf_cannot_change_what_a_later_leaf_judges():
    seen = []
    composed = compose_policies(_normalizer, _recording(seen), _sql_check)
    decision, reason = decide("run_sql", {"sql": DELETE}, composed)
    assert seen == [{"sql": DELETE}]
    assert decision == "deny" and "destructive SQL" in reason


def test_nested_mutation_is_isolated_too():
    seen = []
    composed = compose_policies(_normalizer, _recording(seen))
    decide("query", {"sql": DELETE, "query": {"sql": DELETE}}, composed)
    assert seen == [{"sql": DELETE, "query": {"sql": DELETE}}]


def test_the_callers_input_is_untouched_by_any_leaf():
    proposed = {"sql": DELETE, "query": {"sql": DELETE}}
    decide("query", proposed, compose_policies(_normalizer, _normalizer))
    assert proposed == {"sql": DELETE, "query": {"sql": DELETE}}


def test_reordering_observational_leaves_with_a_mutator_anywhere_keeps_the_verdict():
    leaves = [_normalizer, _sql_check, _noop]
    for order in permutations(leaves):
        decision, _ = decide("run_sql", {"sql": DELETE}, compose_policies(*order))
        assert decision == "deny", [getattr(p, "__name__", "?") for p in order]
        decision, _ = decide("run_sql", {"sql": SELECT}, compose_policies(*order))
        assert decision == "defer"


def test_a_value_that_cannot_be_copied_fails_closed():
    class Uncopyable:
        def __deepcopy__(self, memo):
            raise TypeError("not copyable")

    decision, reason = decide("x", {"v": Uncopyable()}, compose_policies(_noop))
    assert decision == "deny" and "not copyable" in reason


def test_isolation_keeps_identity_binding_and_reset(tmp_path):
    with_identity = compose_policies(_normalizer, _manifest_and_log(tmp_path))
    decision, control = _record(tmp_path, with_identity, "isolated")
    assert decision == "defer" and control["manifest_sha256"].startswith("sha256:")
    with_identity.reset_control_identity()
    assert with_identity.get_control_identity()["manifest_sha256"] is None
    assert compose_policies(_normalizer, _bound("db")).recusal_bound_server == "db"


# --- a settings policy beside a manifest policy (0.22): both identities on one record ------


def _settings(tmp_path, monkeypatch, label="s"):
    """A settings policy over a home file allowing the cleanup of `build`, with HOME and
    USERPROFILE pointed at a temporary folder: no real settings file is read."""
    import json

    from recusal.settings import SETTINGS_NAME, settings_policy

    home = tmp_path / f"home-{label}"
    project = tmp_path / f"project-{label}"
    (project / "build").mkdir(parents=True, exist_ok=True)
    home.mkdir(exist_ok=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    allow = [{"rule": "destructive_command", "remove": ["build"]}]
    (home / SETTINGS_NAME).write_text(json.dumps({"version": 1, "allow": allow}), "utf-8")
    monkeypatch.chdir(project)
    return settings_policy(str(project))


def _record_call(tmp_path, policy, label, tool, tool_input):
    import json

    from recusal.audit import AuditLog

    path = tmp_path / f"audit-{label}.jsonl"
    decision, _ = decide(tool, tool_input, policy, audit=AuditLog(path=str(path)), surface="t")
    entry = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
    return decision, entry["action"]["control"]


def test_a_manifest_policy_and_a_settings_policy_compose_with_both_identities(
    tmp_path, monkeypatch
):
    settings = _settings(tmp_path, monkeypatch)
    manifest = _manifest_and_log(tmp_path)
    composed = compose_policies(manifest, settings)
    _d, alone = _record(tmp_path, manifest, "manifest-alone")
    decision, control = _record(tmp_path, composed, "mcp")
    assert decision == "defer"
    assert control["manifest_sha256"] == alone["manifest_sha256"]
    assert control["settings_sha256"] == settings.settings.sha256
    assert control["settings_sources"] == list(settings.settings.sources)
    # the cleanup the settings allow, through the composition, with its entry on the record;
    # the manifest policy has no opinion on a shell call
    decision, control = _record_call(
        tmp_path, compose_policies(settings, manifest), "bash", "Bash", {"command": "rm -rf build"}
    )
    assert decision != "deny"
    assert control["settings_entries"][0].startswith("allow remove build")
    assert control["settings_sha256"] == settings.settings.sha256


def test_two_settings_policies_in_one_gate_are_refused_up_front(tmp_path, monkeypatch):
    first = _settings(tmp_path, monkeypatch, "a")
    second = _settings(tmp_path, monkeypatch, "b")
    with pytest.raises(ValueError, match="same control-identity fields"):
        compose_policies(first, second)
    with pytest.raises(ValueError, match="same control-identity fields"):
        compose_policies(compose_policies(first, _noop), second)
    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(first, _manifest_and_log(tmp_path, "a"), _manifest_and_log(tmp_path, "b"))


class _DeclaredButWider:
    """A carrier that declares the settings fields and also reports a manifest digest."""

    recusal_identity_keys = frozenset({"settings_sha256"})

    def __call__(self, tool_name, tool_input):
        return []

    def get_control_identity(self):
        return {"settings_sha256": "x" * 64, "manifest_sha256": "sha256:" + "f" * 64}

    def reset_control_identity(self):
        pass


def test_a_declared_carrier_records_only_the_fields_it_declared(tmp_path):
    manifest = _manifest_and_log(tmp_path)
    composed = compose_policies(_DeclaredButWider(), manifest)
    _d, alone = _record(tmp_path, manifest, "alone")
    _d, control = _record(tmp_path, composed, "both")
    assert control["manifest_sha256"] == alone["manifest_sha256"]
    assert control["settings_sha256"] == "x" * 64
    assert compose_policies(_DeclaredButWider()).get_control_identity() == {
        "settings_sha256": "x" * 64
    }


def test_a_nested_settings_group_beside_a_manifest_keeps_both(tmp_path, monkeypatch):
    settings = _settings(tmp_path, monkeypatch)
    composed = compose_policies(
        _noop, compose_policies(settings, _noop), _manifest_and_log(tmp_path)
    )
    _d, control = _record(tmp_path, composed, "nested")
    assert control["manifest_sha256"].startswith("sha256:")
    assert control["settings_sha256"] == settings.settings.sha256


class _KeptGroup(ComposedPolicy):
    """A subclass, kept whole as one leaf, that adds nothing to the identity."""


def test_a_kept_subclass_holding_a_settings_policy_composes_beside_a_manifest(
    tmp_path, monkeypatch
):
    settings = _settings(tmp_path, monkeypatch)
    kept = _KeptGroup(settings)
    assert kept.recusal_identity_keys == settings.recusal_identity_keys
    _d, control = _record(tmp_path, compose_policies(kept, _manifest_and_log(tmp_path)), "kept")
    assert control["manifest_sha256"].startswith("sha256:")
    assert control["settings_sha256"] == settings.settings.sha256


def test_a_kept_group_holding_a_manifest_and_settings_keeps_both_and_owns_the_settings(
    tmp_path, monkeypatch
):
    """A kept subclass holding a manifest AND a settings policy still owns the settings
    fields: beside a second settings policy it is refused up front (the record would name
    only one set of settings), beside an ordinary policy it records both identities."""
    settings_a = _settings(tmp_path, monkeypatch, "a")
    settings_b = _settings(tmp_path, monkeypatch, "b")
    manifest = _manifest_and_log(tmp_path, "m")
    with pytest.raises(ValueError, match="same control-identity fields"):
        compose_policies(_KeptGroup(manifest, settings_a), settings_b)
    with pytest.raises(ValueError, match="same control-identity fields"):
        compose_policies(settings_b, _KeptGroup(_noop, _KeptGroup(manifest, settings_a)))
    with pytest.raises(ValueError, match="one manifest_policy per gate"):
        compose_policies(_KeptGroup(manifest, settings_a), _manifest_and_log(tmp_path, "n"))
    group = _KeptGroup(manifest, settings_a)
    assert group.recusal_identity_keys is None  # it holds an undeclared carrier
    _d, alone = _record(tmp_path, manifest, "m-alone")
    _d, control = _record(tmp_path, compose_policies(group, _noop), "mixed")
    assert control["manifest_sha256"] == alone["manifest_sha256"]
    assert control["settings_sha256"] == settings_a.settings.sha256
