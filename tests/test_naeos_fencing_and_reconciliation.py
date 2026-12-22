"""Sandbox tests for monotonic fencing and strict PEP/audit identity reconciliation."""

from __future__ import annotations

import threading

import pytest

from waqf_orchestrator import (
    AuditChain,
    PolicyEnforcementError,
    RuntimePolicyEngine,
    reconcile_pep_with_audit_chain,
)


def test_fencing_token_is_monotonic_bound_and_single_use() -> None:
    engine = RuntimePolicyEngine(external_pep_url="")
    grant = engine.issue_grant()
    action = "odoo.create_record:waqf.distribution"
    first = engine.issue_fencing_token(grant, action, "waqf.distribution")
    second = engine.issue_fencing_token(grant, action, "waqf.distribution")
    assert second.value > first.value

    effects: list[str] = []
    result = engine.execute_if_current(
        grant=grant,
        token=first,
        action=action,
        resource="waqf.distribution",
        mutation=lambda: effects.append("created") or "ok",
    )
    assert result == "ok"
    assert effects == ["created"]

    with pytest.raises(PermissionError, match="replayed"):
        engine.execute_if_current(
            grant=grant,
            token=first,
            action=action,
            resource="waqf.distribution",
            mutation=lambda: effects.append("replayed"),
        )
    with pytest.raises(PermissionError, match="binding_mismatch"):
        engine.execute_if_current(
            grant=grant,
            token=second,
            action=action,
            resource="waqf.asset",
            mutation=lambda: effects.append("wrong-resource"),
        )
    assert effects == ["created"]


def test_stale_fencing_token_rejects_before_mutation() -> None:
    engine = RuntimePolicyEngine(external_pep_url="")
    grant = engine.issue_grant()
    token = engine.issue_fencing_token(
        grant, "odoo.create_record:waqf.distribution", "waqf.distribution"
    )
    engine.update_policy(block_odoo_mutations=True)
    effects: list[str] = []

    with pytest.raises(PermissionError, match="stale_fencing_token"):
        engine.execute_if_current(
            grant=grant,
            token=token,
            action="odoo.create_record:waqf.distribution",
            resource="waqf.distribution",
            mutation=lambda: effects.append("unauthorized"),
        )
    assert effects == []


def test_commit_and_policy_update_are_serialized_in_sandbox_engine() -> None:
    engine = RuntimePolicyEngine(external_pep_url="")
    grant = engine.issue_grant()
    token = engine.issue_fencing_token(grant, "odoo.create_record:waqf.asset", "waqf.asset")
    mutation_entered = threading.Event()
    release_mutation = threading.Event()
    update_finished = threading.Event()
    effects: list[str] = []

    def mutation() -> str:
        mutation_entered.set()
        assert release_mutation.wait(timeout=2)
        effects.append("committed")
        return "committed"

    commit_thread = threading.Thread(
        target=lambda: engine.execute_if_current(
            grant=grant,
            token=token,
            action="odoo.create_record:waqf.asset",
            resource="waqf.asset",
            mutation=mutation,
        )
    )
    commit_thread.start()
    assert mutation_entered.wait(timeout=2)

    def update() -> None:
        engine.update_policy(block_odoo_mutations=True)
        update_finished.set()

    update_thread = threading.Thread(target=update)
    update_thread.start()
    assert not update_finished.wait(timeout=0.05)
    release_mutation.set()
    commit_thread.join(timeout=2)
    update_thread.join(timeout=2)

    assert effects == ["committed"]
    assert update_finished.is_set()
    assert engine.current_snapshot().policy_epoch == 2


def _identity(run_id: str = "run-1", decision_id: str = "dec-1", stage: str = "penyaluran", grant_id: str = "grant-1") -> dict:
    return {
        "workflow_run_id": run_id,
        "decision_id": decision_id,
        "stage": stage,
        "grant_id": grant_id,
    }


def test_reconciliation_requires_exact_composite_identity() -> None:
    decision = {**_identity(), "decision": "allow", "reason_code": "ok"}
    audit = {
        **_identity(),
        "index": 0,
        "status": "completed",
        "decision": "allow",
        "record_hash": "abc",
    }
    assert reconcile_pep_with_audit_chain([decision], [audit])["reconciled"] is True

    for field, changed in (
        ("workflow_run_id", "run-other"),
        ("decision_id", "dec-other"),
        ("stage", "keuangan"),
        ("grant_id", "grant-other"),
    ):
        mismatch = dict(audit)
        mismatch[field] = changed
        result = reconcile_pep_with_audit_chain([decision], [mismatch])
        assert result["reconciled"] is False
        assert result["unmatched_decision_count"] == 1


def test_reconciliation_rejects_missing_and_duplicate_identities() -> None:
    decision = {**_identity(), "decision": "allow", "reason_code": "ok"}
    audit = {
        **_identity(),
        "index": 0,
        "status": "completed",
        "decision": "allow",
        "record_hash": "abc",
    }
    missing = dict(audit)
    missing["decision_id"] = None
    missing_result = reconcile_pep_with_audit_chain([decision], [missing])
    assert missing_result["reconciled"] is False
    assert missing_result["invalid_audit_identity_count"] == 1

    duplicate_result = reconcile_pep_with_audit_chain([decision, dict(decision)], [audit])
    assert duplicate_result["reconciled"] is False
    assert duplicate_result["duplicate_decision_identities"] == [
        ["run-1", "dec-1", "penyaluran", "grant-1"]
    ]
