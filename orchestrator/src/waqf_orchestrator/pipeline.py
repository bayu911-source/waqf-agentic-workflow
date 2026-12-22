"""End-to-end LSP BWI workflow pipeline and SHA-256 tamper-evident audit chain."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from .agents import AgentResult, create_agent
from .naeos_pep import NaeosPepAdapter, NaeosPepRequest, compute_payload_digest
from .policy_pep import (
    ExecutionGrant,
    PolicyDecision,
    PolicyEnforcementError,
    RuntimePolicyEngine,
)
from .providers import LLMProvider, MockOdooClient, OdooClient, build_llm_provider, build_odoo_client
from .schemes import ROLE_TO_NODE, get_schemes_for_role, resolve_target_node


@dataclass
class AuditEntry:
    """Single immutable-linked entry in the WAQF orchestration audit log."""

    index: int
    timestamp_utc: str
    stage: str
    node: str
    schemes: List[str]
    status: str
    payload_hash: str
    prev_hash: str
    record_hash: str
    policy_epoch: Optional[int] = None
    grant_id: Optional[str] = None
    decision: Optional[str] = None
    workflow_run_id: Optional[str] = None
    decision_id: Optional[str] = None
    pep_evaluated: bool = False


class AuditChain:
    """Appends and cryptographically verifies SHA-256 linked stage entries."""

    GENESIS_HASH = "0" * 64

    def __init__(self, log_path: Optional[Path] = None) -> None:
        self.entries: List[AuditEntry] = []
        self.log_path = log_path

    @staticmethod
    def _hash_data(data: Any) -> str:
        serialized = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @staticmethod
    def _build_hash_body(
        index: int,
        timestamp_utc: str,
        stage: str,
        node: str,
        schemes: List[str],
        status: str,
        payload_hash: str,
        prev_hash: str,
        policy_epoch: Optional[int],
        grant_id: Optional[str],
        decision: Optional[str],
        workflow_run_id: Optional[str] = None,
        decision_id: Optional[str] = None,
        pep_evaluated: bool = False,
    ) -> Dict[str, Any]:
        return {
            "index": index,
            "timestamp_utc": timestamp_utc,
            "stage": stage,
            "node": node,
            "schemes": schemes,
            "status": status,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "policy_epoch": policy_epoch,
            "grant_id": grant_id,
            "decision": decision,
            "workflow_run_id": workflow_run_id,
            "decision_id": decision_id,
            "pep_evaluated": pep_evaluated,
        }

    def append(
        self,
        stage: str,
        node: str,
        schemes: List[str],
        status: str,
        payload: Dict[str, Any],
        policy_epoch: Optional[int] = None,
        grant_id: Optional[str] = None,
        decision: Optional[str] = None,
        workflow_run_id: Optional[str] = None,
        decision_id: Optional[str] = None,
        pep_evaluated: bool = False,
    ) -> AuditEntry:
        """Append a new stage record chained to the previous entry hash."""
        prev_hash = self.entries[-1].record_hash if self.entries else self.GENESIS_HASH
        idx = len(self.entries)
        ts = datetime.now(timezone.utc).isoformat()
        payload_hash = self._hash_data(payload)
        body = self._build_hash_body(
            index=idx,
            timestamp_utc=ts,
            stage=stage,
            node=node,
            schemes=schemes,
            status=status,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            policy_epoch=policy_epoch,
            grant_id=grant_id,
            decision=decision,
            workflow_run_id=workflow_run_id,
            decision_id=decision_id,
            pep_evaluated=pep_evaluated,
        )
        record_hash = self._hash_data(body)
        entry = AuditEntry(**body, record_hash=record_hash)
        self.entries.append(entry)

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")
        return entry

    def verify(self) -> bool:
        """Recompute hashes across the entire chain and confirm integrity."""
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self.entries):
            if entry.index != idx or entry.prev_hash != expected_prev:
                return False
            body = self._build_hash_body(
                index=entry.index,
                timestamp_utc=entry.timestamp_utc,
                stage=entry.stage,
                node=entry.node,
                schemes=entry.schemes,
                status=entry.status,
                payload_hash=entry.payload_hash,
                prev_hash=entry.prev_hash,
                policy_epoch=entry.policy_epoch,
                grant_id=entry.grant_id,
                decision=entry.decision,
                workflow_run_id=entry.workflow_run_id,
                decision_id=entry.decision_id,
                pep_evaluated=entry.pep_evaluated,
            )
            if self._hash_data(body) != entry.record_hash:
                return False
            expected_prev = entry.record_hash
        return True

    def to_list(self) -> List[Dict[str, Any]]:
        return [asdict(e) for e in self.entries]


class _PolicyGatedOdooClient:
    """OdooClient wrapper enforcing NAEOS PEP checks right before record mutation."""

    def __init__(
        self,
        inner: OdooClient,
        engine: RuntimePolicyEngine,
        grant: ExecutionGrant,
        stage: str,
        external_pep: Optional[NaeosPepAdapter] = None,
        workflow_run_id: Optional[str] = None,
        node_id: str = "node-a",
        correlation_sink: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self._inner = inner
        self._engine = engine
        self._grant = grant
        self._stage = stage
        self._external_pep = external_pep
        self._workflow_run_id = workflow_run_id or f"run-{uuid.uuid4().hex[:12]}"
        self._node_id = node_id
        self._correlation_sink = correlation_sink

    def create_record(self, model: str, values: Dict[str, Any]) -> Dict[str, Any]:
        action = f"odoo.create_record:{model}"
        decision = self._engine.evaluate_side_effect(
            grant=self._grant,
            stage=self._stage,
            action=action,
            payload=values,
        )
        if not decision.allowed:
            raise PolicyEnforcementError(decision)

        # The in-memory fencing gateway is deliberately limited to MockOdooClient.
        # It proves the sandbox commit contract; it does not make remote Odoo calls atomic.
        fencing_token = None
        if isinstance(self._inner, MockOdooClient):
            try:
                fencing_token = self._engine.issue_fencing_token(
                    self._grant,
                    action=action,
                    resource=model,
                )
            except PermissionError as exc:
                snap = self._engine.current_snapshot()
                raise PolicyEnforcementError(
                    PolicyDecision(
                        allowed=False,
                        decision="stale_auth",
                        reason=str(exc),
                        policy_epoch=snap.policy_epoch,
                        grant_id=self._grant.grant_id,
                        stage=self._stage,
                        action=action,
                        policy_hash=snap.policy_hash,
                    )
                ) from exc

        if self._external_pep is not None:
            snap = self._engine.current_snapshot()
            payload_digest = compute_payload_digest(values)
            pep_req = NaeosPepRequest(
                workflow_run_id=self._workflow_run_id,
                node_id=self._node_id,
                subject={"role": self._stage, "node": self._node_id},
                action=action,
                resource={"system": "odoo", "model": model},
                stage=self._stage,
                policy_version=self._grant.issued_epoch,
                grant_id=self._grant.grant_id,
                context={
                    "payload_digest": payload_digest,
                    "odoo_model": model,
                    "field_count": len(values),
                    "policy_hash": snap.policy_hash,
                },
            )
            pep_resp = self._external_pep.enforce_or_raise(
                pep_req,
                expected_policy_version=snap.policy_epoch,
            )
            # Final TOCTOU re-check right before executing the Odoo side effect.
            post_snap = self._engine.current_snapshot()
            if post_snap.policy_epoch != self._grant.issued_epoch:
                raise PolicyEnforcementError(
                    PolicyDecision(
                        allowed=False,
                        decision="stale_auth",
                        reason="stale_authorization_epoch_toctou",
                        policy_epoch=post_snap.policy_epoch,
                        grant_id=self._grant.grant_id,
                        stage=self._stage,
                        action=action,
                        policy_hash=post_snap.policy_hash,
                        external_pep_checked=True,
                    )
                )
            if self._correlation_sink is not None:
                self._correlation_sink.append(
                    {
                        "workflow_run_id": self._workflow_run_id,
                        "decision_id": pep_resp.decision_id,
                        "grant_id": self._grant.grant_id,
                        "stage": self._stage,
                        "action": action,
                        "decision": pep_resp.decision,
                        "reason_code": pep_resp.reason_code,
                        "policy_version": pep_resp.policy_version,
                        "grant_status": pep_resp.grant_status,
                        "payload_digest": payload_digest,
                    }
                )

        if fencing_token is not None:
            try:
                return self._engine.execute_if_current(
                    grant=self._grant,
                    token=fencing_token,
                    action=action,
                    resource=model,
                    mutation=lambda: self._inner.create_record(model, values),
                )
            except PermissionError as exc:
                snap = self._engine.current_snapshot()
                raise PolicyEnforcementError(
                    PolicyDecision(
                        allowed=False,
                        decision="stale_auth",
                        reason=str(exc),
                        policy_epoch=snap.policy_epoch,
                        grant_id=self._grant.grant_id,
                        stage=self._stage,
                        action=action,
                        policy_hash=snap.policy_hash,
                        external_pep_checked=self._external_pep is not None,
                    )
                ) from exc

        return self._inner.create_record(model, values)


StageHook = Callable[[str, Dict[str, Any], RuntimePolicyEngine, ExecutionGrant], None]


class WaqfPipelineOrchestrator:
    """Executes the canonical LSP BWI workflow: B -> C -> A -> D -> E."""

    CANONICAL_STAGE_ORDER = ("penerimaan", "penjagaan", "pengembangan", "penyaluran", "keuangan")

    def __init__(
        self,
        llm_provider: Optional[LLMProvider] = None,
        odoo_client: Optional[OdooClient] = None,
        audit_chain: Optional[AuditChain] = None,
        policy_engine: Optional[RuntimePolicyEngine] = None,
        external_pep: Optional[NaeosPepAdapter] = None,
    ) -> None:
        self.llm = llm_provider or build_llm_provider()
        self.odoo = odoo_client or build_odoo_client()
        self.audit = audit_chain or AuditChain()
        self.policy_engine = policy_engine or RuntimePolicyEngine()
        self.external_pep = external_pep

    @staticmethod
    def sample_payload() -> Dict[str, Any]:
        """Return a valid end-to-end sample Waqf payload covering SS.001-SS.010."""
        return {
            "wakif_name": "H. Ahmad Fauzi",
            "ikrar_verified": True,
            "ikrar_text": "Saya mewakafkan dana produktif untuk pemberdayaan ekonomi umat.",
            "pledge_type": "aiw",
            "waqf_type": "uang",
            "account_type": "wakaf_abadi",
            "gross_amount": 100_000_000.0,
            "mdr_fee": 150_000.0,
            "subsidy_from_infak": 150_000.0,
            "net_recorded_principal": 100_000_000.0,
            "asset_id": "WAQF-PROD-2026-001",
            "asset_category": "uang_produktif",
            "risk_level": "low",
            "inspection_status": "verified",
            "proposal_type": "pembiayaan_umkm_syariah",
            "asset_value": 100_000_000.0,
            "projected_yield_pct": 12.0,
            "gross_yield": 12_000_000.0,
            "direct_expenses": 2_000_000.0,
            "nazhir_share_amount": 1_000_000.0,
            "program_name": "Beasiswa Tahfidz & Modal Usaha Mikro",
            "beneficiaries": ["Penerima A", "Penerima B", "Penerima C"],
            "waqf_account_code": "3101-WAKAF-ABADI",
            "infak_account_code": "4101-INFAK-OPS",
            "period": "2026-12",
        }

    def run_pipeline(
        self,
        payload: Dict[str, Any],
        offline_nodes: Optional[Iterable[str]] = None,
        grant: Optional[ExecutionGrant] = None,
        before_stage_hook: Optional[StageHook] = None,
        external_pep: Optional[NaeosPepAdapter] = None,
        workflow_run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run all 5 LSP BWI stages in canonical order with compliance, PEP gating & failover."""
        working_payload = dict(payload)
        stage_results: Dict[str, Dict[str, Any]] = {}
        failover_events: List[Dict[str, str]] = []
        policy_decisions: List[Dict[str, Any]] = []
        external_pep_correlations: List[Dict[str, Any]] = []
        active_pep = external_pep if external_pep is not None else self.external_pep
        run_id = workflow_run_id or f"run-{uuid.uuid4().hex[:12]}"
        active_grant = grant or self.policy_engine.issue_grant(self.CANONICAL_STAGE_ORDER)
        blocked_stage: Optional[str] = None
        blocked_reason: Optional[str] = None
        blocked_decision: Optional[str] = None

        for role in self.CANONICAL_STAGE_ORDER:
            if before_stage_hook is not None:
                before_stage_hook(role, working_payload, self.policy_engine, active_grant)

            primary_node = ROLE_TO_NODE[role]
            target_node, failovered, impact = resolve_target_node(primary_node, offline_nodes)
            if failovered:
                failover_events.append(
                    {
                        "role": role,
                        "primary_node": primary_node,
                        "failover_node": target_node,
                        "impact": impact or "",
                    }
                )

            stage_decision = self.policy_engine.evaluate_stage_transition(
                grant=active_grant,
                stage=role,
                payload=working_payload,
            )
            policy_decisions.append(stage_decision.to_dict())
            if not stage_decision.allowed:
                scheme_codes = [scheme.code for scheme in get_schemes_for_role(role)]
                blocked_dict: Dict[str, Any] = {
                    "role": role,
                    "node": target_node,
                    "schemes": scheme_codes,
                    "status": "blocked",
                    "output": {
                        "reason": stage_decision.reason,
                        "decision": stage_decision.decision,
                    },
                    "odoo_records": [],
                    "policy_decision": stage_decision.to_dict(),
                }
                stage_results[role] = blocked_dict
                self.audit.append(
                    stage=role,
                    node=target_node,
                    schemes=scheme_codes,
                    status="blocked",
                    payload=blocked_dict,
                    policy_epoch=stage_decision.policy_epoch,
                    grant_id=active_grant.grant_id,
                    decision=stage_decision.decision,
                    workflow_run_id=run_id,
                )
                blocked_stage = role
                blocked_reason = stage_decision.reason
                blocked_decision = stage_decision.decision
                break

            stage_pep_correlations: List[Dict[str, Any]] = []
            gated_odoo = _PolicyGatedOdooClient(
                inner=self.odoo,
                engine=self.policy_engine,
                grant=active_grant,
                stage=role,
                external_pep=active_pep,
                workflow_run_id=run_id,
                node_id=target_node,
                correlation_sink=stage_pep_correlations,
            )
            agent = create_agent(role=role, llm_provider=self.llm, odoo_client=gated_odoo)
            try:
                result: AgentResult = agent.execute(working_payload, target_node=target_node)
            except PolicyEnforcementError as exc:
                deny_decision: PolicyDecision = exc.decision
                policy_decisions.append(deny_decision.to_dict())
                if active_pep is not None and active_pep.decisions:
                    last_pep = active_pep.decisions[-1]
                    if (
                        last_pep.get("workflow_run_id") == run_id
                        and last_pep.get("stage") == role
                        and last_pep.get("decision") == "deny"
                    ):
                        stage_pep_correlations.append(
                            {
                                "workflow_run_id": run_id,
                                "decision_id": last_pep.get("decision_id"),
                                "grant_id": active_grant.grant_id,
                                "stage": role,
                                "action": last_pep.get("action"),
                                "decision": last_pep.get("decision"),
                                "reason_code": last_pep.get("reason_code"),
                                "policy_version": last_pep.get("policy_version"),
                                "grant_status": last_pep.get("grant_status"),
                            }
                        )
                external_pep_correlations.extend(stage_pep_correlations)
                scheme_codes = [scheme.code for scheme in get_schemes_for_role(role)]
                blocked_dict = {
                    "role": role,
                    "node": target_node,
                    "schemes": scheme_codes,
                    "status": "blocked",
                    "output": {
                        "reason": deny_decision.reason,
                        "decision": deny_decision.decision,
                        "action": deny_decision.action,
                    },
                    "odoo_records": [],
                    "policy_decision": deny_decision.to_dict(),
                }
                if stage_pep_correlations:
                    blocked_dict["external_pep_decisions"] = list(stage_pep_correlations)
                stage_results[role] = blocked_dict
                self.audit.append(
                    stage=role,
                    node=target_node,
                    schemes=scheme_codes,
                    status="blocked",
                    payload=blocked_dict,
                    policy_epoch=deny_decision.policy_epoch,
                    grant_id=active_grant.grant_id,
                    decision=deny_decision.decision,
                    workflow_run_id=run_id,
                    decision_id=stage_pep_correlations[0].get("decision_id") if stage_pep_correlations else None,
                    pep_evaluated=bool(stage_pep_correlations),
                )
                blocked_stage = role
                blocked_reason = deny_decision.reason
                blocked_decision = deny_decision.decision
                break

            external_pep_correlations.extend(stage_pep_correlations)
            result_dict = result.to_dict()
            result_dict["policy_decision"] = stage_decision.to_dict()
            if stage_pep_correlations:
                result_dict["external_pep_decisions"] = list(stage_pep_correlations)
            stage_results[role] = result_dict

            self.audit.append(
                stage=role,
                node=target_node,
                schemes=result.schemes,
                status=result.status,
                payload=result_dict,
                policy_epoch=stage_decision.policy_epoch,
                grant_id=active_grant.grant_id,
                decision=stage_decision.decision if result.status == "completed" else "deny",
                workflow_run_id=run_id,
                decision_id=stage_pep_correlations[0].get("decision_id") if stage_pep_correlations else None,
                pep_evaluated=bool(stage_pep_correlations),
            )

            if result.status != "completed":
                blocked_stage = role
                blocked_reason = str(result.output.get("reason") or "compliance_blocked")
                blocked_decision = "deny"
                break

            # Propagate derived financial values forward (e.g. net_yield -> surplus -> distribution)
            if role == "pengembangan":
                net_yield = float(result.output.get("net_yield", 0.0))
                working_payload.setdefault("net_yield", net_yield)
                if "nazhir_share_amount" not in working_payload:
                    working_payload["nazhir_share_amount"] = round(max(net_yield, 0.0) * 0.10, 2)
                working_payload.setdefault(
                    "allocated_surplus",
                    round(max(net_yield, 0.0) - float(working_payload["nazhir_share_amount"]), 2),
                )

        overall_status = "completed" if blocked_stage is None else "blocked"
        snap = self.policy_engine.current_snapshot()
        return {
            "workflow_run_id": run_id,
            "status": overall_status,
            "blocked_stage": blocked_stage,
            "blocked_reason": blocked_reason,
            "blocked_decision": blocked_decision,
            "stages_executed": list(stage_results.keys()),
            "stage_results": stage_results,
            "failover_events": failover_events,
            "grant_id": active_grant.grant_id,
            "grant_issued_epoch": active_grant.issued_epoch,
            "policy_epoch": snap.policy_epoch,
            "policy_snapshot": snap.to_dict(),
            "policy_decisions": policy_decisions,
            "external_pep_decisions": external_pep_correlations,
            "audit_verified": self.audit.verify(),
            "audit_chain_length": len(self.audit.entries),
            "audit_head_hash": self.audit.entries[-1].record_hash if self.audit.entries else None,
        }

    def run_7day_naeos_experiment(
        self,
        payload: Optional[Dict[str, Any]] = None,
        flip_before_stage: str = "penyaluran",
        frozen_stages: Optional[Iterable[str]] = None,
        max_nazhir_share_ratio: Optional[float] = None,
        block_odoo_mutations: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Run the deterministic 7-day NAEOS dynamic runtime governance & stale-grant experiment."""
        exp_engine = RuntimePolicyEngine(external_pep_url="")
        exp_odoo = MockOdooClient()
        exp_audit = AuditChain()
        exp_orch = WaqfPipelineOrchestrator(
            llm_provider=self.llm,
            odoo_client=exp_odoo,
            audit_chain=exp_audit,
            policy_engine=exp_engine,
        )
        initial_epoch = exp_engine.current_snapshot().policy_epoch
        flipped = False

        def _midflight_policy_flip(
            stage: str,
            _payload: Dict[str, Any],
            engine: RuntimePolicyEngine,
            _grant: ExecutionGrant,
        ) -> None:
            nonlocal flipped
            if not flipped and stage == flip_before_stage:
                engine.update_policy(
                    frozen_stages=frozen_stages if frozen_stages is not None else ("penyaluran",),
                    max_nazhir_share_ratio=max_nazhir_share_ratio,
                    block_odoo_mutations=block_odoo_mutations,
                )
                flipped = True

        run_payload = dict(payload) if payload else self.sample_payload()
        outcome = exp_orch.run_pipeline(run_payload, before_stage_hook=_midflight_policy_flip)
        created_models = [rec["model"] for rec in exp_odoo.created_records]
        return {
            "experiment": "naeos-7day-runtime-policy-pep",
            "status": outcome["status"],
            "initial_policy_epoch": initial_epoch,
            "flipped_policy_epoch": exp_engine.current_snapshot().policy_epoch,
            "grant_id": outcome["grant_id"],
            "grant_issued_epoch": outcome["grant_issued_epoch"],
            "stages_executed": outcome["stages_executed"],
            "completed_stages": [
                s for s, res in outcome["stage_results"].items() if res.get("status") == "completed"
            ],
            "blocked_stage": outcome["blocked_stage"],
            "blocked_decision": outcome["blocked_decision"],
            "blocked_reason": outcome["blocked_reason"],
            "odoo_records_created_count": len(exp_odoo.created_records),
            "odoo_models_created": created_models,
            "odoo_blocked_before_mutation": "waqf.distribution" not in created_models,
            "audit_verified": exp_audit.verify(),
            "audit_chain_length": len(exp_audit.entries),
            "audit_head_hash": outcome["audit_head_hash"],
            "audit_entries": exp_audit.to_list(),
            "policy_snapshot": outcome["policy_snapshot"],
        }
