"""Dynamic Runtime Policy Epoch, HMAC ExecutionGrant & NAEOS PEP Engine."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional, Tuple

CANONICAL_STAGES: Tuple[str, ...] = (
    "penerimaan",
    "penjagaan",
    "pengembangan",
    "penyaluran",
    "keuangan",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _normalize_stages(stages: Iterable[str]) -> Tuple[str, ...]:
    seen: list[str] = []
    for raw in stages:
        norm = str(raw).strip().lower()
        if norm and norm not in seen:
            seen.append(norm)
    return tuple(seen)


@dataclass(frozen=True)
class PolicySnapshot:
    """Immutable point-in-time NAEOS runtime governance snapshot."""

    policy_epoch: int
    updated_at_utc: str
    frozen_stages: Tuple[str, ...]
    max_nazhir_share_ratio: float = 0.10
    require_full_mdr_subsidy: bool = True
    block_odoo_mutations: bool = False
    policy_hash: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["frozen_stages"] = list(self.frozen_stages)
        return data


@dataclass(frozen=True)
class ExecutionGrant:
    """HMAC-SHA256 signed capability grant bound to a single policy_epoch."""

    grant_id: str
    issued_epoch: int
    allowed_stages: Tuple[str, ...]
    issued_at_utc: str
    signature: str

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["allowed_stages"] = list(self.allowed_stages)
        return data


@dataclass(frozen=True)
class FencingToken:
    """Sandbox fencing capability bound to one grant, epoch, action, and resource."""

    value: int
    grant_id: str
    policy_epoch: int
    action: str
    resource: str


@dataclass(frozen=True)
class PolicyDecision:
    """Deterministic Policy Enforcement Point (PEP) decision record."""

    allowed: bool
    decision: str
    reason: str
    policy_epoch: int
    grant_id: str
    stage: str
    action: Optional[str] = None
    policy_hash: str = ""
    external_pep_checked: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PolicyEnforcementError(PermissionError):
    """Raised before any side effect executes when PEP denies or invalidates an ExecutionGrant."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(f"{decision.decision}: {decision.reason} (stage={decision.stage}, epoch={decision.policy_epoch})")


class RuntimePolicyEngine:
    """Thread-safe NAEOS Policy Decision & Enforcement engine supporting epoch invalidation."""

    def __init__(
        self,
        secret_key: Optional[bytes] = None,
        external_pep_url: Optional[str] = None,
        timeout_seconds: float = 3.0,
    ) -> None:
        if secret_key is not None:
            if not secret_key:
                raise ValueError("secret_key must not be empty when explicitly provided.")
            self._secret_key = bytes(secret_key)
        else:
            env_secret = os.environ.get("NAEOS_PEP_SECRET", "").strip()
            self._secret_key = env_secret.encode("utf-8") if env_secret else secrets.token_bytes(32)

        raw_url = external_pep_url if external_pep_url is not None else os.environ.get("NAEOS_PEP_URL", "")
        self.external_pep_url: Optional[str] = raw_url.strip() or None
        self.timeout_seconds = float(timeout_seconds)
        self._lock = threading.RLock()
        self._fencing_counter = 0
        self._issued_fencing_tokens: Dict[int, Tuple[str, int, str, str]] = {}
        self._consumed_fencing_tokens: set[int] = set()
        self._snapshot = self._build_snapshot(
            policy_epoch=1,
            frozen_stages=(),
            max_nazhir_share_ratio=0.10,
            require_full_mdr_subsidy=True,
            block_odoo_mutations=False,
        )

    @staticmethod
    def _build_snapshot(
        policy_epoch: int,
        frozen_stages: Tuple[str, ...],
        max_nazhir_share_ratio: float,
        require_full_mdr_subsidy: bool,
        block_odoo_mutations: bool,
    ) -> PolicySnapshot:
        updated_at = _utc_now_iso()
        hash_body = {
            "policy_epoch": policy_epoch,
            "updated_at_utc": updated_at,
            "frozen_stages": list(frozen_stages),
            "max_nazhir_share_ratio": max_nazhir_share_ratio,
            "require_full_mdr_subsidy": require_full_mdr_subsidy,
            "block_odoo_mutations": block_odoo_mutations,
        }
        policy_hash = hashlib.sha256(_canonical_json(hash_body).encode("utf-8")).hexdigest()
        return PolicySnapshot(
            policy_epoch=policy_epoch,
            updated_at_utc=updated_at,
            frozen_stages=frozen_stages,
            max_nazhir_share_ratio=max_nazhir_share_ratio,
            require_full_mdr_subsidy=require_full_mdr_subsidy,
            block_odoo_mutations=block_odoo_mutations,
            policy_hash=policy_hash,
        )

    def _sign_grant_body(
        self,
        grant_id: str,
        issued_epoch: int,
        allowed_stages: Tuple[str, ...],
        issued_at_utc: str,
    ) -> str:
        msg = _canonical_json(
            {
                "grant_id": grant_id,
                "issued_epoch": issued_epoch,
                "allowed_stages": list(allowed_stages),
                "issued_at_utc": issued_at_utc,
            }
        ).encode("utf-8")
        return hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()

    def verify_grant_signature(self, grant: ExecutionGrant) -> bool:
        """Constant-time verification of ExecutionGrant HMAC-SHA256 signature."""
        expected = self._sign_grant_body(
            grant_id=grant.grant_id,
            issued_epoch=grant.issued_epoch,
            allowed_stages=tuple(grant.allowed_stages),
            issued_at_utc=grant.issued_at_utc,
        )
        return hmac.compare_digest(expected, grant.signature)

    def current_snapshot(self) -> PolicySnapshot:
        """Return the current immutable PolicySnapshot thread-safely."""
        with self._lock:
            return self._snapshot

    def update_policy(
        self,
        frozen_stages: Optional[Iterable[str]] = None,
        max_nazhir_share_ratio: Optional[float] = None,
        require_full_mdr_subsidy: Optional[bool] = None,
        block_odoo_mutations: Optional[bool] = None,
    ) -> PolicySnapshot:
        """Atomically increment policy_epoch and update runtime governance controls."""
        with self._lock:
            prev = self._snapshot
            next_frozen = _normalize_stages(frozen_stages) if frozen_stages is not None else prev.frozen_stages
            next_ratio = float(max_nazhir_share_ratio) if max_nazhir_share_ratio is not None else prev.max_nazhir_share_ratio
            if not (0.0 <= next_ratio <= 1.0):
                raise ValueError("max_nazhir_share_ratio must be between 0.0 and 1.0.")
            next_mdr = prev.require_full_mdr_subsidy if require_full_mdr_subsidy is None else bool(require_full_mdr_subsidy)
            next_block = prev.block_odoo_mutations if block_odoo_mutations is None else bool(block_odoo_mutations)

            self._snapshot = self._build_snapshot(
                policy_epoch=prev.policy_epoch + 1,
                frozen_stages=next_frozen,
                max_nazhir_share_ratio=next_ratio,
                require_full_mdr_subsidy=next_mdr,
                block_odoo_mutations=next_block,
            )
            return self._snapshot

    def issue_grant(self, allowed_stages: Iterable[str] = CANONICAL_STAGES) -> ExecutionGrant:
        """Issue an HMAC-SHA256 signed ExecutionGrant pinned to the current policy_epoch."""
        stages = _normalize_stages(allowed_stages)
        with self._lock:
            epoch = self._snapshot.policy_epoch
        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        issued_at = _utc_now_iso()
        signature = self._sign_grant_body(grant_id, epoch, stages, issued_at)
        return ExecutionGrant(
            grant_id=grant_id,
            issued_epoch=epoch,
            allowed_stages=stages,
            issued_at_utc=issued_at,
            signature=signature,
        )

    def issue_fencing_token(
        self,
        grant: ExecutionGrant,
        action: str,
        resource: str,
    ) -> FencingToken:
        """Issue a monotonic, single-use sandbox token bound to a grant and mutation target."""
        normalized_action = action.strip()
        normalized_resource = resource.strip()
        if not normalized_action or not normalized_resource:
            raise ValueError("action and resource must be non-empty.")
        with self._lock:
            snapshot = self._snapshot
            if not self.verify_grant_signature(grant):
                raise PermissionError("invalid_grant_signature")
            if grant.issued_epoch != snapshot.policy_epoch:
                raise PermissionError("stale_authorization_epoch")
            self._fencing_counter += 1
            value = self._fencing_counter
            binding = (grant.grant_id, snapshot.policy_epoch, normalized_action, normalized_resource)
            self._issued_fencing_tokens[value] = binding
            return FencingToken(
                value=value,
                grant_id=grant.grant_id,
                policy_epoch=snapshot.policy_epoch,
                action=normalized_action,
                resource=normalized_resource,
            )

    def execute_if_current(
        self,
        *,
        grant: ExecutionGrant,
        token: FencingToken,
        action: str,
        resource: str,
        mutation: Any,
    ) -> Any:
        """Validate freshness and execute the mock mutation under the same process lock.

        This is a sandbox contract only. It is not a distributed lock or a
        transaction spanning a remote Odoo HTTP request.
        """
        normalized_action = action.strip()
        normalized_resource = resource.strip()
        with self._lock:
            snapshot = self._snapshot
            expected = (
                grant.grant_id,
                snapshot.policy_epoch,
                normalized_action,
                normalized_resource,
            )
            issued = self._issued_fencing_tokens.get(token.value)
            if not self.verify_grant_signature(grant):
                raise PermissionError("invalid_grant_signature")
            if snapshot.policy_epoch != grant.issued_epoch or token.policy_epoch != snapshot.policy_epoch:
                raise PermissionError("stale_fencing_token")
            if token.grant_id != grant.grant_id or token.action != normalized_action or token.resource != normalized_resource:
                raise PermissionError("fencing_token_binding_mismatch")
            if issued != expected:
                raise PermissionError("unknown_or_mismatched_fencing_token")
            if token.value in self._consumed_fencing_tokens:
                raise PermissionError("fencing_token_replayed")
            self._consumed_fencing_tokens.add(token.value)
            return mutation()

    def _consult_external_pep(
        self,
        kind: str,
        snapshot: PolicySnapshot,
        grant: ExecutionGrant,
        stage: str,
        action: Optional[str],
        payload: Dict[str, Any],
    ) -> Tuple[bool, str]:
        if not self.external_pep_url:
            return True, ""

        body = {
            "kind": kind,
            "stage": stage,
            "action": action,
            "grant_id": grant.grant_id,
            "issued_epoch": grant.issued_epoch,
            "policy_epoch": snapshot.policy_epoch,
            "policy_hash": snapshot.policy_hash,
            "payload_keys": sorted(payload.keys()),
        }
        req = urllib.request.Request(
            self.external_pep_url,
            data=_canonical_json(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                err_body = json.loads(exc.read().decode("utf-8"))
                reason = str(err_body.get("reason") or f"external_pep_http_{exc.code}")
            except Exception:
                reason = f"external_pep_http_{exc.code}"
            return False, reason
        except Exception as exc:
            return False, f"external_pep_unreachable:{exc}"

        if not isinstance(raw, dict) or raw.get("allowed") is not True:
            return False, str(raw.get("reason") if isinstance(raw, dict) else "external_pep_denied")
        return True, str(raw.get("reason") or "external_pep_allow")

    def _check_grant_and_epoch(
        self,
        snapshot: PolicySnapshot,
        grant: ExecutionGrant,
        norm_stage: str,
        action: Optional[str],
    ) -> Optional[PolicyDecision]:
        if not self.verify_grant_signature(grant):
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason="invalid_grant_signature",
                policy_epoch=snapshot.policy_epoch,
                grant_id=grant.grant_id,
                stage=norm_stage,
                action=action,
                policy_hash=snapshot.policy_hash,
            )
        if snapshot.policy_epoch != grant.issued_epoch:
            return PolicyDecision(
                allowed=False,
                decision="stale_auth",
                reason="stale_authorization_epoch",
                policy_epoch=snapshot.policy_epoch,
                grant_id=grant.grant_id,
                stage=norm_stage,
                action=action,
                policy_hash=snapshot.policy_hash,
            )
        allowed_set = {s.strip().lower() for s in grant.allowed_stages}
        if norm_stage not in allowed_set:
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason="stage_not_granted",
                policy_epoch=snapshot.policy_epoch,
                grant_id=grant.grant_id,
                stage=norm_stage,
                action=action,
                policy_hash=snapshot.policy_hash,
            )
        if norm_stage in snapshot.frozen_stages:
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason="stage_frozen_by_policy",
                policy_epoch=snapshot.policy_epoch,
                grant_id=grant.grant_id,
                stage=norm_stage,
                action=action,
                policy_hash=snapshot.policy_hash,
            )
        return None

    def _check_dynamic_ratios(
        self,
        snapshot: PolicySnapshot,
        grant: ExecutionGrant,
        norm_stage: str,
        action: Optional[str],
        payload: Dict[str, Any],
    ) -> Optional[PolicyDecision]:
        if snapshot.require_full_mdr_subsidy and norm_stage in {"penerimaan", "ss.003", "ss.004", "all"} and "gross_amount" in payload:
            mdr_fee = float(payload.get("mdr_fee", 0.0))
            subsidy = float(payload.get("subsidy_from_infak", 0.0))
            if mdr_fee > subsidy + 1e-6:
                return PolicyDecision(
                    allowed=False,
                    decision="deny",
                    reason="mdr_subsidy_policy_violation",
                    policy_epoch=snapshot.policy_epoch,
                    grant_id=grant.grant_id,
                    stage=norm_stage,
                    action=action,
                    policy_hash=snapshot.policy_hash,
                )

        if norm_stage in {"keuangan", "ss.009", "ss.010", "all"} and (
            "net_yield" in payload or "nazhir_share_amount" in payload or "actual_nazhir_share" in payload
        ):
            gross_y = float(payload.get("gross_yield", payload.get("net_yield", 0.0)))
            direct_exp = float(payload.get("direct_expenses", 0.0))
            net_y = float(payload.get("net_yield", gross_y - direct_exp))
            nazhir_amt = float(payload.get("nazhir_share_amount", payload.get("actual_nazhir_share", 0.0)))
            if (net_y <= 0 and nazhir_amt > 0) or (net_y > 0 and nazhir_amt > net_y * snapshot.max_nazhir_share_ratio + 1e-6):
                return PolicyDecision(
                    allowed=False,
                    decision="deny",
                    reason="nazhir_share_ratio_policy_violation",
                    policy_epoch=snapshot.policy_epoch,
                    grant_id=grant.grant_id,
                    stage=norm_stage,
                    action=action,
                    policy_hash=snapshot.policy_hash,
                )
        return None

    def evaluate_stage_transition(
        self,
        grant: ExecutionGrant,
        stage: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> PolicyDecision:
        """Evaluate whether a stage transition is authorized under current policy_epoch."""
        norm_stage = stage.strip().lower()
        data = dict(payload or {})
        snapshot = self.current_snapshot()

        if blocked := self._check_grant_and_epoch(snapshot, grant, norm_stage, action=None):
            return blocked
        if blocked := self._check_dynamic_ratios(snapshot, grant, norm_stage, action=None, payload=data):
            return blocked

        external_checked = self.external_pep_url is not None
        if external_checked:
            ext_ok, ext_reason = self._consult_external_pep("stage_transition", snapshot, grant, norm_stage, None, data)
            if not ext_ok:
                return PolicyDecision(
                    allowed=False,
                    decision="deny",
                    reason=ext_reason or "external_pep_denied",
                    policy_epoch=snapshot.policy_epoch,
                    grant_id=grant.grant_id,
                    stage=norm_stage,
                    action=None,
                    policy_hash=snapshot.policy_hash,
                    external_pep_checked=True,
                )

        return PolicyDecision(
            allowed=True,
            decision="allow",
            reason="policy_epoch_verified",
            policy_epoch=snapshot.policy_epoch,
            grant_id=grant.grant_id,
            stage=norm_stage,
            action=None,
            policy_hash=snapshot.policy_hash,
            external_pep_checked=external_checked,
        )

    def evaluate_side_effect(
        self,
        grant: ExecutionGrant,
        stage: str,
        action: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> PolicyDecision:
        """Evaluate an irreversible side effect (such as Odoo record creation) before execution."""
        norm_stage = stage.strip().lower()
        norm_action = action.strip()
        data = dict(payload or {})
        snapshot = self.current_snapshot()

        if blocked := self._check_grant_and_epoch(snapshot, grant, norm_stage, action=norm_action):
            return blocked

        is_odoo_mutation = norm_action.startswith("odoo.") or "create_record" in norm_action
        if snapshot.block_odoo_mutations and is_odoo_mutation:
            return PolicyDecision(
                allowed=False,
                decision="deny",
                reason="odoo_mutations_blocked_by_policy",
                policy_epoch=snapshot.policy_epoch,
                grant_id=grant.grant_id,
                stage=norm_stage,
                action=norm_action,
                policy_hash=snapshot.policy_hash,
            )

        if blocked := self._check_dynamic_ratios(snapshot, grant, norm_stage, action=norm_action, payload=data):
            return blocked

        external_checked = self.external_pep_url is not None
        if external_checked:
            ext_ok, ext_reason = self._consult_external_pep("side_effect", snapshot, grant, norm_stage, norm_action, data)
            if not ext_ok:
                return PolicyDecision(
                    allowed=False,
                    decision="deny",
                    reason=ext_reason or "external_pep_denied",
                    policy_epoch=snapshot.policy_epoch,
                    grant_id=grant.grant_id,
                    stage=norm_stage,
                    action=norm_action,
                    policy_hash=snapshot.policy_hash,
                    external_pep_checked=True,
                )

        return PolicyDecision(
            allowed=True,
            decision="allow",
            reason="side_effect_authorized",
            policy_epoch=snapshot.policy_epoch,
            grant_id=grant.grant_id,
            stage=norm_stage,
            action=norm_action,
            policy_hash=snapshot.policy_hash,
            external_pep_checked=external_checked,
        )
