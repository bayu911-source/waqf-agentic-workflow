"""Fail-closed NAEOS protocol_version='1' PEP adapter, redaction guard, and audit reconciliation."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .policy_pep import PolicyDecision, PolicyEnforcementError

NAEOS_PEP_PROTOCOL_VERSION = "1"
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SENSITIVE_KEY_TOKENS: Tuple[str, ...] = (
    "token",
    "secret",
    "password",
    "api_key",
    "authorization",
    "raw_payload",
    "nik",
    "email",
    "phone",
)


def _utc_now_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_payload_digest(payload: Any) -> str:
    """Compute canonical digest string (`sha256:<64-hex>`) without exposing raw payload content."""
    digest = hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _is_sensitive_key(key: str) -> bool:
    normalized = str(key).strip().lower().replace("-", "_").replace(" ", "_")
    return any(tok in normalized for tok in _SENSITIVE_KEY_TOKENS)


def sanitize_digest_only_context(
    data: Any,
    *,
    reject_sensitive: bool = False,
    _path: str = "",
    _stripped_out: Optional[List[str]] = None,
) -> Any:
    """Recursively strip (or reject when `reject_sensitive=True`) token/secret/PII keys."""
    if isinstance(data, dict):
        cleaned: Dict[str, Any] = {}
        for raw_key, raw_val in data.items():
            key = str(raw_key)
            full_path = f"{_path}.{key}" if _path else key
            if _is_sensitive_key(key):
                if reject_sensitive:
                    raise ValueError(f"Sensitive field forbidden in digest-only PEP context: '{full_path}'")
                if _stripped_out is not None:
                    _stripped_out.append(full_path)
                continue
            cleaned[key] = sanitize_digest_only_context(
                raw_val,
                reject_sensitive=reject_sensitive,
                _path=full_path,
                _stripped_out=_stripped_out,
            )
        return cleaned
    if isinstance(data, list):
        return [
            sanitize_digest_only_context(
                item,
                reject_sensitive=reject_sensitive,
                _path=f"{_path}[{idx}]",
                _stripped_out=_stripped_out,
            )
            for idx, item in enumerate(data)
        ]
    return data


@dataclass
class NaeosPepRequest:
    """NAEOS protocol_version='1' Policy Enforcement Point request with digest-only context."""

    workflow_run_id: str
    node_id: str
    subject: Dict[str, Any]
    action: str
    resource: Dict[str, Any]
    stage: str
    policy_version: Any
    grant_id: str
    context: Dict[str, Any]
    protocol_version: str = NAEOS_PEP_PROTOCOL_VERSION
    redacted_fields: List[str] = field(default_factory=list, repr=False, compare=False)

    def __post_init__(self) -> None:
        stripped: List[str] = []
        self.subject = dict(
            sanitize_digest_only_context(dict(self.subject or {}), _path="subject", _stripped_out=stripped)
        )
        self.resource = dict(
            sanitize_digest_only_context(dict(self.resource or {}), _path="resource", _stripped_out=stripped)
        )
        self.context = dict(
            sanitize_digest_only_context(dict(self.context or {}), _path="context", _stripped_out=stripped)
        )
        self.redacted_fields = stripped

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol_version": str(self.protocol_version),
            "workflow_run_id": self.workflow_run_id,
            "node_id": self.node_id,
            "subject": self.subject,
            "action": self.action,
            "resource": self.resource,
            "stage": self.stage,
            "policy_version": self.policy_version,
            "grant_id": self.grant_id,
            "context": self.context,
        }


@dataclass(frozen=True)
class NaeosPepResponse:
    """Normalized NAEOS protocol_version='1' PEP evaluation response."""

    protocol_version: str
    decision_id: str
    decision: str  # "allow" | "deny"
    reason_code: str
    policy_version: Any
    grant_status: str
    evaluated_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _versions_match(actual: Any, expected: Any) -> bool:
    if expected is None:
        return True
    if actual is None:
        return False
    return str(actual).strip() == str(expected).strip()


def _parse_epoch_int(value: Any, fallback: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _is_valid_rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        datetime.fromisoformat(raw)
        return True
    except ValueError:
        return False


class NaeosPepAdapter:
    """Fail-closed PEP adapter supporting in-process evaluators or sandbox HTTP transport."""

    def __init__(
        self,
        evaluator: Optional[Callable[[NaeosPepRequest], Any]] = None,
        endpoint_url: Optional[str] = None,
        timeout_seconds: float = 2.0,
        expected_policy_version: Optional[Any] = None,
    ) -> None:
        if float(timeout_seconds) <= 0:
            raise ValueError("timeout_seconds must be positive.")
        self._evaluator = evaluator
        self.endpoint_url = endpoint_url.strip() if isinstance(endpoint_url, str) and endpoint_url.strip() else None
        self.timeout_seconds = float(timeout_seconds)
        self.expected_policy_version = expected_policy_version
        self._lock = threading.Lock()
        self.decisions: List[Dict[str, Any]] = []

    def _deny_response(
        self,
        *,
        reason_code: str,
        policy_version: Any,
        grant_status: str = "denied",
        decision_id: Optional[str] = None,
    ) -> NaeosPepResponse:
        return NaeosPepResponse(
            protocol_version=NAEOS_PEP_PROTOCOL_VERSION,
            decision_id=decision_id or f"naeos-deny-{uuid.uuid4().hex[:12]}",
            decision="deny",
            reason_code=reason_code,
            policy_version=policy_version,
            grant_status=grant_status,
            evaluated_at=_utc_now_rfc3339(),
        )

    def _validate_request(self, request: NaeosPepRequest) -> Optional[str]:
        if not isinstance(request, NaeosPepRequest):
            return "invalid_pep_request_type"
        if str(request.protocol_version) != NAEOS_PEP_PROTOCOL_VERSION:
            return "unsupported_protocol_version"
        for field_name in ("workflow_run_id", "node_id", "action", "stage", "grant_id"):
            val = getattr(request, field_name, None)
            if not isinstance(val, str) or not val.strip():
                return f"missing_required_field:{field_name}"
        if request.policy_version is None or str(request.policy_version).strip() == "":
            return "missing_required_field:policy_version"
        if not isinstance(request.subject, dict) or not isinstance(request.resource, dict) or not isinstance(request.context, dict):
            return "invalid_pep_structure"
        digest = request.context.get("payload_digest")
        if not isinstance(digest, str) or not _SHA256_DIGEST_RE.fullmatch(digest):
            return "invalid_digest_only_context"
        return None

    def _normalize_raw_response(
        self,
        raw: Any,
        expected_version: Any,
    ) -> NaeosPepResponse:
        if isinstance(raw, NaeosPepResponse):
            data = raw.to_dict()
        elif isinstance(raw, dict):
            data = raw
        else:
            return self._deny_response(
                reason_code="malformed_pep_response",
                policy_version=expected_version,
                grant_status="error",
            )

        proto = data.get("protocol_version")
        if str(proto) != NAEOS_PEP_PROTOCOL_VERSION:
            return self._deny_response(
                reason_code="unsupported_response_protocol_version",
                policy_version=expected_version,
                grant_status="error",
            )

        decision_id = data.get("decision_id")
        decision = data.get("decision")
        reason_code = data.get("reason_code")
        policy_version = data.get("policy_version")
        grant_status = data.get("grant_status")
        evaluated_at = data.get("evaluated_at")

        if (
            not isinstance(decision_id, str)
            or not decision_id.strip()
            or decision not in {"allow", "deny"}
            or not isinstance(reason_code, str)
            or not reason_code.strip()
            or policy_version is None
            or not isinstance(grant_status, str)
            or not grant_status.strip()
            or not _is_valid_rfc3339(evaluated_at)
        ):
            return self._deny_response(
                reason_code="malformed_pep_response_fields",
                policy_version=expected_version,
                grant_status="error",
            )

        if expected_version is not None and not _versions_match(policy_version, expected_version):
            return self._deny_response(
                reason_code="stale_policy_version_in_response",
                policy_version=expected_version,
                grant_status="stale",
                decision_id=decision_id,
            )

        if decision == "allow" and grant_status.strip().lower() not in {"valid", "active", "allow"}:
            return self._deny_response(
                reason_code="invalid_grant_status_for_allow",
                policy_version=policy_version,
                grant_status=grant_status,
                decision_id=decision_id,
            )

        return NaeosPepResponse(
            protocol_version=NAEOS_PEP_PROTOCOL_VERSION,
            decision_id=decision_id,
            decision=decision,
            reason_code=reason_code,
            policy_version=policy_version,
            grant_status=grant_status,
            evaluated_at=evaluated_at,
        )

    def _call_http_authority(self, request: NaeosPepRequest) -> Any:
        assert self.endpoint_url is not None
        req = urllib.request.Request(
            self.endpoint_url,
            data=_canonical_json(request.to_dict()).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def evaluate(
        self,
        request: NaeosPepRequest,
        expected_policy_version: Optional[Any] = None,
    ) -> NaeosPepResponse:
        """Evaluate a NaeosPepRequest failing closed on any error, timeout, or mismatch."""
        started = time.perf_counter()
        target_expected = expected_policy_version if expected_policy_version is not None else self.expected_policy_version
        effective_version = target_expected if target_expected is not None else getattr(request, "policy_version", None)

        validation_err = self._validate_request(request)
        if validation_err is not None:
            resp = self._deny_response(
                reason_code=validation_err,
                policy_version=effective_version,
                grant_status="invalid",
            )
        elif target_expected is not None and not _versions_match(request.policy_version, target_expected):
            resp = self._deny_response(
                reason_code="stale_policy_version",
                policy_version=target_expected,
                grant_status="stale",
            )
        elif self._evaluator is not None:
            try:
                raw = self._evaluator(request)
                resp = self._normalize_raw_response(raw, effective_version)
            except TimeoutError:
                resp = self._deny_response(
                    reason_code="pep_authority_timeout",
                    policy_version=effective_version,
                    grant_status="unavailable",
                )
            except Exception as exc:
                resp = self._deny_response(
                    reason_code=f"pep_evaluator_error:{type(exc).__name__}",
                    policy_version=effective_version,
                    grant_status="error",
                )
        elif self.endpoint_url is not None:
            try:
                raw = self._call_http_authority(request)
                resp = self._normalize_raw_response(raw, effective_version)
            except urllib.error.HTTPError as exc:
                try:
                    err_json = json.loads(exc.read().decode("utf-8"))
                    resp = self._normalize_raw_response(err_json, effective_version)
                    if resp.decision == "allow":
                        resp = self._deny_response(
                            reason_code=f"pep_http_error_{exc.code}",
                            policy_version=effective_version,
                            grant_status="denied",
                        )
                except Exception:
                    resp = self._deny_response(
                        reason_code=f"pep_http_error_{exc.code}",
                        policy_version=effective_version,
                        grant_status="unavailable",
                    )
            except (TimeoutError, urllib.error.URLError, json.JSONDecodeError, ValueError):
                resp = self._deny_response(
                    reason_code="pep_authority_unreachable_or_timeout",
                    policy_version=effective_version,
                    grant_status="unavailable",
                )
            except Exception as exc:
                resp = self._deny_response(
                    reason_code=f"pep_transport_error:{type(exc).__name__}",
                    policy_version=effective_version,
                    grant_status="unavailable",
                )
        else:
            resp = self._deny_response(
                reason_code="pep_authority_unconfigured",
                policy_version=effective_version,
                grant_status="unavailable",
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
        record = {
            "workflow_run_id": getattr(request, "workflow_run_id", ""),
            "decision_id": resp.decision_id,
            "grant_id": getattr(request, "grant_id", ""),
            "stage": getattr(request, "stage", ""),
            "node_id": getattr(request, "node_id", ""),
            "action": getattr(request, "action", ""),
            "decision": resp.decision,
            "reason_code": resp.reason_code,
            "policy_version": resp.policy_version,
            "grant_status": resp.grant_status,
            "evaluated_at": resp.evaluated_at,
            "latency_ms": elapsed_ms,
            "request": request.to_dict() if isinstance(request, NaeosPepRequest) else {},
            "response": resp.to_dict(),
        }
        with self._lock:
            self.decisions.append(record)
        return resp

    def enforce_or_raise(
        self,
        request: NaeosPepRequest,
        expected_policy_version: Optional[Any] = None,
    ) -> NaeosPepResponse:
        """Evaluate PEP request and raise PolicyEnforcementError unless decision == 'allow'."""
        resp = self.evaluate(request, expected_policy_version=expected_policy_version)
        if resp.decision != "allow":
            policy_decision = PolicyDecision(
                allowed=False,
                decision="stale_auth" if resp.grant_status == "stale" else "deny",
                reason=resp.reason_code,
                policy_epoch=_parse_epoch_int(resp.policy_version, fallback=0),
                grant_id=request.grant_id if isinstance(request, NaeosPepRequest) else "",
                stage=request.stage if isinstance(request, NaeosPepRequest) else "",
                action=request.action if isinstance(request, NaeosPepRequest) else None,
                policy_hash=str(request.context.get("policy_hash", "")) if isinstance(request, NaeosPepRequest) and isinstance(request.context, dict) else "",
                external_pep_checked=True,
            )
            raise PolicyEnforcementError(policy_decision)
        return resp


def _normalize_decision_item(item: Any) -> Dict[str, Any]:
    if isinstance(item, NaeosPepResponse):
        return item.to_dict()
    if isinstance(item, dict):
        if isinstance(item.get("response"), dict):
            merged = dict(item["response"])
            for key in ("workflow_run_id", "grant_id", "stage", "node_id", "action"):
                merged.setdefault(key, item.get(key))
            return merged
        return dict(item)
    raise TypeError(f"Unsupported decision entry type: {type(item).__name__}")


def _normalize_audit_item(item: Any) -> Dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, "__dict__"):
        return asdict(item)
    raise TypeError(f"Unsupported audit entry type: {type(item).__name__}")


def reconcile_pep_with_audit_chain(
    decisions: Sequence[Any],
    audit_entries: Any,
) -> Dict[str, Any]:
    """Reconcile PEP decisions using exact (run, decision, stage, grant) identity."""
    raw_audit = audit_entries.to_list() if hasattr(audit_entries, "to_list") else list(audit_entries)
    norm_decisions = [_normalize_decision_item(d) for d in decisions]
    all_audit = [_normalize_audit_item(a) for a in raw_audit]
    # Stage-only audit events are outside the PEP decision reconciliation domain.
    norm_audit = [
        item for item in all_audit
        if item.get("pep_evaluated", bool(item.get("decision_id")))
    ]
    identity_fields = ("workflow_run_id", "decision_id", "stage", "grant_id")

    def identity(item: Dict[str, Any]) -> Optional[Tuple[str, str, str, str]]:
        values = tuple(str(item.get(field) or "").strip() for field in identity_fields)
        if any(not value for value in values):
            return None
        return values  # type: ignore[return-value]

    decision_keys = [identity(item) for item in norm_decisions]
    audit_keys = [identity(item) for item in norm_audit]
    invalid_decisions = [item for item, key in zip(norm_decisions, decision_keys) if key is None]
    invalid_audit = [item for item, key in zip(norm_audit, audit_keys) if key is None]

    def duplicates(keys: Sequence[Optional[Tuple[str, str, str, str]]]) -> List[Tuple[str, str, str, str]]:
        seen: set[Tuple[str, str, str, str]] = set()
        dupes: set[Tuple[str, str, str, str]] = set()
        for key in keys:
            if key is not None:
                if key in seen:
                    dupes.add(key)
                seen.add(key)
        return sorted(dupes)

    duplicate_decisions = duplicates(decision_keys)
    duplicate_audit = duplicates(audit_keys)
    audit_by_key = {key: idx for idx, key in enumerate(audit_keys) if key is not None}
    matched_records: List[Dict[str, Any]] = []
    unmatched_decisions: List[Dict[str, Any]] = []
    used_audit_indices: set[int] = set()

    for dec, key in zip(norm_decisions, decision_keys):
        if key is None or key in duplicate_decisions or key not in audit_by_key or key in duplicate_audit:
            unmatched_decisions.append(dec)
            continue
        idx = audit_by_key[key]
        used_audit_indices.add(idx)
        aud = norm_audit[idx]
        aud_status = str(aud.get("status") or "").lower()
        aud_decision = str(aud.get("decision") or "").lower()
        dec_outcome = str(dec.get("decision") or "").lower()
        consistent = (
            (dec_outcome == "allow" and aud_status == "completed")
            or (dec_outcome == "allow" and aud_status == "blocked" and aud_decision == "stale_auth")
            or (dec_outcome == "deny" and aud_status == "blocked" and aud_decision in {"deny", "stale_auth"})
        )
        matched_records.append(
            {
                "workflow_run_id": key[0],
                "decision_id": key[1],
                "stage": key[2],
                "grant_id": key[3],
                "pep_decision": dec_outcome,
                "pep_reason_code": dec.get("reason_code"),
                "audit_index": aud.get("index"),
                "audit_status": aud.get("status"),
                "audit_decision": aud.get("decision"),
                "audit_record_hash": aud.get("record_hash"),
                "consistent": consistent,
            }
        )

    unmatched_audit = [
        item for idx, item in enumerate(norm_audit)
        if idx not in used_audit_indices
    ]
    all_consistent = all(record["consistent"] for record in matched_records)
    has_identity_errors = bool(invalid_decisions or invalid_audit or duplicate_decisions or duplicate_audit)
    reconciled = (
        bool(norm_decisions)
        and not has_identity_errors
        and len(unmatched_decisions) == 0
        and len(unmatched_audit) == 0
        and len(matched_records) == len(norm_decisions) == len(norm_audit)
        and all_consistent
    )
    return {
        "reconciled": reconciled,
        "total_decisions": len(norm_decisions),
        "total_audit_entries": len(norm_audit),
        "matched_count": len(matched_records),
        "unmatched_decision_count": len(unmatched_decisions),
        "unmatched_audit_count": len(unmatched_audit),
        "invalid_decision_identity_count": len(invalid_decisions),
        "invalid_audit_identity_count": len(invalid_audit),
        "duplicate_decision_identities": [list(key) for key in duplicate_decisions],
        "duplicate_audit_identities": [list(key) for key in duplicate_audit],
        "workflow_run_ids": sorted({key[0] for key in decision_keys if key is not None}),
        "decision_ids": [item.get("decision_id") for item in norm_decisions],
        "grant_ids": sorted({key[3] for key in decision_keys if key is not None}),
        "stages": [item.get("stage") for item in norm_decisions],
        "matched_records": matched_records,
        "unmatched_decisions": unmatched_decisions,
        "unmatched_audit_entries": unmatched_audit,
        "invalid_decision_identities": invalid_decisions,
        "invalid_audit_identities": invalid_audit,
    }
