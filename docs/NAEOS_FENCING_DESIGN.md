# NAEOS Fencing and Atomic Mutation Design

Status: design proposal for sandbox implementation; not production authorization approval.

## 1. Scope and safety boundary

This change extends the existing `protocol_version: "1"` PEP contract without changing its wire format. Work remains sandbox-only: `MockOdooClient`, synthetic payloads, mock policy authority, and local in-memory audit. No production Odoo, PostgreSQL, payment, beneficiary, wakif, or personal data may be used.

The current post-PEP `current_snapshot()` re-check is useful defense-in-depth, but it is not an atomic commit barrier. A policy update can still occur after the re-check and before `inner.create_record()`. A process-local lock cannot close that gap across independent workers.

## 2. Version and authority fields

Keep these concepts distinct:

- `policy_version`: PEP contract/schema version. For this work it remains string `"1"` at the protocol boundary.
- `policy_epoch`: monotonically increasing policy generation. Every policy mutation that can affect authorization increments it.
- `policy_hash`: digest identifying the effective policy content at that epoch.
- `grant_id`: unique identifier for the authorization grant.
- `fencing_token`: monotonically increasing authority-issued integer (or opaque value with a strictly ordered generation) that prevents a stale worker from committing after a newer grant/policy generation.

A grant used for a protected mutation must be bound to at least `grant_id`, `policy_epoch`, `policy_hash`, subject, action, resource, stage, and workflow run. The fencing token is an additional commit-time freshness control, not a replacement for policy evaluation.

## 3. Required commit-boundary contract

The mutation sink must expose a single operation conceptually equivalent to:

```python
execute_if_current(
    *,
    grant_id: str,
    policy_epoch: int,
    fencing_token: int,
    action: str,
    resource: str,
    mutation: Callable[[], Result],
) -> Result
```

The sink validates the current epoch/token and performs the protected mutation under the same serialization/transaction boundary. If the grant is stale, the sink rejects before invoking the mutation. The test oracle is the side-effect counter: it must remain zero for every rejected commit.

Important limitation: a policy database transaction followed by an unrelated remote Odoo HTTP call is not atomic. Production-grade enforcement requires the Odoo-side mutation gateway (or an equivalent trusted transactional boundary) to validate the fencing token at commit time. A mock gateway can prove the contract and race behavior, but cannot prove production Odoo integration.

## 4. Audit reconciliation identity

Use the full identity tuple:

`(workflow_run_id, decision_id, stage, grant_id)`

Rules:

1. Every component must be present, non-empty, and normalized consistently.
2. Each tuple must be unique in both PEP decisions and audit evidence.
3. Reconciliation is exact one-to-one matching; no partial-key matching.
4. Reject duplicate identities, missing identity fields, orphan PEP decisions, orphan audit records, and cross-run matches.
5. Preserve deterministic output and report counts for matched, unmatched, duplicate, and invalid records.

The in-memory `AuditChain` remains experiment evidence only; it is not durable multi-host audit storage.

## 5. Multi-worker authority model

Independent workers must consult one shared authoritative policy/fencing state. Local worker memory and process-local locks are not authority.

Required behavior:

- A worker with the current epoch/token may proceed only if the commit sink confirms freshness atomically.
- A stale worker is denied even if its local snapshot still says allow.
- Authority timeout, unreachable authority, malformed state, unknown epoch, or partition produces fail-closed behavior.
- Tokens are monotonic within the authority scope and cannot be reused to authorize a later policy generation.
- A worker cannot self-issue or increase its own fencing token.

## 6. Compatibility and rollout

- Preserve existing PEP v1 request/response fields and fail-closed behavior.
- Add fencing as an internal sandbox contract first; do not silently claim that existing remote PEP v1 peers enforce it.
- Keep current tests and scenarios A-E passing.
- Add new focused tests before integrating the new gateway into the pipeline.
- Do not enable any production side effect or change external service configuration in this experiment.

## 7. Open production decisions

The following remain explicitly unproven and must not be inferred from sandbox tests:

- Which durable shared authority stores epochs and fencing-token allocation.
- Which transaction boundary protects the real Odoo mutation.
- How authority state survives restart, failover, and split-brain conditions.
- Durable audit storage, retention, integrity anchoring, and access control.
- Whether all mutation paths are forced through the same gateway.
