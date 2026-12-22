# NAEOS Fencing and Audit Acceptance Matrix

Status: planned sandbox acceptance tests. A row is not passed until an automated test and its evidence are attached.

| ID | Area | Setup / fault injection | Required assertion |
|---|---|---|---|
| FEN-01 | Current token | Current epoch, grant, and token | Commit succeeds once; side-effect count is 1 |
| FEN-02 | Stale token | Token older than authority state | Reject before mutation; side-effect count is 0 |
| FEN-03 | Epoch transition | Epoch changes after PEP allow but before commit | Atomic sink rejects; side-effect count is 0 |
| FEN-04 | TOCTOU race | Coordinate policy update between pre-check and commit | No stale mutation can commit |
| FEN-05 | Token monotonicity | Issue successive grants across policy epochs | Token strictly increases in the authority scope |
| FEN-06 | Token binding | Reuse token with different grant/action/resource | Reject before mutation |
| AUD-01 | Exact identity | Matching full identity tuple | One-to-one reconciliation succeeds |
| AUD-02 | Decision mismatch | Change decision_id only | Reconciliation fails |
| AUD-03 | Workflow mismatch | Change workflow_run_id only | Reconciliation fails |
| AUD-04 | Grant mismatch | Change grant_id only | Reconciliation fails |
| AUD-05 | Stage mismatch | Change stage only | Reconciliation fails |
| AUD-06 | Duplicate | Duplicate tuple in either evidence set | Reconciliation fails and reports duplicate |
| AUD-07 | Missing identity | Null/blank tuple component | Reconciliation fails closed |
| AUD-08 | Orphan evidence | PEP-only or audit-only record | Reconciliation fails and identifies orphan side |
| WRK-01 | Two workers | Independent workers share current authority | Both see consistent authority state; commit rules remain enforced |
| WRK-02 | Stale worker | Worker retains old local snapshot after epoch bump | Commit denied; side-effect count is 0 |
| WRK-03 | Authority unavailable | Timeout or connection failure | Fail closed; side-effect count is 0 |
| WRK-04 | Partition | Worker cannot refresh authority state | Fail closed; no local fallback allow |
| WRK-05 | Concurrent commits | Two workers race using same stale token | At most the permitted commit succeeds; stale/replayed commit rejected |

## Evidence requirements

For each test record: test name, commit SHA, Python version, command, result, relevant assertion/output, and whether the result is local mock-only or integration evidence. Never label a mock-only result as production validation.

## Exit criteria

- Existing PEP v1 contract tests remain green.
- FEN-01 through FEN-06 pass.
- AUD-01 through AUD-08 pass.
- WRK-01 through WRK-05 pass.
- Negative tests prove zero side effects, not merely a deny response.
- No production credentials, real Odoo endpoint, payment rails, or live PII are used.
- Any limitation of the mock gateway is documented beside the evidence.
