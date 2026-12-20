# VulnTracker Residual Risk and Remediation Plan

**Scope and evidence:** Prepared from manual review of `main 1.py`, `models 1.py`, and `test_api.py`, plus the publicly visible starter-code configuration. The latest branch, deployments, and scan reports have **not** been validated. This plan is not evidence that a fix or compensating control has been deployed.

## Task 3 remediation boundary

The proposed code-fix set is **VT-001 (password logging), VT-002 (scan ownership authorization), and VT-003 (Task 1 shared-link password rate limiting)**. Their status is **pending verification**, not 'remediated', until the Git diff, tests, and running endpoints confirm the fixes. See `docs/findings.md` for rationale.

## Findings not addressed in the proposed one-hour remediation

| ID / severity | Why not fixed in initial scope | Residual risk if deferred | Estimated remediation effort* | Compensating controls (verified?) | Owner / proposed next action |
|---|---|---|---|---|---|
| **VT-004 / High:** detailed exception responses | Time-box prioritizes credential protection, object authorization, and Task 1 password guessing | Stack traces and exception details may reveal internal structure and sensitive runtime information | **2–4 hours**, including regression tests | **None verified.** Restrict service exposure and rely on upstream generic 5xx substitution only if actually configured and tested | API owner: return a generic 500 body; log sanitized exceptions server-side; test 500 responses |
| **VT-005 / Medium:** reflective credentialed CORS | Approved frontend origins and authentication model must be established before choosing a safe allowlist | Browser clients from untrusted origins may receive permissive cross-origin authorization, depending on credential model | **2–4 hours** plus environment validation | **None verified.** An ingress/web gateway origin allowlist could mitigate only if implemented and tested | API/platform owner: replace custom middleware with explicitly configured CORS allowlist |
| **VT-006 / Critical if credentials live:** hardcoded secrets | Current `config.py` and runtime secret distribution have not been provided; rotation takes more than a simple source edit | Exposed signing or service credentials may remain usable; mere removal from Git does not revoke them | **0.5–2 days**, variable with deployment and rotation dependencies | **None verified.** Private networking is not a substitute for rotating leaked keys | Platform/security owner: verify live exposure, rotate keys immediately if active, use secrets manager, audit access |
| **VT-007 / Potential High:** search access isolation | Actual `search_scans_by_query` implementation was not provided, so the vulnerability remains unconfirmed | Search could reveal other users' findings if ownership filters are missing | **2–4 hours** for code review, patch, and multi-user tests | **None verified.** Authenticated search alone does not enforce tenant isolation | API owner: inspect database helper, constrain by authenticated owner, use bound parameters |

*Effort figures are rough engineering estimates, not validated delivery commitments; exclude approvals, rollout, and incident response.

## Risks needing explicit decisions

- **VT-006:** If hardcoded values were genuine production secrets, treat them as compromised and rotate urgently; do **not** defer merely because Task 3 is time-boxed.
- **VT-007:** Do not label confirmed SQL injection or cross-tenant disclosure until the helper implementation or tests demonstrate it.
- **VT-003:** A local/IP-only rate limiter reduces attack volume but may be bypassed across proxies/replicas. Prefer shared backing storage, correct proxy trust configuration, shared-token-aware controls, and security monitoring.
- Shared report expiration, SHA-256 token hashing, and PBKDF2 password verification are present in the submitted snapshot, but those features do not by themselves prevent password guessing.

## Closure criteria

For each finding: (1) attach reproduction or tool evidence; (2) link the code commit/PR; (3) add a negative regression test; (4) re-run tests/scanners; (5) update status to **Fixed**, **Accepted**, **Mitigated**, or **Open**; and (6) record the risk decision and approver for anything accepted. No residual risk should be described as accepted until an authorized owner approves it.

## Revisit schedule

Review High/Critical residual findings before production exposure or within the next engineering sprint, whichever is earlier. Confirm any controls in the real environment rather than assuming they exist.
