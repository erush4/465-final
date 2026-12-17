# Gateway security fixes and validation

Validated against the working tree after the findings in `DOS_SECURITY_REVIEW.md`. The original review and its raw results are retained as historical evidence.

## Changes

- D1: the 24-request aggregate connection limit now uses the fixed nonempty key `gateway`. The per-source eight-request limit remains.
- D2: unsupported auth paths are rejected before shared authentication accounting. Supported POST lifecycle routes retain a per-source budget. Only POST login, verification, and reset share the password-work budget. Session inspection and logout have an independent per-source budget; general source and connection limits still apply.
- D3: a shared upstream uses Docker DNS with a one-second validity interval and dynamic `resolve`, so frontend address changes no longer require a manual gateway reload.

## Targeted regressions

Run `.venv/bin/python tests/gateway_regressions.py`. These tests run in CI as well.

- Nine simultaneous held requests from one simulated source admitted eight and rejected the ninth with 429.
- Thirty-two simultaneous held requests across five simulated sources admitted exactly 24 and rejected the remaining eight with 429.
- Eighty anonymous requests to an unsupported auth route all returned 404. All ten separate-source owner session checks returned 200.
- A burst of sixteen requests to the real password-reset route produced nine controlled 400 responses and seven 429 responses. The owner could still inspect the session and shelf, then log out successfully. Subsequent owner session checks returned 401, proving logout revoked the session.
- Changing the frontend IP recovered public requests automatically, without reload. Recorded statuses: [504, 200]; elapsed 4.512 seconds, including the direct frontend check.

Raw targeted results: [dos_fix_results.json](dos_fix_results.json). Multi-source tests simulate distinct addresses at the trusted Unix-socket ingress; they are not public header-spoofing tests. The IP-change check traverses Caddy, gateway, frontend, and backend.

## Other validation

- Application/resource regressions: 39 passed.
- Security regressions: 7 passed.
- Docker smoke test passed email delivery, signup, verification, recovery, permissions, isolation, CRUD, and restart persistence.
- Development and production Compose configurations validated.
- The bounded Docker load test passed again: 720 load requests, at a scheduled 40/second with at most 12 workers, across invalid-token, login, and authenticated-read phases. No HTTP 5xx or transport errors occurred.
- All 100 separate-source shelf probes returned 200; p95 latency was 6.4 ms. Recovery health requests and correct login succeeded. No containers restarted or reported OOM kills.

Latest load data: [load_results.json](load_results.json). Both disposable stacks and their test volumes were removed. No existing deployment, live account, or real SMTP recipient was modified.

## Practical limits

A frontend replacement can still cause a brief interruption while DNS refreshes; the test permits transient failures and requires automatic recovery. `/gateway-health` remains a process check; monitor `/api/health` through Caddy for end-to-end health. Clients sharing a source IP share its quotas. Finite capacity can still be exhausted; these results cover the stated bounded workloads, not Internet-scale DDoS or public TLS capacity.
