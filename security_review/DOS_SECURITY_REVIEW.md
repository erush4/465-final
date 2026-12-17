# Security review of DoS hardening

**Remediation:** the three findings below have since been fixed and verified. See [DOS_FIX_REPORT.md](DOS_FIX_REPORT.md) and `tests/gateway_regressions.py`. The original reproduction harness and results describe the reviewed revision.

Reviewed December 16, 2026 (America/Denver), commit `3764310` (`dos`) against parent `e50d0b5` (`fix 1`). Application code and deployment configuration were not modified during this review.

Three availability findings were reproduced in a disposable Docker deployment. No account takeover, privilege escalation, or cross-account data access was demonstrated. Severity is qualitative and reflects prerequisites and observed impact.

## D1 — Medium: configured global connection limit is inactive

**Location:** `deploy/gateway.conf:22`, `deploy/gateway.conf:37`.

The total connection zone uses `$server_name`, but the server block never sets `server_name`. Nginx consequently uses an empty name, and empty limit-zone keys are not accounted. The configured `limit_conn total 24` does not enforce a global cap.

**Reproduction:** nine concurrent requests from one simulated source admitted eight incomplete bodies and rejected the ninth with 429, confirming the per-source connection limit works. A separate probe opened 32 simultaneous requests across five simulated sources, holding their declared two-byte bodies briefly. All 32 waited for their bodies without a connection-limit rejection. After the bodies were completed, all 32 reached application validation and returned 400. This exceeds the advertised 24-request global cap.

**Impact limits:** the test did not exhaust workers or demonstrate an outage. Per-source limits, worker-connection limits, request rates, and timeouts still apply. Distributing source addresses can nevertheless bypass the intended aggregate resource budget. The prior load test had at most 12 workers and did not test this boundary.

**Fix:** use a fixed nonempty global key or explicitly set a nonempty server name. Add an integration test that holds more than 24 requests across enough sources and verifies rejection while the first 24 remain active.

Nginx documents both the [empty default server name](https://nginx.org/en/docs/http/server_names.html#miscellaneous_names) and [unaccounted empty connection-zone keys](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html#limit_conn_zone).

## D2 — Medium: cheap anonymous requests consume the global authentication budget

**Location:** `deploy/gateway.conf:18`, `deploy/gateway.conf:34`.

Every URI beginning `/api/auth/` shares the same global bucket. This includes nonexistent routes and cheap session/logout operations as well as expensive password checks. Anonymous traffic can therefore deny these operations to an otherwise eligible owner without making the backend do expensive work.

**Reproduction:** the test sent 80 anonymous GET requests to `/api/auth/not-a-route` over five seconds, simulating four source addresses at the trusted gateway ingress. The owner used a separate source at two session checks per second, within its own source rate. Anonymous requests received 46 responses with 404 and 34 with 429. Nine of the owner's ten session checks received 429, and an authenticated logout with correct Origin and CSRF also received 429. The same owner's book endpoint returned 200. After 1.5 seconds without the anonymous traffic, the session check and logout both succeeded.

**Impact limits:** this is temporary denial of authentication-related operations, not session theft. The bucket is deliberately a shared capacity control; the defect is that cheap/invalid routes consume the same budget as sensitive operations. Arbitrarily large distributed traffic can still saturate finite capacity even after better classification.

**Fix:** reject unsupported auth paths before shared expensive-work accounting. Give session inspection and logout separate budgets; reserve the expensive-operation bucket for the routes that need it. Retain per-source limits and an overall resource bound.

## D3 — Medium, operational: gateway retains stale frontend IP after replacement

**Location:** `deploy/gateway.conf:48`; process-only health check at `deploy/gateway.conf:46`.

`proxy_pass http://frontend:3000` resolves the frontend hostname at Nginx startup. This configuration has no runtime resolver or dynamically resolved upstream. If frontend replacement changes its Docker IP while the gateway stays running, requests continue going to the former IP.

**Reproduction:** the isolated frontend was disconnected and reconnected to its Docker network at a different free IP, preserving its `frontend` DNS alias. A direct request using that hostname returned 200, but the public Caddy/gateway path returned 504. `/gateway-health` still returned 200. Reloading Nginx restored public requests to 200.

**Impact limits:** this requires an upstream address change, such as during replacement/deployment; no remote method of forcing that change was demonstrated. It is a new availability regression introduced by the additional static upstream. The test did not establish credential leakage to a reassigned address.

**Fix:** configure runtime Docker DNS resolution for the upstream, or reliably reload the gateway when frontend addresses change. Monitor an end-to-end endpoint in addition to process health. See Nginx [upstream DNS resolution](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#resolve).

## Validation and limitations

- Existing application/resource tests: 39 passed.
- Existing security regression tests: 7 passed.
- Targeted probes: all three findings above reproduced. Passing probe assertions describe vulnerable behavior; they are not regression assertions that the defects are fixed.
- Existing tests continue to cover token single use, revocation during hashing, pending-password rejection, origin/CSRF checks, and account/privilege isolation.

Run `.venv/bin/python security_review/probe_dos_review.py` from the repository root. Results are saved in `security_review/dos_review_results.json`. The harness uses only an isolated `margin-review` Compose project, disposable users/sessions/database volumes, and loopback port 14000. It removes its containers and volumes afterward. No real SMTP recipients or existing deployment were used.

The multi-source rate/concurrency probes use a one-shot client on the private Unix socket to simulate the trusted edge reporting distinct sources. They do not demonstrate public forwarding-header spoofing or an Internet attack from independent networks. The IP-change test traverses the actual public local Caddy/gateway/frontend/backend chain, using HTTP without real certificates. These are bounded reproductions, not a load-capacity or production TLS assessment. No new dependency-advisory or container-image scan was performed.

The previously documented distributed-guessing tradeoff and failed-mail retry issue were outside the DoS diff and were not counted as new findings. No application fixes were applied as part of this review.
