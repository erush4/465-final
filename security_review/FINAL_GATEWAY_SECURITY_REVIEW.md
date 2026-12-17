# Separate review of the final gateway patch

Reviewed the working-tree gateway fixes against commit `3764310` (`dos`), including route classification, shared limits, proxy trust, dynamic DNS, and the new CI regression harness. This was a separate review pass with new probes. No application or deployment configuration was changed during the review.

Reviewed `deploy/gateway.conf` SHA-256: `6f0b06df5ff5f5ffa96de805d57121ede4bd0a408f1a3bcb4903ba335570b1b8`.

## Result

No new high- or medium-severity vulnerability, account takeover, cross-account access, or authorization bypass was demonstrated. One low-priority rate-limit coverage gap was confirmed. The evidence does not establish that every vulnerability has been found.

## F1 — Low-priority hardening: unsupported auth paths skip general throttling

**Location:** `deploy/gateway.conf:68`.

`if ($unknown_auth_route) { return 404; }` ends processing in the rewrite phase. As intended, this avoids the shared password-work budget, but it also avoids the general source limiter and connection accounting. The exclusion therefore covers more controls than just the expensive-authentication budget. Nginx documents the [rewrite return behavior](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return).

**Public HTTPS reproduction:** 80 requests to `/api/health` returned 47 responses with 200 and 33 with 429. A comparable burst of 80 requests to `/api/auth/not-a-route` returned 80 responses with 404 and no throttling. Separate trusted-ingress probes corroborated the distinction: 38/42 responses with 200/429 for the known route versus 80 responses with 404 for the unknown route.

**Impact and severity:** callers can exceed the advertised general request budget on these paths. These responses are cheap Nginx-generated errors; they do not reach Flask, password hashing, or SQLite. No outage, sensitive response, or access-control bypass was demonstrated. The existing process-health route also returns early, so this alone does not establish a new resource-exhaustion capability compared with every existing endpoint. Treat it as a low-priority coverage/documentation gap rather than a demonstrated exploitable DoS.

**Recommendation:** preserve exclusion from the password-work budget while applying the general limits before returning the error. One simple option is to let the existing frontend route allowlist reject unsupported paths behind the general gateway controls; another is to reject at a content-phase handler after admission. Add a bounded public-path test of general throttling on unsupported routes. Do not fix this by returning cheap unknown paths to the shared password-work bucket.

## Successful checks

The new harness ran production-mode application services behind a real local Caddy TLS listener on loopback port 14443. The client verified the localhost certificate against the disposable Caddy CA using a dedicated SSL context; certificate verification was not disabled and the host trust store was not changed.

- Anonymous shelves returned 401; the owner could read the fixture shelf; a second user saw an empty shelf and could not delete the owner's book (404).
- An ordinary user could not access administrator users (403). Foreign Origin and incorrect CSRF checks returned 403.
- Rotating public `X-Forwarded-For`, `X-Real-IP`, and `X-Margin-Client-IP` values did not refresh the session-inspection source budget: 11 requests returned 200 and 19 returned 429.
- Canonical, percent-encoded letter, encoded slash, and query-string variants of a lifecycle route all reached validation only within the source budget, then returned 429. Double-encoded and trailing-slash variants were rejected; duplicate-slash requests redirected or were limited; dot segments did not reach the handler. Lowercase and mixed-case methods were rejected before backend email validation. No tested route/method variant reached that handler while escaping its source limiter.
- After the frontend was removed from its Docker network long enough for its name to disappear, public health failed closed with 502. Reconnecting it at a new IP restored public requests automatically, with no gateway reload or restart. Recorded recovery statuses were [502, 502, 502, 502, 200] and recovery took 1.043 seconds after reconnecting.
- Existing test suites were rerun: 39 application/resource tests and 7 security regression tests passed.

## Reproduction and scope

Run from the repository root:

```sh
.venv/bin/python security_review/probe_final_gateway.py
```

The harness and `compose.final-review.yaml` create only a disposable `margin-final-review` project, fixture users/sessions/books, and test volumes. It sends 517 fixed bounded requests plus bounded health polling and removes the stack and volumes afterward. No existing deployment, live account, or real email recipient was modified. SMTP delivery was not exercised.

Results: [final_gateway_review_results.json](final_gateway_review_results.json). Source/method variant checks and one rate comparison simulate distinct client addresses at the private trusted Unix ingress. The forwarding-spoof, authorization, public rate comparison, and DNS-recovery checks traverse the actual verified HTTPS/Caddy/gateway/application chain.

This review focused on the final gateway patch. It did not repeat a complete application audit, current dependency/container advisory scan, HTTP/2 or HTTP/3 stress test, browser/DOM review, Internet-scale DDoS campaign, public certificate issuance, or DNS-poisoning test. Previously identified issues outside this patch were not counted as new findings. The original 24-request cap, budget-isolation, and immediate IP-change fixes also remain covered by `tests/gateway_regressions.py`; this pass added different probes rather than rewriting those expected outcomes.
