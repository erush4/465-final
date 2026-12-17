# DoS hardening and bounded load test

This records the original load run before the later gateway fixes. For current validation and the latest `load_results.json`, see [DOS_FIX_REPORT.md](DOS_FIX_REPORT.md).

Tested December 16, 2026 (America/Denver). This report covers the current working tree; historical review reports remain unchanged.

## Changes

- Check recovery/verification token existence, purpose, expiry, account state, and pending-registration lifetime before scrypt. Recheck authorization and password version inside the redemption transaction after hashing, preserving single-use behavior under races.
- Store an unusable password marker for pending signups instead of computing a throwaway hash. Pending markers can never authenticate, including after an operator verifies an email.
- Reject exhausted persistent quotas using WAL reads before acquiring a write lock; recheck inside the write transaction for concurrent requests. Limit SQLite lock waits to 250 ms.
- Add an Nginx gateway before Flask: 20 requests/second/source (burst 30), authentication 2/second/source and 8/second globally (burst 8), and active request limits of 8/source and 24 globally. Excess requests receive 429 with Retry-After. Buffer small bodies and limit header/body/idle waits. Bound Caddy reads as well.
- Allow two concurrent API proxy operations per frontend worker, returning 503 when busy, with three-second upstream socket timeouts. Keep frontend threads available for static pages. Reject malformed login Unicode before hashing.
- Publish only Caddy in production. Caddy connects to the gateway through a shared Unix socket; only socket connections may supply the gateway's forwarded client IP. TCP clients cannot override it. The gateway overwrites forwarding headers; frontend trusts them only with TRUST_GATEWAY=1. Ship Caddy and gateway configurations inside their images.

## Method and results

Run `.venv/bin/python tests/load.py`. It creates an isolated margin-load Compose project on loopback port 14000, using disposable SQLite storage, a test session, a test shelf, and local Mailpit. No live account, real recipient, or existing deployment was targeted. Its containers and volumes were removed afterward.

The test traversed Caddy → Unix socket → Nginx → frontend Gunicorn → backend Gunicorn → SQLite. Caddy used an HTTP listener locally to avoid public certificate issuance. The same Caddyfile was separately validated with an HTTPS production hostname. The load source offered 40 requests/second for three phases of 240 requests each (720 total), with at most 12 workers and a five-second client timeout. Invalid-token requests included forged forwarding headers; the source budget still held. A separate real source inside the backend container sent 100 authenticated shelf requests at four per second through the gateway. These owner probes bypassed Caddy but traversed the same frontend/backend services.

| Load phase | Requests | HTTP status counts | p95 latency |
| --- | ---: | --- | ---: |
| invalid tokens | 240 | 400: 20, 429: 220 | 27.17 ms |
| login | 240 | 429: 228, 401: 12 | 101.32 ms |
| authenticated reads | 240 | 200: 150, 429: 90 | 6.85 ms |

All 720 load requests completed without HTTP 5xx or transport errors. 538 excess requests received 429. All 100 separate-source authenticated shelf probes returned the expected content with HTTP 200; p95 was 6.55 ms (maximum 16.98 ms). After a two-second drain interval, all 10 health requests returned 200 (p95 5.38 ms), and correct login succeeded in 118.58 ms. No containers restarted or reported an OOM kill during the test.

Raw statuses, latencies, sampled Docker CPU/memory, and before/after restart/OOM state are in [load_results.json](load_results.json). Samples are periodic observations, not continuous peak measurements.

Additional validation: 39 application/resource regression tests and 7 security regression tests passed; the isolated Docker smoke test passed normal email delivery, signup, verification, reset, admin permissions, CRUD, isolation, and restart persistence through the gateway. Development and production Compose configurations validated.

## Limits

This is evidence for the stated bounded workload, not a capacity ceiling or proof of DoS immunity. It did not exercise a distributed attack, network saturation, public TLS handshakes, slow-client campaigns, long-duration disk growth, or live SMTP failure. Nginx buckets reset on gateway restart; backend quotas remain persistent. Clients sharing a public source IP share its budget. Overload can deliberately produce 429/503. Caddy used a 64 MiB cap in the load fixture versus 256 MiB in production; other container limits matched the base Compose configuration. Native servers require equivalent gateway controls before exposure. Internet-scale volumetric attacks require upstream protection.
