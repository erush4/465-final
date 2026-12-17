# Margin: penetration test after `fix 1`

**Reviewed:** December 12, 2026. **Target:** commit `e50d0b5` (`fix 1`), compared with `26016d6`. **Context:** owner-authorized review of the author's BYU CS 465 project.

## Result

The previous account-lifecycle fixes held in the tests run. No account takeover, privilege escalation, or cross-account book access was demonstrated. The change introduces a conditional reduction in resistance to distributed password guessing and a recovery-delivery availability regression. An existing malformed-input defect also remains.

| ID | Assessment | Observation | Introduced by `fix 1`? |
| --- | --- | --- | --- |
| R1 | Medium, conditional | Each additional source gets a fresh password-guess budget for the same account | Yes; intentional lockout-prevention tradeoff |
| R2 | Low, availability | Resending recovery mail does not restart exhausted delivery retries | Yes |
| R3 | Low, input handling | Escaped unpaired Unicode surrogates cause anonymous login requests to return 500 | No; reproduced in both commits |

These are qualitative severities, not CVSS scores. R1 requires multiple genuine client sources and a guessable password to lead to compromise. R2 requires an existing delivery problem. R3 demonstrated per-request failures, not sustained denial of service.

## Scope and method

Reviewed the backend, mail worker, frontend proxy/browser code, deployment configuration, recent diff, and earlier reports. Ran the existing test suites and a new bounded probe harness using a temporary SQLite database, disposable accounts, and an isolated frontend/backend pair on ephemeral loopback ports. The servers used Werkzeug with Python 3.13.5, not the production Gunicorn/Caddy stack.

HTTP probes traversed the real frontend proxy and backend. Tests requiring distinct peer addresses used Flask test clients with simulated `REMOTE_ADDR` values; they were not Internet tests from multiple real networks. Delivery exhaustion was modeled by setting the disposable outbox item's attempts to eight. No production data, real recipients, or deployed services were tested or modified.

The previous backend files were exported to temporary directories and the same targeted test-client probes were run against each revision. The comparison is saved in `followup_comparison.json`.

## R1: distributed guessing gets a fresh account budget per source

**Code:** `backend/server.py:164–167`; `backend/accounts.py:28–43`.

The former account-wide ten-attempt limit has been replaced by a limit on `(source IP, username)`. This fixes the previously reported ability for one remote source to lock out an owner, but also removes that account-wide guessing defense. The change is explicit in the code and documentation; this finding describes its security cost, not an accidental bypass of the advertised per-source rule.

**Reproduction:**

1. Create a disposable verified account with a known password.
2. Submit ten incorrect passwords for it from source A. All return 401.
3. Another incorrect attempt from A returns 429.
4. Submit an incorrect password for the same account from source B.

**Observed comparison:** step 4 returns **429 before the fix**, **401 after the fix**. A correct password from B still succeeds after the fix, confirming the intended owner-availability improvement.

**Impact and limits:** an attacker with many source addresses can distribute guesses against one account. Code inspection shows ten attempts per source/account pair and a shared global cap of 1,000 login requests per 15 minutes. Thus, in an otherwise unused window, 100 sources could supply up to 1,000 guesses against one account; that larger scenario was inferred from the implementation, not load-tested. No unknown password was cracked. A 401 means the attempt reached credential checking, not that authentication succeeded.

Simply sending forged `X-Margin-Client-IP` or `X-Forwarded-For` headers through the development frontend did **not** bypass the limit: the eleventh request returned 429. Exploitation requires genuinely distinct sources through a correctly configured public proxy. Production Caddy behavior was reviewed but not exercised.

**Recommendation:** retain the protection against attacker-triggered account lockout, and add account-level risk tracking across sources. Escalate suspicious distributed attempts to an additional challenge or stronger authentication rather than reinstating a hard anonymous lockout. MFA/passkeys and compromised-password rejection would reduce the consequences of guessing. Add a test that distinguishes continued owner access from unrestricted distributed guesses.

## R2: failed recovery deliveries cannot be restarted by a resend

**Code:** `backend/mail.py:60–66`, `backend/mail.py:106–123`; request path `backend/accounts.py:99–116`.

`issue_email()` now returns whenever an unexpired token already exists. It does not check whether the associated email has exhausted all eight delivery attempts. The worker ignores such items, while a new recovery request still responds 202 without changing delivery state.

**Reproduction:**

1. Request password recovery for a disposable verified account.
2. Model exhausted SMTP retries by setting that outbox item's `attempts=8` and `available=0` in the isolated fixture.
3. Request recovery again before the token expires.
4. Run one worker iteration with a simulated delivery function.

**Observed:** the resend returns 202, the same item remains at eight attempts, and the worker returns `False` without attempting delivery. Against the previous commit, the equivalent resend creates a replacement item at zero attempts. The original token is still usable if the owner possesses it; token validity itself is intact.

**Impact and limits:** after a transient mail problem exhausts retries, an owner who never received the message cannot use a resend to recover until the outstanding token expires (up to one hour from issuance for reset links), or an administrator retries failed mail. Verification also uses this guard, although this probe exercised reset mail. An attacker who knows an address could initiate the first request during an outage, but cannot produce the required SMTP failure merely by calling this endpoint. Treat this primarily as an operational availability regression.

**Recommendation:** preserve the outstanding token, while allowing a rate-limited resend to requeue the same failed message. Apply a cooldown and mail-abuse limits. Do not revert to invalidating the owner's previous link on every anonymous request. Test both successful outstanding deliveries and exhausted retries.

## R3: malformed Unicode causes anonymous HTTP 500 responses

**Code:** `backend/server.py:157–175`; `backend/accounts.py:38`.

The JSON parser accepts an escaped unpaired surrogate as a Python string. Length/type checks accept it, but later UTF-8 encoding fails. A username fails while hashing the rate-limit identity; a password fails during password verification.

**Reproduction through the frontend:** POST `/api/auth/login`, with the configured exact Origin, `X-Margin-Request: 1`, and JSON content type, using either body:

```json
{"username":"\ud800","password":"wrong"}
```

```json
{"username":"unicode-test","password":"\ud800"}
```

**Observed:** both return **500** with `{"error":"Internal Server Error"}`. A subsequent health request returns 200. The surrogate-username case also returns 500 against the previous commit, so this is not a new regression. Source inspection shows the username error occurs before the limiter records an attempt.

**Impact and limits:** unauthenticated callers can generate application errors without a session. The username variant avoids recording the failed attempt in the application quota. No traceback was exposed over HTTP, persistent outage was observed, or unauthorized access was obtained. Repeated error logging/resource impact is possible but was not load-tested.

**Recommendation:** validate login usernames against the supported username format and reject strings that cannot encode as UTF-8 before hashing or database use. Preserve support for valid Unicode passwords. Return a controlled 400 for malformed strings and cover both fields in regression tests. Avoid masking unrelated errors with a blanket exception handler.

## Successful controls and verification

- Existing application suite: **32 tests passed**.
- Existing security regression suite: **7 tests passed**, covering owner-chosen verification passwords, expired pending reservations, remote lockout protection, recovery quota clearing, and outstanding-link preservation.
- New probe harness: **54 recorded checks completed**. These include repeated attempts and multiple assertions per scenario, not 54 independent attack techniques. Passing confirms the recorded behavior, including the findings above.
- Oversized book IDs now return 404 for both PATCH and DELETE at the tested boundaries.
- Anonymous shelves and ordinary-user administrator access were rejected. A second account could not list or delete another account's book.
- Missing Origin and CSRF checks rejected the tested mutation requests. Source-header spoof attempts through the frontend did not refresh the login budget.
- The tested sensitive-file and proxy-target paths returned 404. SQL/HTML-shaped book text round-tripped as data. Browser code uses text nodes; no browser execution test was performed.
- Deeply nested JSON within the body-size limit returned controlled 400. Health remained available after malformed-Unicode probes.
- `pip-audit` 2.10.1 against `requirements.txt`: **No known vulnerabilities found**. This covers the pinned Python runtime requirements in the advisory data queried, not container images or every development dependency.

Commands:

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s security_review -v
.venv/bin/python security_review/probe_followup.py
.venv/bin/pip-audit -r requirements.txt --progress-spinner off --timeout 10 --cache-dir /tmp/margin-followup-audit-cache
```

Probe observations are saved in `followup_results.json`. The harness uses temporary databases and no SMTP delivery, and shuts down its local servers afterward. Application source was not changed. The earlier reports are retained as historical findings; their vulnerable behavior should not be assumed to describe the fixed revision.

## Limits and priorities

This was a bounded review, not a certification that the application is vulnerability-free. Production TLS/proxy behavior, container hardening at runtime, live email delivery, browser automation, and sustained load testing were outside this execution. No Docker smoke test was run during this review.

Prioritize a deliberate decision on R1's distributed-guessing tradeoff, then requeue failed recovery messages without token churn, and reject malformed Unicode cleanly. Keep the existing fixes for the previously demonstrated takeover, identity reservation, and recovery-link disruption issues.
