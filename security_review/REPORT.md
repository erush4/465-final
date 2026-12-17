# Margin security review

Reviewed December 12, 2026. Reviewed the current working tree, including the Flask backend, account lifecycle, SMTP worker, frontend proxy and browser code, operator commands, Docker/Compose/Caddy configuration, and CI/tests. Application code was not changed.

Four weaknesses were reproduced locally. The repository already contained `security_review/test_findings.py`; those tests were inspected and rerun against the implementation. Their passing assertions demonstrate vulnerabilities, rather than their absence. Severity below is a qualitative assessment of impact and prerequisites, not a CVSS score.

## F1 — High: email verification activates an attacker-chosen password

**Locations:** `backend/accounts.py:69–74`, `backend/accounts.py:117–118`; verification UI at `frontend/public/app.js:90` and `frontend/public/index.html:33`.

Signup stores the chosen password before proving email ownership. Duplicate signup silently succeeds without updating the pending account. Verification then sets only `email_verified=1`; it does not establish that the person verifying chose the stored password.

An attacker can register a victim's email address with an attacker-chosen password. If the victim subsequently signs up using that email, the application responds with the same apparent success message while retaining the attacker's password. If the victim follows the outstanding verification email and presses Verify email, the attacker can sign in. The victim's intended password fails. Requesting a fresh verification message does not resolve this, because it still verifies the same pending account and password.

**Prerequisite:** the email owner must explicitly verify the attacker-created registration. This is not an automatic takeover of existing verified accounts, and the attacker does not need access to the owner's inbox. The test reads the token only to simulate the owner's action.

**Verified:** `test_f1_pre_registration_retains_attackers_password_after_owner_verifies` confirms the owner's password receives 401, the attacker's password receives 200 after owner verification, and the attacker can create a book.

**Fix:** establish email ownership before allowing the owner to choose the account password, ideally completing username/password setup in the verification flow. Alternatively, require verification to prove possession of a secret bound to the specific signup attempt, with a safe restart flow for the email owner. Do not solve this by allowing anonymous duplicate signup to overwrite existing credentials.

## F2 — Medium: unverified registrations reserve identities indefinitely

**Locations:** `backend/accounts.py:69–70`; expiry cleanup at `backend/mail.py:89–90`.

Username and email uniqueness take effect immediately on unverified accounts. Expiration removes tokens and queued messages, but leaves the unverified user and its identity reservations. Duplicate signup never reclaims that reservation.

An anonymous attacker can reserve a desired username or someone else's email address without verifying anything. After the verification window expires, legitimate signup remains blocked, while the API still returns the generic 202 response. Per-source signup limits constrain volume but do not expire existing reservations.

**Verified:** `test_f2_unverified_identity_reservation_survives_expiry_and_mail_cleanup` advances time by two days and runs mail cleanup. The original unverified user persists; attempts with the same username/different email or same email/different username create no account. No live tokens or queued email remain.

**Impact limits:** this blocks ordinary signup, not every possible recovery path. An owner can request verification and subsequently reset the password, or seek operator assistance. Verification alone encounters F1.

**Fix:** keep pending signups separate from established identities, expire pending reservations, and provide an ownership-proven way to restart signup. Apply cleanup and reservation replacement transactionally, and preserve verified accounts. Coordinate this fix with F1.

## F3 — Medium: anonymous attempts can lock a known user out, including after recovery

**Locations:** `backend/server.py:153–166`; password reset at `backend/accounts.py:119–121`.

The ten-attempt account quota is shared across all source addresses and counts every login attempt, including successful ones. Once exhausted, the application rejects requests before checking the password. A password reset does not clear or otherwise bypass this state.

An attacker who knows a username can submit ten bad passwords and cause a correct login from a different address to receive 429 for the remainder of the 15-minute window. The legitimate user can successfully reset their password and still be unable to sign in. Repeating the attempts in later windows can sustain disruption; source quotas limit how often one source can repeat it. A separate shared global quota can also reject unrelated logins under sufficient traffic.

**Verified:** `test_f3_ten_bad_logins_block_owner_even_after_password_reset` uses different peer addresses for attacker and owner. Correct login returns 429 both before and after a successful password reset.

**Fix:** retain brute-force defenses, but avoid making an attacker-controlled account counter the sole basis for a hard lockout. Combine source/account risk controls with progressively stronger challenges or a recovery-authorized login path. A valid recovery token can authorize clearing the affected account counter, though that alone does not prevent renewed attacks.

## F4 — Medium: anonymous resend requests invalidate outstanding recovery links

**Locations:** `backend/accounts.py:76–90`, `backend/mail.py:52–54`, and shared address quotas at `backend/accounts.py:18–33`.

Every eligible anonymous email request immediately deletes the previous token and pending message for the same purpose. Address quotas are shared by the attacker and owner, independent of their source addresses.

After an owner requests password recovery, an attacker who knows the email can request it again and invalidate the owner's original link. Two further requests after the owner's first exhaust the three-per-address hourly allowance; another request from the owner then receives 429. Verification resends have the same invalidation pattern.

**Verified:** `test_f4_anonymous_resends_invalidate_reset_link_and_exhaust_owner_quota` confirms the original reset token receives 400 and the owner's next request receives 429 after two attacker requests.

**Impact limits:** the newest link still goes to the owner and can work. This causes stale links, email churn, and recovery disruption; it does not grant the attacker a reset token or necessarily prevent recovery for the entire hour.

**Fix:** suppress duplicate requests while a usable message/link is outstanding, or allow a small bounded set of unexpired tokens to coexist and invalidate them all upon successful redemption. Keep anti-spam limits while ensuring anonymous requests cannot continually revoke the owner's outstanding authorization.

## Validation and scope limits

Executed successfully:

```sh
.venv/bin/python -m unittest discover -s tests -v
# 30 passed
.venv/bin/python -m unittest discover -s security_review -v
# 4 passed: each reproduces a weakness described above
```

Reproductions used temporary SQLite databases, Flask test clients, and simulated mail delivery. No live users, real SMTP delivery, or deployed systems were exercised. Production proxy behavior, TLS issuance, container smoke tests, and a current dependency-advisory scan were not verified in this review.

The reviewed paths use SQL parameters, enforce book ownership, generate strong random bearer tokens, hash stored session/token lookups, require CSRF/origin checks, and render user content with text nodes under a restrictive CSP. No concrete SQL injection, stored XSS, cross-user book access, or direct ordinary-user-to-admin bypass was established. That is a review result, not a guarantee that additional vulnerabilities do not exist.

Prioritize F1, then fix the pending-registration lifecycle in F2 and the authentication/recovery availability issues in F3/F4. Keep the reproduction tests as evidence, and change their expected outcomes when implementing fixes.
