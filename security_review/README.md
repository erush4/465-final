# Margin security review

Reviewed December 12, 2026, against the working tree on `main` at commit `3764310`. The review covered account lifecycle, session and ownership checks, the reverse proxy, container configuration, and runtime dependencies. Git history was used to check how older account records behave after upgrading.

## Findings

### High for affected upgrades — Legacy accounts can retain a password chosen before email verification

The original signup implementation (`26016d6`) stored the password supplied at registration, and email verification activated the account with that password. The current schema upgrade preserves the stored hash. The operator command `set-email` also marks an account verified while preserving its hash, which can activate a legacy pending account with the original registration password.

If the original signup implementation was deployed, identify affected accounts and require a password reset. Invalidate legacy pending credentials during migration, and require a fresh password when an operator verifies a pending account. [Schema migration](../backend/server.py#L67) · [Operator recovery](../backend/manage.py#L76)

### Medium — Shared quotas can block sign-in and password recovery

The original site-wide counters blocked correct passwords and eligible links once unrelated traffic filled the quota. Sign-in now uses a rolling 18-second site-wide window that preserves the sustained ceiling of 1,000 attempts in 15 minutes. The source and source/account limits still apply. Recent sign-in traffic can briefly fill the short window, and the response includes a `Retry-After` value. [Quota logic](../backend/accounts.py#L28) · [Login](../backend/server.py#L174)

Email verification and password reset check link eligibility and password policy before deciding whether a request may use the reserved portion of the existing quota. Invalid links and password policy errors use the unreserved source and site-wide capacity. A password policy error on an eligible link leaves its per-link attempts available. Existing usage carries forward when upgrading, so an already full redemption counter can take up to one hour to age out. [Token validation](../backend/accounts.py#L147) · [Gateway limits](../deploy/gateway.conf#L28) · [OWASP recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html#account-lockout)

Requests for a new reset email now use a rolling 36-second site-wide window at the same sustained ceiling of 1,000 requests per hour. The limits of 3 per source and email pair and 20 per source per hour still apply. Quota decisions continue to use the same policy for registered and unregistered addresses. [Reset email requests](../backend/accounts.py#L121)

Reset email retries now fit the one-hour link lifetime during normal queue operation. Admin can retry the same link before expiry if the next scheduled attempt would be too late. The worker retains the eight-attempt cap, and requeuing a late retry preserves the attempts already spent. [Mail worker](../backend/mail.py#L110) · [Admin mail retry](../backend/accounts.py#L324)

### Medium — The application image ships SQLite without the WAL-reset fix

The rebuilt backend image contains Debian `libsqlite3-0` version `3.46.1-7+deb13u2`. That package lacks the upstream fix for a rare database corruption bug involving concurrent connections in write-ahead logging mode. Margin enables that mode and shares the database between its backend workers and mail worker.

Use a runtime with SQLite 3.51.3 or later, or a version with a verified backport of the fix. [Database initialization](../backend/server.py#L44) · [SQLite release notes](https://sqlite.org/releaselog/3_51_3.html) · [Debian patch list](https://sources.debian.org/patches/sqlite3/3.46.1-7%2Bdeb13u2/)

### Medium — Database cleanup can slow unrelated writes as data grows

SQLite query plans showed full scans for rate-limit cleanup, expired-session cleanup, and audit cleanup for expired pending users. These operations run during authentication requests or mail-worker polls. As those tables grow, cleanup can hold SQLite’s single writer lock longer and delay unrelated writes.

Index the cleanup predicates and move routine expiry into bounded background batches. [Rate-limit cleanup](../backend/accounts.py#L61) · [Session cleanup](../backend/server.py#L186) · [Pending-account cleanup](../backend/mail.py#L49) · [SQLite write concurrency](https://sqlite.org/wal.html#concurrency)

## Verification

- All 39 unit tests and the local Docker smoke test passed. The smoke test exercised login, session handling, private shelves, CSRF checks, account recovery, and email delivery through Mailpit.
- The development and production Compose configurations and the production Caddy configuration validated. Runtime verification used a disposable local Docker stack.
- `pip-audit` reported no known vulnerabilities in the pinned Python dependencies. The SQLite package was checked separately in the rebuilt backend image.
- After the quota changes, all 42 application unit tests, seven existing security regression tests, and the Docker smoke test passed. [Quota regression tests](../tests/test_dos.py#L35)
- After the password recovery fixes, all 46 application unit tests, seven existing security regression tests, and the Docker smoke test passed. [Recovery quota regressions](../tests/test_dos.py#L55) · [Delivery retry regressions](../tests/test_accounts.py#L230)
