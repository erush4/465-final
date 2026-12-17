# Margin

A reading tracker with private bookshelves, self-service signup, email verification, password recovery, and an administrator dashboard. Separate Flask/Gunicorn frontend and backend servers use a persistent SQLite database. A separate worker delivers transactional emails from a durable database outbox. No hosted identity provider, database, or browser CDN is required.

## Run locally

Requires Docker Engine and Docker Compose v2 (2.24.4+ for port overrides):

```sh
docker compose up --build -d --wait
```

- Website: **http://localhost:3000**
- Local email inbox: **http://localhost:8025**
- Local SMTP: **127.0.0.1:1025**

Create an account on the website using any valid test email address. Open Mailpit, follow the verification email link, and choose your password on the verification form. Then sign in. Password reset and resend-verification emails also arrive in Mailpit. Mailpit captures mail locally; it does not deliver it to real recipients. The mailbox is for development only and is bound to loopback ([Mailpit Docker documentation](https://mailpit.axllent.org/docs/install/docker/)).

Bootstrap the first administrator (prompts securely for a password):

```sh
docker compose exec backend python -m backend.manage create-user admin --email admin@example.com --admin
```

Sign in as that account and select **Admin**. There are no default credentials. CLI-created accounts are trusted operator-provisioned accounts and do not require email verification. Supply a real address in production so administrators can recover their accounts.

`docker compose down` stops the application without deleting accounts or books. **`down -v` deletes the database volume.** Local Mailpit messages are disposable and may disappear when its container is recreated; use the resend flows if needed.

### Native Python servers

Requires Linux/macOS and Python 3.13; Docker is still the simplest option on Windows. Native development bypasses the gateway and its traffic controls; keep these listeners on loopback. Install dependencies once:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Start the local mail inbox separately:

```sh
docker run --rm -p 127.0.0.1:8025:8025 -p 127.0.0.1:1025:1025 axllent/mailpit:v1.34.0
```

Run each of these in a separate terminal from the repository root:

```sh
.venv/bin/gunicorn --bind 127.0.0.1:8000 --workers 2 --threads 2 'backend.server:create_app()'
```

```sh
.venv/bin/gunicorn --bind 127.0.0.1:3000 --workers 2 --threads 4 'frontend.server:create_app()'
```

```sh
.venv/bin/python -m backend.mailer
```

Native storage defaults to `data/books.db`. Use `localhost` in your browser to match the configured origin exactly. All runtime services can run on your machine; SMTP can point to any compatible self-hosted or remote relay.

## Production deployment

Designed for one Linux host with persistent local disk, at least 2 GB RAM, Docker Engine, and Compose v2. SQLite storage stays on one host. The production configuration runs frontend, backend, mail worker, Nginx gateway, and Caddy; it **does not run or expose Mailpit**. Application containers run as UID 10001 with read-only filesystems, dropped capabilities, resource limits, health checks, and rotated logs. Caddy provides HTTPS and renewal ([Caddy documentation](https://caddyserver.com/docs/automatic-https)).

1. Obtain a server/domain. Point DNS A (and AAAA only if IPv6 works) to the host. Allow inbound TCP 80/443 and restrict SSH. Allow outbound DNS/HTTPS and your SMTP relay's port.
2. Copy the repository. Copy `.env.example` to `.env` and set `DOMAIN`, `ACME_EMAIL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS`, `SMTP_USER`, and `MAIL_FROM`. `DOMAIN` is a bare DNS name without scheme, port, or slash. Use a verified sender address/domain with your SMTP relay; configure the SPF/DKIM/DMARC records it supplies. Production requires SMTP TLS (`starttls` on 587 or `ssl` on 465) with certificate verification.
3. Store the SMTP password in `./secrets/smtp_password`, with directory mode 700, file mode 600, and owner UID 10001, so the non-root application can read it. The provided `SMTP_PASSWORD_FILE=/run/margin-secrets/smtp_password` maps to this file. Do not commit `secrets/` or `.env`. Alternatively, unset `SMTP_PASSWORD_FILE`, put `SMTP_PASSWORD` in `.env`, and restrict `.env` to mode 600. Create an empty `secrets/` directory even when using environment-based credentials. If the relay does not require credentials, clear `SMTP_USER` and `SMTP_PASSWORD_FILE`.
4. Start the stack and bootstrap the administrator:

```sh
docker compose -f compose.production.yaml up --build -d --wait
docker compose -f compose.production.yaml exec backend python -m backend.manage create-user admin --email YOU@YOUR_DOMAIN --admin
```

5. Open `https://YOUR_DOMAIN`. Test signup, real email delivery, verification, login, reset, and admin access using addresses you control. Check health and logs:

```sh
docker compose -f compose.production.yaml ps
curl --fail https://YOUR_DOMAIN/api/health
docker compose -f compose.production.yaml logs --tail=100 mailer backend
```

Only Caddy publishes production ports. Frontend, backend, and gateway TCP listeners stay inside Docker. Caddy reaches the gateway over a shared Unix socket; the gateway trusts forwarded client IPs only on that socket, and overwrites forwarding headers before contacting the frontend. The frontend trusts this single gateway hop (`TRUST_GATEWAY=1`), and the backend trusts its private frontend's client-IP header. Do not publish these internal services. Review this trust boundary before adding another proxy.

HTTPS terminates at Caddy. Caddy-to-gateway HTTP uses a Unix socket; gateway-to-frontend and frontend-to-backend HTTP use the single host's Docker network. The applications do not reject a request based on its transport scheme: an HTTPS `APP_ORIGIN` validates configuration and browser Origin headers, and does not turn Gunicorn into a TLS server. This deployment therefore protects the public browser connection, while trusting the host, local users, and container network. It does not provide encryption on every hop.

Before using real credentials, verify the deployed domain with these requests (replace `YOUR_DOMAIN`; do not use `curl -k`):

```sh
# Expect a valid certificate, HTTP 200, and Strict-Transport-Security: max-age=31536000.
curl --fail --silent --show-error --dump-header - https://YOUR_DOMAIN/api/health
# Expect HTTP 308 with Location: https://YOUR_DOMAIN/.
curl --silent --show-error --dump-header - --output /dev/null http://YOUR_DOMAIN/
# Expect HTTP 308 to the HTTPS API; this probe contains no credentials.
curl --silent --show-error --dump-header - --output /dev/null \
  --header 'Content-Type: application/json' --data '{"transport_probe":true}' \
  http://YOUR_DOMAIN/api/auth/login
```

Use HTTPS URLs for all links and API clients. An HTTP redirect cannot protect a password already included in the original HTTP request. Browsers learn this application's HSTS policy after a successful HTTPS visit; first-visit HTTP remains a limitation unless the domain is preloaded. See [MDN's HSTS explanation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security). Secure cookies protect session cookies and do not prevent a client from submitting a password body over HTTP. A requirement to expose no HTTP listener would require a different port/ACME challenge configuration; a requirement for encryption between containers would require TLS on those upstream connections too.

Production startup rejects HTTP origins, plaintext SMTP, and the development sender address. `.env` is read by Compose, not automatically by native Python commands. Native remote deployments must export the same `APP_ENV=production` and exact `APP_ORIGIN=https://YOUR_DOMAIN` for frontend, backend, and mailer; set `API_URL` on frontend, and `DATABASE_PATH` and SMTP variables on backend/mailer. Native deployments also require a TLS reverse proxy and equivalent gateway rate/concurrency limits; bind Gunicorn to loopback or a private socket inaccessible from the public network. Enable `TRUST_GATEWAY=1` only when that trusted gateway overwrites forwarding headers. Environment settings alone do not enforce HTTPS transport. Use persistent writable database storage. No application signing secret is necessary: session and email bearer tokens use OS cryptographic randomness.

## Accounts and administration

New signups provide a username and email and receive a verification link valid for **24 hours**. The mailbox owner chooses the account password when submitting the verification form; any password supplied at signup is not activated. Unverified accounts cannot sign in. Pending username/email reservations expire after 24 hours and are removed transactionally by signup and mail cleanup. Existing pending accounts receive a 24-hour expiry when upgrading to schema version 3; verified accounts are preserved. Reset links are valid for **one hour**, work only for active verified accounts, and revoke all sessions when redeemed. Links are single-use and purpose-bound. Duplicate email requests preserve the outstanding link until it expires or is redeemed. Opening an email link does not consume it: users explicitly submit the verification/reset form. Tokens are carried in URL fragments and removed from the address bar immediately, avoiding HTTP access-log/referrer leakage. A password-change notification is also emailed after recovery.

Signup/recovery responses intentionally do not disclose whether a username or email is already registered. Existing accounts are never overwritten by duplicate signup. Email addresses are treated case-insensitively and support ASCII addresses. Passwords are 12–128 characters, stored as salted scrypt hashes. Recovery does not automatically log users in.

The **Admin** dashboard is available only to administrators and supports account search/pagination, verification status, enabling/disabling accounts, granting/removing administrator access, revoking sessions, sending recovery/verification mail, viewing recent audit events, and inspecting/retrying failed email deliveries. Each change requires the administrator's current password and an explicit confirmation. Administrators cannot disable or demote themselves. Regular users cannot access admin APIs. Admins see book counts, not private book contents.

Operator commands remain available if email is unavailable or an admin is locked out. Add `-f compose.production.yaml` after `docker compose` in production:

```sh
docker compose exec backend python -m backend.manage create-user bob --email bob@example.com
docker compose exec backend python -m backend.manage promote-admin bob
docker compose exec backend python -m backend.manage reset-password bob
docker compose exec backend python -m backend.manage revoke-sessions bob
docker compose exec backend python -m backend.manage set-email bob bob@example.com
```

`set-email` is a privileged recovery operation: independently verify ownership before running it. It treats the new address as verified and invalidates old sessions and links. CLI password resets also invalidate pending links. No SQL is needed. Admin changes and lifecycle events appear in the audit log. There is no MFA or self-service email change; server operators retain the recovery path.

### Existing installations

Schema version 3 migrates automatically, preserving verified accounts and books. It adds a fixed expiry for pending registrations. Existing operator accounts retain login access and start without administrator privileges or recovery email. Use `promote-admin` and `set-email` as needed; promotions revoke sessions, so sign in again. Legacy shared books stay unassigned until an operator runs:

```sh
docker compose exec backend python -m backend.manage claim-legacy-books bob
```

Back up before upgrading. Never run an older application against schema version 3; older unknown schemas fail closed where supported.

## Security and mail delivery

Sessions expire absolutely after 12 hours. Production cookies use `Secure`, `HttpOnly`, `SameSite=Lax`, and the `__Host-` prefix. Authenticated mutations require a session CSRF token; all mutations also require an exact Origin and a custom header. No CORS access is enabled. Browser policy headers restrict scripts/connections to the same origin; rendered user data uses text nodes, and SQL uses bound parameters. Sessions and email tokens are hashed in their lookup tables. Queued mail necessarily contains usable links until delivery; protect the database and backups as secrets. Successful deliveries are deleted from the outbox; expired mail is discarded.

Persistent quotas apply across workers and restarts. Sign-in allows 10 attempts per source/account pair and 100 per source in 15 minutes. It also allows 20 attempts across all sources in a rolling 18-second window, with at most 15 from one source. This preserves the site-wide ceiling of 1,000 attempts in 15 minutes and lets capacity return as the short window advances. Successful login or email-token redemption clears the account penalty for that source.

Link redemption allows 5 attempts per token, 60 per source, and 1,000 site-wide per hour, separately for verification and password reset. Ineligible links and submissions that fail password policy can spend only the first 50 source slots and 900 site-wide slots. A password policy error on an eligible link leaves its per-token attempts available.

Signup allows 3 requests per address per hour. Requests for recovery email allow 3 per source/address pair per hour. Signup, verification email requests, and reset email requests each allow 20 per source and 1,000 site-wide per hour. Reset email requests enforce the site-wide ceiling in rolling 36-second windows, with at most 10 requests across all sources and 8 from any one source in that window. Admin password confirmation allows 30 attempts per admin, 100 per source, and 1,000 site-wide in 15 minutes.

Source and site-wide quotas count successful requests and work locally and behind the supplied production proxy. Each account can hold 1,000 books. [OWASP password recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

The gateway applies a 20 requests/second/source budget (burst 30), with supported POST signup/recovery/login operations further limited to 2/second/source (burst 8). Only password-checking routes (POST login, verification, and reset) share the 8/second global budget (burst 8). Session inspection and logout have their own 10/second/source budget (burst 10), independent of password traffic. Unsupported auth paths are rejected before authentication budget accounting. Active requests are capped at 8/source and 24 globally using a fixed nonempty global key. The gateway refreshes the frontend address through Docker DNS every second; a brief replacement outage can occur, but no manual gateway reload is required. Rejections return 429 with Retry-After. Nginx shared-memory quotas work across its workers and reset on gateway restart; persistent backend quotas still apply. The gateway buffers request bodies up to 8 KiB, and bounds header/body/idle waits. Caddy also bounds header/body reads. The frontend admits two upstream requests per worker, leaving threads for static pages, and returns 503 when busy. Backend lock waits are capped at 250 ms and frontend upstream waits at three seconds. These controls shed excess load; clients sharing a source IP also share its budget. They do not protect an Internet link from a volumetric DDoS.

Invalid/expired recovery tokens are rejected before scrypt, and token eligibility is checked again transactionally after hashing. Pending registrations store an unusable password marker until the owner verifies; signing up does not perform a throwaway hash. Exhausted persistent quotas are checked with a read before acquiring a write lock, then rechecked inside the transaction for concurrency safety.

The mail worker persists an outbox item in the same transaction as each token and makes up to eight automatic delivery attempts. Reset email retry delays are capped at 15 minutes so all eight attempts can fit within the link's one-hour lifetime when the queue and relay are responsive. Admin shows a message as failed once it exhausts its attempts or its next retry would fall after expiry. An administrator can requeue the same message while the link is valid. Users can request a new link after the outstanding link expires.

The worker stores the SMTP exception class and uses a lease to claim mail. A worker crash after SMTP acceptance can result in duplicate delivery of the same single-use link. `mailer` has a heartbeat health check. Use the worker status, queue failures, and a test delivery through the configured relay to verify email delivery.

## Backups, restore, and updates

Accounts, hashes, sessions, mail queue, tokens, audit events, and books live in the `books` volume. Preserve it and Caddy's certificate volumes. Use SQLite's backup API for a consistent live backup:

```sh
mkdir -p backups
chmod 700 backups
docker compose -f compose.production.yaml exec -T backend python -m backend.manage backup /data/backup.db
docker compose -f compose.production.yaml cp backend:/data/backup.db backups/books.db
chmod 600 backups/books.db
docker compose -f compose.production.yaml exec -T backend python -c "from pathlib import Path; Path('/data/backup.db').unlink()"
```

The destination must not already exist. Schedule daily backups on your host, move them to encrypted off-host storage with dated names/retention, and alert on failure. Monitor uptime, disk space, worker health, and certificate renewal. Configure external uptime checks for your domain.

To restore: verify `sqlite3 BACKUP_FILE 'PRAGMA integrity_check;'` prints `ok`. Stop **frontend, backend, and mailer**, retain the existing volume as a rollback copy, then use a one-off container (`docker compose -f compose.production.yaml run --no-deps --entrypoint sh backend`) to replace `/data/books.db` with the verified backup and remove stale `books.db-wal`/`books.db-shm` files while all writers are stopped. Keep UID 10001 ownership and mode 600. Revoke restored sessions and pending links using the CLI for every account before restarting the mail worker, to avoid restoring old credentials or sending old queued links. Start services and verify login, admin access, email, and books. Never restore over a live database.

Before upgrades, make and verify a backup. Review dependency/base-image updates and run the checks below. Deploy with `docker compose -f compose.production.yaml up --build -d --wait`. Roll back code and its pre-upgrade database together if needed. Do not remove volumes during updates.

## Verification

```sh
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m unittest discover -s security_review -v
.venv/bin/pip-audit -r requirements.txt
docker compose config --quiet
python3 tests/smoke.py
```

The smoke test starts an isolated `margin-smoke` project on app port 13000 and Mailpit ports 18025/11025. It tests real SMTP delivery, email verification, recovery, admin controls, private shelves, CRUD, and restart persistence, then removes only its own containers/database volume. CI runs unit tests, dependency auditing, Compose validation, this container test, targeted gateway regressions, and Caddy validation. Production mail credentials/DNS/certificate issuance still require verification on the actual deployment.

Run the targeted gateway regressions separately:

```sh
.venv/bin/python tests/gateway_regressions.py
```

This creates a disposable `margin-gateway-check` stack on loopback port 14000 and checks the eight-per-source and 24-global connection caps, session/logout access during anonymous and password-route traffic, and automatic upstream recovery after a frontend IP change. It records `security_review/dos_fix_results.json` and removes its test containers/volumes. Multi-source checks simulate distinct addresses at the trusted Unix-socket ingress; they do not rely on public header spoofing. Run it sequentially with the load test, which uses the same loopback port. `/gateway-health` checks the gateway process; monitor `/api/health` through Caddy for end-to-end availability.

Run the bounded load test separately:

```sh
.venv/bin/python tests/load.py
```

This builds a disposable `margin-load` stack on loopback port 14000, traverses Caddy → gateway → frontend → backend, and sends 720 requests in three phases at a scheduled 40 requests/second with at most 12 load workers. A second real container source sends 100 authenticated shelf probes. It records statuses, latency, sampled CPU/memory, container restarts/OOM state, and recovery in `security_review/load_results.json`, then removes its own containers and volumes. The local Caddy listener uses HTTP to avoid real certificates; production TLS and Internet-scale DDoS are outside this test. The load test is manual; CI runs the gateway through the normal smoke test.

## API

API responses are JSON with `Cache-Control: no-store`. Public endpoints: `GET /api/health` and POST endpoints under `/api/auth/` for `signup`, `login`, `resend-verification`, `verify-email`, `forgot-password`, and `reset-password`. Authenticated endpoints include `GET /api/auth/me`, `POST /api/auth/logout`, and book CRUD under `/api/books`. `signup` accepts `username` and `email`; `verify-email` and `reset-password` require `token` and a new `password` (12–128 characters). Administrator endpoints: `GET /api/admin/users?q=&page=`, `POST /api/admin/users/{id}` (`action`, current `password`), `GET /api/admin/audit`, `GET /api/admin/mail`, and `POST /api/admin/mail/retry` (current `password`).

Every mutation requires exact `Origin` and `X-Margin-Request: 1`; authenticated mutations additionally require `X-CSRF-Token` from login/me. JSON bodies are limited to 8 KiB. Books require title/author of 1–200 characters and status `Want to read`, `Reading`, or `Finished`.
