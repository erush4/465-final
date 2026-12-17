# Production HTTPS verification

Reviewed December 12, 2026 (America/Denver), against the local working tree based on `e50d0b5`. No production domain was supplied or contacted.

## Conclusion

The documented Docker/Caddy deployment is configured for HTTPS on the public browser connection. It does **not** guarantee that passwords can never be sent over HTTP. Caddy redirects public HTTP requests; internal proxy connections and the host-loopback frontend use HTTP, and production application settings do not reject requests based on their actual transport.

This is a conventional single-host TLS termination design with a trusted internal network, rather than encryption on every hop. There was no demonstrated public authentication bypass through Caddy. The loopback result requires access to the host or private application network, or a deployment that incorrectly exposes application ports.

## Checks performed

| Check | Observed result |
| --- | --- |
| Resolved production Compose configuration, with dummy configuration and no `.env` file | Caddy publishes ports 80/443; frontend inherits `127.0.0.1:3000:3000`; backend has no published ports |
| Production frontend upstream | `http://backend:8000` |
| Original Caddyfile adapted with pinned `caddy:2.11.9-alpine` | HTTPS listener on 443, certificate automation for the configured hostname, reverse proxy to `frontend:3000` without upstream TLS |
| Dummy HTTP login POST to isolated Caddy | 308, `Location: https://books.example.com/api/auth/login` |
| Direct HTTP login through production-configured frontend and backend | Both returned 200 with disposable, correct credentials |
| Session cookie on both successful HTTP probes | `Secure` flag present |
| Frontend response HSTS header | `max-age=31536000` |
| Production frontend/backend configured with an HTTP `APP_ORIGIN` | Both rejected startup |

The Caddy runtime test used the pinned image, no published ports, and `--network none`. A temporary copy of the original Caddyfile added only global `local_certs`, `skip_install_trust`, and `admin off` settings, avoiding public certificate requests and host trust-store changes. The original route configuration was retained. This exercised Caddy's HTTP redirect, not live public certificate issuance or a complete HTTPS request through the deployed stack.

The application probes used actual HTTP sockets on ephemeral host-loopback ports, current application source, temporary SQLite storage, and disposable passwords. `Origin: https://books.example.com` and `Host: books.example.com` were supplied explicitly. These headers are caller-controlled for non-browser clients; an HTTPS Origin value is not evidence of an encrypted connection. No SMTP deliveries occurred. Servers and test containers were stopped afterward.

## What is enforced

- A bare production domain in `deploy/Caddyfile` activates Caddy's automatic HTTPS and HTTP redirects. Certificate acquisition depends on correct DNS, reachable challenge ports, and the production environment. See [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https).
- Both applications reject an HTTP configured origin in production.
- Browser code uses relative API URLs, so a login page loaded over HTTPS submits to the same HTTPS origin.
- Cookies are `Secure` for an HTTPS configured origin. The frontend sends a one-year HSTS header.

## Remaining HTTP paths and limits

1. **A redirect occurs after the request is sent.** A client can send a password to port 80 before receiving 308. Caddy does not authenticate that request, but the original password transmission is already plaintext. Never send real credentials as an HTTP redirect test.
2. **HSTS has a first-visit limitation.** Browsers apply the learned policy after receiving it over HTTPS. This configuration does not include a preload directive, and no domain preload status was checked. Browsers ignore HSTS delivered over HTTP. Preloading requires domain eligibility and actual list inclusion, not just a header change. See [MDN's HSTS explanation](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security).
3. **TLS ends at Caddy.** Caddy-to-frontend and frontend-to-backend traffic is HTTP. Container-network or host compromise can expose those connections; encryption in transit does not cover them in this configuration.
4. **Loopback bypasses the public proxy.** Production Compose inherits the development frontend's loopback port mapping. A local process can reach it with the expected Host/Origin headers. Normal remote callers cannot use this host-loopback mapping directly.
5. **`APP_ENV=production` is not a transport gate.** The backend checks Origin, not the request scheme. The frontend trusts one forwarded client-IP hop, with `x_proto=0`; it also does not reject HTTP. Origin checks and Secure session cookies do not protect a submitted password body from an HTTP client.
6. **Native deployment needs a TLS proxy.** Environment variables alone leave native Gunicorn serving HTTP. The README previously named the required environment settings without explicitly requiring the native TLS reverse proxy and private Gunicorn bind.

## Documentation changes and next steps

README production instructions now explain TLS termination and internal HTTP, explicitly require a TLS proxy for native deployments, and provide post-deployment HTTPS certificate/HSTS and HTTP redirect checks. All example HTTP probes are credential-free. Application behavior and production routing have not been changed.

For the documented single-host design, deploy only Caddy publicly, keep the application ports private, distribute HTTPS links, and run the README's checks on the real domain before entering real credentials. Do not disable certificate verification. Remove the inherited frontend host mapping if host access is unnecessary, while preserving container health checks.

If the requirement is no plaintext between containers, configure and verify TLS on both upstream hops. If the requirement is no public HTTP listener, change the port-80/ACME strategy deliberately (for example, use DNS or TLS-ALPN challenges as appropriate) and verify certificate renewal; simply removing a port can break the current automation. Neither rejecting nor redirecting an HTTP POST can retroactively encrypt a body the caller has already sent.

## Reproduction

Run the application boundary probe from the repository root:

```sh
.venv/bin/python security_review/probe_https.py
```

The observed output is saved in `https_results.json`. Passing assertions confirm the current observations, including successful direct HTTP logins; they are not assertions that HTTP is blocked. The probe opens only loopback listeners and automatically deletes test data. The Caddy test and Compose inspection are described separately above and are not run by this script.

Actual production DNS, publicly trusted certificates, firewall rules, renewal, and browser behavior remain deployment-time checks. No production service or real account was modified.
