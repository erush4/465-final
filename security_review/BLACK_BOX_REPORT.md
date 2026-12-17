# Margin HTTP black-box review

Date: December 12, 2026. Target: the running local site at `http://localhost:3000`, with Mailpit at `http://localhost:8025` used only for messages addressed to two disposable review accounts.

## Result

114 recorded checks found one additional low-severity input-validation issue: authenticated book mutations return HTTP 500 for out-of-range numeric IDs. No additional account takeover, privilege escalation, cross-account access, or sensitive-file exposure was demonstrated.

This was HTTP black-box testing, with an important qualification: the reviewer had previously read the application's code. During this pass, no application source, database, application imports, or server logs were inspected. Tests interacted with the site through HTTP and used test email delivery to complete account flows. The four previously reported lifecycle weaknesses are not counted as new findings.

## BB1 — Low: oversized book IDs trigger server errors

An authenticated ordinary user can cause a repeatable HTTP 500 using a numeric book ID outside the signed 64-bit range. Both PATCH and DELETE are affected.

Observed responses with a valid ordinary-user session, Origin, custom request header, and CSRF token:

| Request | Result |
| --- | --- |
| `DELETE /api/books/9223372036854775807` | 404 |
| `DELETE /api/books/9223372036854775808` | 500 |
| `PATCH /api/books/9223372036854775808`, body `{"status":"Reading"}` | 500 |
| PATCH and DELETE with ID `18446744073709551616` | 500 |
| Anonymous DELETE with ID `9223372036854775808` | 401 |
| Health and own-shelf requests after these errors | 200 |

The 500 response body was `{"error":"Internal Server Error"}`. No traceback or internal exception details were exposed. No persistent service disruption, unauthorized data access, or data change was observed. The numerical boundary suggests an unhandled range/conversion error, but the root cause was not investigated through source or logs in this pass.

Reproduce with a disposable verified account:

1. Sign in and obtain the session CSRF token from the login response or `/api/auth/me`.
2. Send an authenticated DELETE to `/api/books/9223372036854775808` with `Origin: http://localhost:3000`, `X-Margin-Request: 1`, and the valid `X-CSRF-Token`.
3. Observe 500. Repeat with ID `9223372036854775807` to observe 404.

Validate numeric identifiers against their supported storage range and return a controlled 400 or 404. Treat this primarily as an input-validation/robustness defect: these results alone do not establish exploitable denial of service.

## Other checks

- Anonymous users could not access shelves, session details, or administrator APIs.
- Ordinary users could not access administrator users/audit/mail endpoints or perform administrator changes/retries.
- Signup fields requesting administrative or verified status did not grant those privileges. Verification remained necessary.
- A second account could not list, update, or delete the first account's test book. Attempts to assign ownership or administrative fields through a book update did not change ownership or grant privileges.
- Missing/foreign/null Origin, missing custom request header, and missing/incorrect CSRF tokens were rejected on authenticated book creation. Origin prefix/suffix tricks were also rejected.
- CORS preflight and cross-origin GET responses did not grant `Access-Control-Allow-Origin`. A 200 status alone was not treated as permission for a browser to read a response.
- Verification tokens could not reset passwords; reset tokens could not verify accounts. Redeemed tokens could not be replayed.
- A copied session stopped working after logout. A session existing before password recovery stopped working after reset. The old password failed and the new password worked.
- Non-object JSON, malformed JSON, incorrect field types, overlong titles, invalid statuses, non-JSON mutation bodies, and bodies over the size limit were rejected. A SQL-like login username did not authenticate.
- Checks for `.env`, Git configuration, server source files, a database file, traversal paths, and proxy-path manipulation did not expose the requested resources.
- Unexpected methods and ambiguous API paths did not bypass access controls. An untrusted Host header was rejected.
- Local session cookies had HttpOnly, SameSite=Lax, Path=/, and no Domain attribute. Sensitive API responses used `Cache-Control: no-store`; homepage responses included CSP and frame protection.

## Limitations and test artifacts

Browser automation could not run because the IDE-provided Chrome CLI could not find Node.js on PATH. Consequently, DOM execution/XSS behavior, browser history/back-button behavior, and interactive UI races were not tested. The local HTTP deployment does not establish production HTTPS cookie, TLS, or reverse-proxy behavior.

No administrator credentials were used; authenticated administrator-only behavior was outside this pass. No brute-force campaign, load/stress test, request-smuggling campaign, dependency-advisory scan, or long-duration expiry testing was performed. These checks cannot establish the absence of other vulnerabilities.

The HTTP harnesses and result records are available for this session at `/tmp/margin_blackbox.py`, `/tmp/margin_blackbox_followup.py`, `/tmp/margin-blackbox-results.json`, and `/tmp/margin-blackbox-followup-results.json`. The first run recorded 83 checks with one unexpected 500; the 31 follow-up checks characterized that error and checked additional controls. Successful assertions also verified ownership and privilege results, beyond status codes.

Two disposable accounts, named `bba1797467180` and `bbb1797467180`, remain in the local application with their test messages. The test book was deleted and the review sessions were logged out. Application code and configuration were not changed.
