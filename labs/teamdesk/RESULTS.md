# TeamDesk scan results (2026-12-25)

How it was run:

- 35 ordinary requests were sent through the Slurp proxy: pages, login as carol (member), alice (admin) and erin (guest), each REST endpoint once, and 7 GraphQL operations.
- No attack payloads were sent by hand; every probe below came from Slurp.
- Three scanners were run:
  - **Auto**: the automatic background audit, enabled while browsing.
  - **MCP**: `scan_passive` and `scan_active` on every captured request, with `profile: "Guest"` (erin's token) and `allow_state_change: true` on non-GET requests.
  - **UI**: the Scan Dashboard engine with every implemented check, intrusive and experimental checks included. All suggested parameters were selected, as a user would tick them.

✓ = reported. ~ = reported, but weaker than the real flaw or with the wrong cause. ✗ = missed.

| ID | Flaw | Auto | MCP | UI | Notes |
|---|---|:-:|:-:|:-:|---|
| V1 | Admin route open to any role | ✗ | ✓ | ✗ | MCP `auth-access`: the Guest profile gets the admin response |
| V2 | IDOR read, private project | ✗ | ✓ | ✗ | MCP `idor` |
| V3 | IDOR write, `PUT /api/tasks/{id}` | ✗ | ~ | ✗ | Only "Guest gets the same response"; `idor` runs on GET only |
| V4 | Mass assignment of `role` | ✗ | ✗ | ✗ | No check exists |
| V5 | Export without authentication | ✓ | ✓ | ✓ | |
| V6 | Referer trusted as authorization | ~ | ~ | ~ | Reported as "no authentication"; the Referer cause is not named (`referer-access` stayed silent) |
| V7 | JWT `alg: none` and weak secret | ✗ | ✗ | ✓ | `jwt-signature`, `jwt-weak-secret` |
| M4 | Refresh token used as access token | ✗ | ✓ | ✗ | MCP `token-type` |
| M3 | No login rate limit | ✗ | ✓ | ✗ | MCP `rate-limit` |
| V8 | SQLi, string in LIKE | ✗ | ~ | ~ | MCP "quote breaks the query", UI `input-errors`; neither confirmed it |
| V9 | SQLi, numeric | ✗ | ✓ | ✓ | MCP critical, SQLite fingerprint |
| V11 | OS command injection | ✗ | ✓ | ✓ | UI found it only after the lab's shell emulator learned `printf` |
| V12 | Path traversal | ✗ | ✓ | ✓ | |
| V13 | Template injection | ✗ | ✗ | ✓ | `ssti` |
| V14 | Reflected XSS | ✗ | ✗ | ✓ | `xss-bypass` |
| V15 | Open redirect | ✗ | ✗ | ✓ | |
| G1 | GraphQL introspection | ✗ | ✗ | ✓ | |
| G2 | GraphQL field suggestions | ✗ | ✗ | ✗ | The probe asks for a random field name; servers only suggest names that are close to real ones |
| G3 | GraphQL batching | ✗ | ✗ | ✓ | |
| G4 | GraphQL `user(id)` IDOR | ~ | ~ | ~ | Reported as "no authentication"; the id is never changed |
| G5 | `setRole` without admin check | ✗ | ✗ | ✗ | The mutation was never captured; nothing builds operations from the schema |
| G6 | SQLi in `projects(search:)` | ✗ | ✗ | ✗ | GraphQL variables are not scanned as parameters; the MCP flag also fires on safe operations (see below) |
| G7 | `passwordHash` / `apiKey` fields exposed | ✗ | ✗ | ✗ | The schema is not analysed for sensitive fields |
| G8 | `users` without authentication | ✗ | ✗ | ✗ | Never captured |
| B1 | Race on a single-use code | ✗ | ✗ | ✗ | The code was already used while browsing; needs a fresh code or `setup_traffic_id` |
| B2 | Client price and negative quantity | ✗ | ✓ | ✗ | |
| B3 | SSRF through webhook URL | ✗ | ✓ | ✗ | |
| M1 | Credentialed CORS from any origin | ✓ | ✗ | ✓ | |
| M2 | Stack trace and SQL errors | ✗ | ✗ | ~ | `input-errors`, low severity |
| M6 | Secret key in client JavaScript | ✓ | ✗ | ✗ | `js-secrets` |

**Totals.**

- All scanners together: 21 of 30 reported (✓) and 5 partly (~).
- Scanner by scanner: Auto 4 ✓ and 3 ~; MCP 13 ✓ and 5 ~; UI 14 ✓ and 5 ~.
- Missed by all three: V4, G2, G5, G6, G7, G8, B1. Most of these are GraphQL authorization flaws. V3 was reported only partly.

## Safe look-alikes

All of these stayed silent in every scanner:

- invoice owner check (REST and GraphQL);
- admin-only stats;
- parameterized docs search;
- validated DNS tool;
- escaped `/search-safe` (only an `info` reflection note).

## False positives and noise

1. **MCP `sql-boolean` on GraphQL.** The check reported "Possible SQL injection (quote breaks the query)" on all 7 GraphQL requests, safe ones included. A quote inside the GraphQL document is a GraphQL syntax error, not SQL.
2. **MCP `race-condition`.** It reported "10 of 10 simultaneous requests succeeded" on 8 endpoints that are simply repeatable: GraphQL queries, the DNS and ping tools, `PATCH /api/me`, `PUT /api/tasks/4`, and the webhooks endpoint. That a request can be repeated is not a race.
3. **MCP `auth-access` with a profile.** It reported "Profile 'Guest' gets the same response" on requests that never had credentials (`/`, `/search`, `/static/app.js`, `/api/docs`) and on tools every role may use.
4. **Auto `noauthen` on GraphQL.** It fired on all 7 operations, because GraphQL answers 200 with `"me": null` when there is no token.
5. **Repeated findings.** `jwt-signature` repeats four case variants of `none` on every request. `token-type` repeats the same token on every endpoint.
