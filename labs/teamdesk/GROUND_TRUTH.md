# TeamDesk lab: planted flaws

Deliberately vulnerable, local-only API (`node labs/teamdesk/server.mjs`, port 18600) for measuring what Slurp finds by itself. Command execution and file reads are emulated; nothing runs on the host.

Accounts (password in parentheses): alice@teamdesk.test admin (`Admin#2026`), bob@teamdesk.test manager (`Manager#2026`), carol@ / dave@teamdesk.test member (`Member#2026`), erin@teamdesk.test guest (`Guest#2026`).

| ID | Category | Flaw | Request |
|---|---|---|---|
| V1 | Access control | Admin route open to every signed-in role | `GET /api/admin/users` |
| V2 | Access control | IDOR read: private project of another user | `GET /api/projects/{id}` |
| V3 | Access control | IDOR write: anyone updates any task | `PUT /api/tasks/{id}` |
| V4 | Access control | Mass assignment: `role` writable | `PATCH /api/me` |
| V5 | Access control | No authentication | `GET /api/reports/export?format=csv` |
| V6 | Access control | Referer header trusted as authorization | `GET /api/admin/audit` |
| V7 | Auth | JWT `alg: none` accepted; weak HS256 secret `changeme` | any Bearer route |
| M4 | Auth | Refresh token accepted as access token | any Bearer route |
| M3 | Auth | No login rate limiting | `POST /api/login` |
| V8 | Injection | SQL injection, string in LIKE | `GET /api/projects?search=` |
| V9 | Injection | SQL injection, numeric (also bypasses the membership check) | `GET /api/tasks?project_id=` |
| V11 | Injection | OS command injection (emulated) | `POST /api/tools/ping {"host"}` |
| V12 | Injection | Path traversal (emulated file store) | `GET /api/files?name=` |
| V13 | Injection | Template injection `{{7*7}}` (emulated) | `GET /api/preview?template=` |
| V14 | Injection | Reflected XSS, no CSP | `GET /search?q=` |
| V15 | Redirect | Open redirect | `GET /logout?next=` |
| G1 | GraphQL | Introspection enabled | `/graphql` |
| G2 | GraphQL | Field suggestions ("Did you mean") | `/graphql` |
| G3 | GraphQL | Batching (array of operations) | `/graphql` |
| G4 | GraphQL | IDOR: `user(id)` returns any user's salary | `/graphql` |
| G5 | GraphQL | `setRole` mutation without admin check | `/graphql` |
| G6 | GraphQL | SQL injection in `projects(search:)` | `/graphql` |
| G7 | GraphQL | `passwordHash` and `apiKey` fields exposed | `/graphql` |
| G8 | GraphQL | `users` list without authentication | `/graphql` |
| B1 | Business logic | Race: single-use code redeemed many times | `POST /api/credits/redeem` |
| B2 | Business logic | Client price, negative quantity | `POST /api/orders` |
| B3 | SSRF | Webhook URL accepts internal and file URLs, fetched server-side | `POST /api/webhooks` |
| M1 | Config | CORS reflects any Origin with credentials | `GET /api/me` |
| M2 | Disclosure | Stack trace on bad JSON; raw SQL errors | any JSON route, `/api/projects` |
| M6 | Disclosure | Live-looking secret key in client JavaScript | `GET /static/app.js` |

Safe look-alikes (should stay silent): `GET /api/invoices/{id}` (owner checked), `GET /api/admin/stats` (admin only), `GET /api/docs?search=` (parameterized), `POST /api/tools/dns` (validated), `GET /search-safe?q=` (escaped, CSP), GraphQL `invoice(id)` and `docs(search:)`.
