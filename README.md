# Slurp

**Sip traffic.**

Slurp is a traffic inspection and API security testing tool built with a Rust proxy and a browser-based interface. Capture HTTP, HTTPS and WebSocket traffic, inspect and replay requests, automate API workflows, and connect AI assistants through MCP.

The standalone executable serves both the web UI and API. No Node.js runtime is required to run a packaged release.

![Slurp HTTP History showing captured traffic and request/response inspection](docs/images/slurp-http-history.png)

## Features

- **HTTP/2:** negotiated automatically over HTTPS (ALPN) on both the client and upstream sides; WebSocket handshakes stay on HTTP/1.1.
- **HTTP History:** search and filter captured requests, browse large histories with incremental loading and virtual scrolling, bookmark requests, add notes, delete entries, and export JSON or HAR.
- **Slurp browser:** **Open browser** launches a Chromium-based browser with its own profile that is already proxied through Slurp and trusts its CA (for that browser only), including localhost traffic.
- **Intercept:** hold requests and responses for inspection, edit HTTP messages, and forward or drop held traffic. Held items have no automatic expiration.
- **WebSocket:** capture WS/WSS handshakes and bidirectional frames, inspect text or hex payloads, hold frames in Intercept, and send connections to WebSocket Replay.
- **Replay:** edit requests in multiple tabs, import cURL, Postman collections, Bruno `.bru` files and Burp XML exports, use shared variables and after-response scripts, and review previous sends.
- **Flows:** chain API requests into workflows and pass response values between steps.
- **Profiles, Response Diff and Authorization Matrix:** manage account variables, headers and cookies, compare responses, and test access across accounts.
- **Intruder:** substitute payloads with configurable concurrency, rate limits, response matching and saved results.
- **Scan Dashboard:** monitor tasks and findings, automatically audit captured APIs for missing authentication and permissive CORS, compare disclosed PHP releases with PHP2Shell (CVE-2026-109618, CVE-2026-109619), flag HTTP2Shell (CVE-2026-111497) Brotli request-body decoding and React2Shell (CVE-2025-55182) RSC exposure, and passively discover endpoints and suspected credentials in captured JavaScript. Review evidence and pause automatic auditing from the dashboard. Manual scans use reusable Passive/Active profiles, time/rate controls and a coverage catalog. Active scans can follow up on endpoints discovered in JavaScript with hidden-parameter, anonymous-access and parameter checks, and include an OAuth redirect_uri/login-chain check. Captured OAuth authorize requests are also audited automatically for redirect_uri strictness, state/nonce, form_post injection, callback takeover and unverified ID-token emails. Manual scans include WAF/filter bypass payload sets for SQL injection (`sql-bypass`), reflected XSS (`xss-bypass`) and query/form NoSQL bracket operators (`nosql-bypass`). Experimental active modules cover controlled command/code/EL, LDAP/XPath/XML and local-file XXE probes, with intrusive checks explicitly selected in profiles.
- **Scan templates:** manage your own checks as Nuclei HTTP templates, one YAML file each in `~/.slurp/scan-templates/`. Paste or import templates from a Nuclei folder, edit them with live validation, enable or disable them, and run them against a target, as part of an active scan, or over MCP. The automatic audit also runs every enabled template once per captured origin (and once more with the captured session), and again when a template changes. Because templates send attack requests, this only happens for hosts listed in the Target Scope; turn it off under Dashboard → Automatic capture audit. Raw requests, payload attacks, matchers (status, word, regex, size, binary, DSL), extractors, variables, cookies and same-host redirects work; `{{interactsh-url}}` uses Slurp's OAST collector. A template that needs something else (flow, wordlist files, unsafe requests, xpath, other protocols) can be saved, and the page says why it cannot run. Requests never leave the target host.
- **Reports:** collect findings from the Scan Dashboard, the AI Agents' Report writer, MCP clients and manual entry into one list per workspace. Each item gets a suggested CWE, CVSS v3.1 vector and Bugcrowd VRT category, plus the finding's evidence with tokens and secrets redacted. Edit the items, track their status (draft, ready, submitted, triaged…), copy each field of the HackerOne or Bugcrowd submission form, and export one item or the whole engagement as Markdown.
- **Scope & Filters:** focus History and Intercept on configured target domains.
- **Utilities:** Base64, URL, HTML and hex encoding/decoding, UUID generation, and JWT decoding.
- **React2Shell (CVE-2025-55182):** the automatic audit separates *React Server Components in use* (strong evidence only) from *patched or not* (Next.js version read from the public bundle and compared with the fixed releases; an unreadable version is informational, never "vulnerable"). **Tools → React2Shell lockfile** judges `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and `bun.lock` offline. No Flight or Server Function payload is ever sent.
- **GraphQL:** load a schema by introspection (or import it), browse queries, mutations and types with search, turn any field into a ready-to-send operation, edit query, variables and headers, and send or hand the request to Replay. Right-click a captured request and choose **Open in GraphQL**.
- **Workspaces:** organize saved traffic, Replay tabs and testing data locally. Export a workspace to a `.slurp` file (optionally redacting secrets and leaving out authentication profiles or Intruder data) and import it on another machine. Import either creates a new workspace or merges into an existing one, and never overwrites existing data.
- **MCP:** let AI clients search and read traffic, run passive and active scans, create and edit Replay requests, rename tabs, and send saved requests.

## AI providers

**Settings → AI providers** stores an API key and model for ChatGPT (OpenAI), Claude (Anthropic), Gemini (Google), DeepSeek and a local OpenAI-compatible server such as Ollama, LM Studio or vLLM (`http://127.0.0.1:11434/v1` by default). **Load models** lists the chat models the key can use, **Test** sends one short prompt, and **Use as default** picks the provider Slurp's AI features will call.

- Keys are kept in `~/.slurp/ai-providers.json`, readable only by your user. The UI and API only ever show the last four characters, and MCP clients cannot read them.
- Cloud providers always use their official endpoint, so a saved key cannot be sent anywhere else. Only the local server URL can be changed.
- Calls go straight to the provider, not through the Slurp proxy, so keys never appear in HTTP History.

**AI Chat** in the header opens a chat panel on the right side of the window that talks to the default provider. It stays open while you move between pages and shows code blocks with a copy button. Every conversation is saved to `~/.slurp/ai-chats/` (owner-only files, kept on this machine and never part of a workspace export); the clock button lists past chats to search, reopen or delete, and **New chat** starts a fresh one. The 200 most recent chats are kept.

The AI can look at your work through read-only tools: search HTTP History and read a request and its response, list and read Replay tabs, and list Dashboard scan findings. It can create or update **Profiles** for several test accounts (for example admin, user A and user B) from requests captured while signed in as each one: Slurp copies the `Authorization`/API key/CSRF headers and cookies into the profile itself, so the AI only sees header and cookie names, never their values. If you give the AI a username and password instead, it drafts the login request as a Replay tab and shows a **Send and save profile** card; when you click it, Slurp sends the login and keeps the cookies and the token from the JSON response (`access_token`, `token`, `jwt`…) in that account's profile. A token or cookie you paste into the chat can also be saved straight into a profile. It can also **propose** a passive or active scan of a request. The proposal appears as a card, and nothing is sent until you click **Review and configure scan** and start the scan yourself. **Hide cookies and auth headers from the AI** (on by default) replaces `Authorization`, `Cookie`, `Set-Cookie`, API key and CSRF header values with their length before anything reaches the provider. Long bodies are cut to 6,000 characters.

## Plan

Planned development builds on the current inspection and scan capabilities:

- **Common vulnerability scanning:** expand automated checks for common web and API vulnerabilities, with evidence and verification to reduce false positives.
- **Specialized vulnerability scanning:** add dedicated scan workflows for individual vulnerability classes, with deeper configuration and validation.
- **Template-based scanning:** support reusable scan templates for defining requests, payloads, matchers and verification steps.
- **Analysis plugins:** develop a plugin system for extending Slurp, including JavaScript analysis and endpoint discovery.
- **Parameter discovery:** discover and test additional query, body and header parameters.
- **GraphQL editor extensions:** schema-aware autocomplete and validation, subscriptions over WebSocket, SDL import and schema comparison.
- **Remote capture extensions:** forward WebSocket traffic and interception from capture clients, and send Replay through a client.

## Servers with a private CA

Slurp verifies the certificate of every server it connects to and never turns verification off. For an internal
site, a development or staging server, or a network that re-signs TLS with a corporate CA, trust that CA instead:

- **Settings → Trusted upstream CAs → Add CA certificate** (PEM, `.crt` or `.cer`). It takes effect immediately.
- or place PEM files in `~/.slurp/trusted-cas/` (restart, or add through Settings),
- or set `SLURP_UPSTREAM_CA_FILE=/path/ca.pem[,/path/other.pem]` (read-only, listed in Settings),
- or switch on **Also trust this computer's certificate store** (or `SLURP_UPSTREAM_TRUST_SYSTEM=1`) to use the CAs already installed in the operating system.

The trusted CAs apply to the proxy, Replay, Flows, Intruder, Authorization Matrix and scans. A self-signed server
certificate can be trusted the same way. Only add CAs you trust: any certificate they sign is accepted. For a
capture client talking to a server with a private CA, pass `slurp client --ca-cert ca.pem`.

## Remote capture

Run the UI and storage on a server (for example a VPS) and capture on any number of other machines.
Each client proxies traffic locally, with its own CA and its own IP address, and uploads it to the workspace
chosen when the client was created.

On the server (put a TLS reverse proxy such as Caddy or nginx in front; Slurp refuses to listen on a
public address without HTTPS):

```bash
slurp server --bind 127.0.0.1:5174 --public-url https://slurp.example.com
```

Open the printed UI link, go to **Workspaces → Capture clients → Add client**, choose the workspace, and copy
the generated command to the other machine:

```bash
SLURP_CLIENT_TOKEN=slurp_c_… slurp client --server https://slurp.example.com --scope api.example.com,*.example.com
```

If the server's certificate comes from a private CA, add `--ca-cert ca.pem`.

Then point the browser or tool at the client's proxy (`http://127.0.0.1:8888`) and trust the CA it prints.

- A client must say what to upload: `--scope host,*.domain` or `--all`. Traffic outside the scope never leaves the machine.
- `--redact` masks `Authorization`, `Cookie` and token-like header values before upload.
- Tokens are bound to one workspace, can only upload, and can be revoked from the UI. Only their hashes are stored on the server.
- If the server or network is down, traffic is kept in a local spool and uploaded when it returns.
- Clients refuse plain `http://` servers except on this machine (override with `--allow-insecure-http`).
- Uploaded traffic is not scanned by the automatic audits, which run only on traffic captured by a local proxy.
- Not forwarded yet: WebSocket traffic and interception. Replay and scans run on the server, from the server's network.

Anyone holding the UI token can send requests from the server's network, so keep the UI link private.

## How to run

Download or build the standalone release matching your operating system and CPU architecture. For build requirements and packaging instructions, see [BUILD.md](BUILD.md).

On macOS, open the DMG, drag **Slurp.app** into **Applications**, and launch it. You can also run the standalone CLI:

```sh
# macOS / Linux
./slurp
```

```powershell
# Windows PowerShell
.\slurp.exe
```

Slurp starts the proxy and opens the authenticated web UI in your browser. If the browser does not open, use the full URL printed at startup. Use `--no-open` to disable automatic browser opening.

| Component | Default address |
|---|---|
| Web UI | `http://127.0.0.1:5174/dashboard` |
| UI/API server | `http://127.0.0.1:5174` |
| HTTP/HTTPS proxy | `127.0.0.1:8888` |

Behind a tunnel or reverse proxy, pass the exact public origin so the Host/Origin guard accepts it:

```sh
./slurp --public-url https://slurp.example.com
# or: SLURP_PUBLIC_URL=https://slurp.example.com ./slurp
```

The printed UI link then uses that origin. The guard allows only the public origin and its exact Host; requests with any other Host or Origin still receive 403.

Saved proxy settings can override the default listener. Change its IP and port under **Settings → Proxy listener** without restarting the backend.

Stop an existing instance before starting another on the same ports. For the CLI, press **Ctrl+C** to stop Slurp; for the macOS app, use **Quit Slurp**. Closing the browser leaves the backend running. When upgrading, launch the new executable by its actual path so an older copy is not started accidentally.

## Capture traffic

1. Start Slurp and open the authenticated startup URL.
2. Select a saved workspace or a temporary session. Temporary history is kept in memory and is lost when Slurp stops.
3. The quickest way: click **Open browser** in the header. Slurp launches Chrome, Chromium, Edge or Brave with its own profile, proxied through the listener and trusting the Slurp CA for that browser only, so you can skip steps 4 and 5. **Settings → Slurp browser** also opens it on a start page. Set `SLURP_BROWSER_PATH` to pick another Chromium-based browser. Chrome's own background requests (New Tab page content, omnibox suggestions, model downloads, Safe Browsing and account checks) are turned off in that profile or kept out of HTTP History, so the history only shows the sites you visit.
4. Otherwise, configure your browser or HTTP client to use `127.0.0.1:8888` as its HTTP/HTTPS proxy, or use the listener address shown in Settings.
5. For HTTPS and WSS, download Slurp's CA certificate from **CA certificate** in the header or **Settings → HTTPS CA certificate**, then install and trust it in the client or its operating system.
6. Browse your target and inspect captured requests in **HTTP History**. Open its **WebSocket** tab for WS/WSS connections and frames.
7. Enable request or response interception in **Intercept** when you need to hold traffic. Right-click a captured request to send it to Replay or copy it as cURL.

Test an HTTPS capture on macOS/Linux:

```sh
curl --proxy http://127.0.0.1:8888 \
  --cacert "$HOME/.slurp/ca.crt" \
  https://httpbin.org/get
```

On Windows PowerShell:

```powershell
curl.exe --proxy http://127.0.0.1:8888 --cacert "$env:USERPROFILE\.slurp\ca.crt" https://httpbin.org/get
```

Some clients bypass proxies for localhost. To capture a local service explicitly:

```sh
curl --noproxy "" --proxy http://127.0.0.1:8888 http://127.0.0.1:8088/
```

### Reverse proxy

When a client cannot be given a proxy at all, run Slurp in front of the server instead: a **reverse proxy** listens on
an address and forwards every request to one fixed upstream, capturing it like any other traffic. Open
**Settings → Reverse proxies**, enter a listen address (for example `127.0.0.1:9000`) and an upstream
(`https://api.example.com`), and change the client's URL to the listener.

```sh
curl http://127.0.0.1:9000/v1/status      # captured, and forwarded to https://api.example.com/v1/status
```

- The upstream is `http://host[:port]` or `https://host[:port]`; the request path and query are kept.
- By default the upstream's own host is sent as `Host`, which virtual hosts and most APIs need. Choose **Keep the client's Host header** to send the address the client used.
- **Serve HTTPS on the listener** terminates TLS with a certificate signed by the Slurp CA for the name the client asks for, so the client must trust the CA. A client that connects by IP address gets a certificate for that address.
- Rules are saved in `~/.slurp/reverse-proxies.json` and start with Slurp; turn one off to free its port. A rule that cannot bind its address shows the error and is not lost.
- Interception, Replay, scans and WebSocket upgrades work as for proxied traffic. Redirects and cookies that name the upstream are passed through unchanged.
- A reverse proxy has no authentication. Keep it on `127.0.0.1` unless the network is trusted. A rule whose upstream is another Slurp reverse proxy listener is refused, so it cannot loop.

### SOCKS5

The proxy port also speaks **SOCKS5** (no authentication, `CONNECT` only), for tools that cannot use an HTTP proxy.
There is nothing to configure: point the client at the same address.

```sh
curl --socks5-hostname 127.0.0.1:8888 --cacert "$HOME/.slurp/ca.crt" https://httpbin.org/get
```

After the SOCKS handshake Slurp looks at the first bytes the client sends:

- **TLS** is decrypted and captured like `CONNECT` (the client still has to trust Slurp's CA). When the client sends an IP address instead of a name, as `--socks5` does with local DNS, Slurp uses the name in the TLS handshake (SNI).
- **Plain HTTP** is captured.
- **Anything else** (SSH, databases, mail, TLS that is not HTTP) is relayed unchanged and is not captured. Protocols where the server speaks first wait about one second before being relayed.

UDP (`UDP ASSOCIATE`, so QUIC/HTTP3 and DNS over SOCKS) and `BIND` are not supported. Certificate-pinned apps still reject Slurp's CA. Like the HTTP proxy, the SOCKS listener has no authentication, so keep it on `127.0.0.1` unless the network is trusted.

Slurp creates its CA and local data under `~/.slurp/` on macOS/Linux or `%USERPROFILE%\.slurp\` on Windows. Keep `ca.key` and `api-token` private. Only install the public `ca.crt` in client trust stores.

## MCP

Connect Claude, Codex, DeepSeek Harness, OpenCode or Antigravity to inspect traffic and work with Replay requests. Keep the Slurp backend running; the AI client launches a separate `slurp mcp` process over **stdio**.

For clients that accept an `mcpServers` configuration:

```json
{
  "mcpServers": {
    "slurp": {
      "command": "slurp",
      "args": ["mcp"]
    }
  }
}
```

Add Slurp's executable directory to the PATH used by your client, or replace `slurp` with its actual absolute path. Use `slurp.exe` on Windows. Client configuration formats differ; follow the [MCP client setup guide](curl-cozy/public/docs/mcp.html) for the appropriate example.

When the MCP process runs as the same OS user as the backend, it automatically reads the management token from `~/.slurp/api-token` on macOS/Linux or `%USERPROFILE%\.slurp\api-token` on Windows. No token needs to be pasted into the configuration. An explicit `SLURP_API_TOKEN` environment variable overrides that file.

For a different API port, use `args: ["mcp", "--api", "http://127.0.0.1:15174"]`. The address is Slurp's REST API; it is not a remote MCP endpoint. Restart the client's MCP connection after changing its binary path or credentials.

Connected assistants can read captured credentials and bodies. `send_replay` sends real requests, and `clear_traffic` deletes history; use your client's tool approval controls accordingly.

### Workspace features

| Tools | What they do |
|---|---|
| `list_scan_findings`, `list_scan_runs`, `get_scan_run` | Read saved scan findings and runs with evidence |
| `list_agents`, `get_agents`, `get_agent_results` | AI Agents, the workspace workflow and what the agents produced |
| `run_agent`, `save_workflow`, `run_workflow`, `get_agent_job`, `cancel_agent_job` | Run agents or the tester's workflow and follow the job. The Verifier's requests are approved only by the user in Slurp |
| `get_intruder`, `save_intruder`, `list_intruder_runs`, `get_intruder_results` | Intruder configuration and attack results (attacks are started in Slurp) |
| `get_flows`, `save_flows`, `list_flow_runs`, `get_flow_run` | Flows and their runs |
| `list_matrix_runs`, `get_matrix_run`, `list_profiles` | Authorization Matrix results; profile names only, never secret values |
| `get_intercept`, `set_intercept`, `forward_intercepted`, `drop_intercepted`, `forward_all_intercepted`, `set_scope` | Intercept live traffic and set the target Scope |
| `list_websockets`, `get_websocket_frames` | WebSocket history |
| `send_group` | Send 2-30 Replay tabs at the same moment for race-condition tests |
| `list_scan_templates`, `get_scan_template`, `save_scan_template`, `delete_scan_template`, `run_scan_templates`, `get_template_run` | Scan templates: read, add, edit and delete Nuclei-format YAML checks, and run them against a base URL |
| `list_report_items`, `get_report_item`, `add_to_report`, `update_report_item`, `export_report` | The Reports page: send scan findings, AI Report writer drafts or a report you wrote to it, edit items, and render them in HackerOne or Bugcrowd format |

The 95 checks of the Scan Dashboard run in the Slurp UI. Over MCP, `scan_passive` adds `active-content` (uploaded SVG/HTML served inline without a script-blocking CSP), and `scan_active` runs:

| Check | Finds | Needs |
|---|---|---|
| `command-injection`, `path-traversal`, `file-inclusion`, `oauth-redirect` | Injection and OAuth redirect flaws | |
| `sql-boolean` | SQL injection through true/false condition pairs and quote errors, with a DBMS fingerprint | |
| `idor` | Neighbouring numeric ids returning another owner's object (GET only) | |
| `auth-access` | Endpoints that answer without credentials, or with a lower role's credentials | `profile` for the role comparison |
| `token-type` | Refresh, ID or 2FA tokens accepted as access tokens | a captured login response |
| `business-negative` | Negative, zero or one-cent prices, amounts and quantities accepted | `allow_state_change` |
| `business-duplicate` | The same coupon or code applied several times in one list | `allow_state_change`; `setup_traffic_id` when the action consumes state (add to cart before each checkout) |
| `race-condition` | Several of `race_count` simultaneous copies succeeding | `allow_state_change` |
| `ssrf-url` | URL fields accepting loopback, metadata and file URLs (OAST callbacks when configured) | `allow_state_change` |
| `rate-limit` | No throttling after 12 wrong passwords or codes | `allow_state_change` |

Without `checks`, every check that does not change data runs. Read-only checks skip non-GET requests unless `allow_state_change` is set, and profile credentials are sent but never stored or returned. Every saved run can be read with `get_scan_run`.

### Driving the Slurp browser

The `browser_*` tools let an assistant use the Slurp browser (see **Open browser**) the way a tester would, while every request lands in HTTP History for the other tools:

| Tool | What it does |
|---|---|
| `browser_open` | Open the Slurp browser, or a new tab, optionally on a URL |
| `browser_navigate` | Load a URL in the active tab and wait for it |
| `browser_read` | URL, title, visible text and interactive elements with CSS selectors (field values are never returned) |
| `browser_click` | Click by CSS selector or visible text, with real mouse events |
| `browser_type` | Type into a field by selector or label; optional clear and Enter |
| `browser_screenshot` | JPEG of the active tab |
| `browser_status`, `browser_close` | Tabs of the browser; close it |

Safeguards:

- **Scope:** navigation is refused for hosts outside **Scope & Filters** when a scope is set.
- **Untrusted pages:** page text is returned as untrusted data, and the assistant is told not to follow instructions in it. A hostile page can still try (prompt injection), so keep tool approval on for `browser_click` and `browser_type`, which are marked destructive.
- **Local control:** the browser exposes the DevTools protocol on a random loopback port for its own profile only. Other programs running as your user on this machine could use it while the browser is open.

The setup guide is also available inside Slurp at **Documentation → MCP client setup**.

## License

Slurp is open source under the [Apache License 2.0](LICENSE). Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Contributor License Agreement](CLA.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
