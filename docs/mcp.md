[← Back to README](../README.md)

# MCP: connect an AI assistant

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

Add Slurp's executable directory to the PATH used by your client, or replace `slurp` with its actual absolute path. Use `slurp.exe` on Windows. Client configuration formats differ; follow the [MCP client setup guide](../curl-cozy/public/docs/mcp.html) for the appropriate example.

When the MCP process runs as the same OS user as the backend, it automatically reads the management token from `~/.slurp/api-token` on macOS/Linux or `%USERPROFILE%\.slurp\api-token` on Windows. No token needs to be pasted into the configuration. An explicit `SLURP_API_TOKEN` environment variable overrides that file.

For a different API port, use `args: ["mcp", "--api", "http://127.0.0.1:15174"]`. The address is Slurp's REST API; it is not a remote MCP endpoint. Restart the client's MCP connection after changing its binary path or credentials.

Connected assistants can read captured credentials and bodies. `send_replay` sends real requests, and `clear_traffic` deletes history; use your client's tool approval controls accordingly.

## Workspace features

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

## Driving the Slurp browser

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
