<div align="center">

# Slurp

**The open-source, AI-assisted workbench for API and web security testing.**

Capture traffic, find vulnerabilities, prove them, and write the report. Work by hand, or let AI agents help at every step.

[![License](https://img.shields.io/badge/license-Apache--2.0-10b981)](LICENSE)
[![Release](https://img.shields.io/github/v/release/slupsec/slurp?color=10b981)](https://github.com/slupsec/slurp/releases)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-334155)
![Built with Rust](https://img.shields.io/badge/built%20with-Rust-334155)

[Download](https://github.com/slupsec/slurp/releases) · [Quick start](#quick-start) · [Features](#features) · [Documentation](#documentation) · [Roadmap](#roadmap)

</div>

![HTTP History with captured requests and the selected request and response](docs/images/http-history.webp)

## Why Slurp

- **One tool for the whole test.** Proxy, replay, fuzzing, scanning, access-control testing and reporting share the same workspace.
- **It scans while you browse.** Automatic checks audit the APIs you capture and keep the evidence for every finding.
- **You can add your own checks.** When a new vulnerability appears, paste a Nuclei HTTP template and run it.
- **AI works with your data, on your terms.** Use the built-in chat and agents, or connect Claude, Codex and other assistants through MCP. AI is optional.
- **Local first.** Slurp is one executable that keeps your traffic, credentials and reports on your machine.

## Quick start

**1. Get Slurp.** Download it from [Releases](https://github.com/slupsec/slurp/releases) or [build it from source](BUILD.md). Then start it:

```sh
./slurp          # macOS / Linux
.\slurp.exe      # Windows
```

Slurp opens its interface in your browser. If it does not, use the link printed in the terminal.

**2. Capture traffic.** Click **Open browser**. Slurp starts a separate Chrome, Chromium, Edge or Brave profile that is already set up for HTTPS capture. For any other client, use the proxy at `127.0.0.1:8888` and [trust the Slurp CA](docs/capture.md).

**3. Set your target.** Add its host in **Scope & Filters**, then browse the app. Requests appear in **HTTP History** and findings in the **Dashboard**.

> [!IMPORTANT]
> Automatic checks send requests to the hosts you capture. Only test systems you are authorized to test, and set a scope before you browse. You can pause automatic auditing in the Dashboard.

## Features

### Find vulnerabilities as you browse

Slurp checks captured APIs for missing authentication, permissive CORS, exposed secrets, OAuth mistakes and known CVEs. Active scans add injection, XSS, access-control and business-logic checks. Each finding links to the requests that triggered it.

![Scan findings with severity, endpoint, status and confidence](docs/images/dashboard.webp)

### Bring your own checks

Write or import checks in the Nuclei HTTP template format. The editor validates them as you type and tells you when a template needs something Slurp does not support. Run them on a target, in a scan, or automatically on every host in scope.

![Scan templates with the YAML editor open](docs/images/templates.webp)

### Test who can access what

Send the same requests as different users and compare the answers. Below, a guest account can read an admin endpoint.

![Authorization Matrix comparing anonymous, member and guest access](docs/images/authorization-matrix.webp)

### Turn findings into reports

Collect findings in one place with a suggested CWE, CVSS v3.1 score and Bugcrowd category. Secrets are redacted from the evidence. Copy each field into HackerOne or Bugcrowd, or export everything as Markdown.

![Report preview in the HackerOne submission format](docs/images/reports.webp)

### Edit and replay requests

Work in tabs, import from cURL, Postman, Bruno and Burp, use variables and scripts, and send several tabs at the same moment to test race conditions.

![Replay with a request and its response](docs/images/replay.webp)

### Explore GraphQL

Load a schema, search its queries, mutations and types, and turn any field into a ready-to-send operation.

![GraphQL schema explorer and query editor](docs/images/graphql.webp)

### Automate with AI agents

Build a workflow of agents that map the app, plan tests, verify findings and draft reports. You choose the model for each agent, and by default the Verifier waits for your approval before sending anything.

![AI Agents workflow with recon and planning phases](docs/images/ai-agents.webp)

### And more

| Tool | What it does |
|---|---|
| **Intercept** | Hold, edit, forward or drop requests, responses and WebSocket frames |
| **Intruder** | Run payload attacks with rate limits, matching and saved results |
| **Flows** | Chain requests and pass values from one step to the next |
| **WebSocket** | Capture, inspect and replay WS and WSS connections |
| **Workspaces** | Keep projects apart, and move them between machines as `.slurp` files |
| **Remote capture** | Collect traffic from other machines on one Slurp server |
| **Proxy modes** | HTTP/1.1, HTTP/2, SOCKS5 and reverse proxy |

## Use Slurp from your AI assistant

Slurp includes an MCP server, so Claude, Codex, OpenCode and other clients can search traffic, run scans, manage templates and write reports. Keep Slurp running and add this to your client:

```json
{
  "mcpServers": {
    "slurp": { "command": "slurp", "args": ["mcp"] }
  }
}
```

If `slurp` is not on your PATH, use its full path. Connected assistants can read captured credentials and send real requests, so keep your client's tool approval on. See the [MCP guide](docs/mcp.md).

## Documentation

| Guide | What it covers |
|---|---|
| [Running Slurp](docs/running.md) | Addresses, ports, tunnels, stopping and upgrading |
| [Capturing traffic](docs/capture.md) | HTTPS setup, reverse proxy, SOCKS5, private CAs, remote capture |
| [Scanning and reporting](docs/scanning.md) | Automatic and manual scans, templates, reports |
| [AI in Slurp](docs/ai.md) | Providers, AI Chat, AI Agents, what is redacted |
| [MCP](docs/mcp.md) | Client setup, tools and safeguards |
| [Building](BUILD.md) | Requirements, packaging and releases |

In-app guides are under **Documentation** in the footer.

## Roadmap

- **Common vulnerability scanning:** expand automated checks for common web and API vulnerabilities, with evidence and verification to reduce false positives.
- **Specialized vulnerability scanning:** add dedicated scan workflows for individual vulnerability classes, with deeper configuration and validation.
- **Analysis plugins:** develop a plugin system for extending Slurp, including JavaScript analysis and endpoint discovery.
- **Parameter discovery:** discover and test additional query, body and header parameters.
- **GraphQL editor extensions:** schema-aware autocomplete and validation, subscriptions over WebSocket, SDL import and schema comparison.
- **Remote capture extensions:** forward WebSocket traffic and interception from capture clients, and send Replay through a client.

Have an idea or found a bug? [Open an issue](https://github.com/slupsec/slurp/issues).

## Contributing and license

Slurp is open source under the [Apache License 2.0](LICENSE). Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Contributor License Agreement](CLA.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
