[← Back to README](../README.md)

# Scanning and reporting

Only scan systems you are authorized to test.

## Scan Dashboard

Monitor tasks and findings, automatically audit captured APIs for missing authentication and permissive CORS, compare disclosed PHP releases with PHP2Shell (CVE-2026-109618, CVE-2026-109619), flag HTTP2Shell (CVE-2026-111497) Brotli request-body decoding and React2Shell (CVE-2025-55182) RSC exposure, and passively discover endpoints and suspected credentials in captured JavaScript. Review evidence and pause automatic auditing from the dashboard.

Manual scans use reusable Passive/Active profiles, time/rate controls and a coverage catalog. Active scans can follow up on endpoints discovered in JavaScript with hidden-parameter, anonymous-access and parameter checks, and include an OAuth redirect_uri/login-chain check.

Captured OAuth authorize requests are also audited automatically for redirect_uri strictness, state/nonce, form_post injection, callback takeover and unverified ID-token emails.

Manual scans include WAF/filter bypass payload sets for SQL injection (`sql-bypass`), reflected XSS (`xss-bypass`) and query/form NoSQL bracket operators (`nosql-bypass`). Experimental active modules cover controlled command/code/EL, LDAP/XPath/XML and local-file XXE probes, with intrusive checks explicitly selected in profiles.

Open **Dashboard → Scan coverage** to see which checks are implemented, experimental or planned. For the checks available to AI assistants, see [MCP](mcp.md).

## React2Shell (CVE-2025-55182)

The automatic audit separates *React Server Components in use* (strong evidence only) from *patched or not* (Next.js version read from the public bundle and compared with the fixed releases; an unreadable version is informational, never "vulnerable"). **Tools → React2Shell lockfile** judges `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` and `bun.lock` offline. No Flight or Server Function payload is ever sent.

## Scan templates

Manage your own checks as Nuclei HTTP templates, one YAML file each in `~/.slurp/scan-templates/`. Paste or import templates from a Nuclei folder, edit them with live validation, enable or disable them, and run them against a target, as part of an active scan, or over MCP.

The automatic audit also runs every enabled template once per captured origin (and once more with the captured session), and again when a template changes. Because templates send attack requests, this only happens for hosts listed in the Target Scope; turn it off under Dashboard → Automatic capture audit.

Raw requests, payload attacks, matchers (status, word, regex, size, binary, DSL), extractors, variables, cookies and same-host redirects work; `{{interactsh-url}}` uses Slurp's OAST collector. A template that needs something else (flow, wordlist files, unsafe requests, xpath, other protocols) can be saved, and the page says why it cannot run. Requests never leave the target host.

A minimal template:

```yaml
id: exposed-debug-config

info:
  name: Exposed debug configuration
  author: me
  severity: high
  classification:
    cwe-id: CWE-200

http:
  - method: GET
    path:
      - "{{BaseURL}}/debug/config"

    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["database_url"]
```

## Reports

Collect findings from the Scan Dashboard, the AI Agents' Report writer, MCP clients and manual entry into one list per workspace. Each item gets a suggested CWE, CVSS v3.1 vector and Bugcrowd VRT category, plus the finding's evidence with tokens and secrets redacted. Edit the items, track their status (draft, ready, submitted, triaged…), copy each field of the HackerOne or Bugcrowd submission form, and export one item or the whole engagement as Markdown.
