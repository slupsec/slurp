import { apiFetch } from "./api";
import type { ScanDependencies } from "./scan/engine";

export const TEMPLATE_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
] as const;
export type TemplateSeverity = (typeof TEMPLATE_SEVERITIES)[number];

/** What the server read from a template's YAML. */
export interface TemplateInfo {
  id: string;
  name: string;
  severity: TemplateSeverity;
  description: string;
  authors: string[];
  tags: string[];
  references: string[];
  cwe: string;
  cve: string;
  cvss: string;
  /** Requests one run sends at most, before the per-template limit. */
  requests: number;
  /** Why the template cannot run; empty when it can. */
  problems: string[];
  warnings: string[];
  oast: boolean;
  runnable: boolean;
}
export interface TemplateSummary extends TemplateInfo {
  /** File name without the extension; how the API addresses the template. */
  file: string;
  enabled: boolean;
}
export interface TemplateRun {
  status: "running" | "completed" | "stopped" | "failed";
  runId: string;
  url: string;
  total: number;
  done: number;
  sent: number;
  matched: number;
  current: string | null;
  message: string;
  results: {
    id: string;
    name: string;
    severity: TemplateSeverity;
    matched: boolean;
    sent: number;
    notes: string[];
  }[];
}

const base = "/api/scan-templates";
const at = (name: string) => `${base}/${encodeURIComponent(name)}`;
const run = (workspace: string) =>
  `/api/workspaces/${encodeURIComponent(workspace)}/scan-templates/run`;
const send = (method: string, body: unknown) => ({ method, body: JSON.stringify(body) });

export const fetchTemplates = () =>
  apiFetch<{ directory: string; oast: boolean; templates: TemplateSummary[] }>(base);
export const fetchTemplate = (name: string) =>
  apiFetch<TemplateSummary & { yaml: string }>(at(name));
export const createTemplate = (yaml: string, overwrite = false) =>
  apiFetch<TemplateSummary>(base, send("POST", { yaml, overwrite }));
export const updateTemplate = (name: string, patch: { yaml?: string; enabled?: boolean }) =>
  apiFetch<TemplateSummary>(at(name), send("PUT", patch));
export const deleteTemplate = (name: string) =>
  apiFetch<{ ok: true }>(at(name), { method: "DELETE" });
export const validateTemplate = (yaml: string) =>
  apiFetch<TemplateInfo>(`${base}/validate`, send("POST", { yaml }));
export const executeTemplate: NonNullable<ScanDependencies["template"]> = (input) =>
  apiFetch(`${base}/execute`, send("POST", input));
export const fetchTemplateRun = (workspace: string) => apiFetch<TemplateRun | null>(run(workspace));
export const startTemplateRun = (
  workspace: string,
  input: { url: string; templates?: string[]; profile?: string; rate?: number },
) => apiFetch<TemplateRun>(run(workspace), send("POST", input));
export const stopTemplateRun = (workspace: string) =>
  apiFetch<TemplateRun | null>(run(workspace), { method: "DELETE" });

const header = (id: string, name: string, severity: string) => `id: ${id}

info:
  name: ${name}
  author: me
  severity: ${severity}
  description: What is wrong and why it matters.
  reference:
    - https://example.com/advisory
  tags: custom
`;
/** Starting points offered by the New menu. */
export const TEMPLATE_STARTERS: { label: string; yaml: string }[] = [
  {
    label: "Simple request",
    yaml: `${header("my-template", "My template", "medium")}
http:
  - method: GET
    path:
      - "{{BaseURL}}/debug/config"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - "DB_PASSWORD"
          - "APP_KEY"
        condition: and
`,
  },
  {
    label: "Raw request",
    yaml: `${header("my-raw-template", "My raw template", "high")}
variables:
  marker: "{{rand_base(8)}}"

http:
  - raw:
      - |
        POST /api/search HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json

        {"query":"{{marker}}'\\""}

    matchers-condition: and
    matchers:
      - type: regex
        part: body
        regex:
          - "SQL syntax.*MySQL"
          - "PG::SyntaxError"
      - type: status
        status:
          - 500
`,
  },
  {
    label: "Payload list",
    yaml: `${header("my-default-login", "My default login", "high")}
http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        username={{username}}&password={{password}}

    attack: pitchfork
    payloads:
      username:
        - admin
        - root
      password:
        - admin
        - toor

    matchers:
      - type: dsl
        dsl:
          - "status_code == 302 && contains(location, '/dashboard')"
`,
  },
  {
    label: "Two steps with an extractor",
    yaml: `${header("my-two-step-template", "My two-step template", "high")}
http:
  - method: GET
    path:
      - "{{BaseURL}}/login"
    extractors:
      - type: regex
        name: csrf
        part: body
        group: 1
        internal: true
        regex:
          - 'name="csrf" value="([^"]+)"'

  - method: POST
    path:
      - "{{BaseURL}}/profile"
    headers:
      Content-Type: application/x-www-form-urlencoded
    body: "csrf={{csrf}}&role=admin"
    matchers:
      - type: word
        part: body
        words:
          - '"role":"admin"'
`,
  },
];
