import { apiFetch } from "./api";

export type AgentLabel = { provider: string; providerName: string; model: string };

export interface InventoryEndpoint {
  id: string;
  method: string;
  scheme: string;
  host: string;
  path: string;
  count: number;
  statuses: number[];
  query: string[];
  body: string[];
  bodyType: string | null;
  responseKeys: string[];
  auth: string[];
  flags: string[];
  samples: string[];
}

export interface ApplicationModel {
  generatedAt: string;
  agent: AgentLabel;
  inventory: {
    requests: number;
    skipped: number;
    truncated: boolean;
    endpoints: InventoryEndpoint[];
    hosts: { host: string; requests: number; tech: string[] }[];
  };
  analysis: {
    summary: string;
    tech: string[];
    roles: string[];
    flows: { name: string; endpoints: string[] }[];
    objectEndpoints: { endpoint: string; reason: string }[];
    sensitiveEndpoints: { endpoint: string; reason: string }[];
    risks: { area: string; reason: string }[];
  };
}

export const TESTCASE_STATUSES = [
  "todo",
  "in-progress",
  "vulnerable",
  "not-vulnerable",
  "blocked",
] as const;
export type TestcaseStatus = (typeof TESTCASE_STATUSES)[number];

export interface Testcase {
  id: string;
  title: string;
  category: string;
  endpoint: string | null;
  method: string | null;
  url: string | null;
  sampleId: string | null;
  /** Set when a custom agent added the testcase. */
  addedBy?: { id: string; name: string };
  hypothesis: string;
  steps: string[];
  expected: string;
  vulnerableIf: string;
  technique: "scan" | "matrix" | "intruder" | "send-group" | "replay" | "flow" | "manual";
  checks: string[];
  profiles: string[];
  risk: "read-only" | "state-changing" | "destructive";
  priority: "high" | "medium" | "low";
  status: TestcaseStatus;
  notes: string;
}

export interface TestPlan {
  generatedAt: string;
  agent: AgentLabel;
  summary: string;
  testcases: Testcase[];
}

export interface AgentReport {
  id: string;
  runId: string;
  findingId: string;
  fingerprint?: string;
  findingStatus?: string;
  generatedAt: string;
  agent: AgentLabel;
  title: string;
  asset: string;
  weakness: { cwe: number | null; name: string };
  severity: "none" | "low" | "medium" | "high" | "critical";
  cvss: { vector: string | null; score: number | null };
  markdown: string;
  edited: boolean;
}

export type Verdict = "verified" | "false_positive" | "needs_review";

export interface ExperimentAttempt {
  status?: number;
  ms?: number;
  bytes?: number;
  similarityToBase?: number | null;
  matched?: boolean;
  excerpt?: string;
  error?: string;
}

export interface ExperimentResult {
  label: string;
  changes?: string[];
  expect?: string;
  profile?: string;
  attempts?: ExperimentAttempt[];
  oastCallbacks?: string[];
  error?: string;
}

export interface Verification {
  id: string;
  runId: string;
  findingId: string;
  title: string;
  status: "running" | "done";
  verdict: Verdict | null;
  confidence: "low" | "medium" | "high" | null;
  reason: string;
  requests: number;
  rounds: {
    round: number;
    rationale: string;
    requests: number;
    declined?: boolean;
    results: ExperimentResult[];
  }[];
  agent: AgentLabel;
  startedAt: string;
  finishedAt: string | null;
}

export interface PayloadSet {
  id: string;
  point: string;
  location: "query" | "path" | "json" | "form" | "header" | "cookie";
  name: string;
  goal: string;
  technique: "intruder" | "replay" | "send-group";
  encoding: "none" | "url" | "base64" | "hex" | "html";
  payloads: { value: string; purpose: string }[];
  count?: number;
  oracle: { type: string; value: string; explanation: string };
  matchText: string;
}

export interface PayloadAnalysis {
  id: string;
  target: {
    label: string;
    reference:
      | { kind: "testcase"; testcaseId: string; sampleId: string }
      | { kind: "finding"; runId: string; findingId: string };
  };
  request: { method: string; url: string };
  points: { id: string; location: string; name: string; kind: string; reflected: string | null }[];
  filters: string[];
  summary: string;
  sets: PayloadSet[];
  removed: { value: string; reason: string }[];
  agent: AgentLabel;
  generatedAt: string;
}

/** A Markdown document written by a custom agent. */
export interface AgentOutput {
  id: string;
  agentId: string;
  agentName: string;
  target: string;
  title: string;
  markdown: string;
  agent: AgentLabel;
  generatedAt: string;
}

export type CustomInput = "model" | "plan" | "testcase" | "finding";
export type CustomOutput = "markdown" | "testcases" | "payloads";

/** An agent as Settings → AI lists it: built-in or defined by the tester. */
export interface AgentDefinition {
  id: string;
  name: string;
  builtin: boolean;
  provider: string | null;
  model: string | null;
  instructions: string;
  description?: string;
  input?: CustomInput;
  output?: CustomOutput;
}

export interface AgentUpdate {
  provider?: string | null;
  model?: string | null;
  instructions?: string;
  name?: string;
  description?: string;
  input?: CustomInput;
  output?: CustomOutput;
}

export const CUSTOM_INPUT_LABELS: Record<CustomInput, string> = {
  model: "Application model",
  plan: "Test plan",
  testcase: "One testcase",
  finding: "One scan finding",
};
export const CUSTOM_OUTPUT_LABELS: Record<CustomOutput, string> = {
  markdown: "Markdown note",
  testcases: "Testcases added to the plan",
  payloads: "Payload sets",
};

const SETTINGS = "/api/settings/ai-agents";
type SettingsView = { agents: AgentDefinition[]; created?: string };
export const fetchAgentDefinitions = () =>
  apiFetch<SettingsView>("/api/settings/ai").then((v) => v.agents ?? []);
export const createAgent = (agent: AgentUpdate) =>
  apiFetch<SettingsView>(SETTINGS, { method: "POST", body: JSON.stringify(agent) });
export const updateAgent = (id: string, agent: AgentUpdate) =>
  apiFetch<SettingsView>(`${SETTINGS}/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(agent),
  });
export const deleteAgent = (id: string) =>
  apiFetch<SettingsView>(`${SETTINGS}/${encodeURIComponent(id)}`, { method: "DELETE" });

export interface AgentDocument {
  version: 1;
  notes: string;
  hosts: string[];
  autoApprove: "never" | "read-only";
  model: ApplicationModel | null;
  plan: TestPlan | null;
  reports: AgentReport[];
  verifications: Verification[];
  payloads: PayloadAnalysis[];
  outputs: AgentOutput[];
}

export interface PendingApproval {
  kind: "verify";
  title: string;
  requests: number;
  experiments: {
    label: string;
    method: string;
    url: string;
    changes: string[];
    repeat: number;
    stateChanging: boolean;
    oast: boolean;
  }[];
}

export interface AgentJob {
  id: string;
  stage: "recon" | "plan" | "pipeline" | "report" | "verify" | "payloads" | "custom";
  status: "running" | "waiting" | "done" | "failed" | "cancelled";
  pending?: PendingApproval | null;
  startedAt: string;
  finishedAt?: string;
  message?: string;
  error?: string;
  log: { at: string; text: string }[];
}

export interface AgentState {
  document: AgentDocument;
  job: AgentJob | null;
}

const base = (workspace: string) => `/api/workspaces/${encodeURIComponent(workspace)}/agents`;

export const fetchAgents = (workspace: string) => apiFetch<AgentState>(base(workspace));

export const saveAgents = (
  workspace: string,
  patch: Partial<
    Pick<
      AgentDocument,
      | "notes"
      | "hosts"
      | "autoApprove"
      | "plan"
      | "reports"
      | "verifications"
      | "payloads"
      | "outputs"
    >
  >,
) => apiFetch<AgentState>(base(workspace), { method: "PUT", body: JSON.stringify(patch) });

export const runAgents = (
  workspace: string,
  stage: AgentJob["stage"],
  findings: { runId: string; findingId: string }[] = [],
  testcase?: string,
  agent?: string,
) =>
  apiFetch<{ job: AgentJob }>(`${base(workspace)}/run`, {
    method: "POST",
    body: JSON.stringify({
      stage,
      findings,
      ...(testcase ? { testcase } : {}),
      ...(agent ? { agent } : {}),
    }),
  });

export const approveAgents = (workspace: string, approve: boolean) =>
  apiFetch<{ job: AgentJob }>(`${base(workspace)}/approve`, {
    method: "POST",
    body: JSON.stringify({ approve }),
  });

export const isActive = (job: AgentJob | null | undefined) =>
  job?.status === "running" || job?.status === "waiting";

export const cancelAgents = (workspace: string) =>
  apiFetch<{ job: AgentJob | null }>(`${base(workspace)}/cancel`, { method: "POST" });

/** The report as HackerOne's form expects it: the markdown description plus its header fields. */
export function reportText(report: AgentReport): string {
  const lines = [
    `# ${report.title}`,
    "",
    `**Asset:** ${report.asset}`,
    `**Weakness:** ${report.weakness.cwe ? `CWE-${report.weakness.cwe}: ` : ""}${report.weakness.name}`,
    `**Severity:** ${report.severity[0]?.toUpperCase()}${report.severity.slice(1)}${
      report.cvss.score !== null ? ` (${report.cvss.score.toFixed(1)})` : ""
    }`,
  ];
  if (report.cvss.vector) lines.push(`**CVSS:** \`${report.cvss.vector}\``);
  return `${lines.join("\n")}\n\n${report.markdown.trim()}\n`;
}

export const reportFileName = (report: AgentReport) =>
  `${
    report.title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 60) || "report"
  }.md`;
