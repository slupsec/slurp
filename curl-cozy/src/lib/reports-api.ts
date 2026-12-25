import { apiFetch } from "./api";

export const REPORT_STATUSES = [
  "draft",
  "ready",
  "submitted",
  "triaged",
  "duplicate",
  "informative",
  "not_applicable",
  "resolved",
] as const;
export type ReportStatus = (typeof REPORT_STATUSES)[number];
export const REPORT_SEVERITIES = ["critical", "high", "medium", "low", "none"] as const;
export type ReportSeverity = (typeof REPORT_SEVERITIES)[number];
export type Platform = "hackerone" | "bugcrowd";

export interface ReportEvidence {
  request: string;
  response: string | null;
  curl: string | null;
}

export interface ReportItem {
  id: string;
  status: ReportStatus;
  title: string;
  asset: string;
  endpoint: string;
  method: string;
  parameter: string;
  severity: ReportSeverity;
  cvss: { vector: string | null; score: number | null };
  weakness: { cwe: number | null; name: string };
  vrt: { category: string; priority: string };
  summary: string;
  steps: string;
  impact: string;
  remediation: string;
  references: string;
  evidence: ReportEvidence[];
  observed: string[];
  verification: string;
  notes: string;
  source: {
    kind: "scan" | "agent" | "manual";
    label: string;
    runId?: string;
    findingId?: string;
    checkId?: string;
    confidence?: string;
    findingStatus?: string;
  };
  addedVia: "ui" | "mcp" | "agent";
  edited?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ReportProgram {
  name: string;
  platform: Platform;
  researcher: string;
  policyUrl: string;
}

export interface ReportDocument {
  version: 1;
  program: ReportProgram;
  items: ReportItem[];
}

export interface RenderedReport {
  format: Platform;
  title: string;
  fields: { label: string; value: string }[];
  markdown: string;
}

/** Fields a user can change on an item. */
export type ReportPatch = Partial<
  Pick<
    ReportItem,
    | "status"
    | "title"
    | "asset"
    | "endpoint"
    | "method"
    | "parameter"
    | "severity"
    | "weakness"
    | "vrt"
    | "summary"
    | "steps"
    | "impact"
    | "remediation"
    | "references"
    | "evidence"
    | "observed"
    | "verification"
    | "notes"
  > & { cvss: { vector: string | null } }
>;

const base = (workspace: string) => `/api/workspaces/${encodeURIComponent(workspace)}/reports`;

export const fetchReports = (workspace: string) => apiFetch<ReportDocument>(base(workspace));

export const saveProgram = (workspace: string, program: Partial<ReportProgram>) =>
  apiFetch<ReportDocument>(base(workspace), { method: "PUT", body: JSON.stringify({ program }) });

export interface AddResult {
  added: string[];
  updated: string[];
  errors: string[];
}

export const addToReport = (
  workspace: string,
  input: {
    findings?: { runId: string; findingId: string }[];
    agentReports?: string[];
    manual?: ReportPatch;
  },
) =>
  apiFetch<AddResult>(`${base(workspace)}/items`, {
    method: "POST",
    body: JSON.stringify({ via: "ui", ...input }),
  });

export const updateReportItem = (workspace: string, id: string, patch: ReportPatch) =>
  apiFetch<ReportItem>(`${base(workspace)}/items/${encodeURIComponent(id)}`, {
    method: "PUT",
    body: JSON.stringify(patch),
  });

export const deleteReportItem = (workspace: string, id: string) =>
  apiFetch<void>(`${base(workspace)}/items/${encodeURIComponent(id)}`, { method: "DELETE" });

export const renderReportItem = (workspace: string, id: string, format: Platform) =>
  apiFetch<RenderedReport>(
    `${base(workspace)}/items/${encodeURIComponent(id)}/render?format=${format}`,
  );

export const exportReports = (workspace: string, format: Platform, items?: string[]) =>
  apiFetch<{ format: Platform; markdown: string }>(
    `${base(workspace)}/export?${new URLSearchParams({ format, ...(items ? { items: items.join(",") } : {}) })}`,
  );

/** Toast-friendly summary of an import. */
export function addResultMessage(result: AddResult): string {
  const parts = [];
  if (result.added.length) parts.push(`${result.added.length} added to the report`);
  if (result.updated.length) parts.push(`${result.updated.length} already there, refreshed`);
  if (result.errors.length) parts.push(`${result.errors.length} failed: ${result.errors[0]}`);
  return parts.join("; ") || "Nothing added";
}

export function downloadMarkdown(name: string, markdown: string) {
  const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

export function slug(text: string) {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 60) || "report"
  );
}
