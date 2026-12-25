import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Copy,
  Download,
  FileText,
  Import,
  Loader2,
  Plus,
  RefreshCw,
  Save,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import { Input } from "./ui/input";
import { Textarea } from "./ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./ui/tabs";
import { ChatMarkdown } from "./chat-markdown";
import { useInspector } from "./inspector";
import { SEVERITY_CLASS } from "./agents-ui";
import {
  REPORT_SEVERITIES,
  REPORT_STATUSES,
  addResultMessage,
  addToReport,
  deleteReportItem,
  downloadMarkdown,
  exportReports,
  fetchReports,
  renderReportItem,
  saveProgram,
  slug,
  updateReportItem,
  type Platform,
  type RenderedReport,
  type ReportDocument,
  type ReportItem,
  type ReportPatch,
} from "@/lib/reports-api";
import { fetchScanFindings, type DashboardFinding } from "@/lib/scan-api";
import { fetchAgents, type AgentReport } from "@/lib/agents-api";

const control = "h-8 rounded border border-border bg-background px-2 text-xs";
const PLATFORM_LABEL: Record<Platform, string> = { hackerone: "HackerOne", bugcrowd: "Bugcrowd" };
/** Common Bugcrowd VRT categories; any text is accepted. */
const VRT_SUGGESTIONS = [
  "Server-Side Injection > SQL Injection",
  "Server-Side Injection > Remote Code Execution (RCE)",
  "Server-Side Injection > Server-Side Template Injection (SSTI)",
  "Server-Side Injection > XML External Entity Injection (XXE)",
  "Server-Side Injection > File Inclusion > Local",
  "Server-Side Injection > HTTP Response Manipulation > Response Splitting (CRLF)",
  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
  "Broken Access Control (BAC) > Server-Side Request Forgery (SSRF)",
  "Broken Access Control (BAC)",
  "Broken Authentication and Session Management > Authentication Bypass",
  "Broken Authentication and Session Management",
  "Cross-Site Scripting (XSS) > Stored > Non-Privileged User to Anyone",
  "Cross-Site Scripting (XSS) > Reflected > Non-Self",
  "Cross-Site Request Forgery (CSRF)",
  "Unvalidated Redirects and Forwards > Open Redirect > GET-Based",
  "Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset",
  "Sensitive Data Exposure",
  "Server Security Misconfiguration > Unsafe Cross-Origin Resource Sharing",
  "Server Security Misconfiguration > No Rate Limiting on Form > Login",
  "Server Security Misconfiguration > Race Condition",
  "Server Security Misconfiguration > Lack of Security Headers",
  "Server Security Misconfiguration",
  "Using Components with Known Vulnerabilities",
  "Other",
];

function copy(text: string, what: string) {
  navigator.clipboard.writeText(text).then(
    () => toast.success(`Copied ${what}`),
    () => toast.error("Could not copy"),
  );
}

function SeverityBadge({ item }: { item: { severity: string; cvss: { score: number | null } } }) {
  return (
    <span
      className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] uppercase ${SEVERITY_CLASS[item.severity] ?? ""}`}
    >
      {item.severity}
      {item.cvss.score !== null ? ` ${item.cvss.score.toFixed(1)}` : ""}
    </span>
  );
}

export function ReportsView() {
  const { session } = useInspector();
  const workspace = session?.target === "workspace" ? session.workspace_id : null;
  if (!workspace)
    return (
      <div className="p-6 text-sm text-muted-foreground">
        Reports are kept in a workspace. Open or create a workspace first.
      </div>
    );
  return <ReportsWorkspace key={workspace} workspace={workspace} />;
}

function ReportsWorkspace({ workspace }: { workspace: string }) {
  const [document, setDocument] = useState<ReportDocument | null>(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState({ status: "", severity: "", source: "", q: "" });
  const [importing, setImporting] = useState(false);

  const reload = useCallback(
    () =>
      fetchReports(workspace).then(
        (d) => {
          setDocument(d);
          setError("");
          setSelected((current) =>
            current && d.items.some((i) => i.id === current) ? current : (d.items[0]?.id ?? null),
          );
        },
        (e: Error) => setError(e.message),
      ),
    [workspace],
  );
  useEffect(() => {
    void reload();
    // Items can arrive from MCP clients and other tabs.
    const timer = setInterval(() => void reload(), 10_000);
    const onChange = () => void reload();
    window.addEventListener("slurp:reports-changed", onChange);
    return () => {
      clearInterval(timer);
      window.removeEventListener("slurp:reports-changed", onChange);
    };
  }, [reload]);

  const platform = document?.program.platform ?? "hackerone";
  const items = useMemo(() => {
    const q = filter.q.toLowerCase();
    return (document?.items ?? []).filter(
      (i) =>
        (!filter.status || i.status === filter.status) &&
        (!filter.severity || i.severity === filter.severity) &&
        (!filter.source ||
          (filter.source === "mcp" ? i.addedVia === "mcp" : i.source.kind === filter.source)) &&
        (!q || `${i.title} ${i.endpoint} ${i.asset}`.toLowerCase().includes(q)),
    );
  }, [document, filter]);
  const item = document?.items.find((i) => i.id === selected) ?? null;

  const setProgram = (patch: Partial<ReportDocument["program"]>) =>
    saveProgram(workspace, patch).then(setDocument, (e: Error) => toast.error(e.message));

  const exportBundle = async (ids?: string[]) => {
    try {
      const { markdown } = await exportReports(workspace, platform, ids);
      const name = slug(document?.program.name || "slurp-report");
      downloadMarkdown(`${name}-${platform}.md`, markdown);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };
  const newManual = async () => {
    try {
      const result = await addToReport(workspace, {
        manual: { title: "New finding", summary: "", steps: "1. " },
      });
      await reload();
      if (result.added[0]) setSelected(result.added[0]);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  if (!document)
    return (
      <div className="p-6 text-sm text-muted-foreground">
        {error || (
          <span className="inline-flex items-center gap-2">
            <Loader2 className="size-4 animate-spin" /> Loading reports…
          </span>
        )}
      </div>
    );

  const counts = REPORT_SEVERITIES.map(
    (s) => [s, document.items.filter((i) => i.severity === s).length] as const,
  ).filter(([, n]) => n);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="space-y-3 border-b border-border p-4">
        <div className="flex flex-wrap items-center gap-2">
          <FileText className="size-5 text-primary" />
          <h1 className="text-lg font-semibold">Reports</h1>
          <span className="text-xs text-muted-foreground">
            {document.items.length} item{document.items.length === 1 ? "" : "s"}
            {counts.length ? ` · ${counts.map(([s, n]) => `${n} ${s}`).join(", ")}` : ""}
          </span>
          <div className="ml-auto flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => setImporting(!importing)}>
              <Import className="size-3.5" /> Import findings
            </Button>
            <Button size="sm" variant="outline" onClick={() => void newManual()}>
              <Plus className="size-3.5" /> New item
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={!checked.size}
              onClick={() => void exportBundle([...checked])}
            >
              <Download className="size-3.5" /> Export selected ({checked.size})
            </Button>
            <Button size="sm" disabled={!document.items.length} onClick={() => void exportBundle()}>
              <Download className="size-3.5" /> Export all ({PLATFORM_LABEL[platform]})
            </Button>
          </div>
        </div>
        <ProgramSettings program={document.program} onSave={setProgram} />
      </header>
      {importing && (
        <ImportPanel
          workspace={workspace}
          document={document}
          onDone={(ids) => {
            void reload().then(() => ids[0] && setSelected(ids[0]));
          }}
          onClose={() => setImporting(false)}
        />
      )}
      <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[minmax(18rem,26rem)_1fr]">
        <aside className="flex min-h-0 flex-col border-r border-border">
          <div className="flex flex-wrap gap-2 border-b border-border p-3">
            <input
              aria-label="Search report items"
              className={`${control} min-w-32 flex-1`}
              placeholder="Search…"
              value={filter.q}
              onChange={(e) => setFilter({ ...filter, q: e.target.value })}
            />
            <select
              aria-label="Filter by status"
              className={control}
              value={filter.status}
              onChange={(e) => setFilter({ ...filter, status: e.target.value })}
            >
              <option value="">All statuses</option>
              {REPORT_STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s.replace("_", " ")}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter by severity"
              className={control}
              value={filter.severity}
              onChange={(e) => setFilter({ ...filter, severity: e.target.value })}
            >
              <option value="">All severities</option>
              {REPORT_SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              aria-label="Filter by source"
              className={control}
              value={filter.source}
              onChange={(e) => setFilter({ ...filter, source: e.target.value })}
            >
              <option value="">All sources</option>
              <option value="scan">Scan findings</option>
              <option value="agent">AI Report writer</option>
              <option value="mcp">Added over MCP</option>
              <option value="manual">Manual</option>
            </select>
          </div>
          <ul className="min-h-0 flex-1 overflow-auto" aria-label="Report items">
            {items.map((i) => (
              <li
                key={i.id}
                className={`flex items-start gap-2 border-b border-border px-3 py-2 ${i.id === selected ? "bg-primary/10" : "hover:bg-muted/50"}`}
              >
                <input
                  type="checkbox"
                  className="mt-1"
                  aria-label={`Select ${i.title}`}
                  checked={checked.has(i.id)}
                  onChange={(e) => {
                    const next = new Set(checked);
                    if (e.target.checked) next.add(i.id);
                    else next.delete(i.id);
                    setChecked(next);
                  }}
                />
                <button
                  type="button"
                  className="min-w-0 flex-1 text-left"
                  onClick={() => setSelected(i.id)}
                >
                  <span className="flex items-center gap-2">
                    <SeverityBadge item={i} />
                    <span className="truncate text-sm font-medium">{i.title}</span>
                  </span>
                  <span className="mt-1 flex flex-wrap gap-1 text-[10px] text-muted-foreground">
                    <span className="truncate font-mono">
                      {i.method} {i.endpoint || i.asset}
                    </span>
                  </span>
                  <span className="mt-1 flex flex-wrap gap-1">
                    <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal">
                      {i.status.replace("_", " ")}
                    </Badge>
                    <Badge variant="secondary" className="h-4 px-1 text-[10px] font-normal">
                      {i.source.label}
                    </Badge>
                    {i.addedVia === "mcp" && (
                      <Badge variant="secondary" className="h-4 px-1 text-[10px] font-normal">
                        via MCP
                      </Badge>
                    )}
                  </span>
                </button>
              </li>
            ))}
            {!items.length && (
              <li className="p-6 text-center text-sm text-muted-foreground">
                {document.items.length
                  ? "No items match the filters."
                  : "No report items yet. Import findings from the Scan Dashboard or AI Agents, send them from an MCP client, or add one by hand."}
              </li>
            )}
          </ul>
        </aside>
        <main className="min-h-0 overflow-auto">
          {item ? (
            <ItemEditor
              key={`${item.id}:${item.updatedAt}`}
              workspace={workspace}
              item={item}
              platform={platform}
              onSaved={() => void reload()}
              onDeleted={() => {
                setChecked((c) => {
                  const next = new Set(c);
                  next.delete(item.id);
                  return next;
                });
                void reload();
              }}
            />
          ) : (
            <p className="p-6 text-sm text-muted-foreground">Select a report item.</p>
          )}
        </main>
      </div>
    </div>
  );
}

function ProgramSettings({
  program,
  onSave,
}: {
  program: ReportDocument["program"];
  onSave: (patch: Partial<ReportDocument["program"]>) => void;
}) {
  const [name, setName] = useState(program.name);
  const [researcher, setResearcher] = useState(program.researcher);
  const [policyUrl, setPolicyUrl] = useState(program.policyUrl);
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <label className="flex items-center gap-1">
        Program
        <input
          className={`${control} w-48`}
          value={name}
          placeholder="Acme bug bounty"
          onChange={(e) => setName(e.target.value)}
          onBlur={() => name !== program.name && onSave({ name })}
        />
      </label>
      <label className="flex items-center gap-1">
        Platform
        <select
          aria-label="Report platform"
          className={control}
          value={program.platform}
          onChange={(e) => onSave({ platform: e.target.value as Platform })}
        >
          <option value="hackerone">HackerOne</option>
          <option value="bugcrowd">Bugcrowd</option>
        </select>
      </label>
      <label className="flex items-center gap-1">
        Researcher
        <input
          className={`${control} w-36`}
          value={researcher}
          placeholder="handle"
          onChange={(e) => setResearcher(e.target.value)}
          onBlur={() => researcher !== program.researcher && onSave({ researcher })}
        />
      </label>
      <label className="flex items-center gap-1">
        Policy URL
        <input
          className={`${control} w-56`}
          value={policyUrl}
          placeholder="https://hackerone.com/acme"
          onChange={(e) => setPolicyUrl(e.target.value)}
          onBlur={() => policyUrl !== program.policyUrl && onSave({ policyUrl })}
        />
      </label>
    </div>
  );
}

function ImportPanel({
  workspace,
  document,
  onDone,
  onClose,
}: {
  workspace: string;
  document: ReportDocument;
  onDone: (ids: string[]) => void;
  onClose: () => void;
}) {
  const [findings, setFindings] = useState<DashboardFinding[]>([]);
  const [reports, setReports] = useState<AgentReport[]>([]);
  const [pickedFindings, setPickedFindings] = useState<Set<string>>(new Set());
  const [pickedReports, setPickedReports] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    fetchScanFindings(workspace, 0, query).then(
      (r) => setFindings(r.data.filter((f) => f.finding.status !== "false_positive")),
      () => setFindings([]),
    );
  }, [workspace, query]);
  useEffect(() => {
    fetchAgents(workspace).then(
      (s) => setReports(s.document.reports),
      () => setReports([]),
    );
  }, [workspace]);
  const inReport = new Set(
    document.items.map((i) => `${i.source.runId ?? ""}:${i.source.findingId ?? ""}`),
  );
  const toggle = (set: Set<string>, key: string, on: boolean) => {
    const next = new Set(set);
    if (on) next.add(key);
    else next.delete(key);
    return next;
  };
  const submit = async () => {
    setBusy(true);
    try {
      const result = await addToReport(workspace, {
        findings: [...pickedFindings].map((key) => {
          const [runId, findingId] = key.split("|") as [string, string];
          return { runId, findingId };
        }),
        agentReports: [...pickedReports],
      });
      toast[result.errors.length ? "warning" : "success"](addResultMessage(result));
      setPickedFindings(new Set());
      setPickedReports(new Set());
      onDone([...result.added, ...result.updated]);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const total = pickedFindings.size + pickedReports.size;
  return (
    <section
      className="space-y-3 border-b border-border bg-muted/20 p-4"
      aria-label="Import findings"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-medium">Import findings</h2>
        <span className="text-xs text-muted-foreground">
          Scan findings include those saved by automatic scans and MCP scans. An AI Report writer
          draft replaces the generated text of the same finding.
        </span>
        <div className="ml-auto flex gap-2">
          <Button size="sm" disabled={!total || busy || total > 50} onClick={() => void submit()}>
            {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Import className="size-3.5" />}
            Add {total || ""} to report
          </Button>
          <Button size="sm" variant="ghost" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
      <div className="grid gap-3 lg:grid-cols-2">
        <div className="min-w-0 rounded border border-border bg-background">
          <div className="flex items-center gap-2 border-b border-border p-2">
            <span className="text-xs font-medium">Scan findings</span>
            <input
              aria-label="Search scan findings"
              className={`${control} ml-auto w-48`}
              placeholder="Search…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <ul className="max-h-64 overflow-auto text-xs">
            {findings.map((f) => {
              const key = `${f.runId}|${f.finding.id}`;
              const present = inReport.has(`${f.runId}:${f.finding.id}`);
              return (
                <li key={key} className="flex items-start gap-2 border-b border-border px-2 py-1.5">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    aria-label={`Import ${f.finding.title}`}
                    checked={pickedFindings.has(key)}
                    onChange={(e) =>
                      setPickedFindings(toggle(pickedFindings, key, e.target.checked))
                    }
                  />
                  <span
                    className={`shrink-0 rounded px-1 text-[10px] uppercase ${SEVERITY_CLASS[f.finding.severity] ?? ""}`}
                  >
                    {f.finding.severity}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{f.finding.title}</span>
                    <span className="block truncate font-mono text-[10px] text-muted-foreground">
                      {f.method} {f.url} · {f.finding.checkId} · {f.finding.status}
                    </span>
                  </span>
                  {present && (
                    <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal">
                      in report
                    </Badge>
                  )}
                </li>
              );
            })}
            {!findings.length && (
              <li className="p-4 text-muted-foreground">No saved scan findings.</li>
            )}
          </ul>
        </div>
        <div className="min-w-0 rounded border border-border bg-background">
          <div className="border-b border-border p-2 text-xs font-medium">
            AI Report writer drafts
          </div>
          <ul className="max-h-64 overflow-auto text-xs">
            {reports.map((r) => (
              <li key={r.id} className="flex items-start gap-2 border-b border-border px-2 py-1.5">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  aria-label={`Import ${r.title}`}
                  checked={pickedReports.has(r.id)}
                  onChange={(e) => setPickedReports(toggle(pickedReports, r.id, e.target.checked))}
                />
                <SeverityBadge item={r} />
                <span className="min-w-0 flex-1 truncate font-medium">{r.title}</span>
                {inReport.has(r.id) && (
                  <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal">
                    in report
                  </Badge>
                )}
              </li>
            ))}
            {!reports.length && (
              <li className="p-4 text-muted-foreground">
                No drafts yet. Run the Report writer in AI Agents.
              </li>
            )}
          </ul>
        </div>
      </div>
    </section>
  );
}

function ItemEditor({
  workspace,
  item,
  platform,
  onSaved,
  onDeleted,
}: {
  workspace: string;
  item: ReportItem;
  platform: Platform;
  onSaved: () => void;
  onDeleted: () => void;
}) {
  const [draft, setDraft] = useState<ReportItem>(item);
  const [vector, setVector] = useState(item.cvss.vector ?? "");
  const [saving, setSaving] = useState(false);
  const [format, setFormat] = useState<Platform>(platform);
  const [rendered, setRendered] = useState<RenderedReport | null>(null);
  const [tab, setTab] = useState("edit");
  const dirty =
    JSON.stringify({ ...draft, cvss: null }) !== JSON.stringify({ ...item, cvss: null }) ||
    vector !== (item.cvss.vector ?? "");

  useEffect(() => {
    if (tab !== "preview") return;
    renderReportItem(workspace, item.id, format).then(setRendered, (e: Error) =>
      toast.error(e.message),
    );
  }, [tab, format, workspace, item.id, item.updatedAt]);

  const set = <K extends keyof ReportItem>(key: K, value: ReportItem[K]) =>
    setDraft((d) => ({ ...d, [key]: value }));

  const save = async () => {
    setSaving(true);
    const patch: ReportPatch = {};
    const keys = [
      "status",
      "title",
      "asset",
      "endpoint",
      "method",
      "parameter",
      "severity",
      "weakness",
      "vrt",
      "summary",
      "steps",
      "impact",
      "remediation",
      "references",
      "evidence",
      "verification",
      "notes",
    ] as const;
    for (const key of keys)
      if (JSON.stringify(draft[key]) !== JSON.stringify(item[key]))
        (patch as Record<string, unknown>)[key] = draft[key];
    if (vector !== (item.cvss.vector ?? "")) patch.cvss = { vector: vector.trim() || null };
    try {
      await updateReportItem(workspace, item.id, patch);
      toast.success("Report item saved");
      onSaved();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  };
  const remove = async () => {
    if (!window.confirm(`Delete "${item.title}" from the report?`)) return;
    try {
      await deleteReportItem(workspace, item.id);
      onDeleted();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const area = (
    key: "summary" | "steps" | "impact" | "remediation" | "references" | "notes",
    label: string,
    rows: number,
    hint?: string,
  ) => (
    <label className="block space-y-1 text-xs">
      <span className="font-medium">{label}</span>
      {hint && <span className="ml-2 text-muted-foreground">{hint}</span>}
      <Textarea
        rows={rows}
        className="font-mono text-xs"
        value={draft[key]}
        onChange={(e) => set(key, e.target.value)}
      />
    </label>
  );

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge item={item} />
        <h2 className="min-w-0 flex-1 truncate text-base font-semibold">{item.title}</h2>
        <span className="text-[11px] text-muted-foreground">
          {item.source.label}
          {item.source.checkId && item.source.kind !== "manual"
            ? ` · ${item.source.confidence ?? ""} confidence`
            : ""}
          {item.edited ? " · edited" : ""}
        </span>
        <Button size="sm" disabled={!dirty || saving} onClick={() => void save()}>
          {saving ? <Loader2 className="size-3.5 animate-spin" /> : <Save className="size-3.5" />}
          Save
        </Button>
        <Button size="sm" variant="outline" onClick={() => void remove()} aria-label="Delete item">
          <Trash2 className="size-3.5" />
        </Button>
      </div>
      {item.source.findingStatus && item.source.findingStatus !== "verified" && (
        <p className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs">
          The scanner marked this finding <b>{item.source.findingStatus.replace("_", " ")}</b>.
          Reproduce it by hand (or run the Verifier in AI Agents) before submitting.
        </p>
      )}
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="edit">Edit</TabsTrigger>
          <TabsTrigger value="preview">Preview & copy</TabsTrigger>
        </TabsList>
        <TabsContent value="edit" className="space-y-3">
          <div className="grid gap-3 md:grid-cols-[1fr_10rem_10rem]">
            <label className="space-y-1 text-xs">
              <span className="font-medium">Title</span>
              <Input value={draft.title} onChange={(e) => set("title", e.target.value)} />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Status</span>
              <select
                className={`${control} w-full`}
                value={draft.status}
                onChange={(e) => set("status", e.target.value as ReportItem["status"])}
              >
                {REPORT_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s.replace("_", " ")}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Severity</span>
              <select
                className={`${control} w-full`}
                value={draft.severity}
                onChange={(e) => set("severity", e.target.value as ReportItem["severity"])}
              >
                {REPORT_SEVERITIES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
          </div>
          <div className="grid gap-3 md:grid-cols-[1fr_6rem_2fr_1fr]">
            <label className="space-y-1 text-xs">
              <span className="font-medium">Asset</span>
              <Input value={draft.asset} onChange={(e) => set("asset", e.target.value)} />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Method</span>
              <Input value={draft.method} onChange={(e) => set("method", e.target.value)} />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Endpoint</span>
              <Input
                className="font-mono"
                value={draft.endpoint}
                onChange={(e) => set("endpoint", e.target.value)}
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Parameter</span>
              <Input value={draft.parameter} onChange={(e) => set("parameter", e.target.value)} />
            </label>
          </div>
          <div className="grid gap-3 md:grid-cols-[6rem_1fr_1.4fr]">
            <label className="space-y-1 text-xs">
              <span className="font-medium">CWE</span>
              <Input
                inputMode="numeric"
                value={draft.weakness.cwe ?? ""}
                onChange={(e) => {
                  const n = Number.parseInt(e.target.value.replace(/\D/g, ""), 10);
                  set("weakness", { ...draft.weakness, cwe: Number.isFinite(n) ? n : null });
                }}
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">Weakness (HackerOne)</span>
              <Input
                value={draft.weakness.name}
                onChange={(e) => set("weakness", { ...draft.weakness, name: e.target.value })}
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">CVSS v3.1 vector</span>
              {item.cvss.score !== null && (
                <span className="ml-2 text-muted-foreground">
                  score {item.cvss.score.toFixed(1)}
                </span>
              )}
              <Input
                className="font-mono"
                placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                value={vector}
                onChange={(e) => setVector(e.target.value)}
              />
            </label>
          </div>
          <div className="grid gap-3 md:grid-cols-[1fr_8rem]">
            <label className="space-y-1 text-xs">
              <span className="font-medium">Bugcrowd VRT category</span>
              <Input
                list="slurp-vrt"
                value={draft.vrt.category}
                onChange={(e) => set("vrt", { ...draft.vrt, category: e.target.value })}
              />
              <datalist id="slurp-vrt">
                {VRT_SUGGESTIONS.map((v) => (
                  <option key={v} value={v} />
                ))}
              </datalist>
            </label>
            <label className="space-y-1 text-xs">
              <span className="font-medium">VRT priority</span>
              <select
                className={`${control} w-full`}
                value={draft.vrt.priority}
                onChange={(e) => set("vrt", { ...draft.vrt, priority: e.target.value })}
              >
                <option value="">—</option>
                {["P1", "P2", "P3", "P4", "P5"].map((p) => (
                  <option key={p}>{p}</option>
                ))}
              </select>
            </label>
          </div>
          <p className="text-[11px] text-muted-foreground">
            CWE, CVSS and VRT are suggestions from the check type. Saving a vector recomputes the
            score and severity. Check the program's own severity rules before submitting.
          </p>
          {area("summary", "Summary", 5)}
          {area("steps", "Steps to reproduce", 6, "Markdown numbered list")}
          {area("impact", "Impact", 4, "What an attacker gains in this application")}
          {area("remediation", "Remediation", 3)}
          {area("references", "References", 2)}
          <div className="space-y-2">
            <h3 className="text-xs font-medium">
              Evidence ({draft.evidence.length}){" "}
              <span className="font-normal text-muted-foreground">
                Tokens and secrets were redacted on import. Check that nothing sensitive is left.
              </span>
            </h3>
            {draft.evidence.map((e, index) => (
              <details key={index} className="rounded border border-border">
                <summary className="cursor-pointer px-2 py-1 font-mono text-xs">
                  {e.request.split("\n")[0]}
                </summary>
                <div className="grid gap-2 p-2 md:grid-cols-2">
                  {(["request", "response"] as const).map((part) => (
                    <label key={part} className="space-y-1 text-xs">
                      <span className="capitalize">{part}</span>
                      <Textarea
                        rows={10}
                        className="font-mono text-[11px]"
                        value={e[part] ?? ""}
                        onChange={(ev) =>
                          set(
                            "evidence",
                            draft.evidence.map((x, i) =>
                              i === index ? { ...x, [part]: ev.target.value } : x,
                            ),
                          )
                        }
                      />
                    </label>
                  ))}
                </div>
                <div className="flex justify-end px-2 pb-2">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      set(
                        "evidence",
                        draft.evidence.filter((_, i) => i !== index),
                      )
                    }
                  >
                    <Trash2 className="size-3.5" /> Remove evidence
                  </Button>
                </div>
              </details>
            ))}
          </div>
          {area("notes", "Private notes", 2, "Never included in exports")}
        </TabsContent>
        <TabsContent value="preview" className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Preview format"
              className={control}
              value={format}
              onChange={(e) => setFormat(e.target.value as Platform)}
            >
              <option value="hackerone">HackerOne</option>
              <option value="bugcrowd">Bugcrowd</option>
            </select>
            {dirty && (
              <span className="text-xs text-amber-600">Unsaved edits are not in the preview.</span>
            )}
            <div className="ml-auto flex gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={!rendered}
                onClick={() => rendered && copy(rendered.markdown, "report")}
              >
                <Copy className="size-3.5" /> Copy Markdown
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={!rendered}
                onClick={() =>
                  rendered &&
                  downloadMarkdown(`${slug(item.title)}-${format}.md`, rendered.markdown)
                }
              >
                <Download className="size-3.5" /> Download
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  renderReportItem(workspace, item.id, format).then(setRendered, (e: Error) =>
                    toast.error(e.message),
                  )
                }
                aria-label="Refresh preview"
              >
                <RefreshCw className="size-3.5" />
              </Button>
            </div>
          </div>
          {rendered ? (
            <>
              <section className="rounded border border-border">
                <h3 className="border-b border-border px-3 py-2 text-xs font-medium">
                  {PLATFORM_LABEL[format]} submission form
                </h3>
                <dl className="divide-y divide-border text-xs">
                  {rendered.fields.map((f) => (
                    <div key={f.label} className="flex items-start gap-3 px-3 py-2">
                      <dt className="w-44 shrink-0 font-medium">{f.label}</dt>
                      <dd className="min-w-0 flex-1 truncate whitespace-pre-wrap font-mono text-[11px] text-muted-foreground [max-height:4.5rem]">
                        {f.value || "—"}
                      </dd>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-2"
                        disabled={!f.value}
                        onClick={() => copy(f.value, f.label)}
                        aria-label={`Copy ${f.label}`}
                      >
                        <Copy className="size-3" />
                      </Button>
                    </div>
                  ))}
                </dl>
              </section>
              <article className="rounded border border-border p-4 text-sm">
                <ChatMarkdown text={rendered.markdown} />
              </article>
            </>
          ) : (
            <p className="text-xs text-muted-foreground">Rendering…</p>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
