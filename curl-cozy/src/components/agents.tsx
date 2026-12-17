import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import {
  Bot,
  ClipboardList,
  Copy,
  Download,
  FileText,
  Loader2,
  Pencil,
  Play,
  Radar,
  Sparkles,
  Square,
  Trash2,
  Workflow,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import { Textarea } from "./ui/textarea";
import { Input } from "./ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./ui/tabs";
import { ChatMarkdown } from "./chat-markdown";
import { useInspector } from "./inspector";
import {
  TESTCASE_STATUSES,
  approveAgents,
  cancelAgents,
  isActive,
  fetchAgents,
  reportFileName,
  reportText,
  runAgents,
  saveAgents,
  type AgentDocument,
  type AgentJob,
  type AgentLabel,
  type AgentReport,
  type AgentState,
  type ApplicationModel,
  type TestPlan,
  type Testcase,
  type TestcaseStatus,
  type Verification,
} from "@/lib/agents-api";
import { fetchScanFindings, type DashboardFinding } from "@/lib/scan-api";
import { fetchTrafficDetail } from "@/lib/api";
import { mapApiEntry } from "@/lib/traffic";
import { nextReplayTabId } from "@/lib/replay-tabs";
import { ApprovalCard, FindingsPanel } from "./agents-verify";
import { PayloadsPanel } from "./agents-payloads";
import { CustomAgentsPanel } from "./agents-custom";
import {
  SEVERITY_CLASS,
  VERDICT_CLASS,
  VERDICT_LABELS,
  by,
  message,
  select,
  when,
} from "./agents-ui";

const MAX_REPORT_FINDINGS = 10;

const STATUS_LABELS: Record<TestcaseStatus, string> = {
  todo: "To do",
  "in-progress": "In progress",
  vulnerable: "Vulnerable",
  "not-vulnerable": "Not vulnerable",
  blocked: "Blocked",
};
const PRIORITY_CLASS: Record<string, string> = {
  high: "border-red-500/50 text-red-600 dark:text-red-400",
  medium: "border-amber-500/50 text-amber-700 dark:text-amber-400",
  low: "border-border text-muted-foreground",
};
const STAGE_LABELS: Record<AgentJob["stage"], string> = {
  recon: "Recon",
  plan: "Planner",
  pipeline: "Recon + Planner",
  report: "Report writer",
  verify: "Verifier",
  payloads: "Payload analyst",
  custom: "Custom agent",
};

export function AgentsView() {
  const { session } = useInspector();
  const workspace = session?.target === "workspace" ? session.workspace_id : null;
  if (!workspace)
    return (
      <div className="p-6 text-sm text-muted-foreground">
        AI Agents keep their application model, test plan and reports in a workspace. Open or create
        a workspace first.
      </div>
    );
  return <AgentsWorkspace key={workspace} workspace={workspace} />;
}

function AgentsWorkspace({ workspace }: { workspace: string }) {
  const [state, setState] = useState<AgentState | null>(null);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("plan");
  const lastJob = useRef<string>("");
  /** Where the result of the custom agent started last shows up. */
  const customTab = useRef("custom");
  const running = isActive(state?.job);

  const load = useCallback(
    () =>
      fetchAgents(workspace).then(
        (next) => {
          setState(next);
          setError("");
          return next;
        },
        (failure) => {
          setError(message(failure));
          return null;
        },
      ),
    [workspace],
  );

  useEffect(() => {
    void load().then((next) => {
      if (next?.job) lastJob.current = `${next.job.id}:${next.job.status}`;
      if (next && !next.document.plan && next.document.model) setTab("model");
    });
  }, [load]);

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => {
      void load().then((next) => {
        const job = next?.job;
        if (!job) return;
        const key = `${job.id}:${job.status}`;
        if (key === lastJob.current) return;
        lastJob.current = key;
        if (job.status === "done") {
          toast.success(`${STAGE_LABELS[job.stage]}: ${job.message ?? "done"}`);
          setTab(
            {
              report: "reports",
              recon: "model",
              plan: "plan",
              pipeline: "plan",
              verify: "findings",
              payloads: "payloads",
              custom: customTab.current,
            }[job.stage],
          );
        } else if (job.status === "failed") toast.error(job.error ?? "The agent failed");
      });
    }, 1500);
    return () => clearInterval(timer);
  }, [running, load]);

  const start = async (
    stage: AgentJob["stage"],
    findings: { runId: string; findingId: string }[] = [],
    testcase?: string,
    agent?: string,
  ) => {
    try {
      const { job } = await (agent
        ? runAgents(workspace, stage, findings, testcase, agent)
        : testcase
          ? runAgents(workspace, stage, findings, testcase)
          : runAgents(workspace, stage, findings));
      lastJob.current = `${job.id}:${job.status}`;
      setState((previous) => (previous ? { ...previous, job } : previous));
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  const stop = async () => {
    try {
      const { job } = await cancelAgents(workspace);
      setState((previous) => (previous ? { ...previous, job } : previous));
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  const answer = async (approve: boolean) => {
    try {
      const { job } = await approveAgents(workspace, approve);
      setState((previous) => (previous ? { ...previous, job } : previous));
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  const save = async (patch: Parameters<typeof saveAgents>[1]) => {
    // Show the change at once; the server's copy replaces it.
    setState((previous) =>
      previous
        ? { ...previous, document: { ...previous.document, ...patch } as AgentDocument }
        : previous,
    );
    try {
      setState(await saveAgents(workspace, patch));
    } catch (failure) {
      toast.error(message(failure));
      void load();
    }
  };

  if (!state)
    return (
      <div className="p-6 text-sm text-muted-foreground">
        {error ? <span className="text-destructive">{error}</span> : "Loading agents…"}
      </div>
    );
  const { document } = state;
  const planProgress = document.plan
    ? document.plan.testcases.filter((t) => t.status !== "todo").length
    : 0;

  return (
    <div className="h-full overflow-auto">
      <div className="mx-auto max-w-6xl space-y-5 p-6">
        <header className="space-y-1">
          <h1 className="flex items-center gap-2 text-lg font-semibold">
            <Bot className="size-5" /> AI Agents
          </h1>
          <p className="text-xs leading-5 text-muted-foreground">
            Recon maps the application from captured traffic, the Planner writes testcases that use
            Slurp&apos;s tools, the Payload analyst prepares context-aware payload sets, the
            Verifier re-tests scan findings and the Report writer drafts HackerOne reports. Only the
            Verifier sends requests, and only after you approve them. Credentials never reach the AI
            provider, and evidence is redacted first. Choose a model for each agent in Settings →
            AI.
          </p>
        </header>

        <section aria-label="Engagement" className="grid gap-3 md:grid-cols-[2fr_1fr]">
          <label className="space-y-1 text-xs">
            <span className="font-medium">Goals and rules of engagement</span>
            <Textarea
              key={`notes-${document.notes.length === 0}`}
              defaultValue={document.notes}
              rows={3}
              placeholder="e.g. Bug bounty program for shop.example. Focus on account takeover, IDOR and payment logic. Do not test /admin/delete."
              onBlur={(event) => {
                if (event.target.value !== document.notes) void save({ notes: event.target.value });
              }}
            />
          </label>
          <label className="space-y-1 text-xs">
            <span className="font-medium">Hosts</span>
            <Input
              defaultValue={document.hosts.join(", ")}
              placeholder="Empty: everything in Scope"
              onBlur={(event) => {
                const hosts = event.target.value
                  .split(/[\s,]+/)
                  .map((h) => h.trim())
                  .filter(Boolean)
                  .slice(0, 50);
                if (hosts.join(",") !== document.hosts.join(",")) void save({ hosts });
              }}
            />
            <span className="block text-muted-foreground">
              Recon reads requests to these hosts and their subdomains.
            </span>
          </label>
        </section>

        <section aria-label="Pipeline" className="grid gap-3 md:grid-cols-3">
          <StageCard
            icon={<Radar className="size-4" />}
            title="1. Recon"
            detail={
              document.model
                ? `${document.model.inventory.endpoints.length} endpoints · ${when(document.model.generatedAt)}`
                : "Map endpoints, roles, flows and risky areas"
            }
            agent={document.model?.agent}
            action={
              <Button
                size="sm"
                variant="outline"
                disabled={running}
                onClick={() => void start("recon")}
              >
                <Play className="size-3.5" /> Run Recon
              </Button>
            }
          />
          <StageCard
            icon={<ClipboardList className="size-4" />}
            title="2. Plan & testcases"
            detail={
              document.plan
                ? `${document.plan.testcases.length} testcases · ${planProgress} done · ${when(document.plan.generatedAt)}`
                : "Prioritized testcases mapped to Slurp's checks"
            }
            agent={document.plan?.agent}
            action={
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={running || !document.model}
                  title={document.model ? undefined : "Run Recon first"}
                  onClick={() => {
                    if (
                      planProgress > 0 &&
                      !window.confirm(
                        "Replace the test plan? Statuses and notes on the current testcases are lost.",
                      )
                    )
                      return;
                    void start("plan");
                  }}
                >
                  <Play className="size-3.5" /> Plan tests
                </Button>
                <Button
                  size="sm"
                  disabled={running}
                  onClick={() => {
                    if (
                      planProgress > 0 &&
                      !window.confirm(
                        "Replace the test plan? Statuses and notes on the current testcases are lost.",
                      )
                    )
                      return;
                    void start("pipeline");
                  }}
                >
                  <Workflow className="size-3.5" /> Recon + Plan
                </Button>
              </div>
            }
          />
          <StageCard
            icon={<FileText className="size-4" />}
            title="3. Report"
            detail={
              document.reports.length
                ? `${document.reports.length} report${document.reports.length === 1 ? "" : "s"} drafted`
                : "HackerOne reports from scan findings"
            }
            agent={document.reports[0]?.agent}
            action={
              <Button
                size="sm"
                variant="outline"
                disabled={running}
                onClick={() => setTab("reports")}
              >
                <FileText className="size-3.5" /> Choose findings
              </Button>
            }
          />
        </section>

        {state.job && <JobBar job={state.job} onStop={() => void stop()} />}
        {state.job?.status === "waiting" && state.job.pending && (
          <ApprovalCard pending={state.job.pending} onAnswer={(approve) => void answer(approve)} />
        )}

        <Tabs value={tab} onValueChange={setTab}>
          <TabsList>
            <TabsTrigger value="model">Application model</TabsTrigger>
            <TabsTrigger value="plan">
              Test plan{document.plan ? ` (${document.plan.testcases.length})` : ""}
            </TabsTrigger>
            <TabsTrigger value="findings">
              Findings & verify
              {document.verifications.length ? ` (${document.verifications.length})` : ""}
            </TabsTrigger>
            <TabsTrigger value="payloads">
              Payloads{document.payloads.length ? ` (${document.payloads.length})` : ""}
            </TabsTrigger>
            <TabsTrigger value="custom">
              Custom agents{document.outputs?.length ? ` (${document.outputs.length})` : ""}
            </TabsTrigger>
            <TabsTrigger value="reports">
              Reports{document.reports.length ? ` (${document.reports.length})` : ""}
            </TabsTrigger>
          </TabsList>
          <TabsContent value="model">
            {document.model ? (
              <ModelPanel model={document.model} />
            ) : (
              <Empty text="No application model yet. Browse the target through the Slurp proxy, then run Recon." />
            )}
          </TabsContent>
          <TabsContent value="plan">
            {document.plan ? (
              <PlanPanel
                plan={document.plan}
                locked={running}
                onChange={(plan) => void save({ plan })}
                onPayloads={(id) => void start("payloads", [], id)}
              />
            ) : (
              <Empty text="No test plan yet. Run Recon, then Plan tests (or both at once)." />
            )}
          </TabsContent>
          <TabsContent value="findings">
            <FindingsPanel
              workspace={workspace}
              verifications={document.verifications}
              autoApprove={document.autoApprove}
              locked={running}
              onVerify={(finding) => void start("verify", [finding])}
              onPayloads={(finding) => void start("payloads", [finding])}
              onAutoApprove={(autoApprove) => void save({ autoApprove })}
              onDelete={(id) =>
                void save({ verifications: document.verifications.filter((v) => v.id !== id) })
              }
            />
          </TabsContent>
          <TabsContent value="payloads">
            <PayloadsPanel
              workspace={workspace}
              analyses={document.payloads}
              locked={running}
              onDelete={(id) =>
                void save({ payloads: document.payloads.filter((p) => p.id !== id) })
              }
            />
          </TabsContent>
          <TabsContent value="custom">
            <CustomAgentsPanel
              workspace={workspace}
              document={document}
              locked={running}
              onRun={(agent, target) => {
                customTab.current =
                  agent.output === "testcases"
                    ? "plan"
                    : agent.output === "payloads"
                      ? "payloads"
                      : "custom";
                void start(
                  "custom",
                  target.finding ? [target.finding] : [],
                  target.testcase,
                  agent.id,
                );
              }}
              onDeleteOutput={(id) =>
                void save({ outputs: (document.outputs ?? []).filter((o) => o.id !== id) })
              }
            />
          </TabsContent>
          <TabsContent value="reports">
            <ReportsPanel
              workspace={workspace}
              reports={document.reports}
              verifications={document.verifications}
              locked={running}
              onWrite={(findings) => void start("report", findings)}
              onChange={(reports) => void save({ reports })}
            />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return (
    <p className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
      {text}
    </p>
  );
}

function StageCard({
  icon,
  title,
  detail,
  agent,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  detail: string;
  agent: AgentLabel | undefined;
  action: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-border p-3">
      <h2 className="flex items-center gap-2 text-sm font-medium">
        {icon}
        {title}
      </h2>
      <p className="text-xs text-muted-foreground">{detail}</p>
      {agent && <p className="text-[11px] text-muted-foreground">by {by(agent)}</p>}
      <div className="mt-auto">{action}</div>
    </div>
  );
}

function JobBar({ job, onStop }: { job: AgentJob; onStop: () => void }) {
  const [open, setOpen] = useState(false);
  const last = job.log[job.log.length - 1];
  const tone =
    job.status === "failed"
      ? "border-destructive/50 bg-destructive/5"
      : job.status === "running" || job.status === "waiting"
        ? "border-primary/40 bg-primary/5"
        : "border-border";
  return (
    <section aria-label="Agent activity" className={`rounded-lg border p-3 text-xs ${tone}`}>
      <div className="flex items-center gap-2">
        {isActive(job) && <Loader2 className="size-3.5 animate-spin" />}
        <span className="font-medium">{STAGE_LABELS[job.stage]}</span>
        <span className="text-muted-foreground">
          {isActive(job)
            ? (last?.text ?? "Starting…")
            : job.status === "failed"
              ? job.error
              : job.status === "cancelled"
                ? "Stopped"
                : job.message}
        </span>
        <div className="ml-auto flex gap-2">
          {job.log.length > 1 && (
            <Button size="sm" variant="ghost" onClick={() => setOpen(!open)}>
              {open ? "Hide log" : "Log"}
            </Button>
          )}
          {isActive(job) && (
            <Button size="sm" variant="outline" onClick={onStop}>
              <Square className="size-3.5" /> Stop
            </Button>
          )}
        </div>
      </div>
      {open && (
        <ol className="mt-2 space-y-0.5 font-mono text-[11px] text-muted-foreground">
          {job.log.map((line, index) => (
            <li key={index}>
              {new Date(line.at).toLocaleTimeString()} {line.text}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function Chips({ items }: { items: string[] }) {
  if (!items.length) return <span className="text-muted-foreground">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {items.map((item) => (
        <Badge key={item} variant="secondary" className="font-normal">
          {item}
        </Badge>
      ))}
    </div>
  );
}

function ModelPanel({ model }: { model: ApplicationModel }) {
  const { analysis, inventory } = model;
  const endpoints = useMemo(
    () => new Map(inventory.endpoints.map((e) => [e.id, e])),
    [inventory.endpoints],
  );
  const name = (id: string) => {
    const e = endpoints.get(id);
    return e ? `${e.method} ${e.path}` : id;
  };
  return (
    <div className="space-y-4 text-xs">
      <p className="text-muted-foreground">
        {inventory.requests} requests read, {inventory.endpoints.length} endpoints
        {inventory.truncated ? " (largest kept)" : ""} · {when(model.generatedAt)} ·{" "}
        {by(model.agent)}
      </p>
      <p className="text-sm leading-6">{analysis.summary}</p>
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-1">
          <h3 className="font-medium">Technology</h3>
          <Chips
            items={[...analysis.tech, ...inventory.hosts.flatMap((h) => h.tech)].filter(
              (v, i, a) => a.indexOf(v) === i,
            )}
          />
        </div>
        <div className="space-y-1">
          <h3 className="font-medium">Roles</h3>
          <Chips items={analysis.roles} />
        </div>
      </div>
      {analysis.risks.length > 0 && (
        <div className="space-y-1">
          <h3 className="font-medium">Risk areas</h3>
          <ul className="list-disc space-y-1 pl-5">
            {analysis.risks.map((risk) => (
              <li key={risk.area}>
                <span className="font-medium">{risk.area}</span>: {risk.reason}
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="grid gap-4 md:grid-cols-2">
        {analysis.flows.length > 0 && (
          <div className="space-y-1">
            <h3 className="font-medium">Business flows</h3>
            <ul className="space-y-1">
              {analysis.flows.map((flow) => (
                <li key={flow.name}>
                  <span className="font-medium">{flow.name}</span>
                  <span className="block font-mono text-[11px] text-muted-foreground">
                    {flow.endpoints.map(name).join(" → ")}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {[...analysis.sensitiveEndpoints, ...analysis.objectEndpoints].length > 0 && (
          <div className="space-y-1">
            <h3 className="font-medium">Endpoints to look at</h3>
            <ul className="space-y-1">
              {[...analysis.sensitiveEndpoints, ...analysis.objectEndpoints].map((item, index) => (
                <li key={`${item.endpoint}-${index}`}>
                  <span className="font-mono">{name(item.endpoint)}</span>
                  <span className="block text-muted-foreground">{item.reason}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      <div className="overflow-auto rounded border border-border">
        <table className="w-full text-left">
          <thead className="bg-muted/50 text-muted-foreground">
            <tr>
              <th className="px-2 py-1">ID</th>
              <th className="px-2 py-1">Endpoint</th>
              <th className="px-2 py-1">Requests</th>
              <th className="px-2 py-1">Status</th>
              <th className="px-2 py-1">Parameters</th>
              <th className="px-2 py-1">Hints</th>
            </tr>
          </thead>
          <tbody>
            {inventory.endpoints.map((e) => (
              <tr key={e.id} className="border-t border-border align-top">
                <td className="px-2 py-1 font-mono text-muted-foreground">{e.id}</td>
                <td className="break-all px-2 py-1 font-mono">
                  {e.method} {e.host}
                  {e.path}
                </td>
                <td className="px-2 py-1">{e.count}</td>
                <td className="px-2 py-1">{e.statuses.join(", ")}</td>
                <td className="break-all px-2 py-1 font-mono text-[11px]">
                  {[...e.query, ...e.body].slice(0, 12).join(", ")}
                </td>
                <td className="px-2 py-1">{e.flags.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PlanPanel({
  plan,
  locked,
  onChange,
  onPayloads,
}: {
  plan: TestPlan;
  locked: boolean;
  onChange: (plan: TestPlan) => void;
  onPayloads: (testcase: string) => void;
}) {
  const [filter, setFilter] = useState<"all" | TestcaseStatus>("all");
  const counts = Object.fromEntries(
    TESTCASE_STATUSES.map((s) => [s, plan.testcases.filter((t) => t.status === s).length]),
  ) as Record<TestcaseStatus, number>;
  const shown = plan.testcases.filter((t) => filter === "all" || t.status === filter);
  const change = (id: string, patch: Partial<Testcase>) =>
    onChange({
      ...plan,
      testcases: plan.testcases.map((t) => (t.id === id ? { ...t, ...patch } : t)),
    });
  return (
    <div className="space-y-3 text-xs">
      {plan.summary && <p className="text-sm leading-6">{plan.summary}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground">
          {when(plan.generatedAt)} · {by(plan.agent)}
        </span>
        <div className="ml-auto flex flex-wrap gap-1" role="group" aria-label="Filter testcases">
          {(["all", ...TESTCASE_STATUSES] as const).map((status) => (
            <Button
              key={status}
              size="sm"
              variant={filter === status ? "default" : "outline"}
              className="h-7 px-2 text-xs"
              onClick={() => setFilter(status)}
            >
              {status === "all"
                ? `All (${plan.testcases.length})`
                : `${STATUS_LABELS[status]} (${counts[status]})`}
            </Button>
          ))}
        </div>
      </div>
      <ul className="space-y-2">
        {shown.map((testcase) => (
          <TestcaseCard
            key={testcase.id}
            testcase={testcase}
            locked={locked}
            onChange={(patch) => change(testcase.id, patch)}
            onPayloads={() => onPayloads(testcase.id)}
          />
        ))}
      </ul>
    </div>
  );
}

function TestcaseCard({
  testcase,
  locked,
  onChange,
  onPayloads,
}: {
  testcase: Testcase;
  locked: boolean;
  onChange: (patch: Partial<Testcase>) => void;
  onPayloads: () => void;
}) {
  const [open, setOpen] = useState(false);
  const { sessions, setSessions, setActive } = useInspector();
  const navigate = useNavigate();
  const openInReplay = async () => {
    if (!testcase.sampleId) return;
    try {
      const entry = mapApiEntry(await fetchTrafficDetail(testcase.sampleId));
      const headers = Object.fromEntries(
        Object.entries(entry.headers).filter(
          ([key]) => !/^(host|proxy-connection|content-length)$/i.test(key),
        ),
      );
      const id = nextReplayTabId(sessions);
      setSessions((previous) => [
        ...previous,
        {
          id,
          name: `${testcase.id} ${testcase.title}`.slice(0, 60),
          request: { method: entry.method, url: entry.url, headers, body: entry.body ?? "" },
        },
      ]);
      setActive(id);
      void navigate({ to: "/replay" });
    } catch (failure) {
      toast.error(`Could not open the sample request: ${message(failure)}`);
    }
  };
  return (
    <li className="rounded-lg border border-border">
      <div className="flex flex-wrap items-center gap-2 p-3">
        <button
          type="button"
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          <span className="font-mono text-muted-foreground">{testcase.id}</span>
          <span className="truncate text-sm font-medium">{testcase.title}</span>
        </button>
        <Badge
          variant="outline"
          className={`font-normal ${PRIORITY_CLASS[testcase.priority] ?? ""}`}
        >
          {testcase.priority}
        </Badge>
        <Badge
          variant="outline"
          className={`font-normal ${testcase.risk === "read-only" ? "" : "border-amber-500/50"}`}
        >
          {testcase.risk}
        </Badge>
        <Badge variant="secondary" className="font-normal">
          {testcase.technique}
        </Badge>
        {testcase.addedBy && (
          <Badge variant="outline" className="font-normal">
            by {testcase.addedBy.name}
          </Badge>
        )}
        <select
          aria-label={`Status of ${testcase.id}`}
          className={select}
          value={testcase.status}
          disabled={locked}
          onChange={(event) => onChange({ status: event.target.value as TestcaseStatus })}
        >
          {TESTCASE_STATUSES.map((status) => (
            <option key={status} value={status}>
              {STATUS_LABELS[status]}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 px-3 pb-3 text-muted-foreground">
        <span>{testcase.category}</span>
        {testcase.url && (
          <span className="break-all font-mono">
            {testcase.method} {testcase.url}
          </span>
        )}
      </div>
      {open && (
        <div className="space-y-2 border-t border-border p-3">
          <p>
            <span className="font-medium">Hypothesis:</span> {testcase.hypothesis}
          </p>
          {testcase.steps.length > 0 && (
            <ol className="list-decimal space-y-0.5 pl-5">
              {testcase.steps.map((step, index) => (
                <li key={index}>{step}</li>
              ))}
            </ol>
          )}
          <p>
            <span className="font-medium">Secure behaviour:</span> {testcase.expected}
          </p>
          <p>
            <span className="font-medium">Vulnerable if:</span> {testcase.vulnerableIf}
          </p>
          {testcase.checks.length > 0 && (
            <p>
              <span className="font-medium">Slurp checks:</span>{" "}
              <span className="font-mono">{testcase.checks.join(", ")}</span>
            </p>
          )}
          {testcase.profiles.length > 0 && (
            <p>
              <span className="font-medium">Profiles:</span> {testcase.profiles.join(", ")}
            </p>
          )}
          <Textarea
            aria-label={`Notes for ${testcase.id}`}
            placeholder="Your notes and evidence"
            rows={2}
            defaultValue={testcase.notes}
            disabled={locked}
            onBlur={(event) => {
              if (event.target.value !== testcase.notes) onChange({ notes: event.target.value });
            }}
          />
          {testcase.sampleId && (
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => void openInReplay()}>
                Open sample in Replay
              </Button>
              <Button size="sm" variant="outline" disabled={locked} onClick={onPayloads}>
                <Sparkles className="size-3.5" /> Generate payloads
              </Button>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function ReportsPanel({
  workspace,
  reports,
  verifications,
  locked,
  onWrite,
  onChange,
}: {
  workspace: string;
  reports: AgentReport[];
  verifications: Verification[];
  locked: boolean;
  onWrite: (findings: { runId: string; findingId: string }[]) => void;
  onChange: (reports: AgentReport[]) => void;
}) {
  const [findings, setFindings] = useState<DashboardFinding[] | null>(null);
  const [status, setStatus] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    fetchScanFindings(workspace, 0, "", status).then(
      (page) =>
        live &&
        (setFindings(page.data.filter((f) => f.finding.status !== "false_positive")), setError("")),
      (failure) => live && setError(message(failure)),
    );
    return () => {
      live = false;
    };
  }, [workspace, status]);
  const key = (f: DashboardFinding) => `${f.runId}:${f.finding.id}`;
  const written = new Set(reports.map((r) => r.id));
  const verdicts = new Map(verifications.map((v) => [v.id, v.verdict]));
  const toggle = (id: string) =>
    setChosen((previous) =>
      previous.includes(id)
        ? previous.filter((v) => v !== id)
        : previous.length >= MAX_REPORT_FINDINGS
          ? previous
          : [...previous, id],
    );
  return (
    <div className="space-y-4 text-xs">
      <section
        aria-label="Findings to report"
        className="space-y-2 rounded-lg border border-border p-3"
      >
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-medium">Scan findings</h3>
          <select
            aria-label="Finding status"
            className={select}
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="">All statuses</option>
            <option value="verified">Verified</option>
            <option value="suspected">Suspected</option>
            <option value="needs_review">Needs review</option>
          </select>
          <Button
            size="sm"
            className="ml-auto"
            disabled={locked || chosen.length === 0}
            onClick={() => {
              const refs = chosen.map((id) => {
                const [runId, ...rest] = id.split(":");
                return { runId: runId!, findingId: rest.join(":") };
              });
              onWrite(refs);
              setChosen([]);
            }}
          >
            <FileText className="size-3.5" /> Write reports ({chosen.length})
          </Button>
        </div>
        <p className="text-muted-foreground">
          Choose up to {MAX_REPORT_FINDINGS} findings. Verified findings make the strongest reports.
        </p>
        {error && <p className="text-destructive">{error}</p>}
        {findings && findings.length === 0 && (
          <p className="text-muted-foreground">No scan findings in this workspace yet.</p>
        )}
        <ul className="max-h-64 space-y-1 overflow-auto">
          {findings?.map((f) => {
            const id = key(f);
            return (
              <li key={id}>
                <label className="flex cursor-pointer items-start gap-2 rounded px-1 py-1 hover:bg-muted/50">
                  <input
                    type="checkbox"
                    aria-label={`Report ${f.finding.title}`}
                    checked={chosen.includes(id)}
                    onChange={() => toggle(id)}
                    className="mt-0.5"
                  />
                  <span
                    className={`rounded px-1.5 text-[10px] uppercase ${SEVERITY_CLASS[f.finding.severity] ?? ""}`}
                  >
                    {f.finding.severity}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="font-medium">{f.finding.title}</span>{" "}
                    {verdicts.get(id) && (
                      <Badge
                        variant="outline"
                        className={`mr-1 px-1 py-0 text-[10px] font-normal ${VERDICT_CLASS[verdicts.get(id)!]}`}
                      >
                        {VERDICT_LABELS[verdicts.get(id)!]}
                      </Badge>
                    )}
                    <span className="text-muted-foreground">
                      · {f.finding.status.replace("_", " ")}
                      {written.has(id) ? " · report drafted" : ""}
                    </span>
                    <span className="block break-all font-mono text-[11px] text-muted-foreground">
                      {f.method} {f.url}
                    </span>
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
      </section>
      {reports.length === 0 ? (
        <Empty text="No reports yet." />
      ) : (
        <ul className="space-y-3">
          {reports.map((report) => (
            <ReportCard
              key={report.id}
              report={report}
              locked={locked}
              onSave={(next) => onChange(reports.map((r) => (r.id === next.id ? next : r)))}
              onDelete={() => onChange(reports.filter((r) => r.id !== report.id))}
            />
          ))}
        </ul>
      )}
    </div>
  );
}

function ReportCard({
  report,
  locked,
  onSave,
  onDelete,
}: {
  report: AgentReport;
  locked: boolean;
  onSave: (report: AgentReport) => void;
  onDelete: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(report.markdown);
  const [title, setTitle] = useState(report.title);
  const [open, setOpen] = useState(false);
  const copy = (text: string, what: string) =>
    navigator.clipboard.writeText(text).then(
      () => toast.success(`Copied ${what}`),
      () => toast.error("Could not copy"),
    );
  const download = () => {
    const url = URL.createObjectURL(new Blob([reportText(report)], { type: "text/markdown" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = reportFileName(report);
    link.click();
    URL.revokeObjectURL(url);
  };
  return (
    <li className="rounded-lg border border-border">
      <div className="flex flex-wrap items-center gap-2 p-3">
        <span
          className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${SEVERITY_CLASS[report.severity] ?? ""}`}
        >
          {report.severity}
          {report.cvss.score !== null ? ` ${report.cvss.score.toFixed(1)}` : ""}
        </span>
        <button
          type="button"
          className="min-w-0 flex-1 truncate text-left text-sm font-medium"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          {report.title}
        </button>
        {report.findingStatus && report.findingStatus !== "verified" && (
          <Badge variant="outline" className="border-amber-500/50 font-normal">
            finding {report.findingStatus.replace("_", " ")}
          </Badge>
        )}
        <Button size="sm" variant="outline" onClick={() => void copy(reportText(report), "report")}>
          <Copy className="size-3.5" /> Copy
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={download}
          aria-label={`Download ${report.title}`}
        >
          <Download className="size-3.5" />
        </Button>
      </div>
      <dl className="grid gap-x-4 gap-y-1 px-3 pb-3 text-xs md:grid-cols-3">
        <Field label="Asset" value={report.asset} onCopy={copy} />
        <Field
          label="Weakness"
          value={`${report.weakness.cwe ? `CWE-${report.weakness.cwe}: ` : ""}${report.weakness.name}`}
          onCopy={copy}
        />
        <Field label="CVSS 3.1" value={report.cvss.vector ?? "—"} onCopy={copy} />
      </dl>
      {open && (
        <div className="space-y-2 border-t border-border p-3">
          <p className="text-[11px] text-muted-foreground">
            {when(report.generatedAt)} · {by(report.agent)}
            {report.edited ? " · edited" : ""}
          </p>
          {editing ? (
            <>
              <Input
                aria-label="Report title"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
              />
              <Textarea
                aria-label="Report markdown"
                className="min-h-80 font-mono text-xs"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  disabled={locked || !title.trim()}
                  onClick={() => {
                    onSave({ ...report, title: title.trim(), markdown: draft, edited: true });
                    setEditing(false);
                  }}
                >
                  Save
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setDraft(report.markdown);
                    setTitle(report.title);
                    setEditing(false);
                  }}
                >
                  Cancel
                </Button>
              </div>
            </>
          ) : (
            <>
              <div className="prose-sm max-w-none rounded border border-border bg-muted/20 p-3 text-sm">
                <ChatMarkdown text={report.markdown} />
              </div>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void copy(report.markdown, "description")}
                >
                  <Copy className="size-3.5" /> Copy description
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={locked}
                  onClick={() => setEditing(true)}
                >
                  <Pencil className="size-3.5" /> Edit
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto text-destructive"
                  disabled={locked}
                  onClick={() => {
                    if (window.confirm("Delete this report draft?")) onDelete();
                  }}
                >
                  <Trash2 className="size-3.5" /> Delete
                </Button>
              </div>
            </>
          )}
        </div>
      )}
    </li>
  );
}

function Field({
  label,
  value,
  onCopy,
}: {
  label: string;
  value: string;
  onCopy: (text: string, what: string) => void;
}) {
  return (
    <div className="min-w-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="flex items-center gap-1">
        <span className="truncate font-mono" title={value}>
          {value}
        </span>
        {value !== "—" && (
          <button
            type="button"
            aria-label={`Copy ${label}`}
            className="text-muted-foreground hover:text-foreground"
            onClick={() => onCopy(value, label.toLowerCase())}
          >
            <Copy className="size-3" />
          </button>
        )}
      </dd>
    </div>
  );
}
