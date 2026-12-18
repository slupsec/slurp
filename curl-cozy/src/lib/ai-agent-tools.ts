import type { AiTool, ToolContext } from "./ai-tools";
import type { PendingAction } from "./ai-feature-tools";
import {
  approveAgents,
  createAgent,
  fetchAgentDefinitions,
  fetchAgents,
  isActive,
  newId,
  runAgents,
  runWorkflow,
  saveAgents,
  targetKinds,
  updateAgent,
  type AgentDefinition,
  type AgentJob,
  type AgentUpdate,
  type StepTarget,
  type Workflow,
} from "./agents-api";

type Outcome = { result: unknown; action?: PendingAction };

const BUILT_IN_STAGES: Record<string, AgentJob["stage"]> = {
  recon: "recon",
  planner: "plan",
  "recon+planner": "pipeline",
  reporter: "report",
  verifier: "verify",
  payloads: "payloads",
};
/** How long run_agent waits for a result before handing back a running job. */
const WAIT_MS = 90_000;

export const AGENT_TOOLS: AiTool[] = [
  {
    name: "list_agents",
    description:
      "List Slurp's AI Agents (built-in: recon, planner, verifier, payloads, reporter; plus the tester's custom agents) with what each reads and produces, the current agent job, and what the workspace already has (application model, test plan, verifications, payload sets, documents).",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "run_agent",
    description:
      "Run one AI Agent in the current workspace and wait up to 90 s for it. agent is recon, planner, recon+planner, reporter, verifier, payloads or a custom agent id from list_agents. " +
      "planner needs the application model (run recon first). reporter takes 1-10 findings; verifier exactly one finding; payloads one testcase (with a sample) or one finding; custom agents take what list_agents says. " +
      "Agents only read stored data and call the AI provider, except the verifier, which proposes requests that the user must approve (use propose_agent_approval when the job is waiting).",
    parameters: {
      type: "object",
      properties: {
        agent: { type: "string" },
        testcase: { type: "string", description: "Testcase id such as TC-003" },
        findings: {
          type: "array",
          items: {
            type: "object",
            properties: { run_id: { type: "string" }, finding_id: { type: "string" } },
            required: ["run_id", "finding_id"],
          },
          description: "Scan findings (run id and finding id from list_scans / get_scan)",
        },
      },
      required: ["agent"],
    },
  },
  {
    name: "get_agent_job",
    description:
      "Read the current AI Agent job: status (running, waiting for approval, done, failed), its log and, when waiting, the requests the verifier wants to send. Give wait_seconds (up to 60) to wait for it to finish.",
    parameters: { type: "object", properties: { wait_seconds: { type: "integer" } } },
  },
  {
    name: "get_agent_results",
    description:
      "Read what the agents produced: model (application model), plan (testcases), verifications, payloads (payload sets), outputs (custom agent documents) or reports. Give id to read one entry in full.",
    parameters: {
      type: "object",
      properties: {
        kind: {
          type: "string",
          enum: ["model", "plan", "verifications", "payloads", "outputs", "reports"],
        },
        id: { type: "string" },
      },
      required: ["kind"],
    },
  },
  {
    name: "propose_agent_approval",
    description:
      "When the verifier is waiting, show the user a card listing the requests it wants to send so they can approve or reject them.",
    parameters: { type: "object", properties: { reason: { type: "string" } } },
  },
  {
    name: "get_workflow",
    description:
      "Read the tester's agent workflow: ordered phases, each with ordered steps; every step names an agent (built-in or custom id), whether it is enabled, what it works on (target) and how it last ended.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "save_workflow",
    description:
      "Replace the whole agent workflow (read it with get_workflow first and keep what the user did not ask to change). Phases run in order, then the steps inside them. " +
      "A step: {id?, name, agent, enabled?, target?}. Keep existing ids; new phases and steps without an id get one. " +
      "target.kind is none (recon, planner, custom agents reading the model or plan), testcases (payloads, custom agents reading a testcase) or findings (verifier, reporter, payloads, custom agents reading a finding). " +
      "For testcases/findings, filter with status (testcases: todo, in-progress, vulnerable, not-vulnerable, blocked; findings: suspected, verified, needs_review, false_positive), priority (testcases: high, medium, low), severity (findings), ids (TC-001 or runId:findingId), limit 1-20 and skipDone (skip items this agent already handled, default true). " +
      "At most 12 phases and 40 steps. To use a new kind of agent, create it first with save_custom_agent.",
    parameters: {
      type: "object",
      properties: {
        phases: {
          type: "array",
          items: {
            type: "object",
            properties: {
              id: { type: "string" },
              name: { type: "string" },
              steps: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    id: { type: "string" },
                    name: { type: "string" },
                    agent: { type: "string" },
                    enabled: { type: "boolean" },
                    target: { type: "object" },
                  },
                  required: ["name", "agent"],
                },
              },
            },
            required: ["name", "steps"],
          },
        },
      },
      required: ["phases"],
    },
  },
  {
    name: "run_workflow",
    description:
      "Run the agent workflow and wait up to 90 s: every enabled step, or only one phase (phase id) or one step (step id, even if disabled). Steps run in order and stop at the first failure. The verifier still asks the user to approve its requests (use propose_agent_approval when the job is waiting).",
    parameters: {
      type: "object",
      properties: { phase: { type: "string" }, step: { type: "string" } },
    },
  },
  {
    name: "save_custom_agent",
    description:
      "Create a custom agent, or change one (give id), or change a built-in agent's instructions/model (id recon, planner, verifier, payloads, reporter). " +
      "A custom agent has a name, instructions (its task), input (model, plan, testcase or finding) and output (markdown, testcases or payloads; payloads need a testcase or finding input). Custom agents never send requests.",
    parameters: {
      type: "object",
      properties: {
        id: { type: "string" },
        name: { type: "string" },
        description: { type: "string" },
        instructions: { type: "string" },
        input: { type: "string", enum: ["model", "plan", "testcase", "finding"] },
        output: { type: "string", enum: ["markdown", "testcases", "payloads"] },
        provider: { type: "string", description: "Provider id, empty for the default" },
        model: { type: "string", description: "Model name, empty for the provider's model" },
      },
    },
  },
];

const describe = (agent: AgentDefinition) => ({
  id: agent.id,
  name: agent.name,
  builtin: agent.builtin,
  ...(agent.builtin
    ? {}
    : { description: agent.description, input: agent.input, output: agent.output }),
  provider: agent.provider ?? "default",
  model: agent.model ?? "provider default",
  hasInstructions: Boolean(agent.instructions),
});

const jobView = (job: AgentJob | null) =>
  job && {
    stage: job.stage,
    status: job.status,
    message: job.message,
    error: job.error,
    log: job.log.slice(-8).map((l) => l.text),
    ...(job.status === "waiting" && job.pending ? { pending: job.pending } : {}),
  };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitForJob(workspace: string, ms: number) {
  const until = Date.now() + ms;
  let state = await fetchAgents(workspace);
  while (state.job?.status === "running" && Date.now() < until) {
    await sleep(1500);
    state = await fetchAgents(workspace);
  }
  return state;
}

function workspaceOf(context: ToolContext) {
  if (!context.workspace) throw Error("AI Agents work in a saved workspace; open one first.");
  return context.workspace;
}

async function listAgents(context: ToolContext): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const [agents, state] = await Promise.all([fetchAgentDefinitions(), fetchAgents(workspace)]);
  const d = state.document;
  return {
    result: {
      agents: agents.map(describe),
      job: jobView(state.job),
      workspace: {
        applicationModel: d.model
          ? { endpoints: d.model.inventory.endpoints.length, generatedAt: d.model.generatedAt }
          : null,
        testcases: d.plan?.testcases.length ?? 0,
        verifications: d.verifications.length,
        payloadSets: d.payloads.length,
        documents: d.outputs?.length ?? 0,
        reports: d.reports.length,
      },
    },
  };
}

async function getWorkflow(context: ToolContext): Promise<Outcome> {
  const { document: d } = await fetchAgents(workspaceOf(context));
  const status = d.stepStatus ?? {};
  return {
    result: {
      phases: (d.workflow?.phases ?? []).map((phase) => ({
        ...phase,
        steps: phase.steps.map((step) => ({ ...step, last: status[step.id] })),
      })),
    },
  };
}

async function saveWorkflow(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const agents = await fetchAgentDefinitions();
  const text = (value: unknown) => (typeof value === "string" ? value.trim() : "");
  const phases = Array.isArray(args["phases"]) ? (args["phases"] as Record<string, unknown>[]) : [];
  const workflow: Workflow = {
    phases: phases.map((phase) => ({
      id: text(phase["id"]) || newId("p"),
      name: text(phase["name"]),
      steps: (Array.isArray(phase["steps"])
        ? (phase["steps"] as Record<string, unknown>[])
        : []
      ).map((step) => {
        const agent = text(step["agent"]);
        const kinds = targetKinds(agents.find((a) => a.id === agent));
        const given =
          step["target"] && typeof step["target"] === "object"
            ? (step["target"] as StepTarget)
            : undefined;
        const kind = given && kinds.includes(given.kind) ? given.kind : kinds[0]!;
        return {
          id: text(step["id"]) || newId("s"),
          name: text(step["name"]),
          agent,
          enabled: step["enabled"] !== false,
          target: kind === "none" ? { kind } : { limit: 5, skipDone: true, ...given, kind },
        };
      }),
    })),
  };
  const state = await saveAgents(workspace, { workflow });
  return { result: { saved: state.document.workflow, note: "Shown on the AI Agents page." } };
}

async function startWorkflow(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const only: { phase?: string; step?: string } = {};
  if (typeof args["phase"] === "string" && args["phase"]) only.phase = args["phase"];
  if (typeof args["step"] === "string" && args["step"]) only.step = args["step"];
  const { job } = await runWorkflow(workspace, only);
  return finished(workspace, job);
}

async function finished(workspace: string, job: AgentJob): Promise<Outcome> {
  const state = await waitForJob(workspace, WAIT_MS);
  const current = state.job?.id === job.id ? state.job : job;
  return {
    result: {
      job: jobView(current),
      next:
        current.status === "waiting"
          ? "The verifier waits for approval: call propose_agent_approval."
          : isActive(current)
            ? "Still working: call get_agent_job with wait_seconds."
            : current.status === "done"
              ? "Read the result with get_agent_results."
              : undefined,
    },
  };
}

async function runAgent(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const agent = String(args["agent"] ?? "").trim();
  const findings = Array.isArray(args["findings"])
    ? (args["findings"] as { run_id?: unknown; finding_id?: unknown }[]).map((f) => ({
        runId: String(f.run_id ?? ""),
        findingId: String(f.finding_id ?? ""),
      }))
    : [];
  const testcase = typeof args["testcase"] === "string" ? args["testcase"] : undefined;
  const stage = BUILT_IN_STAGES[agent];
  if (!stage && !agent.startsWith("custom-"))
    return { result: { error: "Unknown agent; call list_agents for the ids." } };
  const { job } = stage
    ? await runAgents(workspace, stage, findings, testcase)
    : await runAgents(workspace, "custom", findings, testcase, agent);
  return finished(workspace, job);
}

async function getJob(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const wait = Math.min(Math.max(Number(args["wait_seconds"]) || 0, 0), 60) * 1000;
  const state = await waitForJob(workspace, wait);
  return { result: { job: jobView(state.job) ?? "No agent has run in this workspace yet." } };
}

async function getResults(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const { document: d } = await fetchAgents(workspace);
  const id = typeof args["id"] === "string" ? args["id"] : "";
  switch (args["kind"]) {
    case "model":
      return {
        result: d.model
          ? { analysis: d.model.analysis, endpoints: d.model.inventory.endpoints.slice(0, 120) }
          : { error: "No application model; run recon." },
      };
    case "plan": {
      if (!d.plan) return { result: { error: "No test plan; run planner." } };
      if (id)
        return {
          result: d.plan.testcases.find((t) => t.id === id) ?? { error: "No such testcase." },
        };
      return {
        result: {
          summary: d.plan.summary,
          testcases: d.plan.testcases.map((t) => ({
            id: t.id,
            title: t.title,
            category: t.category,
            method: t.method,
            url: t.url,
            technique: t.technique,
            priority: t.priority,
            status: t.status,
            hasSample: Boolean(t.sampleId),
            ...(t.addedBy ? { addedBy: t.addedBy.name } : {}),
          })),
        },
      };
    }
    case "verifications":
      if (id)
        return { result: d.verifications.find((v) => v.id === id) ?? { error: "Not found." } };
      return {
        result: d.verifications.map((v) => ({
          id: v.id,
          title: v.title,
          verdict: v.verdict,
          confidence: v.confidence,
          reason: v.reason,
          requests: v.requests,
        })),
      };
    case "payloads":
      if (id) return { result: d.payloads.find((p) => p.id === id) ?? { error: "Not found." } };
      return {
        result: d.payloads.map((p) => ({
          id: p.id,
          target: p.target.label,
          summary: p.summary,
          sets: p.sets.map((s) => ({
            id: s.id,
            point: s.point,
            technique: s.technique,
            goal: s.goal,
            payloads: s.payloads.length,
          })),
        })),
      };
    case "outputs": {
      const outputs = d.outputs ?? [];
      if (id) return { result: outputs.find((o) => o.id === id) ?? { error: "Not found." } };
      return {
        result: outputs.map((o) => ({
          id: o.id,
          agent: o.agentName,
          target: o.target,
          title: o.title,
          generatedAt: o.generatedAt,
        })),
      };
    }
    case "reports":
      if (id) return { result: d.reports.find((r) => r.id === id) ?? { error: "Not found." } };
      return {
        result: d.reports.map((r) => ({ id: r.id, title: r.title, severity: r.severity })),
      };
    default:
      return {
        result: { error: "kind is model, plan, verifications, payloads, outputs or reports." },
      };
  }
}

async function proposeApproval(context: ToolContext): Promise<Outcome> {
  const workspace = workspaceOf(context);
  const { job } = await fetchAgents(workspace);
  if (job?.status !== "waiting" || !job.pending)
    return { result: { error: "No agent is waiting for approval." } };
  const pending = job.pending;
  const writes = pending.experiments.some((e) => e.stateChanging);
  return {
    result: { shown: true, note: "The user approves or rejects on the card." },
    action: {
      kind: "approve_agent",
      title: pending.title,
      label: "Verifier requests",
      detail: pending.experiments
        .map(
          (e) =>
            `• ${e.label}${e.repeat > 1 ? ` ×${e.repeat}` : ""}: ${e.method} ${e.url} (${e.changes.join(", ")})`,
        )
        .join("\n"),
      ...(writes ? { warning: "Some requests can change data on the target." } : {}),
      confirm: `Approve and send ${pending.requests} request${pending.requests === 1 ? "" : "s"}`,
      payload: { workspace, jobId: job.id },
    },
  };
}

async function saveAgent(args: Record<string, unknown>): Promise<Outcome> {
  const text = (key: string) => (typeof args[key] === "string" ? (args[key] as string) : undefined);
  const update: AgentUpdate = {};
  for (const key of ["name", "description", "instructions", "input", "output"] as const) {
    const value = text(key);
    if (value !== undefined) (update as Record<string, string>)[key] = value;
  }
  if (text("provider") !== undefined) update.provider = text("provider") || null;
  if (text("model") !== undefined) update.model = text("model") || null;
  const id = text("id");
  const view = id ? await updateAgent(id, update) : await createAgent(update);
  const saved = view.agents.find((a) => a.id === (id ?? view.created));
  return {
    result: { saved: saved ? describe(saved) : id, note: "Edit or delete it in Settings → AI." },
  };
}

/** Runs one agent tool, or returns undefined when the name is not one of them. */
export async function runAgentTool(
  name: string,
  args: Record<string, unknown>,
  context: ToolContext,
): Promise<Outcome | undefined> {
  switch (name) {
    case "list_agents":
      return listAgents(context);
    case "run_agent":
      return runAgent(context, args);
    case "get_agent_job":
      return getJob(context, args);
    case "get_agent_results":
      return getResults(context, args);
    case "propose_agent_approval":
      return proposeApproval(context);
    case "save_custom_agent":
      return saveAgent(args);
    case "get_workflow":
      return getWorkflow(context);
    case "save_workflow":
      return saveWorkflow(context, args);
    case "run_workflow":
      return startWorkflow(context, args);
    default:
      return undefined;
  }
}

/** The user approved the verifier's requests on a chat card. */
export async function approveFromChat(payload: Record<string, unknown>, approve = true) {
  const workspace = String(payload["workspace"]);
  const { job } = await fetchAgents(workspace);
  if (!job || job.id !== payload["jobId"] || job.status !== "waiting")
    throw Error("The verifier is no longer waiting for these requests.");
  await approveAgents(workspace, approve);
  return approve ? "Approved; the verifier is sending the requests." : "Rejected.";
}
