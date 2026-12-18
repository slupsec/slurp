import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ToolContext } from "@/lib/ai-tools";

const api = vi.hoisted(() => ({
  fetchAgents: vi.fn(),
  fetchAgentDefinitions: vi.fn(),
  runAgents: vi.fn(),
  approveAgents: vi.fn(),
  createAgent: vi.fn(),
  updateAgent: vi.fn(),
  saveAgents: vi.fn(),
  runWorkflow: vi.fn(),
}));
vi.mock("@/lib/agents-api", async (original) => ({
  ...(await original<typeof import("@/lib/agents-api")>()),
  ...api,
}));

import { approveFromChat, runAgentTool, AGENT_TOOLS } from "@/lib/ai-agent-tools";
import { FEATURE_TOOLS, runFeatureTool } from "@/lib/ai-feature-tools";

const context = {
  workspace: "w1",
  traffic: [],
  sessions: [],
  localRuns: [],
  redact: true,
} as unknown as ToolContext;
const document = {
  version: 1,
  notes: "",
  hosts: [],
  autoApprove: "never",
  model: null,
  plan: {
    generatedAt: "",
    agent: null,
    summary: "S",
    testcases: [
      { id: "TC-001", title: "IDOR", sampleId: "t1", addedBy: { id: "custom-1", name: "Hunter" } },
    ],
  },
  reports: [],
  verifications: [],
  payloads: [],
  outputs: [
    {
      id: "o1",
      agentId: "custom-1",
      agentName: "Hunter",
      target: "Test plan",
      title: "Gaps",
      markdown: "# x",
      generatedAt: "",
    },
  ],
};
const waiting = {
  id: "j1",
  stage: "verify",
  status: "waiting",
  startedAt: "",
  log: [{ at: "", text: "Verifier: waiting" }],
  pending: {
    kind: "verify",
    title: "Verify IDOR — round 1",
    requests: 2,
    experiments: [
      {
        label: "As bob",
        method: "GET",
        url: "https://a.test/o/1",
        changes: ["as bob"],
        repeat: 2,
        stateChanging: false,
        oast: false,
      },
    ],
  },
};

beforeEach(() => vi.clearAllMocks());

describe("AI Chat agent tools", () => {
  it("are offered to the chat alongside the feature tools", () => {
    for (const tool of AGENT_TOOLS) expect(FEATURE_TOOLS).toContain(tool);
  });

  it("lists agents with what the workspace has", async () => {
    api.fetchAgentDefinitions.mockResolvedValue([
      { id: "recon", name: "Recon", builtin: true, provider: null, model: null, instructions: "" },
      {
        id: "custom-1",
        name: "Hunter",
        builtin: false,
        provider: "local",
        model: "m",
        instructions: "secret task",
        input: "plan",
        output: "markdown",
      },
    ]);
    api.fetchAgents.mockResolvedValue({ document, job: null });
    const outcome = await runFeatureTool("list_agents", {}, context);
    const result = outcome!.result as {
      agents: { id: string; input?: string }[];
      workspace: { testcases: number; documents: number };
    };
    expect(result.agents.map((a) => a.id)).toEqual(["recon", "custom-1"]);
    expect(result.agents[1]!.input).toBe("plan");
    expect(result.workspace).toMatchObject({ testcases: 1, documents: 1 });
  });

  it("runs built-in and custom agents and points at the approval card", async () => {
    api.runAgents.mockResolvedValue({ job: { ...waiting, status: "running" } });
    api.fetchAgents.mockResolvedValue({ document, job: waiting });
    const verify = await runAgentTool(
      "run_agent",
      { agent: "verifier", findings: [{ run_id: "r1", finding_id: "f1" }] },
      context,
    );
    expect(api.runAgents).toHaveBeenCalledWith(
      "w1",
      "verify",
      [{ runId: "r1", findingId: "f1" }],
      undefined,
    );
    expect(JSON.stringify(verify!.result)).toContain("propose_agent_approval");

    await runAgentTool("run_agent", { agent: "custom-1", testcase: "TC-001" }, context);
    expect(api.runAgents).toHaveBeenLastCalledWith("w1", "custom", [], "TC-001", "custom-1");
    expect((await runAgentTool("run_agent", { agent: "nope" }, context))!.result).toEqual({
      error: "Unknown agent; call list_agents for the ids.",
    });

    const card = await runAgentTool("propose_agent_approval", {}, context);
    expect(card!.action).toMatchObject({
      kind: "approve_agent",
      confirm: "Approve and send 2 requests",
    });
    expect(card!.action!.detail).toContain("As bob ×2: GET https://a.test/o/1 (as bob)");
    await expect(approveFromChat(card!.action!.payload)).resolves.toContain("Approved");
    expect(api.approveAgents).toHaveBeenCalledWith("w1", true);
    api.fetchAgents.mockResolvedValue({ document, job: { ...waiting, status: "done" } });
    await expect(approveFromChat(card!.action!.payload)).rejects.toThrow(/no longer waiting/);
  });

  it("reads results and saves custom agents", async () => {
    api.fetchAgents.mockResolvedValue({ document, job: null });
    const plan = (await runAgentTool("get_agent_results", { kind: "plan" }, context))!.result as {
      testcases: { addedBy?: string; hasSample: boolean }[];
    };
    expect(plan.testcases[0]).toMatchObject({ addedBy: "Hunter", hasSample: true });
    const output = (await runAgentTool(
      "get_agent_results",
      { kind: "outputs", id: "o1" },
      context,
    ))!.result as { markdown: string };
    expect(output.markdown).toBe("# x");

    api.createAgent.mockResolvedValue({
      agents: [
        {
          id: "custom-2",
          name: "New",
          builtin: false,
          provider: null,
          model: null,
          instructions: "x",
          input: "model",
          output: "markdown",
        },
      ],
      created: "custom-2",
    });
    const saved = await runAgentTool(
      "save_custom_agent",
      { name: "New", instructions: "x", input: "model", output: "markdown", model: "" },
      context,
    );
    expect(api.createAgent).toHaveBeenCalledWith({
      name: "New",
      instructions: "x",
      input: "model",
      output: "markdown",
      model: null,
    });
    expect(saved!.result).toMatchObject({ saved: { id: "custom-2" } });
    api.updateAgent.mockResolvedValue({ agents: [] });
    await runAgentTool(
      "save_custom_agent",
      { id: "planner", instructions: "Only GraphQL" },
      context,
    );
    expect(api.updateAgent).toHaveBeenCalledWith("planner", { instructions: "Only GraphQL" });
  });

  it("reads, saves and runs the workflow", async () => {
    const workflow = {
      phases: [
        {
          id: "p1",
          name: "Recon",
          steps: [
            { id: "s1", name: "Map", agent: "recon", enabled: true, target: { kind: "none" } },
          ],
        },
      ],
    };
    api.fetchAgents.mockResolvedValue({
      document: {
        ...document,
        workflow,
        stepStatus: { s1: { status: "done", message: "ok", at: "" } },
      },
      job: null,
    });
    const read = await runAgentTool("get_workflow", {}, context);
    expect(read?.result).toMatchObject({
      phases: [{ id: "p1", steps: [{ id: "s1", last: { status: "done" } }] }],
    });

    api.fetchAgentDefinitions.mockResolvedValue([
      { id: "recon", name: "Recon", builtin: true },
      { id: "verifier", name: "Verifier", builtin: true },
      { id: "custom-1", name: "Hunter", builtin: false, input: "testcase", output: "markdown" },
    ]);
    api.saveAgents.mockImplementation(async (_w: string, patch: unknown) => ({
      document: { ...document, ...(patch as object) },
      job: null,
    }));
    await runAgentTool(
      "save_workflow",
      {
        phases: [
          workflow.phases[0],
          {
            name: "Checks",
            steps: [
              { name: "Verify", agent: "verifier", target: { status: ["suspected"] } },
              { name: "Hunt", agent: "custom-1", enabled: false, target: { kind: "findings" } },
            ],
          },
        ],
      },
      context,
    );
    const saved = api.saveAgents.mock.calls[0]![1].workflow;
    expect(saved.phases[0]).toEqual(workflow.phases[0]);
    expect(saved.phases[1].id).toMatch(/^p-/);
    expect(saved.phases[1].steps[0]).toMatchObject({
      agent: "verifier",
      enabled: true,
      target: { kind: "findings", status: ["suspected"], limit: 5, skipDone: true },
    });
    expect(saved.phases[1].steps[1]).toMatchObject({
      enabled: false,
      target: { kind: "testcases" },
    });

    api.runWorkflow.mockResolvedValue({
      job: { ...waiting, stage: "workflow", status: "running" },
    });
    api.fetchAgents.mockResolvedValue({
      document,
      job: { ...waiting, stage: "workflow", status: "done" },
    });
    const run = await runAgentTool("run_workflow", { phase: "p1" }, context);
    expect(api.runWorkflow).toHaveBeenCalledWith("w1", { phase: "p1" });
    expect(run?.result).toMatchObject({ next: "Read the result with get_agent_results." });
  });

  it("needs a saved workspace", async () => {
    await expect(runAgentTool("list_agents", {}, { ...context, workspace: null })).rejects.toThrow(
      /saved workspace/,
    );
  });
});
