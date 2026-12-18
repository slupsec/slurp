import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { AgentReport, AgentState, PayloadAnalysis, Verification } from "@/lib/agents-api";

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("sonner", () => ({ toast }));
const agentsApi = vi.hoisted(() => ({
  fetchAgents: vi.fn(),
  saveAgents: vi.fn(),
  runAgents: vi.fn(),
  runWorkflow: vi.fn(),
  cancelAgents: vi.fn(),
  approveAgents: vi.fn(),
  fetchAgentDefinitions: vi.fn(),
  createAgent: vi.fn(),
  updateAgent: vi.fn(),
  deleteAgent: vi.fn(),
}));
vi.mock("@/lib/agents-api", async (original) => ({
  ...(await original<typeof import("@/lib/agents-api")>()),
  ...agentsApi,
}));
const scanApi = vi.hoisted(() => ({
  fetchScanFindings: vi.fn(),
  fetchScanRun: vi.fn(),
  issueOastProbe: vi.fn(),
}));
vi.mock("@/lib/scan-api", () => scanApi);
const inspector = vi.hoisted(() => ({
  session: { target: "workspace", workspace_id: "w1" } as unknown,
  sessions: [],
  setSessions: vi.fn(),
  setActive: vi.fn(),
}));
vi.mock("@/components/inspector", () => ({ useInspector: () => inspector }));
const navigate = vi.hoisted(() => vi.fn());
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => navigate }));
const trafficApi = vi.hoisted(() => ({ fetchTrafficDetail: vi.fn() }));
vi.mock("@/lib/api", () => trafficApi);
const intruder = vi.hoisted(() => ({ ready: true, active: false, update: vi.fn() }));
vi.mock("@/lib/intruder-context", () => ({ useIntruder: () => intruder }));
vi.mock("@/lib/traffic", () => ({
  mapApiEntry: (entry: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body: string;
  }) => entry,
}));

import { AgentsView } from "@/components/agents";
import { WORKFLOW_TEMPLATE, reportText } from "@/lib/agents-api";

const agent = { provider: "anthropic", providerName: "Claude (Anthropic)", model: "claude-test" };
const builtIns = [
  ["recon", "Recon"],
  ["planner", "Planner"],
  ["verifier", "Verifier"],
  ["payloads", "Payload analyst"],
  ["reporter", "Report writer"],
].map(([id, name]) => ({
  id: id!,
  name: name!,
  builtin: true,
  provider: null,
  model: null,
  instructions: "",
}));
const report: AgentReport = {
  id: "run-1:f1",
  runId: "run-1",
  findingId: "f1",
  findingStatus: "verified",
  generatedAt: "2026-12-17T00:00:00Z",
  agent,
  title: "IDOR exposes other users' orders",
  asset: "https://shop.test",
  weakness: { cwe: 639, name: "Authorization Bypass Through User-Controlled Key" },
  severity: "high",
  cvss: { vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", score: 6.5 },
  markdown:
    "## Summary\nAny user can read any order.\n\n## Steps To Reproduce\n1. Log in\n\n## Impact\nData leak",
  edited: false,
};

function state(
  overrides: Partial<AgentState["document"]> = {},
  job: AgentState["job"] = null,
): AgentState {
  return {
    job,
    document: {
      version: 1,
      notes: "",
      hosts: [],
      autoApprove: "never",
      verifications: [],
      payloads: [],
      outputs: [],
      workflow: structuredClone(WORKFLOW_TEMPLATE),
      stepStatus: {},
      model: {
        generatedAt: "2026-12-17T00:00:00Z",
        agent,
        inventory: {
          requests: 12,
          skipped: 3,
          truncated: false,
          hosts: [{ host: "shop.test", requests: 12, tech: ["PHP"] }],
          endpoints: [
            {
              id: "E1",
              method: "GET",
              scheme: "https",
              host: "shop.test",
              path: "/api/orders/{int}",
              count: 5,
              statuses: [200],
              query: [],
              body: [],
              bodyType: null,
              responseKeys: ["/id"],
              auth: ["Bearer"],
              flags: ["object-id"],
              samples: ["t1"],
            },
          ],
        },
        analysis: {
          summary: "An online shop.",
          tech: ["Laravel"],
          roles: ["customer", "admin"],
          flows: [{ name: "Checkout", endpoints: ["E1"] }],
          objectEndpoints: [{ endpoint: "E1", reason: "order by numeric id" }],
          sensitiveEndpoints: [],
          risks: [{ area: "Orders", reason: "numeric ids" }],
        },
      },
      plan: {
        generatedAt: "2026-12-17T00:00:00Z",
        agent,
        summary: "Focus on authorization.",
        testcases: [
          {
            id: "TC-001",
            title: "IDOR on orders",
            category: "API1:2023 Broken Object Level Authorization",
            endpoint: "E1",
            method: "GET",
            url: "https://shop.test/api/orders/{int}",
            sampleId: "t1",
            hypothesis: "Ownership is not checked",
            steps: ["Log in as alice", "Read bob's order"],
            expected: "403",
            vulnerableIf: "bob's order is returned",
            technique: "matrix",
            checks: [],
            profiles: ["alice", "bob"],
            risk: "read-only",
            priority: "high",
            status: "todo",
            notes: "",
          },
        ],
      },
      reports: [],
      ...overrides,
    },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  inspector.session = { target: "workspace", workspace_id: "w1" };
  scanApi.fetchScanFindings.mockResolvedValue({ data: [], total: 0, has_more: false });
  agentsApi.fetchAgentDefinitions.mockResolvedValue([]);
});
afterEach(cleanup);

describe("AI Agents", () => {
  it("needs a saved workspace", () => {
    inspector.session = { target: "temporary" };
    render(<AgentsView />);
    expect(screen.getByText(/Open or create a workspace first/)).toBeTruthy();
  });

  it("shows the plan and saves testcase status changes", async () => {
    const current = state();
    agentsApi.fetchAgents.mockResolvedValue(current);
    agentsApi.saveAgents.mockImplementation(async (_w: string, patch: object) => ({
      ...current,
      document: { ...current.document, ...patch },
    }));
    render(<AgentsView />);
    expect(await screen.findByText("IDOR on orders")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Status of TC-001"), {
      target: { value: "vulnerable" },
    });
    await waitFor(() => expect(agentsApi.saveAgents).toHaveBeenCalled());
    const [workspace, patch] = agentsApi.saveAgents.mock.calls[0]!;
    expect(workspace).toBe("w1");
    expect(patch.plan.testcases[0].status).toBe("vulnerable");

    fireEvent.click(screen.getByRole("button", { name: /IDOR on orders/ }));
    expect(screen.getByText("bob's order is returned")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Open sample in Replay" })).toBeTruthy();
  });

  it("runs the workflow, shows progress and stops it", async () => {
    agentsApi.fetchAgents.mockResolvedValue(
      state({
        plan: null,
        model: null,
        stepStatus: { "s-plan": { status: "running", message: "", at: "" } },
      }),
    );
    agentsApi.fetchAgentDefinitions.mockResolvedValue(builtIns);
    const job = {
      id: "j1",
      stage: "workflow" as const,
      status: "running" as const,
      startedAt: "2026-12-17T00:00:00Z",
      log: [{ at: "2026-12-17T00:00:00Z", text: "[1/4] Recon › Map the application" }],
    };
    agentsApi.runWorkflow.mockResolvedValue({ job });
    agentsApi.cancelAgents.mockResolvedValue({ job: { ...job, status: "cancelled" } });
    render(<AgentsView />);
    expect(await screen.findByText(/No test plan yet/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Run workflow/ }));
    await waitFor(() => expect(agentsApi.runWorkflow).toHaveBeenCalledWith("w1", {}));
    const activity = await screen.findByRole("region", { name: "Agent activity" });
    expect(within(activity).getByText("[1/4] Recon › Map the application")).toBeTruthy();
    const plan = screen.getByRole("listitem", { name: "Step Write the test plan" });
    expect(within(plan).getByText("Running")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Add phase/ })).toHaveProperty("disabled", true);
    fireEvent.click(within(activity).getByRole("button", { name: /Stop/ }));
    await waitFor(() => expect(agentsApi.cancelAgents).toHaveBeenCalledWith("w1"));
    expect(await within(activity).findByText("Stopped")).toBeTruthy();
  });

  it("lets the tester build phases and steps with any agent", async () => {
    const custom = {
      id: "custom-9",
      name: "Logic hunter",
      builtin: false,
      provider: null,
      model: null,
      instructions: "x",
      input: "finding" as const,
      output: "markdown" as const,
    };
    const current = state({ workflow: { phases: [] } });
    agentsApi.fetchAgents.mockResolvedValue(current);
    agentsApi.fetchAgentDefinitions.mockResolvedValue([...builtIns, custom]);
    let saved = current.document.workflow;
    agentsApi.saveAgents.mockImplementation(
      async (_w: string, patch: { workflow: typeof saved }) => {
        saved = patch.workflow;
        return { ...current, document: { ...current.document, ...patch } };
      },
    );
    agentsApi.runWorkflow.mockResolvedValue({
      job: { id: "j9", stage: "workflow", status: "running", startedAt: "", log: [] },
    });
    render(<AgentsView />);
    expect(await screen.findByText(/No phases/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Add phase/ }));
    await waitFor(() => expect(saved.phases).toHaveLength(1));
    const phase = await screen.findByRole("listitem", { name: "Phase Phase 1" });
    fireEvent.blur(within(phase).getByLabelText("Name of phase 1"), {
      target: { value: "Business logic" },
    });
    await waitFor(() => expect(saved.phases[0]!.name).toBe("Business logic"));
    fireEvent.click(
      within(screen.getByRole("listitem", { name: "Phase Business logic" })).getByRole("button", {
        name: /Add step/,
      }),
    );
    await waitFor(() => expect(saved.phases[0]!.steps).toHaveLength(1));
    expect(saved.phases[0]!.steps[0]!).toMatchObject({ agent: "recon", target: { kind: "none" } });

    fireEvent.change(await screen.findByLabelText("Agent for Step 1"), {
      target: { value: "custom-9" },
    });
    await waitFor(() =>
      expect(saved.phases[0]!.steps[0]!).toMatchObject({
        agent: "custom-9",
        target: { kind: "findings", limit: 5, skipDone: true },
      }),
    );
    const step = await screen.findByRole("listitem", { name: "Step Step 1" });
    expect(within(step).getByText("One scan finding → Markdown note")).toBeTruthy();
    fireEvent.click(
      within(within(step).getByRole("group", { name: "Status" })).getByRole("button", {
        name: "verified",
      }),
    );
    await waitFor(() => expect(saved.phases[0]!.steps[0]!.target.status).toEqual(["verified"]));
    fireEvent.click(within(step).getByRole("button", { name: "Run step Step 1" }));
    const stepId = saved.phases[0]!.steps[0]!.id;
    await waitFor(() => expect(agentsApi.runWorkflow).toHaveBeenCalledWith("w1", { step: stepId }));
  });

  it("writes reports for chosen findings and shows HackerOne fields", async () => {
    agentsApi.fetchAgents.mockResolvedValue(state({ reports: [report] }));
    agentsApi.runAgents.mockResolvedValue({
      job: { id: "j2", stage: "report", status: "running", startedAt: "", log: [] },
    });
    const finding = (id: string, title: string, status: string) => ({
      runId: "run-1",
      startedAt: "",
      url: "https://shop.test/api/orders/2",
      method: "GET",
      finding: { id, title, severity: "high", status },
    });
    scanApi.fetchScanFindings.mockResolvedValue({
      data: [
        finding("f1", "Orders readable by other users", "verified"),
        finding("f2", "Reflected input", "suspected"),
        finding("f3", "Noise", "false_positive"),
      ],
      total: 3,
      has_more: false,
    });
    render(<AgentsView />);
    fireEvent.mouseDown(await screen.findByRole("tab", { name: /Reports/ }));
    fireEvent.click(await screen.findByRole("tab", { name: /Reports/ }));
    const picker = await screen.findByRole("region", { name: "Findings to report" });
    await within(picker).findByText("Orders readable by other users");
    expect(within(picker).queryByText("Noise")).toBeNull();
    expect(within(picker).getByText(/report drafted/)).toBeTruthy();
    fireEvent.click(within(picker).getByLabelText("Report Orders readable by other users"));
    fireEvent.click(within(picker).getByLabelText("Report Reflected input"));
    fireEvent.click(within(picker).getByRole("button", { name: "Write reports (2)" }));
    await waitFor(() =>
      expect(agentsApi.runAgents).toHaveBeenCalledWith("w1", "report", [
        { runId: "run-1", findingId: "f1" },
        { runId: "run-1", findingId: "f2" },
      ]),
    );
    expect(screen.getByText("IDOR exposes other users' orders")).toBeTruthy();
    expect(screen.getByText("high 6.5")).toBeTruthy();
    expect(
      screen.getByText("CWE-639: Authorization Bypass Through User-Controlled Key"),
    ).toBeTruthy();
  });

  it("verifies a finding, asks before sending and shows the verdict", async () => {
    const verification: Verification = {
      id: "run-1:f1",
      runId: "run-1",
      findingId: "f1",
      title: "Orders readable by other users",
      status: "done",
      verdict: "verified",
      confidence: "high",
      reason: "Bob's token returned Alice's order 1 with the same body.",
      requests: 3,
      rounds: [
        {
          round: 1,
          rationale: "Compare owners",
          requests: 3,
          results: [
            {
              label: "Read order 1 as bob",
              changes: ["path 3 = 1", "as bob"],
              attempts: [{ status: 200, ms: 12, bytes: 40, similarityToBase: 1, excerpt: "{}" }],
            },
          ],
        },
      ],
      agent,
      startedAt: "2026-12-17T00:00:00Z",
      finishedAt: "2026-12-17T00:00:01Z",
    };
    const waiting = {
      id: "j3",
      stage: "verify" as const,
      status: "waiting" as const,
      startedAt: "",
      log: [{ at: "", text: "Verifier: waiting for approval to send 2 request(s)" }],
      pending: {
        kind: "verify" as const,
        title: 'Verify "Orders readable by other users" — round 1',
        requests: 2,
        experiments: [
          {
            label: "Read order 1 as bob",
            method: "GET",
            url: "https://shop.test/api/orders/1",
            changes: ["path 3 = 1", "as bob"],
            repeat: 1,
            stateChanging: false,
            oast: false,
          },
        ],
      },
    };
    agentsApi.fetchAgents.mockResolvedValue(state({ verifications: [verification] }));
    agentsApi.runAgents.mockResolvedValue({ job: waiting });
    agentsApi.approveAgents.mockResolvedValue({
      job: { ...waiting, status: "running", pending: null },
    });
    scanApi.fetchScanFindings.mockResolvedValue({
      data: [
        {
          runId: "run-1",
          startedAt: "",
          url: "https://shop.test/api/orders/2",
          method: "GET",
          finding: {
            id: "f1",
            title: "Orders readable by other users",
            severity: "high",
            status: "suspected",
          },
        },
      ],
      total: 1,
      has_more: false,
    });
    render(<AgentsView />);
    fireEvent.mouseDown(await screen.findByRole("tab", { name: /Findings & verify/ }));
    expect(await screen.findByText(/Verified · high/)).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: /^Orders readable by other users · scanner/ }),
    );
    expect(screen.getByText(/same body/)).toBeTruthy();
    expect(screen.getByText("path 3 = 1 · as bob")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Verify Orders readable by other users" }));
    await waitFor(() =>
      expect(agentsApi.runAgents).toHaveBeenCalledWith("w1", "verify", [
        { runId: "run-1", findingId: "f1" },
      ]),
    );
    const approval = await screen.findByRole("region", { name: "Approve requests" });
    expect(within(approval).getByText("GET https://shop.test/api/orders/1")).toBeTruthy();
    fireEvent.click(within(approval).getByRole("button", { name: /Approve and send/ }));
    await waitFor(() => expect(agentsApi.approveAgents).toHaveBeenCalledWith("w1", true));

    fireEvent.change(screen.getByLabelText("Auto-approve verification requests"), {
      target: { value: "read-only" },
    });
    await waitFor(() =>
      expect(agentsApi.saveAgents).toHaveBeenCalledWith("w1", { autoApprove: "read-only" }),
    );
  });

  it("generates payloads for a testcase and loads a set into Intruder and Replay", async () => {
    const analysis: PayloadAnalysis = {
      id: "testcase:TC-001",
      target: {
        label: "TC-001 IDOR on orders",
        reference: { kind: "testcase", testcaseId: "TC-001", sampleId: "t1" },
      },
      request: { method: "GET", url: "https://shop.test/api/orders/2?view=full" },
      points: [{ id: "path:3", location: "path", name: "3", kind: "int", reflected: "json" }],
      filters: [],
      summary: "Numeric order ids.",
      sets: [
        {
          id: "S1",
          point: "path:3",
          location: "path",
          name: "3",
          goal: "Read other users' orders",
          technique: "intruder",
          encoding: "none",
          payloads: [
            { value: "1", purpose: "alice" },
            { value: "3", purpose: "carol" },
          ],
          oracle: { type: "status", value: "200", explanation: "200 means readable" },
          matchText: "owner",
        },
      ],
      removed: [{ value: "1; DROP TABLE", reason: "destructive" }],
      agent,
      generatedAt: "2026-12-17T00:00:00Z",
    };
    agentsApi.fetchAgents.mockResolvedValue(state({ payloads: [analysis] }));
    agentsApi.runAgents.mockResolvedValue({
      job: { id: "j4", stage: "payloads", status: "running", startedAt: "", log: [] },
    });
    trafficApi.fetchTrafficDetail.mockResolvedValue({
      method: "GET",
      url: "https://shop.test/api/orders/2?view=full",
      headers: { Host: "shop.test", Authorization: "Bearer a" },
      body: "",
    });
    render(<AgentsView />);
    fireEvent.click(await screen.findByRole("button", { name: /IDOR on orders/ }));
    fireEvent.click(screen.getByRole("button", { name: /Generate payloads/ }));
    await waitFor(() =>
      expect(agentsApi.runAgents).toHaveBeenCalledWith("w1", "payloads", [], "TC-001"),
    );

    fireEvent.mouseDown(screen.getByRole("tab", { name: /Payloads/ }));
    expect(await screen.findByText("Read other users' orders")).toBeTruthy();
    expect(screen.getByText(/1 unsafe payload removed/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Send to Intruder/ }));
    await waitFor(() => expect(intruder.update).toHaveBeenCalled());
    const config = intruder.update.mock.calls[0]![0];
    expect(config.request.url).toBe("https://shop.test/api/orders/§2§?view=full");
    expect(config.request.headers).toEqual({ Authorization: "Bearer a" });
    expect(config.source).toEqual({ kind: "list", values: ["1", "3"] });
    expect(config.matchText).toBe("owner");
    expect(navigate).toHaveBeenCalledWith({ to: "/intruder" });

    fireEvent.click(screen.getByRole("button", { name: /Open in Replay/ }));
    await waitFor(() => expect(inspector.setSessions).toHaveBeenCalled());
    const tabs = inspector.setSessions.mock.calls[0]![0]([]);
    expect(tabs.map((t: { request: { url: string } }) => t.request.url)).toEqual([
      "https://shop.test/api/orders/1?view=full",
      "https://shop.test/api/orders/3?view=full",
    ]);
  });

  it("creates, runs, customizes and deletes custom agents", async () => {
    const builtIn = {
      id: "planner",
      name: "Planner",
      builtin: true,
      provider: null,
      model: null,
      instructions: "",
    };
    const hunter = {
      id: "custom-1",
      name: "Logic hunter",
      builtin: false,
      provider: null,
      model: "big",
      instructions: "Find logic bugs",
      description: "Business logic",
      input: "testcase" as const,
      output: "markdown" as const,
    };
    agentsApi.fetchAgents.mockResolvedValue(
      state({
        outputs: [
          {
            id: "o1",
            agentId: "custom-1",
            agentName: "Logic hunter",
            target: "TC-001 IDOR on orders",
            title: "Coupon logic review",
            markdown: "## Findings\nCoupons can be stacked.",
            agent,
            generatedAt: "2026-12-17T00:00:00Z",
          },
        ],
      }),
    );
    agentsApi.fetchAgentDefinitions.mockResolvedValue([builtIn]);
    agentsApi.createAgent.mockResolvedValue({ agents: [builtIn, hunter], created: "custom-1" });
    agentsApi.updateAgent.mockResolvedValue({
      agents: [{ ...builtIn, instructions: "GraphQL only" }, hunter],
    });
    agentsApi.deleteAgent.mockResolvedValue({ agents: [builtIn] });
    agentsApi.runAgents.mockResolvedValue({
      job: { id: "j5", stage: "custom", status: "running", startedAt: "", log: [] },
    });
    render(<AgentsView />);
    fireEvent.mouseDown(await screen.findByRole("tab", { name: /Custom agents/ }));
    expect(await screen.findByText("No custom agents yet.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Coupon logic review/ }));
    expect(screen.getByText("Coupons can be stacked.")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /New agent/ }));
    const form = screen.getByRole("form", { name: "New agent" });
    fireEvent.change(within(form).getByLabelText("Agent name"), {
      target: { value: "Logic hunter" },
    });
    fireEvent.change(within(form).getByLabelText("Agent input"), {
      target: { value: "plan" },
    });
    expect(
      (within(form).getByRole("option", { name: "Payload sets" }) as HTMLOptionElement).disabled,
    ).toBe(true);
    fireEvent.change(within(form).getByLabelText("Agent input"), {
      target: { value: "testcase" },
    });
    fireEvent.change(within(form).getByLabelText("Agent instructions"), {
      target: { value: "Find logic bugs" },
    });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(agentsApi.createAgent).toHaveBeenCalledWith({
        name: "Logic hunter",
        description: "",
        input: "testcase",
        output: "markdown",
        instructions: "Find logic bugs",
      }),
    );

    const run = await screen.findByRole("button", { name: /Run Logic hunter/ });
    expect(run).toHaveProperty("disabled", true);
    fireEvent.change(screen.getByLabelText("Testcase for Logic hunter"), {
      target: { value: "TC-001" },
    });
    fireEvent.click(run);
    await waitFor(() =>
      expect(agentsApi.runAgents).toHaveBeenCalledWith("w1", "custom", [], "TC-001", "custom-1"),
    );

    fireEvent.click(screen.getByRole("button", { name: "Customize Planner" }));
    fireEvent.change(screen.getByLabelText("Agent instructions"), {
      target: { value: "GraphQL only" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(agentsApi.updateAgent).toHaveBeenCalledWith("planner", {
        instructions: "GraphQL only",
      }),
    );

    vi.spyOn(window, "confirm").mockReturnValue(true);
    fireEvent.click(await screen.findByRole("button", { name: "Delete Logic hunter" }));
    await waitFor(() => expect(agentsApi.deleteAgent).toHaveBeenCalledWith("custom-1"));
    expect(await screen.findByText("No custom agents yet.")).toBeTruthy();
  });

  it("formats a report the way HackerOne's form takes it", () => {
    const text = reportText(report);
    expect(text.startsWith("# IDOR exposes other users' orders\n")).toBe(true);
    expect(text).toContain("**Asset:** https://shop.test");
    expect(text).toContain(
      "**Weakness:** CWE-639: Authorization Bypass Through User-Controlled Key",
    );
    expect(text).toContain("**Severity:** High (6.5)");
    expect(text).toContain("**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`");
    expect(text.indexOf("## Summary")).toBeLessThan(text.indexOf("## Impact"));
  });
});
