import { beforeEach, describe, expect, it, vi } from "vitest";

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api-auth", () => ({ authorizedFetch: fetchMock }));
vi.mock("@/lib/intruder-api", () => ({
  fetchIntruderRuns: vi.fn(async () => ({ data: [], has_more: false })),
  fetchIntruderResults: vi.fn(async () => ({ data: [], total: 0, has_more: false })),
  deleteIntruderRun: vi.fn(async () => undefined),
}));
vi.mock("@/lib/flows-api", () => ({
  fetchFlowRuns: vi.fn(async () => ({ data: [], has_more: false })),
}));
vi.mock("@/lib/security-api", () => ({
  fetchMatrixRuns: vi.fn(async () => ({ data: [], has_more: false })),
  fetchMatrixRun: vi.fn(async () => undefined),
}));

import {
  runApprovedAction,
  runFeatureTool,
  type FeatureAccess,
  type PendingAction,
} from "@/lib/ai-feature-tools";
import type { ToolContext } from "@/lib/ai-tools";
import { newIntruderConfig, type IntruderConfig } from "@/lib/intruder";
import type { FlowDocument } from "@/lib/flows";
import { readStoredGraphqlDraft, writeStoredGraphqlDraft } from "@/lib/graphql/request";
import type { HeldItem } from "@/lib/api";
import type { Traffic } from "@/lib/traffic";
import { deleteIntruderRun } from "@/lib/intruder-api";

const row = (id: number, url: string, extra: Partial<Traffic> = {}): Traffic => ({
  id,
  apiId: `t${id}`,
  method: "GET",
  url,
  headers: { Authorization: "Bearer real-token", Accept: "*/*", host: "api.example.com" },
  body: "",
  status: 200,
  statusText: "OK",
  duration: 1,
  size: 2,
  timestamp: "2026-12-08T00:00:00Z",
  responseHeaders: {},
  responseBody: "{}",
  ...extra,
});

const held: HeldItem = {
  id: "h1",
  phase: "request",
  created_at: "",
  scheme: "https",
  host: "api.example.com",
  url: "https://api.example.com/cart",
  method: "POST",
  path: "/cart",
  status: null,
  headers: [
    ["Cookie", "sid=real"],
    ["Content-Type", "application/json"],
  ],
  body: '{"qty":1}',
  body_size: 9,
  body_editable: true,
};

function setup() {
  let config: IntruderConfig = newIntruderConfig();
  let flows: FlowDocument = { flows: [], active: null };
  const intruder = {
    workspace: "w1",
    ready: true,
    get config() {
      return config;
    },
    update: vi.fn((next: IntruderConfig) => (config = next)),
    active: false,
    run: null,
    localRuns: [],
    getLocalResults: () => [],
    start: vi.fn(async () => undefined),
  };
  const flowAccess = {
    workspace: "w1",
    ready: true,
    get document() {
      return flows;
    },
    update: vi.fn((next: FlowDocument) => (flows = next)),
    activeRun: null,
    localRuns: [],
    start: vi.fn(),
  };
  const matrix = { workspace: "w1", run: null, localRuns: [], busy: false, start: vi.fn() };
  const intercept = {
    settings: { requests: false, responses: false },
    held: [held],
    set: vi.fn(async () => undefined),
    forward: vi.fn(),
    drop: vi.fn(),
  };
  const scope = { domains: ["example.com"], enabled: false, update: vi.fn(async () => undefined) };
  const features: FeatureAccess = {
    intruder,
    flows: flowAccess,
    matrix,
    intercept,
    scope,
    websocketWorkspace: "w1",
    closeReplayTab: vi.fn(),
  };
  const added: {
    name: string;
    request: Traffic | ToolContext["sessions"][number]["request"];
    extra?: unknown;
  }[] = [];
  const context: ToolContext = {
    traffic: [
      row(1, "https://api.example.com/orders/1001"),
      row(2, "https://api.example.com/graphql", {
        method: "POST",
        body: '{"query":"{ me { id } }"}',
        headers: { Authorization: "Bearer real-token", "Content-Type": "application/json" },
      }),
    ],
    sessions: [
      {
        id: 7,
        name: "orders",
        request: { method: "GET", url: "https://api.example.com/orders/1", headers: {}, body: "" },
      },
      {
        id: 8,
        name: "admin",
        request: { method: "GET", url: "https://api.example.com/admin", headers: {}, body: "" },
      },
    ],
    details: async (r) => r,
    workspace: "w1",
    localRuns: [],
    redact: true,
    profiles: {
      document: {
        version: 1,
        active: null,
        profiles: [
          {
            id: "p1",
            name: "Alice",
            origins: [],
            variables: {},
            headers: { Authorization: "x" },
            cookies: [],
          },
          { id: "p2", name: "Bob", origins: [], variables: {}, headers: {}, cookies: [] },
        ],
      } as never,
      update: vi.fn(),
    },
    addReplayTab: (name, request, extra) => {
      added.push({ name, request, extra });
      return 99;
    },
    features,
  };
  return {
    context,
    intruder,
    flowAccess,
    matrix,
    intercept,
    scope,
    features,
    added,
    config: () => config,
    flows: () => flows,
  };
}

const run = async (name: string, args: Record<string, unknown>, context: ToolContext) =>
  (await runFeatureTool(name, args, context))!;

beforeEach(() => {
  fetchMock.mockReset();
  sessionStorage.clear();
});

describe("AI Intruder tools", () => {
  it("builds an attack from a captured request and only starts it after approval", async () => {
    const t = setup();
    const out = await run(
      "set_intruder",
      {
        from_history_id: "t1",
        url: "https://api.example.com/orders/§1001§",
        payloads: ["1001", "1002", "1003"],
        rate: 2,
      },
      t.context,
    );
    expect(out.result).toMatchObject({
      status: "saved_not_started",
      requests_planned: 3,
      payload_positions: 1,
    });
    expect(t.config().request.headers).toEqual({
      Authorization: "Bearer real-token",
      Accept: "*/*",
    });
    expect(t.config().rate).toBe(2);
    const shown = JSON.stringify((await run("get_intruder", {}, t.context)).result);
    expect(shown).not.toContain("real-token");
    const proposal = await run("propose_intruder_attack", { reason: "IDOR" }, t.context);
    expect(proposal.action).toMatchObject({ kind: "start_intruder", confirm: "Start attack" });
    expect(t.intruder.start).not.toHaveBeenCalled();
    await runApprovedAction(proposal.action!, t.context);
    expect(t.intruder.start).toHaveBeenCalledTimes(1);
  });

  it("refuses to propose an attack without exactly one position", async () => {
    const t = setup();
    await run("set_intruder", { from_history_id: "t1", payloads: ["a"] }, t.context);
    expect(
      (await run("propose_intruder_attack", { reason: "x" }, t.context)).result,
    ).toHaveProperty("error");
    expect((await run("set_intruder", { concurrency: 50 }, t.context)).result).toHaveProperty(
      "error",
    );
  });
});

describe("AI Flow tools", () => {
  it("creates, edits and runs a flow with real credentials kept behind placeholders", async () => {
    const t = setup();
    const created = await run(
      "save_flow",
      {
        name: "Login then order",
        steps: [
          {
            name: "Order",
            from_history_id: "t1",
            expected_status: "200",
            extractors: [{ variable: "orderId", source: "json", path: "id" }],
          },
          { name: "Cancel", method: "DELETE", url: "https://api.example.com/orders/{{orderId}}" },
        ],
      },
      t.context,
    );
    expect(created.result).toMatchObject({ status: "created_not_run" });
    const flow = t.flows().flows[0]!;
    expect(flow.steps[0]!.request.headers["Authorization"]).toBe("Bearer real-token");
    expect(flow.steps[0]!.extractors).toEqual([
      { variable: "orderId", source: "json", path: "id" },
    ]);
    expect(flow.steps[1]!.request.url).toBe("https://api.example.com/orders/{{orderId}}");
    const read = JSON.stringify((await run("list_flows", { flow_id: flow.id }, t.context)).result);
    expect(read).not.toContain("real-token");
    await run(
      "save_flow",
      {
        flow_id: flow.id,
        steps: [
          {
            step_id: flow.steps[0]!.id,
            headers: { Authorization: "<hidden, 17 characters>", "X-Test": "1" },
          },
        ],
      },
      t.context,
    );
    expect(t.flows().flows[0]!.steps).toHaveLength(1);
    expect(t.flows().flows[0]!.steps[0]!.request.headers).toMatchObject({
      Authorization: "Bearer real-token",
      "X-Test": "1",
    });
    const proposal = await run("propose_flow_run", { flow_id: flow.id }, t.context);
    expect(t.flowAccess.start).not.toHaveBeenCalled();
    await runApprovedAction(proposal.action!, t.context);
    expect(t.flowAccess.start).toHaveBeenCalledWith(expect.objectContaining({ id: flow.id }));
    const remove = await run("propose_delete", { kind: "flow", id: flow.id }, t.context);
    expect(remove.action).toMatchObject({ kind: "delete", danger: true });
    expect(t.flows().flows).toHaveLength(1);
    await runApprovedAction(remove.action!, t.context);
    expect(t.flows().flows).toHaveLength(0);
  });

  it("rejects invalid status expectations", async () => {
    const t = setup();
    expect(
      (
        await run(
          "save_flow",
          { name: "x", steps: [{ url: "https://a.example/", expected_status: "ok" }] },
          t.context,
        )
      ).result,
    ).toHaveProperty("error");
  });
});

describe("AI GraphQL tools", () => {
  it("copies a captured operation, hides credentials and drops them when the endpoint moves", async () => {
    const t = setup();
    const dispatched = vi.fn();
    window.addEventListener("slurp-graphql-draft-changed", dispatched);
    await run("set_graphql", { from_history_id: "t2", variables: '{"a":1}' }, t.context);
    expect(readStoredGraphqlDraft()).toMatchObject({
      endpoint: "https://api.example.com/graphql",
      query: "{ me { id } }",
      headers: "Authorization: Bearer real-token",
    });
    expect(dispatched).toHaveBeenCalled();
    expect(JSON.stringify((await run("get_graphql", {}, t.context)).result)).not.toContain(
      "real-token",
    );
    await run(
      "set_graphql",
      { headers: { Authorization: "<hidden, 17 characters>" }, query: "{ users { id } }" },
      t.context,
    );
    expect(readStoredGraphqlDraft().headers).toBe("Authorization: Bearer real-token");
    await run("set_graphql", { endpoint: "https://other.example/graphql" }, t.context);
    expect(readStoredGraphqlDraft().headers).toBe("");
    expect((await run("set_graphql", { variables: "[1]" }, t.context)).result).toHaveProperty(
      "error",
    );
    writeStoredGraphqlDraft({
      endpoint: "",
      headers: "",
      query: "",
      variables: "",
      operationName: "",
    });
  });
});

describe("AI Authorization Matrix tools", () => {
  it("plans a matrix from Replay tabs and profiles and starts it on approval", async () => {
    const t = setup();
    expect(
      (await run("propose_matrix_run", { replay_tab_ids: [7], profiles: ["Nobody"] }, t.context))
        .result,
    ).toHaveProperty("error");
    const proposal = await run(
      "propose_matrix_run",
      {
        replay_tab_ids: [7, 8],
        profiles: ["alice", "Bob"],
        include_anonymous: true,
        expectations: [{ replay_tab_id: 8, profile: "Bob", expect: "deny" }],
      },
      t.context,
    );
    expect(proposal.result).toMatchObject({ status: "proposed", requests: 6 });
    expect(t.matrix.start).not.toHaveBeenCalled();
    await runApprovedAction(proposal.action!, t.context);
    expect(t.matrix.start).toHaveBeenCalledWith(
      expect.objectContaining({
        requests: [expect.objectContaining({ id: "7" }), expect.objectContaining({ id: "8" })],
        identities: [
          { id: "p1", name: "Alice" },
          { id: "p2", name: "Bob" },
          { id: "@anonymous", name: "Anonymous (no profile credentials)" },
        ],
        baselineId: "p1",
        expectations: { "8:p2": "deny" },
        stripHeaders: ["Authorization"],
      }),
    );
  });
});

describe("AI Intercept and Scope tools", () => {
  it("shows held traffic redacted and forwards an edit only after approval", async () => {
    const t = setup();
    const shown = JSON.stringify((await run("get_proxy_controls", {}, t.context)).result);
    expect(shown).not.toContain("sid=real");
    expect(shown).toContain('"example.com"');
    const proposal = await run(
      "propose_held_action",
      {
        held_id: "h1",
        action: "forward",
        body: '{"qty":-1}',
        headers: { Cookie: "<hidden, 8 characters>", "X-A": "1" },
      },
      t.context,
    );
    expect(t.intercept.forward).not.toHaveBeenCalled();
    await runApprovedAction(proposal.action!, t.context);
    expect(t.intercept.forward).toHaveBeenCalledWith("h1", {
      headers: [
        ["Cookie", "sid=real"],
        ["Content-Type", "application/json"],
        ["X-A", "1"],
      ],
      body: '{"qty":-1}',
    });
    const drop = await run("propose_held_action", { held_id: "h1", action: "drop" }, t.context);
    await runApprovedAction(drop.action!, t.context);
    expect(t.intercept.drop).toHaveBeenCalledWith("h1");
    expect(
      (await run("propose_held_action", { held_id: "nope", action: "drop" }, t.context)).result,
    ).toHaveProperty("error");
  });

  it("switches interception and edits the scope", async () => {
    const t = setup();
    await run("set_intercept", { requests: true }, t.context);
    expect(t.intercept.set).toHaveBeenCalledWith({ requests: true });
    const out = await run(
      "set_scope",
      { add: ["https://api.test.com/x", "*.cdn.net"], remove: ["example.com"], enabled: true },
      t.context,
    );
    expect(t.scope.update).toHaveBeenCalledWith(["api.test.com", "*.cdn.net"], true);
    expect(out.result).toMatchObject({ before: { enabled: false, domains: ["example.com"] } });
    expect((await run("set_scope", { domains: ["bad domain!"] }, t.context)).result).toHaveProperty(
      "error",
    );
  });
});

describe("AI WebSocket tools", () => {
  it("lists connections, reads messages and opens a WebSocket Replay tab", async () => {
    const t = setup();
    const connection = {
      id: "c1",
      url: "wss://chat.example.com/socket",
      host: "chat.example.com",
      opened_at: "",
      closed_at: null,
      error: null,
      frames: 2,
      request: {
        method: "GET",
        url: "https://chat.example.com/socket",
        headers: { Upgrade: "websocket" },
        body: "",
      },
    };
    fetchMock.mockImplementation(async (url: string) => ({
      ok: true,
      json: async () =>
        url.includes("/frames")
          ? [
              {
                id: 5,
                direction: "client",
                timestamp: "",
                opcode: 1,
                size: 5,
                text: "hello",
                hex: "",
                truncated: false,
                compressed: false,
              },
            ]
          : [connection],
    }));
    expect((await run("list_websockets", { search: "chat" }, t.context)).result).toMatchObject({
      total: 1,
      connections: [{ connection_id: "c1" }],
    });
    expect(fetchMock.mock.calls[0]![0]).toContain("workspace=w1");
    expect(
      (await run("get_websocket_messages", { connection_id: "c1" }, t.context)).result,
    ).toMatchObject({ messages: [{ id: 5, type: "text", text: "hello" }], next_after: 5 });
    const tab = await run(
      "create_websocket_replay_tab",
      { connection_id: "c1", message: '{"type":"ping"}' },
      t.context,
    );
    expect(t.added[0]).toMatchObject({
      name: "/socket",
      request: { url: "wss://chat.example.com/socket", body: '{"type":"ping"}' },
      extra: { wsKind: "text" },
    });
    expect(tab.replayTab).toMatchObject({ tabId: 99 });
  });
});

describe("AI delete proposals", () => {
  it("asks before deleting Intruder runs and Replay tabs", async () => {
    const t = setup();
    const runDelete = await run("propose_delete", { kind: "intruder_run", id: "r1" }, t.context);
    expect(deleteIntruderRun).not.toHaveBeenCalled();
    await runApprovedAction(runDelete.action!, t.context);
    expect(deleteIntruderRun).toHaveBeenCalledWith("w1", "r1");
    const tab = await run("propose_delete", { kind: "replay_tab", id: "8" }, t.context);
    await runApprovedAction(tab.action as PendingAction, t.context);
    expect(t.features.closeReplayTab).toHaveBeenCalledWith(8);
    expect(
      (await run("propose_delete", { kind: "everything", id: "x" }, t.context)).result,
    ).toHaveProperty("error");
  });
});
