// AI Chat tools for Intruder, Flows, GraphQL, Authorization Matrix, Intercept, Scope and WebSocket history.
//
// Rules shared by every tool here:
// - Reading and editing configuration happens directly.
// - Anything that sends traffic (starting an attack, flow or matrix, forwarding a held request) or
//   deletes saved work only returns a PendingAction. The user sees a card and clicks to run it.
// - Credentials are shown to the model only when redaction is off, and a redacted placeholder the
//   model echoes back never replaces the real value.
import type { HttpRequest } from "@/lib/traffic";
import { AGENT_TOOLS, approveFromChat, runAgentTool } from "./ai-agent-tools";
import {
  HEADER_NAME,
  HIDDEN_VALUE,
  SECRET_HEADERS,
  clampLimit,
  cut,
  draftRequest,
  findHistory,
  findReplay,
  redactHeaders,
  text,
  type AiTool,
  type ToolContext,
} from "@/lib/ai-tools";
import {
  newIntruderConfig,
  positionCount,
  sourceCount,
  validateIntruderConfig,
  type IntruderConfig,
  type IntruderResult,
  type IntruderResultSummary,
  type IntruderRun,
  type PayloadEncoding,
} from "@/lib/intruder";
import { deleteIntruderRun, fetchIntruderResults, fetchIntruderRuns } from "@/lib/intruder-api";
import {
  newFlow,
  newFlowStep,
  validateFlow,
  validateFlowDocument,
  validStatusExpectation,
  type Flow,
  type FlowAssertion,
  type FlowDocument,
  type FlowExtractor,
  type FlowRun,
  type FlowStep,
} from "@/lib/flows";
import { fetchFlowRuns } from "@/lib/flows-api";
import { fetchMatrixRun, fetchMatrixRuns } from "@/lib/security-api";
import {
  cellKey,
  type MatrixExpectation,
  type MatrixPlan,
  type MatrixRun,
} from "@/lib/authorization-matrix";
import { defaultDiffOptions } from "@/lib/response-diff";
import {
  fromCapturedRequest,
  formatHeaderLines,
  parseHeaderLines,
  readStoredGraphqlDraft,
  writeStoredGraphqlDraft,
} from "@/lib/graphql/request";
import type { HeaderPair, HeldItem, InterceptEdit, InterceptSettings } from "@/lib/api";
import { API_BASE } from "@/lib/api";
import { authorizedFetch } from "@/lib/api-auth";
import { websocketRequest } from "@/lib/websocket-request";

// ── What the chat panel gives these tools ─────────────────────────────

export type IntruderAccess = {
  workspace: string | null;
  ready: boolean;
  config: IntruderConfig;
  update: (config: IntruderConfig) => void;
  active: boolean;
  run: IntruderRun | null;
  localRuns: IntruderRun[];
  getLocalResults: (id: string) => IntruderResult[];
  start: () => Promise<void>;
};
export type FlowsAccess = {
  workspace: string | null;
  ready: boolean;
  document: FlowDocument;
  update: (document: FlowDocument) => void;
  activeRun: FlowRun | null;
  localRuns: FlowRun[];
  start: (flow: Flow) => void;
};
export type MatrixAccess = {
  workspace: string | null;
  run: MatrixRun | null;
  localRuns: MatrixRun[];
  busy: boolean;
  start: (plan: MatrixPlan) => void;
};
export type InterceptAccess = {
  settings: InterceptSettings;
  held: HeldItem[];
  set: (update: Partial<InterceptSettings>) => Promise<void>;
  forward: (id: string, edit?: InterceptEdit) => unknown;
  drop: (id: string) => unknown;
};
export type ScopeAccess = {
  domains: string[];
  enabled: boolean;
  update: (domains: string[], enabled: boolean) => Promise<void>;
};
export type FeatureAccess = {
  intruder?: IntruderAccess | null;
  flows?: FlowsAccess | null;
  matrix?: MatrixAccess | null;
  intercept?: InterceptAccess | null;
  scope?: ScopeAccess | null;
  /** Workspace whose WebSocket history is shown ("" for all saved workspaces). */
  websocketWorkspace?: string;
  closeReplayTab?: (id: number) => void;
};

/** Something the user has to approve on a card before it runs. */
export type PendingAction = {
  kind:
    | "start_intruder"
    | "start_flow"
    | "start_matrix"
    | "forward_held"
    | "drop_held"
    | "delete"
    | "approve_agent";
  title: string;
  label: string;
  detail: string;
  warning?: string;
  confirm: string;
  danger?: boolean;
  payload: Record<string, unknown>;
};

type Outcome = { result: unknown; action?: PendingAction };

// ── Tool definitions ──────────────────────────────────────────────────

const requestFields = {
  method: { type: "string" },
  url: { type: "string", description: "Full http:// or https:// URL" },
  headers: { type: "object", description: "Headers to add or replace" },
  remove_headers: { type: "array", items: { type: "string" } },
  body: { type: "string" },
};

export const FEATURE_TOOLS: AiTool[] = [
  ...AGENT_TOOLS,
  {
    name: "get_intruder",
    description:
      "Read the Intruder attack configuration (request with §markers§, payloads, encoding, rate limits) and recent runs.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "set_intruder",
    description:
      "Create or change the Intruder attack configuration. Start from a captured request (from_history_id / from_replay_tab_id) or change the current one. " +
      'Mark exactly one payload position by wrapping its value in § characters, e.g. /orders/§1001§ or {"id":"§1§"}. Payloads are either a list or a number range. Nothing is sent.',
    parameters: {
      type: "object",
      properties: {
        from_history_id: { type: "string" },
        from_replay_tab_id: { type: "integer" },
        ...requestFields,
        payloads: {
          type: "array",
          items: { type: "string" },
          description: "Payload list (replaces the current source), up to 10,000",
        },
        numbers: {
          type: "object",
          description: "Number range instead of a list",
          properties: {
            from: { type: "integer" },
            to: { type: "integer" },
            step: { type: "integer" },
            pad: { type: "integer" },
          },
        },
        encoding: { type: "string", enum: ["none", "url", "base64", "hex", "html"] },
        match_text: { type: "string", description: "Mark responses that contain this text" },
        limit: { type: "integer", description: "Maximum requests, 1-100000" },
        start: { type: "integer", description: "Skip this many payloads" },
        concurrency: { type: "integer", description: "Parallel requests, 1-10" },
        rate: { type: "integer", description: "Requests per second, 1-100" },
        delay: { type: "integer", description: "Delay between requests in ms, 0-60000" },
      },
    },
  },
  {
    name: "get_intruder_results",
    description:
      "Summarize an Intruder run: status and size groups, matches, errors, and the unusual responses.",
    parameters: {
      type: "object",
      properties: {
        run_id: { type: "string", description: "Run id from get_intruder (default: latest)" },
      },
    },
  },
  {
    name: "propose_intruder_attack",
    description:
      "Ask the user to start the configured Intruder attack. The user sees a card with the request count and starts it.",
    parameters: {
      type: "object",
      properties: { reason: { type: "string" } },
      required: ["reason"],
    },
  },
  {
    name: "list_flows",
    description:
      "List Flows (multi-step request sequences) and recent runs. Give flow_id to read one flow with its steps.",
    parameters: { type: "object", properties: { flow_id: { type: "string" } } },
  },
  {
    name: "save_flow",
    description:
      "Create a flow, or change one (give flow_id). steps replaces the whole step list; to keep a step's request and change part of it, pass its step_id with only the fields to change. " +
      "Steps can copy a captured request (from_history_id / from_replay_tab_id). Use {{name}} for variables; extractors save values from responses into variables. Nothing is sent.",
    parameters: {
      type: "object",
      properties: {
        flow_id: { type: "string" },
        name: { type: "string" },
        variables: { type: "object", description: "Initial variables, name to value" },
        steps: {
          type: "array",
          items: {
            type: "object",
            properties: {
              step_id: { type: "string" },
              name: { type: "string" },
              enabled: { type: "boolean" },
              from_history_id: { type: "string" },
              from_replay_tab_id: { type: "integer" },
              ...requestFields,
              expected_status: { type: "string", description: "e.g. 2xx, 200, 401" },
              on_failure: { type: "string", enum: ["stop", "continue"] },
              extractors: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    variable: { type: "string" },
                    source: { type: "string", enum: ["json", "header", "text"] },
                    path: { type: "string" },
                  },
                },
              },
              assertions: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    path: { type: "string" },
                    operator: { type: "string", enum: ["exists", "equals", "contains"] },
                    expected: { type: "string" },
                  },
                },
              },
            },
          },
        },
      },
    },
  },
  {
    name: "propose_flow_run",
    description: "Ask the user to run a flow. The user sees a card and starts it.",
    parameters: {
      type: "object",
      properties: { flow_id: { type: "string" }, reason: { type: "string" } },
      required: ["flow_id"],
    },
  },
  {
    name: "get_graphql",
    description:
      "Read the GraphQL explorer draft: endpoint, headers, query, variables and operation name.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "set_graphql",
    description:
      "Fill the GraphQL explorer. Copy a captured GraphQL request with from_history_id, or set the fields directly; clear: true empties it first. The user sends it from the GraphQL page.",
    parameters: {
      type: "object",
      properties: {
        from_history_id: { type: "string" },
        clear: { type: "boolean" },
        endpoint: { type: "string" },
        query: { type: "string" },
        variables: { type: "string", description: "JSON object as text" },
        operation_name: { type: "string" },
        headers: { type: "object", description: "Headers to add or replace" },
        remove_headers: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "get_matrix",
    description:
      "List Authorization Matrix runs, or summarize one (run_id): each request against each profile, with status and allow/deny verdict.",
    parameters: { type: "object", properties: { run_id: { type: "string" } } },
  },
  {
    name: "propose_matrix_run",
    description:
      "Ask the user to run an Authorization Matrix: the given Replay tabs are sent once per profile to compare access. The user sees a card and starts it.",
    parameters: {
      type: "object",
      properties: {
        replay_tab_ids: { type: "array", items: { type: "integer" } },
        profiles: { type: "array", items: { type: "string" }, description: "Profile names or ids" },
        include_anonymous: {
          type: "boolean",
          description: "Also send without profile credentials",
        },
        baseline: { type: "string", description: "Profile name compared against (default: first)" },
        expectations: {
          type: "array",
          items: {
            type: "object",
            properties: {
              replay_tab_id: { type: "integer" },
              profile: { type: "string" },
              expect: { type: "string", enum: ["allow", "deny", "observe"] },
            },
          },
        },
        reason: { type: "string" },
      },
      required: ["replay_tab_ids", "profiles"],
    },
  },
  {
    name: "get_proxy_controls",
    description:
      "Read the Intercept switches, the requests and responses held for review, and the Scope (domains in scope and whether the filter is on).",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "set_intercept",
    description:
      "Turn interception of requests and/or responses on or off. Held traffic waits for the user while it is on.",
    parameters: {
      type: "object",
      properties: { requests: { type: "boolean" }, responses: { type: "boolean" } },
    },
  },
  {
    name: "propose_held_action",
    description:
      "Ask the user to forward (optionally edited) or drop a held request or response. The user sees the change on a card and confirms.",
    parameters: {
      type: "object",
      properties: {
        held_id: { type: "string" },
        action: { type: "string", enum: ["forward", "drop"] },
        method: { type: "string" },
        path: { type: "string", description: "New path and query, starting with /" },
        status: { type: "integer", description: "New status (held responses)" },
        headers: { type: "object", description: "Headers to add or replace" },
        remove_headers: { type: "array", items: { type: "string" } },
        body: { type: "string" },
        reason: { type: "string" },
      },
      required: ["held_id", "action"],
    },
  },
  {
    name: "set_scope",
    description:
      "Change the Scope: replace the domain list, add or remove domains, and turn the scope filter on or off.",
    parameters: {
      type: "object",
      properties: {
        domains: {
          type: "array",
          items: { type: "string" },
          description: "Replace the whole list",
        },
        add: { type: "array", items: { type: "string" } },
        remove: { type: "array", items: { type: "string" } },
        enabled: { type: "boolean" },
      },
    },
  },
  {
    name: "list_websockets",
    description:
      "List captured WebSocket connections (URL, frames, open/close time), newest first.",
    parameters: {
      type: "object",
      properties: { search: { type: "string" }, limit: { type: "integer" } },
    },
  },
  {
    name: "get_websocket_messages",
    description: "Read the messages of one WebSocket connection (direction, type, text).",
    parameters: {
      type: "object",
      properties: {
        connection_id: { type: "string" },
        after: { type: "integer", description: "Message id to continue after" },
        limit: { type: "integer" },
      },
      required: ["connection_id"],
    },
  },
  {
    name: "create_websocket_replay_tab",
    description:
      "Open a WebSocket Replay tab for a captured connection, optionally with a message to send. Nothing is sent until the user connects.",
    parameters: {
      type: "object",
      properties: {
        connection_id: { type: "string" },
        message: { type: "string" },
        name: { type: "string" },
      },
      required: ["connection_id"],
    },
  },
  {
    name: "propose_delete",
    description:
      "Ask the user to delete a flow, a flow step, an Intruder run or a Replay tab. The user confirms on a card.",
    parameters: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["flow", "flow_step", "intruder_run", "replay_tab"] },
        id: { type: "string", description: "Flow id, step id, run id or Replay tab id" },
        reason: { type: "string" },
      },
      required: ["kind", "id"],
    },
  },
];

// ── Helpers ───────────────────────────────────────────────────────────

const unavailable = (feature: string) => ({
  result: { error: `${feature} is not available here.` },
});
const intOr = (value: unknown, fallback: number) =>
  Number.isInteger(value) ? (value as number) : fallback;
const strings = (value: unknown, max = 200) =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string").slice(0, max) : [];

function shownRequest(request: HttpRequest, redact: boolean) {
  return {
    method: request.method,
    url: request.url,
    headers: redactHeaders(request.headers, redact),
    body: cut(request.body ?? ""),
  };
}

/** The request a tool starts from: a captured one, a Replay tab, or the given fallback. */
async function baseRequest(
  context: ToolContext,
  args: Record<string, unknown>,
  fallback: HttpRequest,
): Promise<HttpRequest | { error: string }> {
  const historyId = text(String(args["from_history_id"] ?? ""));
  if (historyId) {
    const row = findHistory(context, historyId);
    if (!row) return { error: `No History request has id ${historyId}. Use search_history first.` };
    const full = await context.details(row);
    const headers = Object.fromEntries(
      Object.entries(full.headers).filter(
        ([k]) => !/^(host|proxy-connection|content-length)$/i.test(k),
      ),
    );
    return { method: full.method, url: full.url, headers, body: full.body ?? "" };
  }
  const tabId = args["from_replay_tab_id"];
  if (tabId !== undefined && tabId !== null && tabId !== "") {
    const tab = findReplay(context, Number(tabId));
    if (!tab) return { error: `No Replay tab has id ${String(tabId)}.` };
    return { ...tab.request, headers: { ...tab.request.headers } };
  }
  return fallback;
}

/** Applies header changes to ordered header pairs, keeping real values behind redacted placeholders. */
function editPairs(
  pairs: HeaderPair[],
  args: Record<string, unknown>,
): HeaderPair[] | { error: string } {
  let out = pairs.map(([n, v]) => [n, v] as HeaderPair);
  const remove = new Set(strings(args["remove_headers"], 50).map((n) => n.toLowerCase()));
  out = out.filter(([n]) => !remove.has(n.toLowerCase()));
  const raw =
    args["headers"] && typeof args["headers"] === "object" && !Array.isArray(args["headers"])
      ? (args["headers"] as Record<string, unknown>)
      : {};
  for (const [name, value] of Object.entries(raw).slice(0, 100)) {
    if (!HEADER_NAME.test(name) || (typeof value !== "string" && typeof value !== "number"))
      continue;
    const next = String(value).slice(0, 8000);
    if (/[\r\n\0]/.test(next)) return { error: `Header ${name} contains a line break.` };
    if (HIDDEN_VALUE.test(next.trim())) continue;
    const index = out.findIndex(([n]) => n.toLowerCase() === name.toLowerCase());
    if (index >= 0) out[index] = [out[index]![0], next];
    else out.push([name, next]);
  }
  return out;
}

const redactPairs = (pairs: HeaderPair[], redact: boolean): HeaderPair[] =>
  pairs.map(([n, v]) => [
    n,
    redact && SECRET_HEADERS.test(n) ? `<hidden, ${v.length} characters>` : v,
  ]);

// ── Intruder ──────────────────────────────────────────────────────────

const runSummary = (run: IntruderRun) => ({
  run_id: run.id,
  status: run.status,
  started: run.startedAt,
  requests: run.count,
  completed: run.completed,
  message: run.message,
});

async function getIntruder(context: ToolContext): Promise<Outcome> {
  const intruder = context.features?.intruder;
  if (!intruder) return unavailable("Intruder");
  const config = intruder.config;
  let positions: number | string;
  try {
    positions = positionCount(config.request);
  } catch (error) {
    positions = error instanceof Error ? error.message : "invalid";
  }
  const saved = intruder.workspace
    ? await fetchIntruderRuns(intruder.workspace).catch(() => null)
    : null;
  const runs = new Map<string, unknown>();
  for (const run of intruder.localRuns) runs.set(run.id, runSummary(run));
  for (const run of saved?.data ?? [])
    if (!runs.has(run.id))
      runs.set(run.id, {
        run_id: run.id,
        status: run.status,
        started: run.startedAt,
        requests: run.count,
        completed: run.completed,
      });
  return {
    result: {
      request: shownRequest(config.request, context.redact),
      payload_positions: positions,
      payloads:
        config.source.kind === "list"
          ? {
              kind: "list",
              count: config.source.values.length,
              first: config.source.values.slice(0, 20),
            }
          : config.source.kind === "numbers"
            ? { ...config.source, count: sourceCount(config.source) }
            : { kind: "file", name: config.source.name, count: config.source.count },
      encoding: config.encoding,
      match_text: config.matchText,
      start: config.start,
      limit: config.limit,
      concurrency: config.concurrency,
      rate_per_second: config.rate,
      delay_ms: config.delay,
      running: intruder.active ? runSummary(intruder.run!) : null,
      runs: [...runs.values()].slice(0, 10),
    },
  };
}

async function setIntruder(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const intruder = context.features?.intruder;
  if (!intruder) return unavailable("Intruder");
  if (!intruder.ready) return { result: { error: "Intruder is still loading." } };
  if (intruder.active)
    return {
      result: { error: "An Intruder run is active; wait for it or ask the user to stop it." },
    };
  const current = intruder.config ?? newIntruderConfig();
  const base = await baseRequest(context, args, current.request);
  if ("error" in base) return { result: base };
  const draft = draftRequest(base, args);
  if ("error" in draft) return { result: draft };
  const next: IntruderConfig = structuredClone({ ...current, request: draft.request });
  const changes = [...draft.changes];
  if (base !== current.request) changes.unshift("request copied");
  if (args["payloads"] !== undefined) {
    const values = strings(args["payloads"], 10_000);
    next.source = { kind: "list", values };
    changes.push(`${values.length} payloads`);
  } else if (args["numbers"] && typeof args["numbers"] === "object") {
    const n = args["numbers"] as Record<string, unknown>;
    next.source = {
      kind: "numbers",
      from: String(intOr(n["from"], 1)),
      to: String(intOr(n["to"], 10)),
      step: String(intOr(n["step"], 1) || 1),
      pad: intOr(n["pad"], 0),
    };
    changes.push(`numbers ${next.source.from}-${next.source.to}`);
  }
  if (args["encoding"] !== undefined)
    next.encoding = (
      ["none", "url", "base64", "hex", "html"].includes(String(args["encoding"]))
        ? args["encoding"]
        : "none"
    ) as PayloadEncoding;
  if (typeof args["match_text"] === "string") next.matchText = args["match_text"];
  for (const [arg, key] of [
    ["limit", "limit"],
    ["start", "start"],
    ["concurrency", "concurrency"],
    ["rate", "rate"],
    ["delay", "delay"],
  ] as const)
    if (args[arg] !== undefined) next[key] = intOr(args[arg], next[key]);
  let count: number;
  try {
    count = validateIntruderConfig(next, false);
  } catch (error) {
    return {
      result: { error: error instanceof Error ? error.message : "Invalid Intruder configuration." },
    };
  }
  intruder.update(next);
  let positions = 0;
  try {
    positions = positionCount(next.request);
  } catch {
    /* reported below */
  }
  return {
    result: {
      status: "saved_not_started",
      requests_planned: count,
      payload_positions: positions,
      changes,
      ...(positions !== 1 && {
        warning: "Mark exactly one payload position with §value§ before the attack can start.",
      }),
    },
  };
}

async function intruderResults(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<Outcome> {
  const intruder = context.features?.intruder;
  if (!intruder) return unavailable("Intruder");
  const id = text(args["run_id"]) || intruder.run?.id || intruder.localRuns[0]?.id || "";
  if (!id) return { result: { error: "No Intruder run yet." } };
  let rows: IntruderResultSummary[] = intruder.getLocalResults(id);
  if (!rows.length && intruder.workspace) {
    const page = await fetchIntruderResults(intruder.workspace, id, {
      offset: 0,
      q: "",
      status: 0,
      matched: false,
      errors: false,
      sort: "index",
      descending: false,
    }).catch(() => null);
    rows = page?.data ?? [];
  }
  if (!rows.length) return { result: { error: "No results are available for this run." } };
  const groups = new Map<string, number>();
  for (const r of rows) {
    const key = `${r.status ?? "error"} / ${r.size} B`;
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  const common = [...groups.entries()].sort((a, b) => b[1] - a[1]);
  const usual = common[0]?.[0];
  const unusual = rows
    .filter((r) => `${r.status ?? "error"} / ${r.size} B` !== usual || r.matched || r.error)
    .slice(0, 30);
  return {
    result: {
      run_id: id,
      results: rows.length,
      groups: common.slice(0, 15).map(([key, count]) => ({ status_and_size: key, count })),
      matched: rows.filter((r) => r.matched).length,
      errors: rows.filter((r) => r.error).length,
      unusual: unusual.map((r) => ({
        index: r.index,
        payload: r.payload.slice(0, 200),
        status: r.status,
        size: r.size,
        ms: r.duration,
        matched: Boolean(r.matched),
        ...(r.error && { error: r.error }),
      })),
    },
  };
}

function proposeIntruder(context: ToolContext, args: Record<string, unknown>): Outcome {
  const intruder = context.features?.intruder;
  if (!intruder) return unavailable("Intruder");
  let count: number;
  try {
    count = validateIntruderConfig(intruder.config);
  } catch (error) {
    return {
      result: { error: error instanceof Error ? error.message : "Invalid Intruder configuration." },
    };
  }
  const { request } = intruder.config;
  return {
    result: {
      status: "proposed",
      requests: count,
      note: "The user decides whether to start the attack. It has not run.",
    },
    action: {
      kind: "start_intruder",
      title: "Start Intruder attack",
      label: `${request.method} ${request.url}`,
      detail:
        `${count} requests · ${intruder.config.concurrency} at a time · up to ${intruder.config.rate}/s. ${text(args["reason"]).slice(0, 300)}`.trim(),
      warning: "Sends every payload to this target. Only attack systems you are allowed to test.",
      confirm: "Start attack",
      payload: {},
    },
  };
}

// ── Flows ─────────────────────────────────────────────────────────────

function describeStep(step: FlowStep, redact: boolean) {
  return {
    step_id: step.id,
    name: step.name,
    enabled: step.enabled,
    request: shownRequest(step.request, redact),
    expected_status: step.expectedStatus,
    on_failure: step.onFailure,
    extractors: step.extractors,
    assertions: step.assertions,
    ...(step.afterResponse && { has_script: true }),
  };
}

async function listFlows(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const flows = context.features?.flows;
  if (!flows) return unavailable("Flows");
  const id = text(args["flow_id"]);
  if (id) {
    const flow = flows.document.flows.find((f) => f.id === id);
    if (!flow) return { result: { error: "No flow has this id." } };
    return {
      result: {
        flow_id: flow.id,
        name: flow.name,
        variables: Object.fromEntries(
          Object.entries(flow.variables).map(([k, v]) => [
            k,
            context.redact && /token|secret|pass|key|session|cookie/i.test(k)
              ? `<hidden, ${String(v).length} characters>`
              : v,
          ]),
        ),
        steps: flow.steps.map((s) => describeStep(s, context.redact)),
      },
    };
  }
  const saved = flows.workspace ? await fetchFlowRuns(flows.workspace).catch(() => null) : null;
  const runs = [
    ...flows.localRuns.map((r) => ({
      run_id: r.id,
      flow: r.flow.name,
      status: r.status,
      started: r.startedAt,
      message: r.message,
    })),
    ...(saved?.data ?? []).map((r) => ({
      run_id: r.id,
      flow: r.name,
      status: r.status,
      started: r.startedAt,
    })),
  ];
  return {
    result: {
      flows: flows.document.flows.map((f) => ({
        flow_id: f.id,
        name: f.name,
        steps: f.steps.length,
        first: f.steps[0] ? `${f.steps[0].request.method} ${f.steps[0].request.url}` : null,
      })),
      running: flows.activeRun
        ? {
            flow: flows.activeRun.flow.name,
            status: flows.activeRun.status,
            message: flows.activeRun.message,
          }
        : null,
      recent_runs: runs
        .filter((r, i) => runs.findIndex((o) => o.run_id === r.run_id) === i)
        .slice(0, 10),
    },
  };
}

async function saveFlow(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const flows = context.features?.flows;
  if (!flows) return unavailable("Flows");
  if (!flows.ready) return { result: { error: "Flows are still loading." } };
  const id = text(args["flow_id"]);
  const existing = id ? flows.document.flows.find((f) => f.id === id) : undefined;
  if (id && !existing) return { result: { error: "No flow has this id. Use list_flows." } };
  if (existing && flows.activeRun?.flow.id === existing.id)
    return { result: { error: "This flow is running; change it when the run ends." } };
  const flow: Flow = existing ? structuredClone(existing) : newFlow();
  const changes: string[] = [];
  const name = text(args["name"]).slice(0, 200);
  if (name && name !== flow.name) {
    flow.name = name;
    changes.push("name");
  }
  if (
    args["variables"] &&
    typeof args["variables"] === "object" &&
    !Array.isArray(args["variables"])
  ) {
    for (const [key, value] of Object.entries(args["variables"] as Record<string, unknown>)) {
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean")
        continue;
      if (typeof value === "string" && HIDDEN_VALUE.test(value.trim())) continue;
      flow.variables[key] = String(value);
    }
    changes.push("variables");
  }
  if (Array.isArray(args["steps"])) {
    const steps: FlowStep[] = [];
    for (const [index, raw] of (args["steps"] as unknown[]).slice(0, 50).entries()) {
      if (!raw || typeof raw !== "object") continue;
      const s = raw as Record<string, unknown>;
      const old = flow.steps.find((step) => step.id === text(s["step_id"]));
      const fallback = old?.request ?? { method: "GET", url: "", headers: {}, body: "" };
      const base = await baseRequest(context, s, fallback);
      if ("error" in base) return { result: { error: `Step ${index + 1}: ${base.error}` } };
      const draft = draftRequest(base, s);
      if ("error" in draft) return { result: { error: `Step ${index + 1}: ${draft.error}` } };
      const step: FlowStep = old
        ? { ...structuredClone(old), request: draft.request }
        : newFlowStep(draft.request, `Step ${index + 1}`);
      if (text(s["name"])) step.name = text(s["name"]).slice(0, 200);
      if (typeof s["enabled"] === "boolean") step.enabled = s["enabled"];
      if (typeof s["expected_status"] === "string") {
        if (!validStatusExpectation(s["expected_status"]))
          return {
            result: {
              error: `Step ${index + 1}: expected_status must look like 2xx, 200 or 200,201.`,
            },
          };
        step.expectedStatus = s["expected_status"];
      }
      if (s["on_failure"] === "stop" || s["on_failure"] === "continue")
        step.onFailure = s["on_failure"];
      if (Array.isArray(s["extractors"]))
        step.extractors = (s["extractors"] as Record<string, unknown>[])
          .slice(0, 20)
          .map((e): FlowExtractor => ({
            variable: text(e?.["variable"]),
            source: (["json", "header", "text"].includes(String(e?.["source"]))
              ? e["source"]
              : "json") as FlowExtractor["source"],
            path: text(e?.["path"]),
          }));
      if (Array.isArray(s["assertions"]))
        step.assertions = (s["assertions"] as Record<string, unknown>[])
          .slice(0, 20)
          .map((a): FlowAssertion => ({
            path: text(a?.["path"]),
            operator: (["exists", "equals", "contains"].includes(String(a?.["operator"]))
              ? a["operator"]
              : "exists") as FlowAssertion["operator"],
            expected: typeof a?.["expected"] === "string" ? a["expected"] : "",
          }));
      steps.push(step);
    }
    flow.steps = steps;
    changes.push(`${steps.length} steps`);
  }
  const document: FlowDocument = {
    flows: existing
      ? flows.document.flows.map((f) => (f.id === flow.id ? flow : f))
      : [...flows.document.flows, flow],
    active: existing ? flows.document.active : flow.id,
  };
  try {
    validateFlow(flow);
    validateFlowDocument(document);
  } catch (error) {
    return { result: { error: error instanceof Error ? error.message : "Invalid flow." } };
  }
  flows.update(document);
  return {
    result: {
      status: existing ? "updated_not_run" : "created_not_run",
      flow_id: flow.id,
      name: flow.name,
      steps: flow.steps.map((s) => ({ step_id: s.id, name: s.name })),
      changes,
    },
  };
}

function proposeFlowRun(context: ToolContext, args: Record<string, unknown>): Outcome {
  const flows = context.features?.flows;
  if (!flows) return unavailable("Flows");
  const flow = flows.document.flows.find((f) => f.id === text(args["flow_id"]));
  if (!flow) return { result: { error: "No flow has this id." } };
  const enabled = flow.steps.filter((s) => s.enabled);
  if (!enabled.length) return { result: { error: "The flow has no enabled steps." } };
  return {
    result: {
      status: "proposed",
      note: "The user decides whether to run the flow. It has not run.",
    },
    action: {
      kind: "start_flow",
      title: `Run flow “${flow.name}”`,
      label:
        enabled
          .map((s) => `${s.request.method} ${s.request.url}`)
          .slice(0, 4)
          .join(" → ") + (enabled.length > 4 ? " → …" : ""),
      detail:
        `${enabled.length} step${enabled.length === 1 ? "" : "s"}. ${text(args["reason"]).slice(0, 300)}`.trim(),
      warning: "Sends each step's request to its target in order.",
      confirm: "Run flow",
      payload: { flowId: flow.id },
    },
  };
}

// ── GraphQL ───────────────────────────────────────────────────────────

function getGraphql(context: ToolContext): Outcome {
  const draft = readStoredGraphqlDraft();
  const { headers } = parseHeaderLines(draft.headers);
  return {
    result: {
      endpoint: draft.endpoint,
      headers: redactHeaders(headers, context.redact),
      query: cut(draft.query),
      variables: cut(draft.variables),
      operation_name: draft.operationName,
    },
  };
}

async function setGraphql(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  let draft =
    args["clear"] === true
      ? { endpoint: "", headers: "", query: "", variables: "", operationName: "" }
      : readStoredGraphqlDraft();
  const changes: string[] = [];
  let headers = parseHeaderLines(draft.headers).headers;
  const historyId = text(String(args["from_history_id"] ?? ""));
  if (historyId) {
    const base = await baseRequest(
      context,
      { from_history_id: historyId },
      { method: "POST", url: "", headers: {}, body: "" },
    );
    if ("error" in base) return { result: base };
    const captured = fromCapturedRequest(base).draft;
    headers = captured.headers;
    draft = {
      endpoint: captured.endpoint,
      headers: "",
      query: captured.query ?? "",
      variables: captured.variables ?? "",
      operationName: captured.operationName ?? "",
    };
    changes.push("copied captured request");
  }
  if (args["endpoint"] !== undefined) {
    try {
      const url = new URL(text(args["endpoint"]));
      if (!/^https?:$/.test(url.protocol)) throw Error();
      if (draft.endpoint && new URL(draft.endpoint).origin !== url.origin)
        headers = Object.fromEntries(
          Object.entries(headers).filter(([k]) => !SECRET_HEADERS.test(k)),
        );
      draft.endpoint = url.toString();
      changes.push("endpoint");
    } catch {
      return { result: { error: "The endpoint must be a full http:// or https:// URL." } };
    }
  }
  for (const [arg, key] of [
    ["query", "query"],
    ["variables", "variables"],
    ["operation_name", "operationName"],
  ] as const)
    if (typeof args[arg] === "string") {
      if ((args[arg] as string).length > 200_000)
        return { result: { error: `${arg} is too long.` } };
      draft[key] = args[arg] as string;
      changes.push(arg);
    }
  if (draft.variables.trim()) {
    try {
      const parsed: unknown = JSON.parse(draft.variables);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw Error();
    } catch {
      return { result: { error: "variables must be a JSON object." } };
    }
  }
  const pairs = editPairs(Object.entries(headers), args);
  if ("error" in pairs) return { result: pairs };
  if (args["headers"] !== undefined || args["remove_headers"] !== undefined)
    changes.push("headers");
  draft.headers = formatHeaderLines(Object.fromEntries(pairs));
  writeStoredGraphqlDraft(draft);
  return {
    result: { status: "saved_not_sent", changes, note: "The user sends it from the GraphQL page." },
  };
}

// ── Authorization Matrix ──────────────────────────────────────────────

async function getMatrix(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const matrix = context.features?.matrix;
  if (!matrix) return unavailable("Authorization Matrix");
  const id = text(args["run_id"]);
  if (id) {
    let run = matrix.localRuns.find((r) => r.id === id);
    if (!run && matrix.workspace)
      run = await fetchMatrixRun(matrix.workspace, id).catch(() => undefined);
    if (!run) return { result: { error: "No matrix run has this id." } };
    const names = Object.fromEntries(run.identities.map((i) => [i.id, i.name]));
    return {
      result: {
        run_id: run.id,
        status: run.status,
        baseline: names[run.baselineId],
        cells: run.results.slice(0, 200).map((c) => ({
          request: run!.requests.find((r) => r.id === c.requestId)?.name ?? c.requestId,
          profile: names[c.profileId] ?? c.profileId,
          expect: c.expectation,
          status: c.response?.status ?? null,
          size: c.response?.responseBody?.length ?? null,
          ...(c.error && { error: c.error }),
        })),
      },
    };
  }
  const saved = matrix.workspace ? await fetchMatrixRuns(matrix.workspace).catch(() => null) : null;
  const list = new Map<string, unknown>();
  for (const r of matrix.localRuns)
    list.set(r.id, {
      run_id: r.id,
      status: r.status,
      started: r.startedAt,
      cells: r.results.length,
    });
  for (const r of saved?.data ?? [])
    if (!list.has(r.id))
      list.set(r.id, { run_id: r.id, status: r.status, started: r.startedAt, cells: r.cells });
  return { result: { running: matrix.busy, runs: [...list.values()].slice(0, 15) } };
}

function proposeMatrix(context: ToolContext, args: Record<string, unknown>): Outcome {
  const matrix = context.features?.matrix;
  if (!matrix) return unavailable("Authorization Matrix");
  if (!context.profiles) return { result: { error: "Profiles are not available here." } };
  const ids = (Array.isArray(args["replay_tab_ids"]) ? args["replay_tab_ids"] : [])
    .map(Number)
    .filter(Number.isInteger);
  const tabs = ids.map((id) => findReplay(context, id));
  if (!tabs.length || tabs.some((t) => !t))
    return { result: { error: "Give existing Replay tab ids (list_replay_tabs)." } };
  const all = context.profiles.document.profiles;
  const pick = (value: string) =>
    all.find((p) => p.id === value || p.name.toLowerCase() === value.toLowerCase());
  const wanted = strings(args["profiles"], 30);
  const profiles = wanted.map(pick);
  const missing = wanted.filter((_, i) => !profiles[i]);
  if (missing.length)
    return { result: { error: `Unknown profiles: ${missing.join(", ")}. Use list_profiles.` } };
  const identities = [
    ...(profiles as { id: string; name: string }[]).map((p) => ({ id: p.id, name: p.name })),
  ];
  if (args["include_anonymous"] === true)
    identities.push({ id: "@anonymous", name: "Anonymous (no profile credentials)" });
  if (identities.length < 2)
    return {
      result: {
        error:
          "Compare at least two identities (two profiles, or a profile and include_anonymous).",
      },
    };
  const baseline = text(args["baseline"])
    ? identities.find(
        (i) =>
          i.id === text(args["baseline"]) ||
          i.name.toLowerCase() === text(args["baseline"]).toLowerCase(),
      )
    : identities[0];
  if (!baseline) return { result: { error: "The baseline must be one of the chosen profiles." } };
  const expectations: Record<string, MatrixExpectation> = {};
  for (const e of Array.isArray(args["expectations"])
    ? (args["expectations"] as Record<string, unknown>[])
    : []) {
    const identity = identities.find(
      (i) =>
        i.id === text(e?.["profile"]) ||
        i.name.toLowerCase() === text(e?.["profile"]).toLowerCase(),
    );
    const expect = String(e?.["expect"]);
    if (
      identity &&
      ids.includes(Number(e?.["replay_tab_id"])) &&
      ["allow", "deny", "observe"].includes(expect)
    )
      expectations[cellKey(String(e["replay_tab_id"]), identity.id)] = expect as MatrixExpectation;
  }
  return {
    result: {
      status: "proposed",
      requests: tabs.length * identities.length,
      note: "The user decides whether to run the matrix. It has not run.",
    },
    action: {
      kind: "start_matrix",
      title: "Run Authorization Matrix",
      label:
        tabs
          .map((t) => `${t!.request.method} ${t!.request.url}`)
          .slice(0, 3)
          .join(" · ") + (tabs.length > 3 ? " · …" : ""),
      detail:
        `${tabs.length} request${tabs.length === 1 ? "" : "s"} × ${identities.map((i) => i.name).join(", ")} (baseline ${baseline.name}). ${text(args["reason"]).slice(0, 300)}`.trim(),
      warning: `Sends ${tabs.length * identities.length} requests, one per request and identity.`,
      confirm: "Run matrix",
      payload: { tabIds: ids, identities, baselineId: baseline.id, expectations },
    },
  };
}

// ── Intercept and Scope ───────────────────────────────────────────────

function getProxyControls(context: ToolContext): Outcome {
  const { intercept, scope } = context.features ?? {};
  if (!intercept && !scope) return unavailable("Intercept");
  return {
    result: {
      intercept: intercept
        ? { requests: intercept.settings.requests, responses: intercept.settings.responses }
        : null,
      held: (intercept?.held ?? []).slice(0, 30).map((h) => ({
        held_id: h.id,
        phase: h.phase,
        method: h.method,
        url: h.url,
        status: h.status,
        headers: redactPairs(h.headers, context.redact),
        body: h.body === null ? `<binary or large body, ${h.body_size} bytes>` : cut(h.body),
      })),
      scope: scope ? { enabled: scope.enabled, domains: scope.domains } : null,
    },
  };
}

async function setIntercept(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const intercept = context.features?.intercept;
  if (!intercept) return unavailable("Intercept");
  const update: Partial<InterceptSettings> = {};
  if (typeof args["requests"] === "boolean") update.requests = args["requests"];
  if (typeof args["responses"] === "boolean") update.responses = args["responses"];
  if (!Object.keys(update).length) return { result: { error: "Give requests and/or responses." } };
  const before = { ...intercept.settings };
  await intercept.set(update);
  return { result: { status: "updated", before, after: { ...before, ...update } } };
}

function proposeHeld(context: ToolContext, args: Record<string, unknown>): Outcome {
  const intercept = context.features?.intercept;
  if (!intercept) return unavailable("Intercept");
  const item = intercept.held.find((h) => h.id === text(args["held_id"]));
  if (!item) return { result: { error: "Nothing with this id is held. Use get_proxy_controls." } };
  if (args["action"] === "drop")
    return {
      result: { status: "proposed", note: "The user decides whether to drop it." },
      action: {
        kind: "drop_held",
        title: `Drop held ${item.phase}`,
        label: `${item.method} ${item.url}`,
        detail: text(args["reason"]).slice(0, 300),
        confirm: "Drop",
        danger: true,
        payload: { id: item.id },
      },
    };
  const edit: InterceptEdit = {};
  const changes: string[] = [];
  if (item.phase === "request") {
    if (args["method"] !== undefined) {
      const method = text(args["method"]).toUpperCase();
      if (!/^[A-Z]{3,10}$/.test(method)) return { result: { error: "Invalid HTTP method." } };
      edit.method = method;
      changes.push(`method ${method}`);
    }
    if (args["path"] !== undefined) {
      const path = text(args["path"]);
      if (!path.startsWith("/") || /[\s\0]/.test(path))
        return { result: { error: "The path must start with / and contain no spaces." } };
      edit.path = path;
      changes.push(`path ${path}`);
    }
  } else if (args["status"] !== undefined) {
    const status = Number(args["status"]);
    if (!Number.isInteger(status) || status < 200 || status > 599)
      return { result: { error: "The status must be 200-599." } };
    edit.status = status;
    changes.push(`status ${status}`);
  }
  if (args["headers"] !== undefined || args["remove_headers"] !== undefined) {
    const pairs = editPairs(item.headers, args);
    if ("error" in pairs) return { result: pairs };
    edit.headers = pairs;
    changes.push("headers");
  }
  if (typeof args["body"] === "string") {
    if (!item.body_editable)
      return {
        result: { error: "This body is binary or too large to edit; forward it unchanged." },
      };
    edit.body = args["body"];
    changes.push("body");
  }
  return {
    result: { status: "proposed", changes, note: "The user decides whether to forward it." },
    action: {
      kind: "forward_held",
      title: `Forward held ${item.phase}${changes.length ? " with changes" : ""}`,
      label: `${edit.method ?? item.method} ${item.url}`,
      detail: [
        changes.length ? `Changed: ${changes.join(", ")}.` : "Unchanged.",
        text(args["reason"]).slice(0, 300),
      ]
        .filter(Boolean)
        .join(" "),
      confirm: "Forward",
      payload: { id: item.id, edit: changes.length ? edit : null },
    },
  };
}

const DOMAIN = /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.?$/i;
function cleanDomain(value: string) {
  const raw = value.trim().toLowerCase();
  try {
    return raw.includes("://")
      ? new URL(raw).hostname
      : raw.replace(/\/.*$/, "").replace(/:\d+$/, "");
  } catch {
    return raw;
  }
}

async function setScope(context: ToolContext, args: Record<string, unknown>): Promise<Outcome> {
  const scope = context.features?.scope;
  if (!scope) return unavailable("Scope");
  const before = { enabled: scope.enabled, domains: [...scope.domains] };
  let domains = Array.isArray(args["domains"])
    ? strings(args["domains"], 500).map(cleanDomain)
    : [...scope.domains];
  domains.push(...strings(args["add"], 500).map(cleanDomain));
  const remove = new Set(strings(args["remove"], 500).map(cleanDomain));
  domains = [...new Set(domains.filter((d) => d && !remove.has(d)))];
  const bad = domains.filter((d) => !DOMAIN.test(d));
  if (bad.length) return { result: { error: `Not a domain: ${bad.slice(0, 5).join(", ")}` } };
  const enabled = typeof args["enabled"] === "boolean" ? args["enabled"] : scope.enabled;
  await scope.update(domains, enabled);
  return { result: { status: "updated", before, after: { enabled, domains } } };
}

// ── WebSocket history ─────────────────────────────────────────────────

type Connection = {
  id: string;
  url: string;
  host: string;
  opened_at: string;
  closed_at: string | null;
  error: string | null;
  frames: number;
  request?: HttpRequest | null;
};
type Frame = {
  id: number;
  direction: string;
  timestamp: string;
  opcode: number;
  size: number;
  text: string | null;
  hex: string;
  truncated: boolean;
  compressed: boolean;
};
const OPCODES: Record<number, string> = {
  0: "continuation",
  1: "text",
  2: "binary",
  8: "close",
  9: "ping",
  10: "pong",
};

async function readApi<T>(path: string): Promise<T> {
  const response = await authorizedFetch(`${API_BASE}${path}`);
  if (!response.ok) throw Error(`Request failed (${response.status})`);
  return (await response.json()) as T;
}

async function connections(context: ToolContext): Promise<Connection[]> {
  const params = new URLSearchParams({ limit: "100" });
  if (context.features?.websocketWorkspace)
    params.set("workspace", context.features.websocketWorkspace);
  return readApi<Connection[]>(`/api/websockets?${params}`);
}

async function listWebsockets(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<Outcome> {
  const search = text(args["search"]).toLowerCase();
  const rows = (await connections(context)).filter(
    (c) => !search || c.url.toLowerCase().includes(search),
  );
  return {
    result: {
      total: rows.length,
      connections: rows.slice(0, clampLimit(args["limit"])).map((c) => ({
        connection_id: c.id,
        url: c.url,
        messages: c.frames,
        opened: c.opened_at,
        closed: c.closed_at,
        ...(c.error && { error: c.error }),
      })),
    },
  };
}

async function websocketMessages(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<Outcome> {
  const id = text(args["connection_id"]);
  const params = new URLSearchParams({
    after: String(intOr(args["after"], 0)),
    limit: String(Math.min(100, clampLimit(args["limit"]) * 2)),
  });
  if (context.features?.websocketWorkspace)
    params.set("workspace", context.features.websocketWorkspace);
  const frames = await readApi<Frame[]>(
    `/api/websockets/${encodeURIComponent(id)}/frames?${params}`,
  );
  return {
    result: {
      connection_id: id,
      messages: frames.map((f) => ({
        id: f.id,
        direction: f.direction,
        type: OPCODES[f.opcode] ?? `opcode ${f.opcode}`,
        time: f.timestamp,
        size: f.size,
        text: f.text === null ? `<binary ${f.size} bytes>` : f.text.slice(0, 2000),
      })),
      next_after: frames.at(-1)?.id ?? null,
    },
  };
}

async function websocketReplay(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<Outcome & { replayTab?: { tabId: number; name: string; label: string } }> {
  if (!context.addReplayTab) return unavailable("Replay");
  const connection = (await connections(context)).find((c) => c.id === text(args["connection_id"]));
  if (!connection)
    return { result: { error: "No WebSocket connection has this id. Use list_websockets." } };
  const request = websocketRequest(
    connection.request ?? { method: "GET", url: connection.url, headers: {}, body: "" },
  );
  request.body = typeof args["message"] === "string" ? args["message"].slice(0, 100_000) : "";
  let name = text(args["name"]).slice(0, 60);
  if (!name)
    try {
      name = new URL(connection.url).pathname;
    } catch {
      name = "WebSocket";
    }
  const tabId = context.addReplayTab(name, request, { wsKind: "text" });
  context.focusReplayTab?.(tabId);
  return {
    result: {
      status: "created_not_connected",
      tab_id: tabId,
      note: "The user connects and sends from Replay.",
    },
    replayTab: { tabId, name, label: `WS ${request.url}` },
  };
}

// ── Deleting ──────────────────────────────────────────────────────────

function proposeDelete(context: ToolContext, args: Record<string, unknown>): Outcome {
  const kind = String(args["kind"]);
  const id = text(String(args["id"] ?? ""));
  const reason = text(args["reason"]).slice(0, 300);
  const ask = (title: string, label: string, payload: Record<string, unknown>): Outcome => ({
    result: { status: "proposed", note: "The user decides whether to delete it." },
    action: {
      kind: "delete",
      title,
      label,
      detail: reason,
      warning: "This cannot be undone.",
      confirm: "Delete",
      danger: true,
      payload: { kind, id, ...payload },
    },
  });
  if (kind === "flow") {
    const flow = context.features?.flows?.document.flows.find((f) => f.id === id);
    return flow
      ? ask(`Delete flow “${flow.name}”`, `${flow.steps.length} steps`, {})
      : { result: { error: "No flow has this id." } };
  }
  if (kind === "flow_step") {
    const flow = context.features?.flows?.document.flows.find((f) =>
      f.steps.some((s) => s.id === id),
    );
    const step = flow?.steps.find((s) => s.id === id);
    return step
      ? ask(
          `Delete step “${step.name}” from “${flow!.name}”`,
          `${step.request.method} ${step.request.url}`,
          { flowId: flow!.id },
        )
      : { result: { error: "No flow step has this id." } };
  }
  if (kind === "intruder_run") {
    if (!context.features?.intruder?.workspace)
      return { result: { error: "Intruder runs are only saved in a workspace." } };
    return ask("Delete Intruder run", id, {});
  }
  if (kind === "replay_tab") {
    const tab = findReplay(context, Number(id));
    return tab && context.features?.closeReplayTab
      ? ask(`Close Replay tab “${tab.name}”`, `${tab.request.method} ${tab.request.url}`, {})
      : { result: { error: "No Replay tab has this id." } };
  }
  return { result: { error: "kind must be flow, flow_step, intruder_run or replay_tab." } };
}

// ── Running approved actions ──────────────────────────────────────────

/** Runs an action the user approved on a card; re-checks everything, since the state may have changed. Returns a short outcome. */
export async function runApprovedAction(
  action: PendingAction,
  context: ToolContext,
): Promise<string> {
  const f = context.features ?? {};
  const p = action.payload;
  switch (action.kind) {
    case "approve_agent":
      return approveFromChat(p);
    case "start_intruder":
      if (!f.intruder) throw Error("Intruder is not available.");
      await f.intruder.start();
      return "Attack started. Watch it on the Intruder page.";
    case "start_flow": {
      const flow = f.flows?.document.flows.find((x) => x.id === p["flowId"]);
      if (!f.flows || !flow) throw Error("That flow no longer exists.");
      f.flows.start(flow);
      return "Flow started. Watch it on the Flows page.";
    }
    case "start_matrix": {
      if (!f.matrix || !context.profiles) throw Error("Authorization Matrix is not available.");
      const tabs = (p["tabIds"] as number[]).map((id) => findReplay(context, id));
      if (tabs.some((t) => !t)) throw Error("A Replay tab in this matrix was closed.");
      const identities = p["identities"] as { id: string; name: string }[];
      const known = new Set(context.profiles.document.profiles.map((x) => x.id));
      if (identities.some((i) => i.id !== "@anonymous" && !known.has(i.id)))
        throw Error("A profile in this matrix was deleted.");
      f.matrix.start({
        requests: tabs.map((t) => ({ id: String(t!.id), name: t!.name, request: t!.request })),
        identities,
        baselineId: String(p["baselineId"]),
        expectations: p["expectations"] as Record<string, MatrixExpectation>,
        options: defaultDiffOptions,
        stripHeaders: context.profiles.document.profiles.flatMap((x) => Object.keys(x.headers)),
      });
      return "Matrix started. Watch it on the Authorization Matrix page.";
    }
    case "forward_held": {
      if (!f.intercept?.held.some((h) => h.id === p["id"]))
        throw Error("That item is no longer held.");
      await f.intercept.forward(String(p["id"]), (p["edit"] as InterceptEdit | null) ?? undefined);
      return "Forwarded.";
    }
    case "drop_held": {
      if (!f.intercept?.held.some((h) => h.id === p["id"]))
        throw Error("That item is no longer held.");
      await f.intercept.drop(String(p["id"]));
      return "Dropped.";
    }
    case "delete": {
      const id = String(p["id"]);
      if (p["kind"] === "flow" || p["kind"] === "flow_step") {
        const flows = f.flows;
        if (!flows) throw Error("Flows are not available.");
        const document: FlowDocument =
          p["kind"] === "flow"
            ? {
                flows: flows.document.flows.filter((x) => x.id !== id),
                active: flows.document.active === id ? null : flows.document.active,
              }
            : {
                ...flows.document,
                flows: flows.document.flows.map((x) =>
                  x.id === p["flowId"] ? { ...x, steps: x.steps.filter((s) => s.id !== id) } : x,
                ),
              };
        if (JSON.stringify(document) === JSON.stringify(flows.document))
          throw Error("It was already deleted.");
        flows.update(document);
        return "Deleted.";
      }
      if (p["kind"] === "intruder_run") {
        if (!f.intruder?.workspace) throw Error("Intruder runs are only saved in a workspace.");
        await deleteIntruderRun(f.intruder.workspace, id);
        return "Deleted.";
      }
      if (p["kind"] === "replay_tab") {
        if (!findReplay(context, Number(id)) || !f.closeReplayTab)
          throw Error("That tab is already closed.");
        f.closeReplayTab(Number(id));
        return "Closed.";
      }
      throw Error("Unknown item.");
    }
  }
}

/** Runs one feature tool, or returns undefined when the name is not one of them. */
export async function runFeatureTool(
  name: string,
  args: Record<string, unknown>,
  context: ToolContext,
): Promise<(Outcome & { replayTab?: { tabId: number; name: string; label: string } }) | undefined> {
  try {
    switch (name) {
      case "get_intruder":
        return await getIntruder(context);
      case "set_intruder":
        return await setIntruder(context, args);
      case "get_intruder_results":
        return await intruderResults(context, args);
      case "propose_intruder_attack":
        return proposeIntruder(context, args);
      case "list_flows":
        return await listFlows(context, args);
      case "save_flow":
        return await saveFlow(context, args);
      case "propose_flow_run":
        return proposeFlowRun(context, args);
      case "get_graphql":
        return getGraphql(context);
      case "set_graphql":
        return await setGraphql(context, args);
      case "get_matrix":
        return await getMatrix(context, args);
      case "propose_matrix_run":
        return proposeMatrix(context, args);
      case "get_proxy_controls":
        return getProxyControls(context);
      case "set_intercept":
        return await setIntercept(context, args);
      case "propose_held_action":
        return proposeHeld(context, args);
      case "set_scope":
        return await setScope(context, args);
      case "list_websockets":
        return await listWebsockets(context, args);
      case "get_websocket_messages":
        return await websocketMessages(context, args);
      case "create_websocket_replay_tab":
        return await websocketReplay(context, args);
      case "propose_delete":
        return proposeDelete(context, args);
      default:
        return await runAgentTool(name, args, context);
    }
  } catch (error) {
    return { result: { error: error instanceof Error ? error.message : "The tool failed." } };
  }
}
