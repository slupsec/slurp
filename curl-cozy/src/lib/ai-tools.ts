import type { HttpRequest, Traffic } from "@/lib/traffic";
import type { Finding, ScanRun } from "@/lib/scan/types";
import { fetchScanFindings } from "@/lib/scan-api";
import type { FeatureAccess } from "@/lib/ai-feature-tools";
import {
  newProfile,
  validateProfiles,
  type AuthProfile,
  type ProfileCookie,
  type ProfilesDocument,
} from "@/lib/auth-profiles";

/** What the AI may call. Tools read data, save profiles, or draft Replay tabs and scans; nothing sends a request without the user. */
export type AiTool = { name: string; description: string; parameters: Record<string, unknown> };

export const AI_TOOLS: AiTool[] = [
  {
    name: "search_history",
    description:
      "Search the requests in HTTP History (the workspace the user is viewing). Returns id, method, URL, status and size, newest first.",
    parameters: {
      type: "object",
      properties: {
        search: { type: "string", description: "Text to find in the URL" },
        host: { type: "string", description: "Host name, e.g. api.example.com" },
        method: { type: "string", description: "HTTP method, e.g. POST" },
        status: { type: "integer", description: "Exact response status, e.g. 403" },
        limit: { type: "integer", description: "Maximum results, 1-50 (default 20)" },
      },
    },
  },
  {
    name: "get_request",
    description:
      "Read one HTTP History request and its response (headers and body, long bodies are cut).",
    parameters: {
      type: "object",
      properties: { id: { type: "string", description: "The id from search_history" } },
      required: ["id"],
    },
  },
  {
    name: "list_replay_tabs",
    description: "List the user's Replay tabs with their request line and last response status.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "get_replay_tab",
    description: "Read a Replay tab's request and its last response.",
    parameters: {
      type: "object",
      properties: { tab_id: { type: "integer", description: "The tab id from list_replay_tabs" } },
      required: ["tab_id"],
    },
  },
  {
    name: "list_findings",
    description: "List scan findings shown in the Dashboard, most severe first.",
    parameters: {
      type: "object",
      properties: {
        severity: {
          type: "string",
          description: "Only this severity: critical, high, medium, low or info",
        },
        search: { type: "string", description: "Text to find in the title, URL or check" },
        limit: { type: "integer", description: "Maximum results, 1-50 (default 20)" },
      },
    },
  },
  {
    name: "list_profiles",
    description:
      "List the workspace's authentication Profiles (one per test account) with their origins and the names of their headers, cookies and variables. Values are never returned.",
    parameters: { type: "object", properties: {} },
  },
  {
    name: "create_profile",
    description:
      "Create or update an authentication Profile for one test account, used by Replay, Intruder, Flows and the Authorization Matrix. " +
      "Either give a captured request made while signed in as that account (its Authorization/API key headers and cookies are copied without being shown to you; for a sent Replay login tab, the cookies it set and a token in its JSON response are used), " +
      "or give origin plus headers/cookies the user pasted into the chat. Call it once per account, e.g. admin, user A and user B. " +
      "If the user only gave a username and password, call propose_login instead.",
    parameters: {
      type: "object",
      properties: {
        name: { type: "string", description: 'Account label, e.g. "User A (alice)"' },
        source: {
          type: "string",
          enum: ["history", "replay"],
          description: "Where the signed-in request is",
        },
        id: {
          type: "string",
          description:
            "History request id, or Replay tab id. Leave out when using pasted credentials.",
        },
        origin: {
          type: "string",
          description: "With pasted credentials: the app origin, e.g. https://app.example.com",
        },
        headers: {
          type: "object",
          description: 'Header values the user gave, e.g. {"Authorization": "Bearer …"}',
        },
        cookies: {
          type: "string",
          description: "Cookies the user gave, as name=value; name2=value2",
        },
        variables: {
          type: "object",
          description: 'Optional non-secret string values for this account, e.g. {"userId": "42"}',
        },
      },
      required: ["name"],
    },
  },
  {
    name: "propose_login",
    description:
      "Sign in one test account to build its Profile. Draft the login request (look at a captured login request in History first to copy its URL, headers and body format). " +
      "Slurp opens it as a Replay tab and shows the user a card; nothing is sent until the user clicks Send. Then Slurp keeps the cookies and token from the response in a profile with this name. " +
      "Call it once per account.",
    parameters: {
      type: "object",
      properties: {
        profile: {
          type: "string",
          description: 'Profile name for the account, e.g. "User A (alice)"',
        },
        method: { type: "string", description: "Usually POST" },
        url: { type: "string", description: "Login endpoint, http:// or https://" },
        headers: {
          type: "object",
          description: 'Request headers, e.g. {"Content-Type": "application/json"}',
        },
        body: {
          type: "string",
          description: "Request body with the username and password the user provided",
        },
      },
      required: ["profile", "method", "url"],
    },
  },
  {
    name: "create_replay_tab",
    description:
      "Open a new Replay tab. Start from a captured request (from_history_id or from_replay_tab_id) and change only what you need, or draft a new request with method and url. " +
      "Nothing is sent: the user reviews the tab and clicks Send. Headers shown to you as <hidden, N characters> keep their real value; do not retype them.",
    parameters: {
      type: "object",
      properties: {
        from_history_id: {
          type: "string",
          description: "Copy this HTTP History request (id from search_history)",
        },
        from_replay_tab_id: { type: "integer", description: "Copy this Replay tab" },
        name: { type: "string", description: 'Short tab name, e.g. "IDOR: order 1002"' },
        method: { type: "string", description: "HTTP method, e.g. GET" },
        url: { type: "string", description: "Full http:// or https:// URL" },
        headers: {
          type: "object",
          description: 'Headers to add or replace, e.g. {"Content-Type": "application/json"}',
        },
        remove_headers: {
          type: "array",
          items: { type: "string" },
          description: "Header names to remove",
        },
        body: { type: "string", description: "New request body (replaces the copied body)" },
      },
    },
  },
  {
    name: "edit_replay_tab",
    description:
      "Change the request in an existing Replay tab: method, URL, headers, body or tab name. Only the fields you give change. Nothing is sent: the user clicks Send. " +
      "Headers shown to you as <hidden, N characters> keep their real value; do not retype them.",
    parameters: {
      type: "object",
      properties: {
        tab_id: { type: "integer", description: "The tab id from list_replay_tabs" },
        name: { type: "string", description: "New tab name" },
        method: { type: "string" },
        url: { type: "string", description: "Full http:// or https:// URL" },
        headers: { type: "object", description: "Headers to add or replace" },
        remove_headers: {
          type: "array",
          items: { type: "string" },
          description: "Header names to remove",
        },
        body: { type: "string", description: "New request body (replaces the whole body)" },
      },
      required: ["tab_id"],
    },
  },
  {
    name: "propose_scan",
    description:
      "Propose a Slurp scan of one request. Nothing is sent: the user sees a card, reviews the scan plan and starts it. Passive checks only read the stored response; active checks send probe requests to the target.",
    parameters: {
      type: "object",
      properties: {
        source: {
          type: "string",
          enum: ["history", "replay"],
          description: "Where the request is",
        },
        id: { type: "string", description: "History request id, or Replay tab id" },
        mode: { type: "string", enum: ["passive", "active"] },
        reason: { type: "string", description: "One sentence on what the scan should find" },
      },
      required: ["source", "id", "mode", "reason"],
    },
  },
];

export type ScanProposal = {
  source: "history" | "replay";
  id: string;
  mode: "passive" | "active";
  reason: string;
  label: string;
};

type ReplayTab = { id: number; name: string; request: HttpRequest; response?: Traffic };

export type ProfilesAccess = {
  document: ProfilesDocument;
  update: (change: (document: ProfilesDocument) => ProfilesDocument) => void;
};

export type LoginProposal = { tabId: number; profile: string; label: string };

/** A Replay tab the AI opened or changed; shown to the user as a card. Nothing was sent. */
export type ReplayDraft = {
  tabId: number;
  action: "created" | "edited";
  name: string;
  label: string;
  changes: string[];
};

export type ToolContext = {
  /** Opens a new Replay tab and returns its id. */
  addReplayTab?: (
    name: string,
    request: HttpRequest,
    extra?: { wsKind?: "text" | "binary" },
  ) => number;
  /** Replaces the request (and optionally the name) of a Replay tab. */
  editReplayTab?: (tabId: number, change: { name?: string; request: HttpRequest }) => void;
  /** Makes a Replay tab the selected one. */
  focusReplayTab?: (tabId: number) => void;
  /** Stores the response of a Replay tab that was sent from the chat. */
  updateReplayResponse?: (tabId: number, response: Traffic) => void;
  /** Authentication Profiles of the current workspace, when the provider is available. */
  profiles?: ProfilesAccess | null;
  traffic: Traffic[];
  sessions: ReplayTab[];
  /** Loads the body of a History row that only has its summary. */
  details: (row: Traffic) => Promise<Traffic>;
  workspace: string | null;
  localRuns: ScanRun[];
  /** Intruder, Flows, Matrix, Intercept, Scope and WebSocket access for the feature tools. */
  features?: FeatureAccess;
  /** Hide credentials in headers before they reach the AI provider. */
  redact: boolean;
};

export const SECRET_HEADERS =
  /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const BODY_LIMIT = 6000;
const SEVERITY = ["critical", "high", "medium", "low", "info"];

export function redactHeaders(headers: Record<string, string>, redact: boolean) {
  if (!redact) return headers;
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [
      name,
      SECRET_HEADERS.test(name) ? `<hidden, ${value.length} characters>` : value,
    ]),
  );
}

export const cut = (text: string) =>
  text.length > BODY_LIMIT
    ? `${text.slice(0, BODY_LIMIT)}\n… (${text.length - BODY_LIMIT} more characters)`
    : text;

const rowId = (row: Traffic) => row.apiId ?? String(row.id);
export const clampLimit = (value: unknown) => Math.min(50, Math.max(1, Number(value) || 20));
export const text = (value: unknown) => (typeof value === "string" ? value.trim() : "");

export function findHistory(context: ToolContext, id: string) {
  return context.traffic.find((row) => rowId(row) === id || String(row.id) === id);
}

export function findReplay(context: ToolContext, id: string | number) {
  return context.sessions.find((tab) => String(tab.id) === String(id));
}

function exchange(request: HttpRequest, response: Traffic | undefined, redact: boolean) {
  return {
    request: {
      method: request.method,
      url: request.url,
      headers: redactHeaders(request.headers, redact),
      body: cut(request.body ?? ""),
    },
    response: response
      ? {
          status: response.status,
          headers: redactHeaders(response.responseHeaders ?? {}, redact),
          body: cut(response.responseBody ?? ""),
          duration_ms: response.duration,
        }
      : null,
  };
}

function summarize(finding: Finding, url: string, method: string) {
  return {
    title: finding.title,
    severity: finding.severity,
    confidence: finding.confidence,
    status: finding.status,
    check: finding.checkId,
    method,
    url,
    summary: finding.summary,
    parameter: finding.parameter,
    verification: finding.verification?.outcome,
  };
}

async function listFindings(context: ToolContext, args: Record<string, unknown>) {
  const severity = SEVERITY.includes(text(args["severity"]).toLowerCase())
    ? text(args["severity"]).toLowerCase()
    : "";
  const search = text(args["search"]);
  const limit = clampLimit(args["limit"]);
  if (context.workspace) {
    const page = await fetchScanFindings(context.workspace, 0, search, "", severity);
    return {
      total: page.total,
      findings: page.data
        .slice(0, limit)
        .map((item) => summarize(item.finding, item.url, item.method)),
    };
  }
  const needle = search.toLowerCase();
  const all = context.localRuns.flatMap((run) =>
    run.findings.map((finding) => summarize(finding, finding.endpoint ?? "", finding.method ?? "")),
  );
  const matching = all
    .filter((f) => !severity || f.severity === severity)
    .filter((f) => !needle || `${f.title} ${f.url} ${f.check}`.toLowerCase().includes(needle))
    .sort((a, b) => SEVERITY.indexOf(a.severity) - SEVERITY.indexOf(b.severity));
  return { total: matching.length, findings: matching.slice(0, limit) };
}

/** Headers that carry a login, copied into a profile. Cookies go to its cookie jar instead. */
const CREDENTIAL_HEADERS =
  /^(authorization|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token|x-amz-security-token)$/i;

function cookiesFrom(header: string, url: URL): ProfileCookie[] {
  const now = Date.now();
  return header
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const at = part.indexOf("=");
      return {
        name: (at < 0 ? part : part.slice(0, at)).trim(),
        value: at < 0 ? "" : part.slice(at + 1).trim(),
      };
    })
    .filter(
      // eslint-disable-next-line no-control-regex -- cookie values may not contain control characters
      (c) => /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(c.name) && !/[\x00-\x20\x7f;,]/.test(c.value),
    )
    .slice(0, 100)
    .map((c) => ({
      ...c,
      domain: url.hostname,
      hostOnly: true,
      path: "/",
      secure: url.protocol === "https:",
      httpOnly: false,
      sameSite: "",
      expires: null,
      created: now,
    }));
}

/** Builds the profile for one account from a request captured while signed in as it. */
export function profileFrom(
  name: string,
  request: HttpRequest,
  variables: Record<string, string>,
  base?: AuthProfile,
): AuthProfile {
  const url = new URL(request.url);
  const headers: Record<string, string> = {};
  let cookie = "";
  for (const [header, value] of Object.entries(request.headers)) {
    if (/^cookie$/i.test(header)) cookie = cookie ? `${cookie}; ${value}` : value;
    else if (CREDENTIAL_HEADERS.test(header) && value && !/[\r\n\0]/.test(value))
      headers[header] = value;
  }
  const profile = base ?? newProfile();
  return {
    ...profile,
    name,
    origins: [...new Set([...(base?.origins ?? []), url.origin])].slice(0, 20),
    headers: { ...(base?.headers ?? {}), ...headers },
    cookies: cookie ? cookiesFrom(cookie, url) : (base?.cookies ?? []),
    variables: { ...(base?.variables ?? {}), ...variables },
  };
}

function describeProfile(profile: AuthProfile) {
  return {
    name: profile.name,
    origins: profile.origins,
    headers: Object.keys(profile.headers),
    cookies: profile.cookies.map((c) => c.name),
    variables: Object.keys(profile.variables),
  };
}

/** Cookies a login response set, from its Set-Cookie lines. */
export function cookiesFromSetCookie(lines: string[], url: URL): ProfileCookie[] {
  const now = Date.now();
  const cookies: ProfileCookie[] = [];
  for (const line of lines) {
    const [pair = "", ...attributes] = line.split(";").map((part) => part.trim());
    const at = pair.indexOf("=");
    if (at <= 0) continue;
    const cookie: ProfileCookie = {
      name: pair.slice(0, at).trim(),
      value: pair.slice(at + 1).trim(),
      domain: url.hostname,
      hostOnly: true,
      path: "/",
      secure: false,
      httpOnly: false,
      sameSite: "",
      expires: null,
      created: now,
    };
    for (const attribute of attributes) {
      const [key = "", ...rest] = attribute.split("=");
      const value = rest.join("=").trim();
      switch (key.trim().toLowerCase()) {
        case "domain": {
          const domain = value.replace(/^\./, "").toLowerCase();
          if (domain && (url.hostname === domain || url.hostname.endsWith(`.${domain}`))) {
            cookie.domain = domain;
            cookie.hostOnly = false;
          }
          break;
        }
        case "path":
          if (value.startsWith("/")) cookie.path = value;
          break;
        case "secure":
          cookie.secure = true;
          break;
        case "httponly":
          cookie.httpOnly = true;
          break;
        case "samesite":
          cookie.sameSite = value;
          break;
        case "max-age": {
          const seconds = Number(value);
          if (Number.isFinite(seconds)) cookie.expires = now + seconds * 1000;
          break;
        }
        case "expires": {
          const time = Date.parse(value);
          if (Number.isFinite(time) && cookie.expires === null) cookie.expires = time;
          break;
        }
      }
    }
    if (cookie.expires !== null && cookie.expires <= now) continue;
    if (
      /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(cookie.name) &&
      // eslint-disable-next-line no-control-regex -- cookie values may not contain control characters
      !/[\x00-\x20\x7f;,]/.test(cookie.value)
    )
      cookies.push(cookie);
  }
  return cookies.slice(0, 100);
}

const TOKEN_KEYS = [
  "access_token",
  "accessToken",
  "id_token",
  "idToken",
  "token",
  "jwt",
  "auth_token",
  "authToken",
  "sessionToken",
];

/** A bearer token in a JSON login response, at the top level or one level down. */
export function tokenFromBody(body: string): string | null {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return null;
  }
  const look = (value: unknown, depth: number): string | null => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const record = value as Record<string, unknown>;
    for (const key of TOKEN_KEYS) {
      const token = record[key];
      if (
        typeof token === "string" &&
        token.length >= 8 &&
        token.length <= 8000 &&
        !/[\s\r\n]/.test(token)
      )
        return token;
    }
    if (depth > 0)
      for (const nested of Object.values(record)) {
        const token = look(nested, depth - 1);
        if (token) return token;
      }
    return null;
  };
  return look(data, 2);
}

type Credentials = {
  headers: Record<string, string>;
  cookies: ProfileCookie[];
  origin: string;
  variables: Record<string, string>;
};

/** Creates the named profile, or updates the one with that name. Never returns secret values. */
export function saveProfile(
  context: Pick<ToolContext, "profiles">,
  name: string,
  credentials: Credentials,
) {
  if (!context.profiles) return { error: "Profiles are not available here." };
  const document = context.profiles.document;
  const existing = document.profiles.find(
    (p) => p.name.trim().toLowerCase() === name.toLowerCase(),
  );
  const base = existing ?? newProfile();
  const profile: AuthProfile = {
    ...base,
    name,
    origins: [...new Set([...(existing?.origins ?? []), credentials.origin])].slice(0, 20),
    headers: { ...(existing?.headers ?? {}), ...credentials.headers },
    cookies: credentials.cookies.length ? credentials.cookies : (existing?.cookies ?? []),
    variables: { ...(existing?.variables ?? {}), ...credentials.variables },
  };
  const next: ProfilesDocument = {
    ...document,
    profiles: existing
      ? document.profiles.map((p) => (p.id === existing.id ? profile : p))
      : [...document.profiles, profile],
  };
  try {
    validateProfiles(next);
  } catch (failure) {
    return { error: failure instanceof Error ? failure.message : String(failure) };
  }
  context.profiles.update(() => next);
  // Later calls in the same turn see this profile too.
  context.profiles = { ...context.profiles, document: next };
  const credentialCount = Object.keys(profile.headers).length + profile.cookies.length;
  return {
    status: existing ? "updated" : "created",
    profile: describeProfile(profile),
    note: credentialCount
      ? "Credentials were stored in the profile; their values are not shown."
      : "No Authorization header, API key, token or cookie was found, so the profile has no credentials yet.",
  };
}

function stringRecord(raw: unknown, keyPattern: RegExp) {
  const out: Record<string, string> = {};
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      if (
        keyPattern.test(key) &&
        (typeof value === "string" || typeof value === "number") &&
        !/[\r\n\0]/.test(String(value))
      )
        out[key] = String(value);
    }
  }
  return out;
}

function createProfile(context: ToolContext, args: Record<string, unknown>) {
  if (!context.profiles) return { error: "Profiles are not available here." };
  const name = text(args["name"]).slice(0, 200);
  if (!name) return { error: "Give the profile a name, such as the account it belongs to." };
  const variables = stringRecord(args["variables"], /^[A-Za-z_][A-Za-z0-9_]{0,63}$/);
  const pastedHeaders = stringRecord(args["headers"], /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/);
  const pastedCookies = text(args["cookies"]);
  const id = text(String(args["id"] ?? ""));
  const source = args["source"] === "replay" ? "replay" : "history";

  // Credentials the user pasted into the chat, for an origin they named.
  if (!id) {
    const origin = text(args["origin"]);
    let url: URL;
    try {
      url = new URL(origin);
    } catch {
      return {
        error:
          "Give either a captured request (source and id) or an origin with the headers or cookies the user provided.",
      };
    }
    if (!/^https?:$/.test(url.protocol))
      return { error: "The origin must be http:// or https://." };
    const cookie = Object.entries(pastedHeaders).find(([key]) => /^cookie$/i.test(key))?.[1];
    const headers = Object.fromEntries(
      Object.entries(pastedHeaders).filter(([key]) => !/^cookie$/i.test(key)),
    );
    const cookies = cookiesFrom([pastedCookies, cookie].filter(Boolean).join("; "), url);
    return saveProfile(context, name, { headers, cookies, origin: url.origin, variables });
  }

  const tab = source === "replay" ? findReplay(context, id) : undefined;
  const request = source === "history" ? findHistory(context, id) : tab?.request;
  if (!request) return { error: `No ${source} request has id ${id}.` };
  if (!/^https?:/i.test(request.url)) return { error: "Profiles need an HTTP(S) request." };
  const url = new URL(request.url);
  const fromRequest = profileFrom(name, request, {}, undefined);
  let headers = { ...fromRequest.headers, ...pastedHeaders };
  let cookies = fromRequest.cookies;
  // A Replay tab that was sent: a login response sets cookies or returns a token.
  const response = tab?.response as (Traffic & { setCookies?: string[] }) | undefined;
  if (response) {
    const lines =
      response.setCookies ??
      (response.responseHeaders?.["set-cookie"] ? [response.responseHeaders["set-cookie"]] : []);
    const set = cookiesFromSetCookie(lines, url);
    if (set.length) cookies = set;
    const token = tokenFromBody(response.responseBody ?? "");
    if (token && !Object.keys(headers).some((h) => /^authorization$/i.test(h)))
      headers = { ...headers, Authorization: `Bearer ${token}` };
  }
  return saveProfile(context, name, { headers, cookies, origin: url.origin, variables });
}

export const HIDDEN_VALUE = /^<hidden, \d+ characters>$/;
export const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/;
const MANAGED_HEADERS = /^(host|content-length|connection|transfer-encoding)$/i;

type DraftResult = { request: HttpRequest; name?: string; changes: string[] } | { error: string };

/**
 * Applies the AI's changes to a request. Redacted placeholders never overwrite real values, and
 * credentials are dropped when the request moves to another origin, so a prompt in captured
 * traffic cannot redirect the user's tokens elsewhere.
 */
export function draftRequest(base: HttpRequest, args: Record<string, unknown>): DraftResult {
  const changes: string[] = [];
  let method = base.method;
  if (args["method"] !== undefined) {
    method = text(args["method"]).toUpperCase();
    if (!/^[A-Z]{3,10}$/.test(method)) return { error: "Invalid HTTP method." };
    if (method !== base.method) changes.push(`method ${method}`);
  }
  let url = base.url;
  if (args["url"] !== undefined) {
    // Keep the text as given: URL parsing would encode Intruder §markers§ and {{variables}}.
    const raw = text(args["url"]);
    if (/[\s\0]/.test(raw)) return { error: "The URL must not contain spaces or line breaks." };
    if (!/^https?:\/\//i.test(raw)) return { error: "The URL must be http:// or https://." };
    if (!raw.includes("{{")) {
      try {
        new URL(raw);
      } catch {
        return { error: "Give a full http:// or https:// URL." };
      }
    }
    url = raw;
    if (url !== base.url) changes.push("URL");
  }
  if (!url) return { error: "Give the request URL." };
  const headers = { ...base.headers };
  const key = (name: string) =>
    Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  const origin = (value: string) => {
    try {
      return new URL(value).origin;
    } catch {
      return "";
    }
  };
  const kept: string[] = [];
  if (base.url && origin(base.url) !== origin(url)) {
    for (const name of Object.keys(headers))
      if (SECRET_HEADERS.test(name)) {
        delete headers[name];
        kept.push(name);
      }
  }
  const removals = Array.isArray(args["remove_headers"])
    ? args["remove_headers"].filter((v): v is string => typeof v === "string")
    : [];
  for (const name of removals.slice(0, 50)) {
    const existing = key(name.trim());
    if (existing) {
      delete headers[existing];
      changes.push(`removed ${existing}`);
    }
  }
  const raw =
    args["headers"] && typeof args["headers"] === "object" && !Array.isArray(args["headers"])
      ? (args["headers"] as Record<string, unknown>)
      : {};
  for (const [name, value] of Object.entries(raw).slice(0, 100)) {
    if (!HEADER_NAME.test(name) || MANAGED_HEADERS.test(name)) continue;
    if (typeof value !== "string" && typeof value !== "number") continue;
    const next = String(value).slice(0, 8000);
    if (/[\r\n\0]/.test(next)) return { error: `Header ${name} contains a line break.` };
    if (HIDDEN_VALUE.test(next.trim())) continue; // The AI only saw a placeholder; keep the real value.
    const existing = key(name);
    if (existing && headers[existing] === next) continue;
    if (existing && existing !== name) delete headers[existing];
    headers[name] = next;
    changes.push(`${existing ? "set" : "added"} ${name}`);
    const dropped = kept.findIndex((k) => k.toLowerCase() === name.toLowerCase());
    if (dropped >= 0) kept.splice(dropped, 1);
  }
  if (kept.length)
    changes.push(`removed ${kept.join(", ")} because the request now goes to another site`);
  let body = base.body ?? "";
  if (args["body"] !== undefined) {
    if (typeof args["body"] !== "string") return { error: "The body must be a string." };
    if (args["body"].length > 100_000)
      return { error: "The body is longer than 100,000 characters." };
    if (args["body"] !== body) changes.push("body");
    body = args["body"];
  }
  const name = text(args["name"]).slice(0, 60);
  return { request: { method, url, headers, body }, ...(name && { name }), changes };
}

function tabName(request: HttpRequest) {
  try {
    return new URL(request.url).pathname || request.url;
  } catch {
    return "AI request";
  }
}

async function createReplayTab(
  context: ToolContext,
  args: Record<string, unknown>,
): Promise<{ result: unknown; replay?: ReplayDraft }> {
  if (!context.addReplayTab) return { result: { error: "Replay is not available here." } };
  let base: HttpRequest = { method: "GET", url: "", headers: {}, body: "" };
  let source = "a new request";
  const historyId = text(String(args["from_history_id"] ?? ""));
  const replayId = args["from_replay_tab_id"];
  if (historyId) {
    const row = findHistory(context, historyId);
    if (!row)
      return { result: { error: "No History request has this id. Use search_history first." } };
    const full = await context.details(row);
    // Replay derives Host from the URL; captured proxy hop headers would go stale when the URL changes.
    const headers = Object.fromEntries(
      Object.entries(full.headers).filter(
        ([key]) => !/^(host|proxy-connection|content-length)$/i.test(key),
      ),
    );
    base = { method: full.method, url: full.url, headers, body: full.body ?? "" };
    source = `History request ${historyId}`;
  } else if (replayId !== undefined && replayId !== null && replayId !== "") {
    const tab = findReplay(context, Number(replayId));
    if (!tab)
      return { result: { error: "No Replay tab has this id. Use list_replay_tabs first." } };
    base = { ...tab.request, headers: { ...tab.request.headers } };
    source = `Replay tab ${tab.id}`;
  } else if (args["url"] === undefined)
    return { result: { error: "Give from_history_id, from_replay_tab_id or a url." } };
  const draft = draftRequest(base, args);
  if ("error" in draft) return { result: { error: draft.error } };
  const name = draft.name ?? tabName(draft.request);
  const tabId = context.addReplayTab(name, draft.request);
  context.focusReplayTab?.(tabId);
  return {
    result: {
      status: "created_not_sent",
      tab_id: tabId,
      name,
      from: source,
      changes: draft.changes,
      note: "The user reviews the tab and decides whether to send it.",
    },
    replay: {
      tabId,
      action: "created",
      name,
      label: `${draft.request.method} ${draft.request.url}`,
      changes: draft.changes,
    },
  };
}

function editReplayTab(
  context: ToolContext,
  args: Record<string, unknown>,
): { result: unknown; replay?: ReplayDraft } {
  if (!context.editReplayTab) return { result: { error: "Replay is not available here." } };
  const tab = findReplay(context, Number(args["tab_id"]));
  if (!tab) return { result: { error: "No Replay tab has this id. Use list_replay_tabs first." } };
  if ((tab as { loading?: boolean }).loading)
    return { result: { error: "This tab is sending a request; try again when it finishes." } };
  const draft = draftRequest(tab.request, args);
  if ("error" in draft) return { result: { error: draft.error } };
  if (draft.name && draft.name !== tab.name) draft.changes.push("name");
  if (!draft.changes.length)
    return {
      result: { status: "unchanged", tab_id: tab.id, note: "The request already matches." },
    };
  context.editReplayTab(tab.id, {
    request: draft.request,
    ...(draft.name && { name: draft.name }),
  });
  context.focusReplayTab?.(tab.id);
  const name = draft.name ?? tab.name;
  return {
    result: {
      status: "edited_not_sent",
      tab_id: tab.id,
      changes: draft.changes,
      note: "The user reviews the tab and decides whether to send it.",
    },
    replay: {
      tabId: tab.id,
      action: "edited",
      name,
      label: `${draft.request.method} ${draft.request.url}`,
      changes: draft.changes,
    },
  };
}

/** Runs one tool. Returns the JSON for the model and, for propose_scan, the card to show. */
export async function runTool(
  name: string,
  args: Record<string, unknown>,
  context: ToolContext,
): Promise<{
  result: unknown;
  proposal?: ScanProposal;
  login?: LoginProposal;
  replay?: ReplayDraft;
}> {
  switch (name) {
    case "search_history": {
      const search = text(args["search"]).toLowerCase();
      const host = text(args["host"]).toLowerCase();
      const method = text(args["method"]).toUpperCase();
      const status = Number(args["status"]) || 0;
      const rows = context.traffic.filter((row) => {
        let hostname = "";
        try {
          hostname = new URL(row.url).hostname.toLowerCase();
        } catch {
          /* keep empty */
        }
        return (
          (!search || row.url.toLowerCase().includes(search)) &&
          (!host || hostname === host || hostname.endsWith(`.${host}`)) &&
          (!method || row.method.toUpperCase() === method) &&
          (!status || row.status === status)
        );
      });
      const newest = [...rows].sort((a, b) => b.timestamp.localeCompare(a.timestamp));
      return {
        result: {
          total: rows.length,
          results: newest.slice(0, clampLimit(args["limit"])).map((row) => ({
            id: rowId(row),
            method: row.method,
            url: row.url,
            status: row.status,
            size: row.size,
            time: row.timestamp,
          })),
        },
      };
    }
    case "get_request": {
      const row = findHistory(context, text(args["id"]));
      if (!row)
        return { result: { error: "No History request has this id. Use search_history first." } };
      const full = await context.details(row);
      return { result: { id: rowId(full), ...exchange(full, full, context.redact) } };
    }
    case "list_replay_tabs":
      return {
        result: {
          tabs: context.sessions.map((tab) => ({
            tab_id: tab.id,
            name: tab.name,
            method: tab.request.method,
            url: tab.request.url,
            last_status: tab.response?.status ?? null,
          })),
        },
      };
    case "get_replay_tab": {
      const tab = findReplay(context, Number(args["tab_id"]));
      if (!tab)
        return { result: { error: "No Replay tab has this id. Use list_replay_tabs first." } };
      return {
        result: {
          tab_id: tab.id,
          name: tab.name,
          ...exchange(tab.request, tab.response, context.redact),
        },
      };
    }
    case "list_findings":
      return { result: await listFindings(context, args) };
    case "list_profiles":
      return {
        result: context.profiles
          ? {
              active:
                context.profiles.document.profiles.find(
                  (p) => p.id === context.profiles?.document.active,
                )?.name ?? null,
              profiles: context.profiles.document.profiles.map(describeProfile),
            }
          : { error: "Profiles are not available here." },
      };
    case "create_profile":
      return { result: createProfile(context, args) };
    case "propose_login": {
      if (!context.addReplayTab || !context.profiles)
        return { result: { error: "Replay or Profiles are not available here." } };
      const profile = text(args["profile"]).slice(0, 200);
      const method = text(args["method"]).toUpperCase() || "POST";
      let url: URL;
      try {
        url = new URL(text(args["url"]));
      } catch {
        return { result: { error: "Give the full login URL." } };
      }
      if (!profile) return { result: { error: "Name the profile for this account." } };
      if (!/^https?:$/.test(url.protocol))
        return { result: { error: "The login URL must be http:// or https://." } };
      if (!/^[A-Z]{3,10}$/.test(method)) return { result: { error: "Invalid HTTP method." } };
      const headers = Object.fromEntries(
        Object.entries(stringRecord(args["headers"], /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/)).filter(
          ([key]) => !/^(host|content-length|connection|transfer-encoding)$/i.test(key),
        ),
      );
      const body = typeof args["body"] === "string" ? args["body"].slice(0, 100_000) : "";
      const tabId = context.addReplayTab(`Login: ${profile}`, {
        method,
        url: url.toString(),
        headers,
        body,
      });
      return {
        result: {
          status: "waiting_for_user",
          replay_tab_id: tabId,
          note: "The user sees the login request and decides whether to send it. When sent, Slurp saves the profile from the response. It has not been sent yet.",
        },
        login: { tabId, profile, label: `${method} ${url.toString()}` },
      };
    }
    case "create_replay_tab":
      return createReplayTab(context, args);
    case "edit_replay_tab":
      return editReplayTab(context, args);
    case "propose_scan": {
      const source = args["source"] === "replay" ? "replay" : "history";
      const id = text(String(args["id"] ?? ""));
      const mode = args["mode"] === "active" ? "active" : "passive";
      const target =
        source === "history" ? findHistory(context, id) : findReplay(context, id)?.request;
      if (!target) return { result: { error: `No ${source} request has id ${id}.` } };
      const proposal: ScanProposal = {
        source,
        id,
        mode,
        reason: text(args["reason"]).slice(0, 300),
        label: `${target.method} ${target.url}`,
      };
      return {
        result: {
          status: "proposed",
          note: "The user sees a card and decides whether to configure and start this scan. It has not run.",
        },
        proposal,
      };
    }
    default:
      return { result: { error: `Unknown tool ${name}` } };
  }
}
