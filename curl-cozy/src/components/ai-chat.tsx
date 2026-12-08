import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ChatMarkdown } from "@/components/chat-markdown";
import {
  ArrowLeft,
  Bot,
  History,
  KeyRound,
  Loader2,
  Plus,
  ScanLine,
  Send,
  Settings2,
  Sparkles,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { useNavigate } from "@tanstack/react-router";
import { toast } from "sonner";
import { useInspector } from "@/components/inspector";
import { useOptionalScan } from "@/lib/scan-context";
import { useAuthProfiles } from "@/components/auth-profiles-provider";
import { nextReplayTabId } from "@/lib/replay-tabs";
import { sendHttpRequest } from "@/lib/replay.functions";
import type { Traffic } from "@/lib/traffic";

/** A card shown under a tool call: a scan to configure or a login to send. */
type ChatCard =
  | ScanProposal
  | ({ kind: "login" } & LoginProposal)
  | ({ kind: "replay" } & ReplayDraft)
  | { kind: "action"; action: PendingAction };
const isLogin = (card: ChatCard): card is { kind: "login" } & LoginProposal =>
  "kind" in card && card.kind === "login";
const isReplay = (card: ChatCard): card is { kind: "replay" } & ReplayDraft =>
  "kind" in card && card.kind === "replay";
const isAction = (card: ChatCard): card is { kind: "action"; action: PendingAction } =>
  "kind" in card && card.kind === "action";
import {
  AI_TOOLS,
  findHistory,
  findReplay,
  runTool,
  cookiesFromSetCookie,
  saveProfile,
  tokenFromBody,
  type LoginProposal,
  type ReplayDraft,
  type ScanProposal,
  type ToolContext,
} from "@/lib/ai-tools";
import {
  FEATURE_TOOLS,
  runApprovedAction,
  runFeatureTool,
  type PendingAction,
} from "@/lib/ai-feature-tools";
import { useIntruder } from "@/components/intruder-provider";
import { useOptionalFlows } from "@/components/flows-provider";
import { useOptionalMatrix } from "@/components/matrix-provider";
import { authorizedFetch } from "@/lib/api-auth";
import { API_BASE } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { AiProvider } from "@/components/ai-settings";

type ToolCall = { id: string; name: string; arguments: Record<string, unknown> };
export type ChatMessage = {
  role: "user" | "assistant" | "tool";
  content: string;
  tool_calls?: ToolCall[];
  tool_call_id?: string;
  name?: string;
};
type Reply = {
  reply: string;
  tool_calls?: ToolCall[];
  provider_name: string;
  model: string;
  ms: number;
};
const MAX_TOOL_ROUNDS = 12;
const REDACT_KEY = "slurp.ai.redact";

const TOOL_LABELS: Record<string, (args: Record<string, unknown>) => string> = {
  search_history: (a) =>
    `Searched HTTP History${a["search"] || a["host"] ? `: ${String(a["search"] ?? a["host"])}` : ""}`,
  get_request: (a) => `Read request ${String(a["id"] ?? "")}`,
  list_replay_tabs: () => "Listed Replay tabs",
  get_replay_tab: (a) => `Read Replay tab ${String(a["tab_id"] ?? "")}`,
  list_findings: (a) => `Read scan findings${a["severity"] ? ` (${String(a["severity"])})` : ""}`,
  propose_scan: (a) => `Proposed a ${String(a["mode"] ?? "")} scan`,
  list_profiles: () => "Listed Profiles",
  create_profile: (a) => `Saved profile ${String(a["name"] ?? "")}`,
  propose_login: (a) => `Drafted a login for ${String(a["profile"] ?? "")}`,
  create_replay_tab: (a) => `Opened a Replay tab${a["name"] ? `: ${String(a["name"])}` : ""}`,
  edit_replay_tab: (a) => `Edited Replay tab ${String(a["tab_id"] ?? "")}`,
  get_intruder: () => "Read Intruder",
  set_intruder: () => "Updated the Intruder attack",
  get_intruder_results: () => "Read Intruder results",
  propose_intruder_attack: () => "Proposed an Intruder attack",
  list_flows: (a) => (a["flow_id"] ? "Read a flow" : "Listed Flows"),
  save_flow: (a) => (a["flow_id"] ? "Updated a flow" : `Created flow ${String(a["name"] ?? "")}`),
  propose_flow_run: () => "Proposed a flow run",
  get_graphql: () => "Read the GraphQL draft",
  set_graphql: () => "Updated the GraphQL draft",
  get_matrix: () => "Read Authorization Matrix",
  propose_matrix_run: () => "Proposed a matrix run",
  get_proxy_controls: () => "Read Intercept and Scope",
  set_intercept: (a) =>
    `Intercept ${[a["requests"] !== undefined ? `requests ${a["requests"] ? "on" : "off"}` : "", a["responses"] !== undefined ? `responses ${a["responses"] ? "on" : "off"}` : ""].filter(Boolean).join(", ")}`,
  propose_held_action: (a) => `Proposed to ${String(a["action"] ?? "forward")} a held item`,
  set_scope: () => "Updated Scope",
  list_websockets: () => "Listed WebSocket connections",
  get_websocket_messages: () => "Read WebSocket messages",
  create_websocket_replay_tab: () => "Opened a WebSocket Replay tab",
  propose_delete: (a) => `Proposed deleting a ${String(a["kind"] ?? "item").replace("_", " ")}`,
};
type Active = { name: string; model: string } | null;

export function AiChatButton({ open, onToggle }: { open: boolean; onToggle: () => void }) {
  return (
    <Button
      variant={open ? "secondary" : "outline"}
      size="sm"
      title="Chat with the AI provider set in Settings → AI"
      aria-label="AI Chat"
      aria-pressed={open}
      onClick={onToggle}
    >
      <Sparkles className="size-4" />
      <span className="hidden sm:inline">AI Chat</span>
    </Button>
  );
}

async function activeProvider(): Promise<Active> {
  const response = await authorizedFetch(`${API_BASE}/api/settings/ai`);
  if (!response.ok) return null;
  const view = (await response.json()) as { default: string | null; providers: AiProvider[] };
  const chosen = view.providers.find((p) => p.id === view.default);
  return chosen?.configured && chosen.model ? { name: chosen.name, model: chosen.model } : null;
}

/** Text with fenced code blocks shown as copyable code. Rendered as text, never as HTML. */
function MessageBody({ text }: { text: string }) {
  return <ChatMarkdown text={text} />;
}

type ChatSummary = {
  id: string;
  title: string;
  updated_at: string;
  provider: string | null;
  questions: number;
};
type SavedChat = {
  id: string;
  title: string;
  messages: ChatMessage[];
  proposals: Record<string, ChatCard>;
};

async function chatsApi<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await authorizedFetch(`${API_BASE}/api/ai/chats${path}`, init);
  if (response.status === 204) return undefined as T;
  const body = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
  return body;
}

const newChatId = () =>
  typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

function when(iso: string) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? ""
    : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function ChatHistory({
  current,
  onOpen,
  onDeleted,
}: {
  current: string | null;
  onOpen: (chat: SavedChat) => void;
  onDeleted: (id: string) => void;
}) {
  const [chats, setChats] = useState<ChatSummary[] | null>(null);
  const [filter, setFilter] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => {
    chatsApi<{ chats: ChatSummary[] }>("").then(
      (body) => setChats(body.chats),
      (error) => setFailure(String(error instanceof Error ? error.message : error)),
    );
  }, []);
  const shown = (chats ?? []).filter((chat) =>
    chat.title.toLowerCase().includes(filter.trim().toLowerCase()),
  );
  return (
    <div className="space-y-2">
      <input
        aria-label="Search chats"
        placeholder="Search chats"
        value={filter}
        onChange={(event) => setFilter(event.target.value)}
        className="inspector-input h-8 w-full text-xs"
      />
      {failure && (
        <p role="alert" className="text-xs text-destructive">
          {failure}
        </p>
      )}
      {chats === null && !failure && <p className="text-xs text-muted-foreground">Loading…</p>}
      {chats !== null && shown.length === 0 && (
        <p className="py-6 text-center text-xs text-muted-foreground">
          {chats.length ? "No chat matches." : "No saved chats yet."}
        </p>
      )}
      <ul className="space-y-1" aria-label="Saved chats">
        {shown.map((chat) => (
          <li
            key={chat.id}
            className={cn(
              "group flex items-center gap-1 rounded border border-transparent hover:border-border",
              chat.id === current && "border-primary/40 bg-primary/5",
            )}
          >
            <button
              type="button"
              className="min-w-0 flex-1 px-2 py-1.5 text-left"
              onClick={() =>
                void chatsApi<SavedChat>(`/${chat.id}`).then(
                  (saved) => onOpen({ ...saved, proposals: saved.proposals ?? {} }),
                  (error) =>
                    toast.error(error instanceof Error ? error.message : "Could not open the chat"),
                )
              }
            >
              <span className="block truncate text-xs text-foreground">{chat.title}</span>
              <span className="block text-[10px] text-muted-foreground">
                {when(chat.updated_at)} · {chat.questions}{" "}
                {chat.questions === 1 ? "question" : "questions"}
              </span>
            </button>
            <Button
              variant="ghost"
              size="icon"
              className="size-7 shrink-0 text-muted-foreground opacity-60 hover:text-destructive group-hover:opacity-100"
              aria-label={`Delete chat ${chat.title}`}
              title="Delete chat"
              onClick={() =>
                void chatsApi<void>(`/${chat.id}`, { method: "DELETE" }).then(
                  () => {
                    setChats((previous) => (previous ?? []).filter((c) => c.id !== chat.id));
                    onDeleted(chat.id);
                  },
                  (error) =>
                    toast.error(
                      error instanceof Error ? error.message : "Could not delete the chat",
                    ),
                )
              }
            >
              <Trash2 className="size-3.5" />
            </Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function LoginCard({ login, context }: { login: LoginProposal; context: ToolContext }) {
  const navigate = useNavigate();
  const [state, setState] = useState<"idle" | "sending" | "done">("idle");
  const [outcome, setOutcome] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const send = async () => {
    const tab = findReplay(context, login.tabId);
    if (!tab) {
      setFailed(true);
      setOutcome("That Replay tab was closed.");
      return;
    }
    setState("sending");
    setFailed(false);
    const request = tab.request;
    const result = await sendHttpRequest({
      data: { ...request, method: request.method as "POST", timeout: 30000 },
    });
    if (!result.ok) {
      setState("idle");
      setFailed(true);
      setOutcome(result.error);
      return;
    }
    const response = {
      ...request,
      ...result,
      id: Date.now(),
      timestamp: new Date().toISOString(),
    } as Traffic & { setCookies: string[] };
    context.updateReplayResponse?.(login.tabId, response);
    const url = new URL(request.url);
    const cookies = cookiesFromSetCookie(result.setCookies ?? [], url);
    const token = tokenFromBody(result.responseBody);
    if (result.status >= 400) {
      setState("idle");
      setFailed(true);
      setOutcome(
        `Login returned ${result.status} ${result.statusText}. Check the request in Replay and send again.`,
      );
      return;
    }
    const saved = saveProfile(context, login.profile, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      cookies,
      origin: url.origin,
      variables: {},
    });
    setState("done");
    if ("error" in saved) {
      setFailed(true);
      setOutcome(saved.error ?? "Could not save the profile");
      return;
    }
    const kept = [...saved.profile.headers, ...saved.profile.cookies.map((c) => `cookie ${c}`)];
    setFailed(!kept.length);
    setOutcome(
      kept.length
        ? `${result.status} ${result.statusText}. Profile “${login.profile}” ${saved.status} with ${kept.join(", ")}.`
        : `${result.status} ${result.statusText}, but the response set no cookie and returned no token, so “${login.profile}” has no credentials yet.`,
    );
  };
  return (
    <div
      role="group"
      aria-label="Login proposal"
      className="space-y-2 rounded-md border border-primary/40 bg-primary/5 p-3 text-xs"
    >
      <div className="flex items-center gap-2 font-medium">
        <KeyRound className="size-4 text-primary" />
        Sign in as “{login.profile}”
      </div>
      <p className="break-all font-mono text-[11px]">{login.label}</p>
      <p className="text-muted-foreground">
        Opened as the Replay tab “Login: {login.profile}”. Sending it signs in to this target and
        saves the cookies and token it returns in the profile.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          disabled={state === "sending" || state === "done"}
          onClick={() => void send()}
        >
          {state === "sending" ? "Sending…" : state === "done" ? "Sent" : "Send and save profile"}
        </Button>
        <Button size="sm" variant="outline" onClick={() => void navigate({ to: "/replay" })}>
          Review in Replay
        </Button>
      </div>
      {outcome && (
        <p role="status" className={failed ? "text-warning" : "text-primary"}>
          {outcome}
        </p>
      )}
    </div>
  );
}

function ReplayCard({ draft, context }: { draft: ReplayDraft; context: ToolContext }) {
  const navigate = useNavigate();
  const open = () => {
    if (!findReplay(context, draft.tabId)) {
      toast.error("That Replay tab was closed");
      return;
    }
    context.focusReplayTab?.(draft.tabId);
    void navigate({ to: "/replay" });
  };
  return (
    <div
      role="group"
      aria-label="Replay draft"
      className="space-y-2 rounded-md border border-border bg-background/60 p-3 text-xs"
    >
      <div className="flex items-center gap-2 font-medium">
        <Send className="size-4 text-primary" />
        {draft.action === "created" ? "Replay tab opened" : "Replay tab edited"}: {draft.name}
      </div>
      <p className="break-all font-mono text-[11px]">{draft.label}</p>
      {draft.changes.length > 0 && (
        <p className="text-muted-foreground">Changed: {draft.changes.join(", ")}</p>
      )}
      <p className="text-muted-foreground">
        Not sent. Review it in Replay and click Send when it looks right.
      </p>
      <Button size="sm" variant="outline" onClick={open}>
        Open in Replay
      </Button>
    </div>
  );
}

function ActionCard({ action, context }: { action: PendingAction; context: ToolContext }) {
  const [state, setState] = useState<"idle" | "running" | "done" | "dismissed">("idle");
  const [outcome, setOutcome] = useState<{ text: string; failed: boolean } | null>(null);
  const approve = async () => {
    setState("running");
    try {
      setOutcome({ text: await runApprovedAction(action, context), failed: false });
      setState("done");
    } catch (error) {
      setOutcome({
        text: error instanceof Error ? error.message : "It did not run.",
        failed: true,
      });
      setState("idle");
    }
  };
  return (
    <div
      role="group"
      aria-label="Action to approve"
      className={cn(
        "space-y-2 rounded-md border p-3 text-xs",
        action.danger ? "border-destructive/40 bg-destructive/5" : "border-primary/40 bg-primary/5",
      )}
    >
      <div className="font-medium">{action.title}</div>
      <p className="break-all font-mono text-[11px]">{action.label}</p>
      {action.detail && <p className="text-muted-foreground">{action.detail}</p>}
      {action.warning && <p className="text-warning">{action.warning}</p>}
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant={action.danger ? "destructive" : "default"}
          disabled={state !== "idle"}
          onClick={() => void approve()}
        >
          {state === "running" ? "Working…" : state === "done" ? "Done" : action.confirm}
        </Button>
        {state === "idle" && (
          <Button size="sm" variant="outline" onClick={() => setState("dismissed")}>
            Not now
          </Button>
        )}
      </div>
      {state === "dismissed" && (
        <p className="text-muted-foreground">Skipped. Nothing was changed.</p>
      )}
      {outcome && (
        <p role="status" className={outcome.failed ? "text-warning" : "text-primary"}>
          {outcome.text}
        </p>
      )}
    </div>
  );
}

function ProposalCard({ proposal, context }: { proposal: ScanProposal; context: ToolContext }) {
  const scan = useOptionalScan();
  const navigate = useNavigate();
  const [done, setDone] = useState(false);
  const configure = async () => {
    if (!scan) return;
    const read = async () => {
      if (proposal.source === "history") {
        const row = findHistory(context, proposal.id);
        if (!row) throw new Error("That request is no longer in HTTP History");
        return context.details(row);
      }
      const tab = findReplay(context, proposal.id);
      if (!tab) throw new Error("That Replay tab was closed");
      return proposal.mode === "passive" ? (tab.response ?? tab.request) : tab.request;
    };
    try {
      await scan.prepare(read, proposal.mode);
      setDone(true);
      void navigate({ to: "/dashboard" });
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Could not prepare the scan");
    }
  };
  return (
    <div
      role="group"
      aria-label="Scan proposal"
      className="space-y-2 rounded-md border border-primary/40 bg-primary/5 p-3 text-xs"
    >
      <div className="flex items-center gap-2 font-medium">
        <ScanLine className="size-4 text-primary" />
        {proposal.mode === "active" ? "Active scan" : "Passive scan"} proposed
      </div>
      <p className="break-all font-mono text-[11px]">{proposal.label}</p>
      {proposal.reason && <p className="text-muted-foreground">{proposal.reason}</p>}
      {proposal.mode === "active" && (
        <p className="text-warning">
          Active checks send probe requests to this target. Only scan systems you are allowed to
          test.
        </p>
      )}
      <Button size="sm" disabled={!scan || done} onClick={() => void configure()}>
        {done ? "Opened in Dashboard" : "Review and configure scan"}
      </Button>
    </div>
  );
}

export function AiChatPanel({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [proposals, setProposals] = useState<Record<string, ChatCard>>({});
  const [chatId, setChatId] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [active, setActive] = useState<Active | undefined>(undefined);
  const [redact, setRedact] = useState(() => {
    try {
      return localStorage.getItem(REDACT_KEY) !== "false";
    } catch {
      return true;
    }
  });
  const list = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  const inspector = useInspector();
  const {
    traffic,
    sessions,
    setSessions,
    setActive: setActiveReplay,
    ensureTrafficDetails,
  } = inspector;
  const intruder = useIntruder();
  const flows = useOptionalFlows();
  const matrix = useOptionalMatrix();
  const sessionsRef = useRef(sessions);
  sessionsRef.current = sessions;
  const reservedTab = useRef(0);
  const scan = useOptionalScan();
  const profiles = useAuthProfiles();
  const context: ToolContext = {
    addReplayTab: (name, request, extra) => {
      // Ids are reserved here so several logins drafted in one answer never share a tab.
      const id = Math.max(nextReplayTabId(sessionsRef.current), reservedTab.current + 1);
      reservedTab.current = id;
      setSessions((previous) => [
        ...previous,
        { id, name, customName: true, request, ...(extra?.wsKind && { wsKind: extra.wsKind }) },
      ]);
      return id;
    },
    editReplayTab: (tabId, change) =>
      setSessions((previous) =>
        previous.map((tab) =>
          tab.id === tabId
            ? {
                ...tab,
                request: change.request,
                ...(change.name && { name: change.name, customName: true }),
              }
            : tab,
        ),
      ),
    focusReplayTab: (tabId) => setActiveReplay(tabId),
    updateReplayResponse: (tabId, response) =>
      setSessions((previous) =>
        previous.map((tab) =>
          tab.id === tabId ? { ...tab, response, error: undefined, loading: false } : tab,
        ),
      ),
    profiles: profiles?.ready ? { document: profiles.document, update: profiles.update } : null,
    traffic,
    sessions,
    details: ensureTrafficDetails,
    workspace: scan?.workspace ?? null,
    localRuns: scan?.localRuns ?? [],
    redact,
    features: {
      intruder: intruder && {
        workspace: intruder.workspace,
        ready: intruder.ready,
        config: intruder.config,
        update: intruder.update,
        active: intruder.active,
        run: intruder.run,
        localRuns: intruder.localRuns,
        getLocalResults: intruder.getLocalResults,
        start: intruder.start,
      },
      flows: flows && {
        workspace: flows.workspace,
        ready: flows.ready,
        document: flows.document,
        update: flows.update,
        activeRun: flows.activeRun,
        localRuns: flows.localRuns,
        start: (flow) => flows.start(flow),
      },
      matrix: matrix && {
        workspace: scan?.workspace ?? null,
        run: matrix.run,
        localRuns: matrix.localRuns,
        busy: matrix.busy,
        start: matrix.start,
      },
      intercept: inspector.intercept && {
        settings: inspector.intercept,
        held: inspector.held ?? [],
        set: inspector.setIntercept,
        forward: inspector.forwardHeld,
        drop: inspector.dropHeld,
      },
      scope:
        typeof inspector.scope === "string"
          ? {
              domains: inspector.scope.split(/[\s,]+/).filter(Boolean),
              enabled: inspector.scopeEnabled,
              update: inspector.updateScope,
            }
          : null,
      websocketWorkspace: inspector.view === "all" ? "" : inspector.view,
      closeReplayTab: (id) =>
        setSessions((previous) => {
          const rest = previous.filter((tab) => tab.id !== id);
          return rest.length ? rest : previous;
        }),
    },
  };
  // The tool loop reads the latest data even while it runs.
  const contextRef = useRef(context);
  contextRef.current = context;

  // Re-read the provider each time the panel opens, in case Settings changed.
  useEffect(() => {
    if (!open) return;
    activeProvider().then(setActive, () => setActive(null));
    input.current?.focus();
  }, [open]);

  useEffect(() => {
    if (list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [messages, busy]);

  async function ask(conversation: ChatMessage[]): Promise<Reply> {
    const response = await authorizedFetch(`${API_BASE}/api/ai/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ messages: conversation, tools: [...AI_TOOLS, ...FEATURE_TOOLS] }),
    });
    const body = (await response.json().catch(() => ({}))) as Partial<Reply> & { error?: string };
    if (!response.ok) throw new Error(body.error || `AI request failed (${response.status})`);
    return body as Reply;
  }

  async function send() {
    const text = draft.trim();
    if (!text || busy) return;
    const before = messages;
    const id = chatId ?? newChatId();
    let found = proposals;
    let conversation: ChatMessage[] = [...messages, { role: "user", content: text }];
    setMessages(conversation);
    setDraft("");
    setError(null);
    setBusy(true);
    try {
      for (let round = 0; ; round++) {
        const reply = await ask(conversation);
        if (reply.provider_name && reply.model)
          setActive({ name: reply.provider_name, model: reply.model });
        const calls = reply.tool_calls ?? [];
        conversation = [
          ...conversation,
          {
            role: "assistant",
            content: reply.reply ?? "",
            ...(calls.length ? { tool_calls: calls } : {}),
          },
        ];
        setMessages(conversation);
        if (!calls.length) break;
        if (round >= MAX_TOOL_ROUNDS)
          throw new Error("The AI used too many tools in a row. Ask a narrower question.");
        for (const call of calls) {
          let result: unknown;
          try {
            const args = call.arguments ?? {};
            const feature = await runFeatureTool(call.name, args, contextRef.current);
            const outcome = feature
              ? { result: feature.result }
              : await runTool(call.name, args, contextRef.current);
            result = outcome.result;
            const card: ChatCard | undefined = feature
              ? feature.action
                ? { kind: "action", action: feature.action }
                : feature.replayTab
                  ? { kind: "replay", ...feature.replayTab, action: "created", changes: [] }
                  : undefined
              : "proposal" in outcome && outcome.proposal
                ? outcome.proposal
                : "login" in outcome && outcome.login
                  ? { kind: "login", ...outcome.login }
                  : "replay" in outcome && outcome.replay
                    ? { kind: "replay", ...outcome.replay }
                    : undefined;
            if (card) {
              found = { ...found, [call.id]: card };
              setProposals(found);
            }
          } catch (failure) {
            result = { error: failure instanceof Error ? failure.message : String(failure) };
          }
          conversation = [
            ...conversation,
            {
              role: "tool",
              tool_call_id: call.id,
              name: call.name,
              content: JSON.stringify(result),
            },
          ];
        }
        setMessages(conversation);
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
      // Keep the question so it can be edited and sent again.
      if (conversation.length === before.length + 1) {
        setMessages(before);
        setDraft(text);
      }
    } finally {
      setBusy(false);
      input.current?.focus();
    }
    if (
      conversation.some((m) => m.role === "assistant") &&
      conversation.length > before.length + 1
    ) {
      const title =
        conversation
          .find((m) => m.role === "user")
          ?.content.split("\n")[0]
          ?.slice(0, 120) ?? "Chat";
      try {
        await chatsApi(`/${id}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            id,
            title,
            provider: active?.name ?? null,
            messages: conversation,
            proposals: found,
          }),
        });
        setChatId(id);
      } catch (failure) {
        toast.error(
          `Chat not saved: ${failure instanceof Error ? failure.message : String(failure)}`,
        );
      }
    }
  }

  const startNew = () => {
    setMessages([]);
    setProposals({});
    setChatId(null);
    setError(null);
    setShowHistory(false);
    input.current?.focus();
  };

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void send();
    }
  }

  return (
    <aside
      aria-label="AI Chat"
      hidden={!open}
      className={cn(
        "flex w-[min(420px,100vw)] shrink-0 flex-col border-l border-border bg-card",
        !open && "hidden",
      )}
    >
      <div className="flex h-11 shrink-0 items-center gap-2 border-b border-border px-3">
        <Sparkles className="size-4 text-primary" />
        <div className="min-w-0 flex-1">
          <h2 className="text-sm font-medium leading-4">AI Chat</h2>
          <p className="truncate text-[10px] text-muted-foreground">
            {active
              ? `${active.name} · ${active.model}`
              : active === null
                ? "No AI provider set"
                : "…"}
          </p>
        </div>
        <Button
          variant="ghost"
          size="icon"
          className="size-7"
          title="New chat"
          aria-label="New chat"
          disabled={busy || (messages.length === 0 && !showHistory)}
          onClick={startNew}
        >
          <Plus className="size-4" />
        </Button>
        <Button
          variant={showHistory ? "secondary" : "ghost"}
          size="icon"
          className="size-7"
          title="Chat history"
          aria-label="Chat history"
          aria-pressed={showHistory}
          disabled={busy}
          onClick={() => setShowHistory((shown) => !shown)}
        >
          <History className="size-4" />
        </Button>
        <Button asChild variant="ghost" size="icon" className="size-7" title="AI settings">
          <a href="/settings#ai" aria-label="AI settings">
            <Settings2 className="size-4" />
          </a>
        </Button>
        <Button
          variant="ghost"
          size="icon"
          className="size-7"
          title="Close"
          aria-label="Close AI Chat"
          onClick={onClose}
        >
          <X className="size-4" />
        </Button>
      </div>

      {showHistory ? (
        <div className="min-h-0 flex-1 overflow-y-auto p-3">
          <button
            type="button"
            className="mb-2 flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => setShowHistory(false)}
          >
            <ArrowLeft className="size-3.5" /> Back to chat
          </button>
          <ChatHistory
            current={chatId}
            onOpen={(chat) => {
              setMessages(chat.messages);
              setProposals(chat.proposals);
              setChatId(chat.id);
              setError(null);
              setShowHistory(false);
            }}
            onDeleted={(id) => {
              if (id === chatId) {
                setMessages([]);
                setProposals({});
                setChatId(null);
              }
            }}
          />
        </div>
      ) : (
        <div
          ref={list}
          className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3 text-[13px] leading-5"
          aria-live="polite"
        >
          {messages.length === 0 && (
            <div className="mt-8 space-y-2 text-center text-xs text-muted-foreground">
              <Bot className="mx-auto size-8 text-muted-foreground/60" />
              {active === null ? (
                <p>
                  Add an API key, choose a model and click <b>Use as default</b> in{" "}
                  <a className="text-primary underline" href="/settings#ai">
                    Settings → AI
                  </a>
                  .
                </p>
              ) : (
                <p>
                  Ask about your captured requests, Replay tabs or scan findings, or ask the AI to
                  propose a scan for an endpoint.
                </p>
              )}
            </div>
          )}
          {messages.map((message, index) => {
            if (message.role === "tool") {
              const proposal = message.tool_call_id ? proposals[message.tool_call_id] : undefined;
              return proposal ? (
                isLogin(proposal) ? (
                  <LoginCard key={index} login={proposal} context={context} />
                ) : isAction(proposal) ? (
                  <ActionCard key={index} action={proposal.action} context={context} />
                ) : isReplay(proposal) ? (
                  <ReplayCard key={index} draft={proposal} context={context} />
                ) : (
                  <ProposalCard key={index} proposal={proposal} context={context} />
                )
              ) : null;
            }
            return (
              <div key={index} className="space-y-1.5">
                {message.content.trim() && (
                  <div
                    className={cn(
                      "flex",
                      message.role === "user" ? "justify-end" : "justify-start",
                    )}
                  >
                    <div
                      data-role={message.role}
                      className={cn(
                        "max-w-[90%] rounded-lg px-3 py-2",
                        message.role === "user"
                          ? "bg-primary/15 text-foreground"
                          : "bg-secondary text-foreground",
                      )}
                    >
                      {message.role === "user" ? (
                        <p className="whitespace-pre-wrap break-words">{message.content}</p>
                      ) : (
                        <MessageBody text={message.content} />
                      )}
                    </div>
                  </div>
                )}
                {message.tool_calls?.map((call) => (
                  <p
                    key={call.id}
                    className="flex items-center gap-1.5 text-[11px] text-muted-foreground"
                  >
                    <Wrench className="size-3" />
                    {(TOOL_LABELS[call.name] ?? (() => call.name))(call.arguments ?? {})}
                  </p>
                ))}
              </div>
            );
          })}
          {busy && (
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <Loader2 className="size-3.5 animate-spin" /> Thinking…
            </div>
          )}
          {error && (
            <p
              role="alert"
              className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              {error}
            </p>
          )}
        </div>
      )}

      <label
        className="flex shrink-0 items-center gap-2 border-t border-border px-3 pt-2 text-[11px] text-muted-foreground"
        title="Authorization, Cookie, API key and CSRF headers are replaced by their length before requests are sent to the AI provider"
      >
        <input
          type="checkbox"
          checked={redact}
          onChange={(event) => {
            setRedact(event.target.checked);
            try {
              localStorage.setItem(REDACT_KEY, String(event.target.checked));
            } catch {
              /* storage may be unavailable */
            }
          }}
        />
        Hide cookies and auth headers from the AI
      </label>
      <form
        className="flex shrink-0 items-end gap-2 p-3 pt-2"
        onSubmit={(event) => {
          event.preventDefault();
          void send();
        }}
      >
        <textarea
          ref={input}
          aria-label="Message"
          rows={2}
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Message the AI (Enter to send, Shift+Enter for a new line)"
          className="inspector-input max-h-40 min-h-[2.75rem] flex-1 resize-y text-[13px]"
        />
        <Button type="submit" size="icon" aria-label="Send" disabled={busy || !draft.trim()}>
          {busy ? <Loader2 className="size-4 animate-spin" /> : <Send className="size-4" />}
        </Button>
      </form>
    </aside>
  );
}
