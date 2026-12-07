import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";

const navigate = vi.hoisted(() => vi.fn());
vi.mock("@tanstack/react-router", async (original) => ({ ...(await original<object>()), useNavigate: () => navigate }));
const inspector = vi.hoisted(() => ({
  traffic: [{ id: 1, apiId: "t1", method: "GET", url: "https://api.example.com/users/1", headers: { Cookie: "sid=secret" }, body: "", status: 200, statusText: "OK", duration: 1, size: 2, timestamp: "2026-12-07T00:00:00Z", responseHeaders: {}, responseBody: "{}" }],
  sessions: [] as { id: number; name: string; request: unknown; response?: unknown }[],
  setSessions: (change: (previous: never[]) => never[]) => { inspector.sessions = change(inspector.sessions as never[]); },
  ensureTrafficDetails: async (row: unknown) => row,
}));
vi.mock("@/components/inspector", () => ({ useInspector: () => inspector }));
const scan = vi.hoisted(() => ({ workspace: null, localRuns: [], prepare: vi.fn(async () => {}) }));
vi.mock("@/lib/scan-context", () => ({ useOptionalScan: () => scan }));
const profiles = vi.hoisted(() => ({ ready: true, document: { profiles: [] as { name: string; headers: Record<string, string>; cookies: { name: string; value: string }[] }[], active: null }, update(change: (d: unknown) => unknown) { profiles.document = change(profiles.document) as typeof profiles.document; } }));
vi.mock("@/components/auth-profiles-provider", () => ({ useAuthProfiles: () => profiles }));

import { AiChatButton, AiChatPanel } from "@/components/ai-chat";

function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const settings = {
  default: "anthropic",
  providers: [{ id: "anthropic", name: "Claude (Anthropic)", configured: true, model: "claude-sonnet-5-5" }],
};

function Harness() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <AiChatButton open={open} onToggle={() => setOpen((o) => !o)} />
      <AiChatPanel open={open} onClose={() => setOpen(false)} />
    </>
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  scan.prepare.mockClear();
  navigate.mockClear();
});

describe("AI Chat", () => {
  it("opens from the header button and sends the whole conversation", async () => {
    const fetcher = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/settings/ai")) return reply(200, settings);
      if (url.includes("/api/ai/chats")) return reply(200, {});
      const body = JSON.parse(String(init?.body)) as { messages: unknown[] };
      return reply(200, {
        reply: `Answer ${body.messages.length}\n\`\`\`http\nGET /users/2 HTTP/1.1\n\`\`\``,
        provider_name: "Claude (Anthropic)",
        model: "claude-sonnet-5-5",
        ms: 10,
      });
    });
    vi.stubGlobal("fetch", fetcher);
    render(<Harness />);
    expect(screen.queryByRole("complementary", { name: "AI Chat" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "AI Chat" }));
    expect(await screen.findByText("Claude (Anthropic) · claude-sonnet-5-5")).toBeTruthy();

    const box = screen.getByLabelText("Message");
    fireEvent.change(box, { target: { value: "What is IDOR?" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(await screen.findByText("Answer 1")).toBeTruthy();
    expect(screen.getByText("GET /users/2 HTTP/1.1")).toBeTruthy();

    fireEvent.change(box, { target: { value: "Show a test" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("Answer 3")).toBeTruthy();
    const chatCalls = fetcher.mock.calls.filter(([u]) => String(u).endsWith("/api/ai/chat"));
    const last = JSON.parse(String((chatCalls[1] as unknown as [string, RequestInit])[1].body));
    expect(last.messages.map((m: { role: string }) => m.role)).toEqual(["user", "assistant", "user"]);

    fireEvent.click(screen.getByRole("button", { name: "Close AI Chat" }));
    expect(screen.queryByRole("complementary", { name: "AI Chat" })).toBeNull();
  });

  it("explains a missing provider and keeps the question after an error", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) =>
      url.endsWith("/api/settings/ai")
        ? reply(200, { default: null, providers: [] })
        : reply(412, { error: "Choose a default AI provider in Settings → AI first" }),
    ));
    render(<AiChatPanel open onClose={() => {}} />);
    expect(await screen.findByText(/Use as default/)).toBeTruthy();
    const box = screen.getByLabelText("Message") as HTMLTextAreaElement;
    fireEvent.change(box, { target: { value: "hello" } });
    fireEvent.keyDown(box, { key: "Enter" });
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("Choose a default AI provider"));
    expect(box.value).toBe("hello");
  });
});

describe("AI Chat tools", () => {
  it("runs tools the AI asks for and lets the user start a proposed scan", async () => {
    const bodies: { messages: { role: string; content: string; tool_call_id?: string }[]; tools: { name: string }[] }[] = [];
    const replies = [
      { reply: "", tool_calls: [{ id: "c1", name: "get_request", arguments: { id: "t1" } }] },
      { reply: "This looks like an IDOR candidate.", tool_calls: [{ id: "c2", name: "propose_scan", arguments: { source: "history", id: "t1", mode: "active", reason: "Check user id access" } }] },
      { reply: "I proposed an active scan; review it in the card." },
    ];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/settings/ai")) return reply(200, settings);
      if (url.includes("/api/ai/chats")) return reply(200, {});
      bodies.push(JSON.parse(String(init?.body)));
      return reply(200, { ...replies[bodies.length - 1], provider_name: "Claude (Anthropic)", model: "m", ms: 1 });
    }));
    render(<AiChatPanel open onClose={() => {}} />);
    const box = screen.getByLabelText("Message");
    fireEvent.change(box, { target: { value: "Check request t1" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(await screen.findByText("I proposed an active scan; review it in the card.")).toBeTruthy();

    expect(bodies[0]!.tools.map((t) => t.name)).toContain("propose_scan");
    const toolResult = bodies[1]!.messages.find((m) => m.role === "tool")!;
    expect(toolResult.tool_call_id).toBe("c1");
    expect(toolResult.content).toContain("api.example.com/users/1");
    expect(toolResult.content).not.toContain("sid=secret");
    expect(screen.getByText("Read request t1")).toBeTruthy();

    const card = screen.getByRole("group", { name: "Scan proposal" });
    expect(card.textContent).toContain("GET https://api.example.com/users/1");
    expect(card.textContent).toContain("send probe requests");
    expect(scan.prepare).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Review and configure scan" }));
    await waitFor(() => expect(scan.prepare).toHaveBeenCalledWith(expect.any(Function), "active"));
    expect(navigate).toHaveBeenCalledWith({ to: "/dashboard" });
  });
});

describe("AI Chat history", () => {
  it("saves each conversation and reopens or deletes it from the history list", async () => {
    const saved = new Map<string, { title: string; messages: unknown[]; proposals: unknown }>();
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/settings/ai")) return reply(200, settings);
      const match = url.match(/\/api\/ai\/chats(?:\/([^/?]+))?$/);
      if (match) {
        const id = match[1];
        if (!id) return reply(200, { chats: [...saved].map(([key, chat]) => ({ id: key, title: chat.title, updated_at: "2026-12-07T10:00:00Z", provider: null, questions: 1 })) });
        if (init?.method === "PUT") {
          saved.set(id, JSON.parse(String(init.body)));
          return reply(200, {});
        }
        if (init?.method === "DELETE") {
          saved.delete(id);
          return new Response(null, { status: 204 });
        }
        return reply(200, { id, ...saved.get(id) });
      }
      return reply(200, { reply: "Use a second account.", provider_name: "Claude (Anthropic)", model: "m", ms: 1 });
    }));
    render(<AiChatPanel open onClose={() => {}} />);
    const box = screen.getByLabelText("Message");
    fireEvent.change(box, { target: { value: "How to test IDOR?\nDetails" } });
    fireEvent.keyDown(box, { key: "Enter" });
    await waitFor(() => expect(saved.size).toBe(1));
    const [first] = [...saved.values()];
    expect(first!.title).toBe("How to test IDOR?");
    expect(first!.messages).toHaveLength(2);

    fireEvent.click(screen.getByRole("button", { name: "New chat" }));
    expect(screen.queryByText("Use a second account.")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Chat history" }));
    fireEvent.click(await screen.findByText("How to test IDOR?"));
    expect(await screen.findByText("Use a second account.")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Chat history" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete chat How to test IDOR?" }));
    await waitFor(() => expect(saved.size).toBe(0));
    expect(await screen.findByText("No saved chats yet.")).toBeTruthy();
  });
});

describe("AI Chat login card", () => {
  it("sends the drafted login only when the user clicks, then saves the profile", async () => {
    const replies = [
      { reply: "", tool_calls: [{ id: "l1", name: "propose_login", arguments: { profile: "User A", method: "POST", url: "https://app.example.com/api/login", headers: { "Content-Type": "application/json" }, body: '{"email":"a@x.test","password":"pw"}' } }] },
      { reply: "Click Send on the card to sign in." },
    ];
    let chats = 0;
    const sent: { url: string; body: string }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/api/settings/ai")) return reply(200, settings);
      if (url.includes("/api/ai/chats")) return reply(200, {});
      if (url.endsWith("/api/replay/send")) {
        sent.push(JSON.parse(String(init?.body)));
        return reply(200, { ok: true, status: 200, statusText: "OK", duration: 5, size: 20, responseHeaders: {}, setCookies: ["sid=alice-session; HttpOnly"], responseBody: '{"token":"tok-alice-123"}' });
      }
      return reply(200, { ...replies[chats++], provider_name: "Claude (Anthropic)", model: "m", ms: 1 });
    }));
    render(<AiChatPanel open onClose={() => {}} />);
    const box = screen.getByLabelText("Message");
    fireEvent.change(box, { target: { value: "Log in as alice a@x.test / pw" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(await screen.findByText("Click Send on the card to sign in.")).toBeTruthy();
    expect(sent).toHaveLength(0);
    expect(inspector.sessions.map((t) => t.name)).toContain("Login: User A");

    fireEvent.click(screen.getByRole("button", { name: "Send and save profile" }));
    expect(await screen.findByText(/Profile “User A” created with Authorization, cookie sid/)).toBeTruthy();
    expect(sent[0]).toMatchObject({ url: "https://app.example.com/api/login", body: '{"email":"a@x.test","password":"pw"}' });
    expect(profiles.document.profiles[0]).toMatchObject({ name: "User A", headers: { Authorization: "Bearer tok-alice-123" } });
    expect(profiles.document.profiles[0]!.cookies[0]).toMatchObject({ name: "sid", value: "alice-session" });
  });
});
