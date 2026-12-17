import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("sonner", () => ({ toast }));

import { AiSettings } from "@/components/ai-settings";

function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const provider = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  docs: "https://example.com",
  base_url: id === "local" ? "http://127.0.0.1:11434/v1" : `https://${id}.example/v1`,
  base_url_editable: id === "local",
  key_required: id !== "local",
  has_key: false,
  key_hint: null,
  model: null,
  configured: false,
  ...extra,
});

const initial = {
  default: null,
  providers: [provider("openai", "ChatGPT (OpenAI)"), provider("local", "Local LLM")],
};

afterEach(() => {
  vi.unstubAllGlobals();
  toast.success.mockReset();
  toast.error.mockReset();
});

describe("AI provider settings", () => {
  it("saves a key and model without ever showing the key again", async () => {
    const saved = {
      default: "openai",
      providers: [
        provider("openai", "ChatGPT (OpenAI)", { has_key: true, key_hint: "…1234", model: "gpt-chat", configured: true }),
        initial.providers[1],
      ],
    };
    const fetcher = vi.fn(async (_url: string, init?: RequestInit) =>
      reply(200, init?.method === "PUT" ? saved : initial),
    );
    vi.stubGlobal("fetch", fetcher);
    render(<AiSettings />);
    const card = await screen.findByRole("group", { name: "ChatGPT (OpenAI)" });
    fireEvent.change(within(card).getByLabelText("ChatGPT (OpenAI) API key"), { target: { value: " sk-secret-1234 " } });
    fireEvent.change(within(card).getByLabelText("ChatGPT (OpenAI) model"), { target: { value: "gpt-chat" } });
    fireEvent.click(within(card).getByRole("button", { name: "Use as default" }));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("ChatGPT (OpenAI) saved"));

    const [url, init] = fetcher.mock.calls[1] as unknown as [string, RequestInit];
    expect(url).toMatch(/\/api\/settings\/ai\/openai$/);
    expect(JSON.parse(String(init.body))).toEqual({ model: "gpt-chat", api_key: "sk-secret-1234", make_default: true });
    const keyInput = within(card).getByLabelText("ChatGPT (OpenAI) API key") as HTMLInputElement;
    expect(keyInput.value).toBe("");
    expect(keyInput.placeholder).toContain("…1234");
    expect(within(card).getByText("Default")).toBeTruthy();
    expect(within(card).getByText("Ready")).toBeTruthy();
  });

  it("loads models from a local server and reports provider errors", async () => {
    const fetcher = vi.fn(async (url: string) => {
      if (url.endsWith("/local/models")) return reply(200, { provider: "local", models: ["llama3", "qwen"] });
      if (url.endsWith("/local/test")) return reply(502, { error: "Cannot reach Local LLM. Is the server running and the URL right?" });
      return reply(200, initial);
    });
    vi.stubGlobal("fetch", fetcher);
    render(<AiSettings />);
    const card = await screen.findByRole("group", { name: "Local LLM" });
    fireEvent.change(within(card).getByLabelText("Local LLM server URL"), { target: { value: "http://10.0.0.5:1234/v1" } });
    fireEvent.click(within(card).getByRole("button", { name: "Load models" }));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Local LLM: 2 models available"));
    const [, init] = fetcher.mock.calls.find(([u]) => String(u).endsWith("/local/models")) as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ base_url: "http://10.0.0.5:1234/v1" });
    expect((within(card).getByLabelText("Local LLM model") as HTMLInputElement).value).toBe("llama3");

    fireEvent.click(within(card).getByRole("button", { name: "Test" }));
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Cannot reach Local LLM. Is the server running and the URL right?"));
  });
});

describe("AI agent models", () => {
  it("lets each agent use its own provider and model", async () => {
    const withAgents = {
      default: "openai",
      providers: [
        provider("openai", "ChatGPT (OpenAI)", { has_key: true, model: "gpt-chat", configured: true }),
        provider("local", "Local LLM", { model: "llama" }),
      ],
      agents: [
        { id: "recon", name: "Recon", provider: null, model: null },
        { id: "planner", name: "Planner", provider: null, model: null },
        { id: "reporter", name: "Report writer", provider: null, model: null },
      ],
    };
    const fetcher = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method !== "PUT") return reply(200, withAgents);
      const body = JSON.parse(String(init.body));
      return reply(200, {
        ...withAgents,
        agents: withAgents.agents.map((a) => (a.id === "recon" ? { ...a, ...body } : a)),
      });
    });
    vi.stubGlobal("fetch", fetcher);
    render(<AiSettings />);
    const group = await screen.findByRole("group", { name: "AI agent models" });
    expect(within(group).getByText(/ChatGPT \(OpenAI\) · gpt-chat/)).toBeTruthy();
    fireEvent.change(within(group).getByLabelText("Recon provider"), { target: { value: "local" } });
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Recon uses Local LLM"));
    const [url, init] = fetcher.mock.calls[1] as unknown as [string, RequestInit];
    expect(url).toMatch(/\/api\/settings\/ai-agents\/recon$/);
    expect(init.method).toBe("PUT");
    expect(JSON.parse(String(init.body))).toEqual({ provider: "local", model: null });
  });
});
