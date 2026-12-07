import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("sonner", () => ({ toast }));

import { BrowserSettings, OpenBrowserButton } from "@/components/browser-launch";

function reply(status: number, body: unknown) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  toast.success.mockReset();
  toast.error.mockReset();
});

describe("Open browser", () => {
  it("asks the API to launch a proxied browser and reports where it points", async () => {
    const fetcher = vi.fn(async () =>
      reply(200, { browser: "Google Chrome", proxy: "127.0.0.1:8888", url: "about:blank" }),
    );
    vi.stubGlobal("fetch", fetcher);
    render(<OpenBrowserButton />);
    fireEvent.click(screen.getByRole("button", { name: "Open browser" }));
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        "Google Chrome opened through Slurp (127.0.0.1:8888)",
      ),
    );
    const [url, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toMatch(/\/api\/browser\/open$/);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({});
  });

  it("sends the optional start page and shows the server's error", async () => {
    const fetcher = vi.fn(async () =>
      reply(404, { error: "Chrome, Chromium, Edge or Brave was not found." }),
    );
    vi.stubGlobal("fetch", fetcher);
    render(<BrowserSettings />);
    fireEvent.change(screen.getByLabelText("Start page"), {
      target: { value: " https://example.com " },
    });
    fireEvent.click(screen.getByRole("button", { name: /Open browser/ }));
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith("Chrome, Chromium, Edge or Brave was not found."),
    );
    const [, init] = fetcher.mock.calls[0] as unknown as [string, RequestInit];
    expect(JSON.parse(String(init.body))).toEqual({ url: "https://example.com" });
  });
});
