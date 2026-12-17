import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { normalizeStoredTabs, serializeTabs } from "@/lib/replay-tabs";

const api = vi.hoisted(() => ({
  fetchTraffic: vi.fn(),
  clearTraffic: vi.fn(),
  fetchWorkspaces: vi.fn(),
  createWorkspace: vi.fn(),
  renameWorkspace: vi.fn(),
  deleteWorkspace: vi.fn(),
  activateWorkspace: vi.fn(),
  fetchSession: vi.fn(),
  useTemporarySession: vi.fn(),
  saveReplay: vi.fn(),
  fetchReplayTabs: vi.fn(),
  saveReplayTabs: vi.fn(),
}));
const sender = vi.hoisted(() => ({
  sendHttpRequest: vi.fn(),
  sendHttpGroup: vi.fn(),
  MAX_GROUP_SEND: 30,
}));
vi.mock("@/lib/api", () => api);
vi.mock("@/lib/ws", () => ({ useTrafficStream: () => ({ status: "disconnected" }) }));
vi.mock("@/lib/replay.functions", () => sender);
vi.mock("@/components/ui/resizable", () => {
  const Box = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>;
  return {
    HistoryPanelGroup: Box,
    ResizablePanelGroup: Box,
    ResizablePanel: Box,
    ResizableHandle: () => null,
  };
});
vi.mock("@tanstack/react-start", () => ({ useServerFn: (fn: unknown) => fn }));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children }: { children: React.ReactNode }) => <a>{children}</a>,
}));

import { InspectorProvider, ReplayView } from "@/components/inspector";

const ok = (status: number, body: string, offset: number) => ({
  ok: true,
  status,
  statusText: status === 200 ? "OK" : "Conflict",
  duration: 4,
  size: body.length,
  responseHeaders: {},
  setCookies: [],
  responseBody: body,
  sentOffsetMicros: offset,
});

describe("Replay send group", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.fetchReplayTabs.mockResolvedValue({ tabs: [], active: null });
    api.saveReplayTabs.mockResolvedValue(undefined);
    api.fetchTraffic.mockRejectedValue(new Error("offline"));
    api.fetchSession.mockRejectedValue(new Error("offline"));
    api.fetchWorkspaces.mockRejectedValue(new Error("offline"));
  });
  afterEach(cleanup);

  it("keeps group membership when tabs are saved and loaded", () => {
    const request = { method: "POST", url: "http://127.0.0.1/redeem", headers: {}, body: "" };
    const doc = serializeTabs(
      [
        { id: 1, name: "a", group: true, request },
        { id: 2, name: "b", request },
      ],
      1,
    );
    expect(doc.tabs[0]).toMatchObject({ group: true });
    expect(doc.tabs[1]).not.toHaveProperty("group");
    expect(normalizeStoredTabs(doc).map((tab) => tab.group)).toEqual([true, undefined]);
  });

  it("sends the ticked tabs together and shows the results", async () => {
    sender.sendHttpGroup.mockResolvedValue({
      ok: true,
      mode: "last-byte-sync",
      spreadMicros: 42,
      results: [ok(200, "redeemed", 0), ok(409, "already used", 42)],
    });
    render(
      <InspectorProvider>
        <ReplayView />
      </InspectorProvider>,
    );
    const send = screen.getByRole("button", { name: /send group \(0\)/i });
    expect(send).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Request URL"), {
      target: { value: "http://127.0.0.1:9/redeem?n=1" },
    });
    fireEvent.click(screen.getByLabelText(/add untitled request to send group/i));
    fireEvent.click(screen.getByRole("button", { name: "New session" }));
    fireEvent.change(screen.getByLabelText("Request URL"), {
      target: { value: "http://127.0.0.1:9/redeem?n=2" },
    });
    const boxes = screen.getAllByLabelText(/to send group/i);
    fireEvent.click(boxes[boxes.length - 1]!);

    fireEvent.click(screen.getByRole("button", { name: /send group \(2\)/i }));
    await waitFor(() => expect(sender.sendHttpGroup).toHaveBeenCalledTimes(1));
    const requests = sender.sendHttpGroup.mock.calls[0]![0] as { url: string }[];
    expect(requests.map((r) => r.url)).toEqual([
      "http://127.0.0.1:9/redeem?n=1",
      "http://127.0.0.1:9/redeem?n=2",
    ]);
    expect(sender.sendHttpRequest).not.toHaveBeenCalled();

    const dialog = await screen.findByRole("dialog", { name: "Send group results" });
    expect(within(dialog).getByText("200 × 1")).toBeInTheDocument();
    expect(within(dialog).getByText("409 × 1")).toBeInTheDocument();
    expect(within(dialog).getByText("Response lengths differ")).toBeInTheDocument();
    expect(dialog.textContent).toContain("0.042 ms");
  });
});
