import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

vi.mock("@/components/proxy-listener-settings", () => ({ ProxyListenerSettingsPanel: () => <section>Listener panel</section> }));
vi.mock("@/components/reverse-proxies", () => ({ ReverseProxySettings: () => <section>Reverse panel</section> }));
vi.mock("@/components/browser-launch", () => ({ BrowserSettings: () => <section>Browser panel</section>, OpenBrowserButton: () => null }));
vi.mock("@/components/ai-settings", () => ({ AiSettings: () => <section>AI panel</section> }));

import { InspectorProvider, SettingsView } from "@/components/inspector";

// Node's experimental global localStorage can shadow jsdom's; use a predictable stand-in.
const stored = new Map<string, string>();
beforeEach(() => {
  vi.stubGlobal("localStorage", {
    getItem: (key: string) => stored.get(key) ?? null,
    setItem: (key: string, value: string) => void stored.set(key, value),
    removeItem: (key: string) => void stored.delete(key),
    clear: () => stored.clear(),
  });
});

afterEach(() => {
  stored.clear();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Settings tabs", () => {
  it("shows one section group at a time and remembers the chosen tab", () => {
    const view = render(<InspectorProvider><SettingsView /></InspectorProvider>);
    expect(screen.getByText("Listener panel")).toBeTruthy();
    expect(screen.queryByText("AI panel")).toBeNull();
    const ai = screen.getByRole("tab", { name: "AI" });
    fireEvent.mouseDown(ai);
    fireEvent.click(ai);
    expect(screen.getByText("AI panel")).toBeTruthy();
    expect(screen.queryByText("Listener panel")).toBeNull();
    expect(window.location.hash).toBe("#ai");
    view.unmount();
    window.history.replaceState(null, "", "/");
    render(<InspectorProvider><SettingsView /></InspectorProvider>);
    expect(screen.getByRole("tab", { name: "AI", selected: true })).toBeTruthy();
  });

  it("opens the tab named in the URL hash", () => {
    window.history.replaceState(null, "", "/#browser");
    render(<InspectorProvider><SettingsView /></InspectorProvider>);
    expect(screen.getByText("Browser panel")).toBeTruthy();
  });
});
