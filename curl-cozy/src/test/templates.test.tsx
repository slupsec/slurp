import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TemplatesView } from "../components/templates";
import * as api from "../lib/templates-api";

vi.mock("@tanstack/react-router", () => ({ Link: () => null }));
vi.mock("../components/inspector", () => ({ useInspector: () => ({ session: null }) }));
vi.mock("../components/auth-profiles-provider", () => ({ useAuthProfiles: () => undefined }));
vi.mock("../lib/templates-api", async (original) => ({
  ...(await original<typeof api>()),
  fetchTemplates: vi.fn(),
  fetchTemplate: vi.fn(),
  validateTemplate: vi.fn(),
  updateTemplate: vi.fn(),
  deleteTemplate: vi.fn(),
  createTemplate: vi.fn(),
}));

const template = (id: string, more: Partial<api.TemplateSummary> = {}): api.TemplateSummary => ({
  id,
  file: id,
  name: `Name ${id}`,
  severity: "high",
  description: "",
  authors: [],
  tags: ["lfi"],
  references: [],
  cwe: "",
  cve: "",
  cvss: "",
  requests: 1,
  problems: [],
  warnings: [],
  oast: false,
  runnable: true,
  enabled: true,
  ...more,
});

beforeEach(() => {
  vi.mocked(api.fetchTemplates).mockResolvedValue({
    directory: "/home/me/.slurp/scan-templates",
    oast: false,
    templates: [
      template("one"),
      template("two", { runnable: false, problems: ["flow is not supported"] }),
    ],
  });
  vi.mocked(api.fetchTemplate).mockImplementation(async (name) => ({
    ...template(name),
    yaml: `id: ${name}\n`,
  }));
  vi.mocked(api.validateTemplate).mockResolvedValue(
    template("one", { runnable: false, problems: ["the template has no http requests"] }),
  );
  vi.mocked(api.updateTemplate).mockResolvedValue(template("one"));
  vi.mocked(api.deleteTemplate).mockResolvedValue({ ok: true });
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it("lists, edits, validates and saves a template", async () => {
  render(<TemplatesView />);
  fireEvent.click(await screen.findByText("Name one"));
  const editor = await screen.findByLabelText<HTMLTextAreaElement>("Template YAML");
  expect(editor.value).toBe("id: one\n");
  expect(await screen.findByText("the template has no http requests")).toBeTruthy();
  const save = screen.getByRole<HTMLButtonElement>("button", { name: "Save" });
  expect(save.disabled).toBe(true);
  fireEvent.change(editor, { target: { value: "id: one\ninfo: {}\n" } });
  fireEvent.click(save);
  await waitFor(() =>
    expect(api.updateTemplate).toHaveBeenCalledWith("one", { yaml: "id: one\ninfo: {}\n" }),
  );
});

it("keeps unsaved text unless the user agrees, and confirms deletion", async () => {
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
  render(<TemplatesView />);
  fireEvent.click(await screen.findByText("Name one"));
  const editor = await screen.findByLabelText<HTMLTextAreaElement>("Template YAML");
  fireEvent.change(editor, { target: { value: "changed" } });
  fireEvent.click(screen.getByText("Name two"));
  expect(confirm).toHaveBeenCalledTimes(1);
  expect(editor.value).toBe("changed");
  fireEvent.click(screen.getByLabelText("Delete template"));
  expect(api.deleteTemplate).not.toHaveBeenCalled();
  confirm.mockReturnValue(true);
  fireEvent.click(screen.getByLabelText("Delete template"));
  await waitFor(() => expect(api.deleteTemplate).toHaveBeenCalledWith("one"));
});

it("filters templates that cannot run and toggles one", async () => {
  render(<TemplatesView />);
  await screen.findByText("Name one");
  fireEvent.click(screen.getByLabelText("Enable one"));
  await waitFor(() => expect(api.updateTemplate).toHaveBeenCalledWith("one", { enabled: false }));
  fireEvent.change(screen.getByLabelText("Filter by state"), { target: { value: "problem" } });
  expect(screen.queryByText("Name one")).toBeNull();
  expect(screen.getByText("Name two")).toBeTruthy();
});
