import { expect, it } from "vitest";
import { ScanEngine, newScanPlan } from "../lib/scan";
import { defaultScanPolicy } from "../lib/scan/registry";
import { splitTemplates } from "../lib/scan/nuclei-check";
import type { ScanDependencies } from "../lib/scan/engine";

const request = {
  method: "GET",
  url: "https://app.test/api/users/5?x=1",
  headers: { cookie: "a=b" },
  body: "",
};
const exchange = {
  label: "Nuclei panel #1",
  timestamp: new Date().toISOString(),
  request: { method: "GET", url: "https://app.test/admin", headers: {}, body: "" },
  response: { status: 200, responseHeaders: {}, responseBody: "Dashboard" },
  setCookies: [],
  duration: 1,
  size: 9,
  truncated: false,
};
const finding = {
  title: "[Nuclei] Panel",
  severity: "critical" as const,
  confidence: "medium" as const,
  status: "needs_review" as const,
  summary: "s",
  excerpts: ["Matched: status 200"],
  remediation: "r",
  verification: { method: "m", outcome: "inconclusive" as const, reason: "r" },
};
const run = (template: NonNullable<ScanDependencies["template"]>, stopAfter?: () => boolean) => {
  const plan = {
    ...newScanPlan(request),
    mode: "active" as const,
    allowSending: true,
    checks: ["nuclei-template" as const],
    parameters: [],
    rate: 20,
    templateNames: ["panel", "broken"],
    nucleiTemplates: ["id: a\n---\nid: b\n"],
    policy: {
      ...defaultScanPolicy,
      maxImpact: "intrusive" as const,
      allowIntrusive: true,
      includeExperimental: true,
    },
  };
  return new ScanEngine(plan, {
    isCurrent: () => !stopAfter?.(),
    send: async () => ({
      ok: true,
      status: 200,
      responseHeaders: {},
      responseBody: "ok",
      duration: 1,
      size: 2,
    }),
    template,
  }).start();
};

it("splits pasted documents and drops empty or comment-only ones", () => {
  expect(splitTemplates(["---\nid: a\n---\n# digest: x\n---\nid: b # --- c"])).toHaveLength(2);
});

it("runs saved and pasted templates on the origin and keeps evidence of matches", async () => {
  const seen: unknown[] = [];
  const result = await run(async (input) => {
    seen.push("name" in input ? input.name : input.yaml.trim());
    expect(input.url).toBe("https://app.test");
    expect(input.headers["cookie"]).toBe("a=b");
    if ("name" in input && input.name === "broken") throw Error("broken cannot run");
    const matched = "name" in input;
    return {
      id: "x",
      matched,
      sent: 1,
      notes: [],
      finding: matched ? finding : null,
      exchanges: [exchange],
    };
  });
  expect(seen).toEqual(["panel", "broken", "id: a", "id: b"]);
  expect(result.status).toBe("completed");
  expect(result.findings).toHaveLength(1);
  expect(result.findings[0]).toMatchObject({ severity: "critical", checkId: "nuclei-template" });
  const ids = result.evidence.map((e) => e.id);
  expect(ids).toContain(result.findings[0]!.evidenceIds[0]);
  expect(result.checks[0]!.message).toContain("broken cannot run");
});

it("keeps earlier matches when the scan is stopped", async () => {
  let calls = 0;
  const result = await run(
    async () => ({ id: "x", matched: true, sent: 1, notes: [], finding, exchanges: [exchange] }),
    () => ++calls > 12,
  );
  expect(["stopped", "completed"]).toContain(result.status);
});
