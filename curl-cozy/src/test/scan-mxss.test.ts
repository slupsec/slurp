import { expect, it } from "vitest";
import { scanChecks } from "../lib/scan/checks";
import { mxssPayloads } from "../lib/scan/browser-checks";
import { metadata } from "../lib/scan/registry";

it("ships annotation-xml payloads for the ammonia mXSS case", () => {
  const values = mxssPayloads.map((payload) => payload("marker"));
  // Every payload carries the marker, so the browser validator can tie an execution to it.
  expect(values.every((value) => value.includes("marker"))).toBe(true);
  expect(new Set(values).size).toBe(values.length);
  // The four ammonia annotation-xml variants: style, textarea, noscript and iframe srcdoc.
  const ammonia = values.filter((value) => value.includes("annotation-xml"));
  expect(ammonia).toHaveLength(4);
  expect(ammonia.some((value) => value.includes("<style>"))).toBe(true);
  expect(ammonia.some((value) => value.includes("<textarea>"))).toBe(true);
  expect(ammonia.some((value) => value.includes("<noscript>"))).toBe(true);
  expect(ammonia.some((value) => value.includes("srcdoc"))).toBe(true);
  // Other parser-differential families added later stay in the set.
  expect(values.some((value) => value.includes("&Tab;javascript:"))).toBe(true);
  expect(values.some((value) => value.includes("<?x </noscript ?>"))).toBe(true);
  expect(values.some((value) => value.startsWith("</script>"))).toBe(true);
  expect(scanChecks.some((check) => check.id === "mxss")).toBe(true);
  expect(metadata("mxss").category).toBe("Browser");
  expect(metadata("mxss").impact).toBe("medium");
});
