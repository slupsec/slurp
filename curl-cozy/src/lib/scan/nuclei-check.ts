import type { CheckOutput, ScanCheck, TemplateInput } from "./types";
import { result } from "./extended-checks";

/** Pasted text may hold several templates separated by `---` lines. */
export function splitTemplates(texts: string[]): string[] {
  return texts
    .flatMap((text) => text.split(/^---[ \t]*$/m))
    .filter((text) =>
      text.split("\n").some((line) => line.trim() !== "" && !line.trim().startsWith("#")),
    );
}

export const nucleiTemplate: ScanCheck = {
  id: "nuclei-template",
  name: "Nuclei templates",
  active: true,
  perParameter: false,
  async run(ctx) {
    const templates: TemplateInput[] = [
      ...(ctx.templateNames ?? []).map((name) => ({ name })),
      ...splitTemplates(ctx.nucleiTemplates ?? []).map((yaml) => ({ yaml })),
    ];
    if (!templates.length)
      return result("Choose a saved template or paste a Nuclei template YAML document.", true);
    if (!ctx.runTemplate) return result("Templates need the Slurp server.", true);
    const findings: CheckOutput["findings"] = [];
    const notes: string[] = [];
    let executed = 0,
      sent = 0;
    for (const template of templates) {
      let output;
      try {
        output = await ctx.runTemplate(template);
      } catch (error) {
        // The scan was stopped or hit a limit: keep what already matched.
        notes.push(error instanceof Error ? error.message : "stopped");
        break;
      }
      executed++;
      sent += output.sent;
      notes.push(...output.notes.map((note) => `${output.id}: ${note}`));
      if (output.finding && output.evidenceIds.length)
        findings.push({ ...output.finding, evidenceIds: output.evidenceIds });
    }
    return {
      findings,
      message: `${executed} of ${templates.length} template(s) ran, ${sent} request(s) sent, ${findings.length} matched.${notes.length ? ` Notes: ${notes.slice(0, 10).join("; ")}`.slice(0, 4000) : ""}`,
      inconclusive: !findings.length && notes.length > 0,
    };
  },
};

export const nucleiChecks = [nucleiTemplate];
