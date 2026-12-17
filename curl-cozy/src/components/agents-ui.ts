import type { AgentLabel, Verdict } from "@/lib/agents-api";

export const select = "rounded border border-border bg-background px-2 py-1 text-xs";
export const message = (error: unknown) => (error instanceof Error ? error.message : String(error));
export const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString() : "");
export const by = (agent?: AgentLabel) => (agent ? `${agent.providerName} · ${agent.model}` : "");

export const SEVERITY_CLASS: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-amber-400 text-black",
  low: "bg-sky-500 text-white",
  none: "bg-muted text-muted-foreground",
  info: "bg-muted text-muted-foreground",
};

export const VERDICT_LABELS: Record<Verdict, string> = {
  verified: "Verified",
  false_positive: "False positive",
  needs_review: "Needs review",
};

export const VERDICT_CLASS: Record<Verdict, string> = {
  verified: "border-red-500/60 text-red-600 dark:text-red-400",
  false_positive: "border-emerald-500/60 text-emerald-700 dark:text-emerald-400",
  needs_review: "border-amber-500/60 text-amber-700 dark:text-amber-400",
};
