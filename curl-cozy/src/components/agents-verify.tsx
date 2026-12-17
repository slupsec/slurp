import { useEffect, useState } from "react";
import { Check, ShieldCheck, Sparkles, X } from "lucide-react";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import type { PendingApproval, Verification } from "@/lib/agents-api";
import { fetchScanFindings, type DashboardFinding } from "@/lib/scan-api";
import {
  SEVERITY_CLASS,
  VERDICT_CLASS,
  VERDICT_LABELS,
  by,
  message,
  select,
  when,
} from "./agents-ui";

type FindingRef = { runId: string; findingId: string };

/** The Verifier's request for permission to send one round of experiments. */
export function ApprovalCard({
  pending,
  onAnswer,
}: {
  pending: PendingApproval;
  onAnswer: (approve: boolean) => void;
}) {
  const writes = pending.experiments.some((e) => e.stateChanging);
  return (
    <section
      aria-label="Approve requests"
      className="space-y-2 rounded-lg border border-amber-500/60 bg-amber-500/5 p-3 text-xs"
    >
      <div className="flex flex-wrap items-center gap-2">
        <ShieldCheck className="size-4 text-amber-600" />
        <h3 className="text-sm font-medium">{pending.title}</h3>
        <span className="text-muted-foreground">
          sends {pending.requests} request{pending.requests === 1 ? "" : "s"} to the target
        </span>
        <div className="ml-auto flex gap-2">
          <Button size="sm" variant="outline" onClick={() => onAnswer(false)}>
            <X className="size-3.5" /> Reject
          </Button>
          <Button size="sm" onClick={() => onAnswer(true)}>
            <Check className="size-3.5" /> Approve and send
          </Button>
        </div>
      </div>
      {writes && (
        <p className="text-amber-700 dark:text-amber-400">
          Some requests use a method that can change data on the target. Check them before
          approving.
        </p>
      )}
      <ol className="space-y-1.5">
        {pending.experiments.map((experiment, index) => (
          <li key={index} className="rounded border border-border bg-background p-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{experiment.label}</span>
              {experiment.repeat > 1 && <Badge variant="secondary">×{experiment.repeat}</Badge>}
              {experiment.stateChanging && (
                <Badge variant="outline" className="border-amber-500/60">
                  {experiment.method}
                </Badge>
              )}
              {experiment.oast && <Badge variant="outline">OAST</Badge>}
            </div>
            <p className="break-all font-mono text-[11px] text-muted-foreground">
              {experiment.method} {experiment.url}
            </p>
            <p className="font-mono text-[11px]">{experiment.changes.join(" · ")}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function FindingsPanel({
  workspace,
  verifications,
  autoApprove,
  locked,
  onVerify,
  onPayloads,
  onAutoApprove,
  onDelete,
}: {
  workspace: string;
  verifications: Verification[];
  autoApprove: "never" | "read-only";
  locked: boolean;
  onVerify: (finding: FindingRef) => void;
  onPayloads: (finding: FindingRef) => void;
  onAutoApprove: (value: "never" | "read-only") => void;
  onDelete: (id: string) => void;
}) {
  const [findings, setFindings] = useState<DashboardFinding[] | null>(null);
  const [error, setError] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    fetchScanFindings(workspace, 0, "", "").then(
      (page) => live && (setFindings(page.data), setError("")),
      (failure) => live && setError(message(failure)),
    );
    return () => {
      live = false;
    };
  }, [workspace]);
  const byId = new Map(verifications.map((v) => [v.id, v]));
  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <p className="flex-1 text-muted-foreground">
          The Verifier re-tests one finding with a few targeted requests (replay, controls, other
          auth profiles, OAST) and concludes verified, false positive or needs review. Every round
          waits for your approval unless you allow read-only requests automatically.
        </p>
        <label className="flex items-center gap-2">
          Auto-approve
          <select
            aria-label="Auto-approve verification requests"
            className={select}
            value={autoApprove}
            disabled={locked}
            onChange={(event) => onAutoApprove(event.target.value as "never" | "read-only")}
          >
            <option value="never">Never</option>
            <option value="read-only">Read-only (GET, HEAD)</option>
          </select>
        </label>
      </div>
      {error && <p className="text-destructive">{error}</p>}
      {findings && findings.length === 0 && (
        <p className="rounded border border-dashed border-border p-6 text-center text-muted-foreground">
          No scan findings in this workspace yet. Run a scan first.
        </p>
      )}
      <ul className="space-y-2">
        {findings?.map((f) => {
          const id = `${f.runId}:${f.finding.id}`;
          const ref = { runId: f.runId, findingId: f.finding.id };
          const check = byId.get(id);
          return (
            <li key={id} className="rounded-lg border border-border">
              <div className="flex flex-wrap items-center gap-2 p-3">
                <span
                  className={`rounded px-1.5 text-[10px] uppercase ${SEVERITY_CLASS[f.finding.severity] ?? ""}`}
                >
                  {f.finding.severity}
                </span>
                <button
                  type="button"
                  className="min-w-0 flex-1 text-left"
                  aria-expanded={open === id}
                  disabled={!check}
                  onClick={() => setOpen(open === id ? null : id)}
                >
                  <span className="font-medium">{f.finding.title}</span>{" "}
                  <span className="text-muted-foreground">
                    · scanner: {f.finding.status.replace("_", " ")}
                  </span>
                  <span className="block break-all font-mono text-[11px] text-muted-foreground">
                    {f.method} {f.url}
                  </span>
                </button>
                {check?.verdict ? (
                  <Badge variant="outline" className={VERDICT_CLASS[check.verdict]}>
                    {VERDICT_LABELS[check.verdict]}
                    {check.confidence ? ` · ${check.confidence}` : ""}
                  </Badge>
                ) : check ? (
                  <Badge variant="outline">Verifying…</Badge>
                ) : null}
                <Button
                  size="sm"
                  variant="outline"
                  disabled={locked}
                  aria-label={`Verify ${f.finding.title}`}
                  onClick={() => onVerify(ref)}
                >
                  <ShieldCheck className="size-3.5" /> {check ? "Verify again" : "Verify"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={locked}
                  aria-label={`Payloads for ${f.finding.title}`}
                  onClick={() => onPayloads(ref)}
                >
                  <Sparkles className="size-3.5" /> Payloads
                </Button>
              </div>
              {check && open === id && (
                <VerificationDetail
                  check={check}
                  locked={locked}
                  onDelete={() => onDelete(check.id)}
                />
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function VerificationDetail({
  check,
  locked,
  onDelete,
}: {
  check: Verification;
  locked: boolean;
  onDelete: () => void;
}) {
  return (
    <div className="space-y-3 border-t border-border p-3">
      {check.reason && <p className="text-sm leading-6">{check.reason}</p>}
      <p className="text-muted-foreground">
        {check.requests} request{check.requests === 1 ? "" : "s"} · {when(check.finishedAt)} ·{" "}
        {by(check.agent)}
      </p>
      {check.rounds.map((round) => (
        <section key={round.round} className="space-y-1.5">
          <h4 className="font-medium">
            Round {round.round}
            {round.declined ? " · not approved" : ""}
          </h4>
          {round.rationale && <p className="text-muted-foreground">{round.rationale}</p>}
          <ul className="space-y-1.5">
            {round.results.map((result, index) => (
              <li key={index} className="rounded border border-border p-2">
                <p className="font-medium">{result.label}</p>
                {result.changes && (
                  <p className="font-mono text-[11px]">{result.changes.join(" · ")}</p>
                )}
                {result.expect && <p className="text-muted-foreground">Expect: {result.expect}</p>}
                {result.error && <p className="text-destructive">{result.error}</p>}
                {result.attempts?.map((attempt, n) => (
                  <div key={n} className="mt-1 space-y-0.5">
                    <p className="font-mono text-[11px]">
                      {attempt.error ??
                        `${attempt.status} · ${attempt.ms} ms · ${attempt.bytes} B · ${attempt.similarityToBase == null ? "baseline" : `similarity ${attempt.similarityToBase}`}${
                          attempt.matched === undefined
                            ? ""
                            : attempt.matched
                              ? " · match found"
                              : " · no match"
                        }`}
                    </p>
                    {attempt.excerpt && (
                      <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-1.5 text-[11px]">
                        {attempt.excerpt}
                      </pre>
                    )}
                  </div>
                ))}
                {result.oastCallbacks && (
                  <p className="font-mono text-[11px]">
                    OAST:{" "}
                    {result.oastCallbacks.length
                      ? result.oastCallbacks.join(", ")
                      : "no callback within 10 s"}
                  </p>
                )}
              </li>
            ))}
          </ul>
        </section>
      ))}
      <Button size="sm" variant="ghost" disabled={locked} onClick={onDelete}>
        Delete result
      </Button>
    </div>
  );
}
