import { useState } from "react";
import { useNavigate } from "@tanstack/react-router";
import { Copy, Crosshair, Layers, Send, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import { useInspector } from "./inspector";
import type { PayloadAnalysis, PayloadSet } from "@/lib/agents-api";
import { fetchScanRun, issueOastProbe } from "@/lib/scan-api";
import { fetchTrafficDetail } from "@/lib/api";
import { mapApiEntry, type HttpRequest } from "@/lib/traffic";
import { nextReplayTabId } from "@/lib/replay-tabs";
import { useIntruder } from "@/lib/intruder-context";
import { newIntruderConfig } from "@/lib/intruder";
import { applyAtPoint, withOast } from "@/lib/payload-apply";
import { by, message, when } from "./agents-ui";

const MAX_REPLAY_TABS = 10;
const HOP = /^(host|proxy-connection|content-length)$/i;

/** The real request a payload set applies to: the History sample, or the scan's request. */
async function baseRequest(workspace: string, analysis: PayloadAnalysis): Promise<HttpRequest> {
  const reference = analysis.target.reference;
  if (reference.kind === "finding") {
    const request = (await fetchScanRun(workspace, reference.runId)).plan.request;
    if (!request) throw Error("The scan run has no request");
    return { ...request, headers: { ...request.headers } };
  }
  const entry = mapApiEntry(await fetchTrafficDetail(reference.sampleId));
  const headers = Object.fromEntries(
    Object.entries(entry.headers).filter(([key]) => !HOP.test(key)),
  );
  return { method: entry.method, url: entry.url, headers, body: entry.body ?? "" };
}

/** Replace `{{oast}}` in every payload with one fresh callback URL, if any payload uses it. */
async function resolveOast(values: string[]): Promise<string[]> {
  if (!values.some((v) => v.includes("{{oast}}"))) return values;
  const probe = await issueOastProbe();
  toast.message(`OAST probe ${probe.id} issued; watch it in Scan → OAST.`);
  return values.map((v) => withOast(v, probe.url));
}

export function PayloadsPanel({
  workspace,
  analyses,
  locked,
  onDelete,
}: {
  workspace: string;
  analyses: PayloadAnalysis[];
  locked: boolean;
  onDelete: (id: string) => void;
}) {
  if (analyses.length === 0)
    return (
      <p className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
        No payloads yet. Use “Generate payloads” on a testcase with a sample request, or “Payloads”
        on a scan finding.
      </p>
    );
  return (
    <ul className="space-y-3 text-xs">
      {analyses.map((analysis) => (
        <AnalysisCard
          key={analysis.id}
          workspace={workspace}
          analysis={analysis}
          locked={locked}
          onDelete={() => onDelete(analysis.id)}
        />
      ))}
    </ul>
  );
}

function AnalysisCard({
  workspace,
  analysis,
  locked,
  onDelete,
}: {
  workspace: string;
  analysis: PayloadAnalysis;
  locked: boolean;
  onDelete: () => void;
}) {
  const [showPoints, setShowPoints] = useState(false);
  return (
    <li className="space-y-3 rounded-lg border border-border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium">{analysis.target.label}</h3>
        <Badge variant="secondary" className="font-normal">
          {analysis.target.reference.kind}
        </Badge>
        <span className="text-muted-foreground">
          {when(analysis.generatedAt)} · {by(analysis.agent)}
        </span>
        <Button
          size="sm"
          variant="ghost"
          className="ml-auto"
          disabled={locked}
          aria-label={`Delete payloads for ${analysis.target.label}`}
          onClick={onDelete}
        >
          <Trash2 className="size-3.5" />
        </Button>
      </div>
      <p className="break-all font-mono text-[11px] text-muted-foreground">
        {analysis.request.method} {analysis.request.url}
      </p>
      {analysis.summary && <p className="text-sm leading-6">{analysis.summary}</p>}
      <div className="flex flex-wrap gap-2 text-muted-foreground">
        <button type="button" className="underline" onClick={() => setShowPoints(!showPoints)}>
          {analysis.points.length} insertion points
        </button>
        <span>
          · filters: {analysis.filters.length ? analysis.filters.join(", ") : "none seen"}
        </span>
        {analysis.removed.length > 0 && (
          <span
            title={analysis.removed.map((r) => `${r.reason}: ${r.value}`).join("\n")}
            className="text-amber-700 dark:text-amber-400"
          >
            · {analysis.removed.length} unsafe payload{analysis.removed.length === 1 ? "" : "s"}{" "}
            removed
          </span>
        )}
      </div>
      {showPoints && (
        <ul className="flex flex-wrap gap-1 font-mono text-[11px]">
          {analysis.points.map((p) => (
            <li key={p.id} className="rounded border border-border px-1.5 py-0.5">
              {p.id} <span className="text-muted-foreground">{p.kind}</span>
              {p.reflected && <span className="text-sky-600"> ↩ {p.reflected}</span>}
            </li>
          ))}
        </ul>
      )}
      <ol className="space-y-2">
        {analysis.sets.map((set) => (
          <SetCard key={set.id} workspace={workspace} analysis={analysis} set={set} />
        ))}
      </ol>
    </li>
  );
}

function SetCard({
  workspace,
  analysis,
  set,
}: {
  workspace: string;
  analysis: PayloadAnalysis;
  set: PayloadSet;
}) {
  const { sessions, setSessions, setActive } = useInspector();
  const intruder = useIntruder();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const point = { location: set.location, name: set.name };
  const label = analysis.target.label.split(" ")[0] ?? "Payload";

  const act = async (work: () => Promise<void>) => {
    setBusy(true);
    try {
      await work();
    } catch (failure) {
      toast.error(message(failure));
    } finally {
      setBusy(false);
    }
  };

  const toIntruder = () =>
    act(async () => {
      if (!intruder?.ready) throw Error("Intruder is not ready in this workspace yet");
      if (intruder.active) throw Error("Intruder is running; stop it first");
      const base = await baseRequest(workspace, analysis);
      const values = await resolveOast(set.payloads.map((p) => p.value));
      intruder.update({
        ...newIntruderConfig(),
        request: applyAtPoint(base, point, "", true),
        source: { kind: "list", values },
        encoding: set.encoding,
        limit: values.length,
        matchText: set.matchText || (set.oracle.type === "contains" ? set.oracle.value : ""),
      });
      void navigate({ to: "/intruder" });
    });

  const toReplay = () =>
    act(async () => {
      const base = await baseRequest(workspace, analysis);
      const values = await resolveOast(set.payloads.slice(0, MAX_REPLAY_TABS).map((p) => p.value));
      let id = nextReplayTabId(sessions);
      const first = id;
      const tabs = values.map((value, index) => ({
        id: id++,
        name: `${label} ${set.id}.${index + 1} ${value}`.slice(0, 60),
        request: applyAtPoint(base, point, value),
      }));
      setSessions((previous) => [...previous, ...tabs]);
      setActive(first);
      void navigate({ to: "/replay" });
    });

  const toGroup = () =>
    act(async () => {
      const base = await baseRequest(workspace, analysis);
      const [value = ""] = await resolveOast([set.payloads[0]?.value ?? ""]);
      const request = applyAtPoint(base, point, value);
      const count = Math.min(set.count ?? 10, 30);
      let id = nextReplayTabId(sessions);
      const first = id;
      const tabs = Array.from({ length: count }, (_, index) => ({
        id: id++,
        name: `${label} race ${index + 1}`,
        request: { ...request, headers: { ...request.headers } },
        group: true,
      }));
      // The new tabs become the send group on their own.
      setSessions((previous) => [...previous.map((t) => ({ ...t, group: false })), ...tabs]);
      setActive(first);
      void navigate({ to: "/replay" });
      toast.success(`${count} tabs grouped; press Send group in Replay`);
    });

  const copy = () =>
    void navigator.clipboard
      .writeText(set.payloads.map((p) => p.value).join("\n"))
      .then(() => toast.success("Payloads copied"));

  return (
    <li className="rounded border border-border p-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-muted-foreground">{set.id}</span>
        <span className="font-medium">{set.goal}</span>
        <Badge variant="outline" className="font-mono font-normal">
          {set.point}
        </Badge>
        <Badge variant="secondary" className="font-normal">
          {set.technique}
          {set.technique === "send-group" ? ` ×${set.count ?? 10}` : ""}
        </Badge>
        {set.encoding !== "none" && <Badge variant="outline">{set.encoding}</Badge>}
        <div className="ml-auto flex flex-wrap gap-1">
          {set.technique === "send-group" ? (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void toGroup()}>
              <Layers className="size-3.5" /> Create send group
            </Button>
          ) : (
            <>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void toIntruder()}>
                <Crosshair className="size-3.5" /> Send to Intruder
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void toReplay()}>
                <Send className="size-3.5" /> Open in Replay
              </Button>
            </>
          )}
          <Button size="sm" variant="ghost" aria-label={`Copy ${set.id} payloads`} onClick={copy}>
            <Copy className="size-3.5" />
          </Button>
        </div>
      </div>
      <p className="mt-1 text-muted-foreground">
        Oracle ({set.oracle.type}
        {set.oracle.value ? `: ${set.oracle.value}` : ""}): {set.oracle.explanation}
      </p>
      <ul className="mt-1 space-y-0.5">
        {set.payloads.map((payload, index) => (
          <li key={index} className="flex gap-2">
            <code className="break-all rounded bg-muted/50 px-1">
              {payload.value || "(original)"}
            </code>
            {payload.purpose && <span className="text-muted-foreground">{payload.purpose}</span>}
          </li>
        ))}
      </ul>
    </li>
  );
}
