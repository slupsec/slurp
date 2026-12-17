import { Layers } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";

export interface GroupRow {
  id: number;
  name: string;
  status?: number;
  statusText?: string;
  error?: string;
  size?: number;
  duration?: number;
  offsetMicros?: number | null;
}

export interface GroupSummary {
  spreadMicros: number | null;
  rows: GroupRow[];
}

/** "0.08 ms" for spreads under a second, so tiny differences stay visible. */
function formatMicros(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  if (value < 1000) return `${(value / 1000).toFixed(3)} ms`;
  return `${(value / 1000).toFixed(1)} ms`;
}

/** Checkbox shown on each HTTP Replay tab: puts the tab in the send group. */
export function GroupToggle({
  checked,
  name,
  onChange,
}: {
  checked: boolean;
  name: string;
  onChange: (checked: boolean) => void;
}) {
  return (
    <input
      type="checkbox"
      className="size-3 shrink-0 cursor-pointer accent-primary"
      aria-label={`Add ${name} to send group`}
      title="Send this tab with the group (parallel, for race conditions)"
      checked={checked}
      onChange={(event) => onChange(event.target.checked)}
    />
  );
}

/** Toolbar button that sends every tab of the group at the same moment. */
export function SendGroupButton({
  count,
  busy,
  onSend,
}: {
  count: number;
  busy: boolean;
  onSend: () => void;
}) {
  return (
    <Button
      variant="outline"
      className="h-9"
      disabled={busy || count < 2}
      onClick={onSend}
      title={
        count < 2
          ? "Tick the checkbox on two or more tabs to build a send group"
          : `Send ${count} tabs at the same moment (last-byte sync)`
      }
    >
      <Layers className={cn(busy && "animate-pulse")} />
      {busy ? "Sending group" : `Send group (${count})`}
    </Button>
  );
}

function statusCounts(rows: GroupRow[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const key = row.status !== undefined ? String(row.status) : "Error";
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()];
}

/** Results of the last group send: one row per tab, in the order they were sent. */
export function GroupResultsDialog({
  summary,
  onClose,
  onOpenTab,
}: {
  summary: GroupSummary | null;
  onClose: () => void;
  onOpenTab: (id: number) => void;
}) {
  const sizes = new Set(summary?.rows.map((row) => row.size));
  return (
    <Dialog open={!!summary} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-2xl bg-card">
        <DialogHeader>
          <DialogTitle>Send group results</DialogTitle>
          <DialogDescription>
            {summary?.rows.length} requests on separate HTTP/1.1 connections; the last bytes were
            released within {formatMicros(summary?.spreadMicros)}. After-response scripts do not run
            for group sends.
          </DialogDescription>
        </DialogHeader>
        {summary && (
          <>
            <div className="flex flex-wrap gap-2" aria-label="Status summary">
              {statusCounts(summary.rows).map(([status, count]) => (
                <span
                  key={status}
                  className={cn(
                    "rounded border px-2 py-0.5 font-mono text-[11px]",
                    status === "Error" ? "border-destructive/50 text-destructive" : "border-border",
                  )}
                >
                  {status} × {count}
                </span>
              ))}
              {sizes.size > 1 && (
                <span className="rounded border border-warning/50 px-2 py-0.5 text-[11px] text-warning">
                  Response lengths differ
                </span>
              )}
            </div>
            <div className="max-h-96 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[10px] uppercase text-muted-foreground">
                  <tr className="border-b border-border">
                    <th className="py-2 font-medium">Tab</th>
                    <th className="font-medium">Status</th>
                    <th className="font-medium">Length</th>
                    <th className="font-medium">Time</th>
                    <th className="font-medium">Released at</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.rows.map((row) => (
                    <tr
                      key={row.id}
                      tabIndex={0}
                      className="cursor-pointer border-b border-border/40 hover:bg-secondary/50"
                      onClick={() => onOpenTab(row.id)}
                      onKeyDown={(event) => {
                        if (event.key === "Enter") onOpenTab(row.id);
                      }}
                    >
                      <td className="max-w-56 truncate py-2 pr-3">{row.name}</td>
                      <td className="pr-3 font-mono">
                        {row.error ? (
                          <span className="text-destructive" title={row.error}>
                            Error
                          </span>
                        ) : (
                          `${row.status} ${row.statusText ?? ""}`
                        )}
                      </td>
                      <td className="pr-3 font-mono">{row.size ?? "—"}</td>
                      <td className="pr-3 font-mono">
                        {row.duration !== undefined ? `${row.duration} ms` : "—"}
                      </td>
                      <td className="font-mono">+{formatMicros(row.offsetMicros)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
