import { useEffect, useState } from "react";
import { fetchAutomaticAudit, setAutomaticAudit, setAutomaticTemplates, type AutomaticAuditStatus } from "@/lib/scan-api";
import { Button } from "./ui/button";
import { Switch } from "./ui/switch";

export function AutomaticAudit() {
  const [status, setStatus] = useState<AutomaticAuditStatus | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let current = true;
    const update = () => void fetchAutomaticAudit().then(value => {
      if (current) { setStatus(value); setError(""); }
    }).catch(error => { if (current) setError(error instanceof Error ? error.message : "Could not load automatic audit status"); });
    update();
    const timer = setInterval(update, 3000);
    return () => { current = false; clearInterval(timer); };
  }, []);
  const change = async (request: Promise<AutomaticAuditStatus>) => {
    setBusy(true);
    try { setStatus(await request); setError(""); }
    catch (error) { setError(error instanceof Error ? error.message : "Could not change automatic audit"); }
    finally { setBusy(false); }
  };
  return <section className="rounded-lg border bg-card p-4" aria-label="Automatic capture audit">
    <div className="flex flex-wrap items-center gap-3">
      <h2 className="mr-auto font-medium">Automatic capture audit</h2>
      {status && <><span role="status" className="text-xs text-muted-foreground">{status.enabled ? "Enabled" : "Paused"} · {status.active} active · {status.queued} queued · {status.completed} completed</span>
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void change(setAutomaticAudit(!status.enabled))}>{status.enabled ? "Pause automatic audit" : "Resume automatic audit"}</Button></>}
    </div>
    {status?.templates && <div className="mt-3 flex items-start gap-3 border-t pt-3">
      <Switch aria-label="Run scan templates automatically" checked={status.templates.enabled} disabled={busy} onCheckedChange={on => void change(setAutomaticTemplates(on))} />
      <div className="text-xs"><p className="font-medium">Run scan templates automatically</p>
        <p className={status.templates.enabled && !status.templates.scoped ? "text-warning" : "text-muted-foreground"}>{status.templates.enabled && !status.templates.scoped
          ? "Waiting for a Target Scope: templates send attack requests, so they only run on hosts you list in Scope & Filters."
          : "Every enabled template runs once per in-scope origin you browse, once more with your session, and again when it changes."}</p></div>
    </div>}
    {status && (status.skipped > 0 || status.errors > 0) && <p className="mt-2 text-xs text-warning">{status.skipped} skipped (queue pressure or unsupported captures) · {status.errors} save errors. Missing or skipped checks are not a clean scan result.</p>}
    {error && <p role="alert" className="mt-2 text-xs text-destructive">{error}</p>}
  </section>;
}
