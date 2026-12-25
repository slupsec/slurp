import { useEffect, useState } from "react";
import { fetchTemplates, type TemplateSummary } from "@/lib/templates-api";

/** Template choice inside the scan configuration: saved ones by name, plus YAML for this scan only. */
export function ScanTemplates({
  names,
  yaml,
  onNames,
  onYaml,
}: {
  names: string[];
  yaml: string;
  onNames: (names: string[]) => void;
  onYaml: (yaml: string) => void;
}) {
  const [saved, setSaved] = useState<TemplateSummary[]>([]);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  useEffect(() => {
    let current = true;
    fetchTemplates().then(
      (r) => {
        if (current) setSaved(r.templates.filter((t) => t.enabled && t.runnable));
      },
      (e: unknown) => {
        if (current) setError(e instanceof Error ? e.message : "Could not load templates");
      },
    );
    return () => {
      current = false;
    };
  }, []);
  const shown = saved.filter((t) =>
    `${t.id} ${t.name} ${t.tags.join(" ")}`.toLowerCase().includes(search.toLowerCase()),
  );
  const chosen = new Set(names);
  return (
    <div className="space-y-3 rounded border p-3">
      <p className="text-sm font-medium">Nuclei templates (active scan)</p>
      <p className="text-xs text-muted-foreground">
        Chosen templates run once against the target's origin with this request's credentials and
        turn on the intrusive policy. Manage them on the Templates page. A match is a detection, not
        proof of exploitability.
      </p>
      {error && <p className="text-xs text-destructive">{error}</p>}
      {saved.length > 0 ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <input
              aria-label="Search saved templates"
              className="rounded border border-border bg-background px-2 py-1"
              placeholder="Search…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button
              type="button"
              className="text-primary underline"
              onClick={() => onNames([...new Set([...names, ...shown.map((t) => t.file)])])}
            >
              Choose all shown ({shown.length})
            </button>
            {names.length > 0 && (
              <button type="button" className="text-primary underline" onClick={() => onNames([])}>
                Clear ({names.length})
              </button>
            )}
          </div>
          <div className="max-h-48 space-y-1 overflow-auto">
            {shown.map((t) => (
              <label key={t.file} className="flex items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={chosen.has(t.file)}
                  onChange={(e) =>
                    onNames(
                      e.target.checked ? [...names, t.file] : names.filter((n) => n !== t.file),
                    )
                  }
                />
                <span className="truncate">{t.name}</span>
                <span className="text-muted-foreground">
                  {t.severity} · {t.id}
                </span>
              </label>
            ))}
          </div>
        </div>
      ) : (
        !error && (
          <p className="text-xs text-muted-foreground">No enabled saved template can run yet.</p>
        )
      )}
      <details open={!!yaml}>
        <summary className="cursor-pointer text-xs">Paste a template for this scan only</summary>
        <textarea
          aria-label="Nuclei template YAML"
          className="mt-2 min-h-40 w-full rounded border border-border bg-background p-2 font-mono text-xs"
          placeholder={
            'id: example\ninfo:\n  name: Example\n  severity: info\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers:\n      - type: status\n        status: [200]'
          }
          maxLength={200000}
          value={yaml}
          onChange={(e) => onYaml(e.target.value)}
        />
      </details>
    </div>
  );
}
