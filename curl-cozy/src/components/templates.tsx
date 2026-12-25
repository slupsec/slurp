import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "@tanstack/react-router";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Copy,
  CopyPlus,
  Download,
  FileCode2,
  Import,
  Loader2,
  Play,
  Plus,
  Save,
  Square,
  Trash2,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import { Switch } from "./ui/switch";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "./ui/dropdown-menu";
import { NumberedRequestEditor } from "./numbered-request-editor";
import { SEVERITY_CLASS } from "./agents-ui";
import { useInspector } from "./inspector";
import { useAuthProfiles } from "./auth-profiles-provider";
import {
  TEMPLATE_SEVERITIES,
  TEMPLATE_STARTERS,
  createTemplate,
  deleteTemplate,
  fetchTemplate,
  fetchTemplateRun,
  fetchTemplates,
  startTemplateRun,
  stopTemplateRun,
  updateTemplate,
  validateTemplate,
  type TemplateInfo,
  type TemplateRun,
  type TemplateSummary,
} from "@/lib/templates-api";

const control = "h-8 rounded border border-border bg-background px-2 text-xs";
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

function Severity({ value }: { value: string }) {
  return (
    <span
      className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] uppercase ${SEVERITY_CLASS[value] ?? SEVERITY_CLASS["info"]}`}
    >
      {value}
    </span>
  );
}

/** `name` is null for a template that has not been saved yet. */
interface Draft {
  name: string | null;
  saved: string;
  yaml: string;
}

export function TemplatesView() {
  const [list, setList] = useState<TemplateSummary[] | null>(null);
  const [directory, setDirectory] = useState("");
  const [error, setError] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState({ q: "", severity: "", state: "" });
  const [running, setRunning] = useState(false);
  const files = useRef<HTMLInputElement>(null);
  const opening = useRef(0);

  const reload = useCallback(
    () =>
      fetchTemplates().then(
        (r) => {
          setList(r.templates);
          setDirectory(r.directory);
          setError("");
          const names = new Set(r.templates.map((t) => t.file));
          setChecked((old) => new Set([...old].filter((n) => names.has(n))));
        },
        (e: unknown) => setError(message(e)),
      ),
    [],
  );
  useEffect(() => {
    void reload();
    // Files can also change on disk or over MCP.
    const timer = setInterval(() => void reload(), 10_000);
    return () => clearInterval(timer);
  }, [reload]);

  const dirty = !!draft && draft.yaml !== draft.saved;
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);
  const mayLeave = () => !dirty || window.confirm("Discard the unsaved changes to this template?");

  const open = async (name: string) => {
    if (draft?.name === name || !mayLeave()) return;
    const ticket = ++opening.current;
    try {
      const { yaml } = await fetchTemplate(name);
      if (ticket === opening.current) setDraft({ name, saved: yaml, yaml });
    } catch (e) {
      toast.error(message(e));
    }
  };
  const startNew = (yaml: string) => {
    if (!mayLeave()) return;
    opening.current++;
    setDraft({ name: null, saved: "", yaml });
  };
  const importFiles = async (chosen: File[]) => {
    let added = 0,
      replaced = 0;
    const failed: string[] = [];
    const existing: { name: string; yaml: string }[] = [];
    for (const file of chosen) {
      const yaml = await file.text();
      try {
        await createTemplate(yaml);
        added++;
      } catch (e) {
        if (/already exists/.test(message(e))) existing.push({ name: file.name, yaml });
        else failed.push(`${file.name}: ${message(e)}`);
      }
    }
    if (
      existing.length &&
      window.confirm(
        `${existing.length} template(s) already exist (${existing
          .slice(0, 5)
          .map((f) => f.name)
          .join(", ")}${existing.length > 5 ? "…" : ""}). Replace them?`,
      )
    )
      for (const file of existing)
        try {
          await createTemplate(file.yaml, true);
          replaced++;
        } catch (e) {
          failed.push(`${file.name}: ${message(e)}`);
        }
    if (added || replaced) toast.success(`Imported ${added} new, replaced ${replaced} template(s)`);
    if (failed.length)
      toast.error(`${failed.length} file(s) not imported`, {
        description: failed.slice(0, 5).join("\n"),
      });
    await reload();
  };
  const toggle = async (names: string[], enabled: boolean) => {
    try {
      for (const name of names) await updateTemplate(name, { enabled });
    } catch (e) {
      toast.error(message(e));
    }
    await reload();
  };
  const remove = async (names: string[]) => {
    if (
      !window.confirm(
        `Delete ${names.length === 1 ? names[0] : `${names.length} templates`}? The file${names.length === 1 ? " is" : "s are"} removed from disk.`,
      )
    )
      return;
    try {
      for (const name of names) await deleteTemplate(name);
      toast.success(`Deleted ${names.length} template(s)`);
    } catch (e) {
      toast.error(message(e));
    }
    if (draft?.name && names.includes(draft.name)) setDraft(null);
    await reload();
  };

  const shown = useMemo(() => {
    const q = filter.q.trim().toLowerCase();
    return (list ?? []).filter(
      (t) =>
        (!filter.severity || t.severity === filter.severity) &&
        (!filter.state ||
          (filter.state === "problem"
            ? !t.runnable
            : t.enabled === (filter.state === "enabled"))) &&
        (!q || `${t.id} ${t.name} ${t.tags.join(" ")} ${t.cve}`.toLowerCase().includes(q)),
    );
  }, [list, filter]);

  if (!list)
    return (
      <div className="p-6 text-sm text-muted-foreground">
        {error || (
          <span className="inline-flex items-center gap-2">
            <Loader2 className="size-4 animate-spin" /> Loading templates…
          </span>
        )}
      </div>
    );
  const ready = list.filter((t) => t.enabled && t.runnable).length;
  const selection = [...checked];

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="space-y-2 border-b border-border p-4">
        <div className="flex flex-wrap items-center gap-2">
          <FileCode2 className="size-5 text-primary" />
          <h1 className="text-lg font-semibold">Scan templates</h1>
          <span className="text-xs text-muted-foreground">
            {list.length} template{list.length === 1 ? "" : "s"} · {ready} enabled and ready
          </span>
          <div className="ml-auto flex flex-wrap gap-2">
            <input
              ref={files}
              type="file"
              className="hidden"
              aria-label="Import template files"
              accept=".yaml,.yml"
              multiple
              onChange={(e) => {
                const chosen = [...(e.target.files ?? [])];
                e.target.value = "";
                void importFiles(chosen);
              }}
            />
            <Button size="sm" variant="outline" onClick={() => files.current?.click()}>
              <Import className="size-3.5" /> Import files
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="sm" variant="outline">
                  <Plus className="size-3.5" /> New template <ChevronDown className="size-3.5" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {TEMPLATE_STARTERS.map((s) => (
                  <DropdownMenuItem key={s.label} onSelect={() => startNew(s.yaml)}>
                    {s.label}
                  </DropdownMenuItem>
                ))}
                <DropdownMenuItem onSelect={() => startNew("")}>
                  Empty (paste YAML)
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button size="sm" onClick={() => setRunning(!running)}>
              <Play className="size-3.5" /> Run on a target
            </Button>
          </div>
        </div>
        <p className="text-xs text-muted-foreground">
          Nuclei HTTP templates, one YAML file each in{" "}
          <code className="break-all">{directory}</code>. Enabled templates can run here, in an
          active scan or over MCP, and run automatically on captured hosts in the Target Scope.
        </p>
        {error && <p className="text-xs text-destructive">{error}</p>}
      </header>
      {running && (
        <RunPanel selection={selection} ready={ready} onClose={() => setRunning(false)} />
      )}
      <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[minmax(18rem,26rem)_1fr]">
        <aside className="flex min-h-0 flex-col border-r border-border">
          <div className="flex flex-wrap gap-2 border-b border-border p-3">
            <input
              aria-label="Search templates"
              className={`${control} min-w-32 flex-1`}
              placeholder="Search id, name, tag, CVE…"
              value={filter.q}
              onChange={(e) => setFilter({ ...filter, q: e.target.value })}
            />
            <select
              aria-label="Filter by severity"
              className={control}
              value={filter.severity}
              onChange={(e) => setFilter({ ...filter, severity: e.target.value })}
            >
              <option value="">All severities</option>
              {TEMPLATE_SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <select
              aria-label="Filter by state"
              className={control}
              value={filter.state}
              onChange={(e) => setFilter({ ...filter, state: e.target.value })}
            >
              <option value="">Any state</option>
              <option value="enabled">Enabled</option>
              <option value="disabled">Disabled</option>
              <option value="problem">Cannot run</option>
            </select>
          </div>
          {list.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 border-b border-border px-3 py-1.5 text-xs text-muted-foreground">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  aria-label="Select all shown templates"
                  checked={shown.length > 0 && shown.every((t) => checked.has(t.file))}
                  onChange={(e) =>
                    setChecked(e.target.checked ? new Set(shown.map((t) => t.file)) : new Set())
                  }
                />
                {checked.size ? `${checked.size} selected` : "Select all"}
              </label>
              {checked.size > 0 && (
                <span className="ml-auto flex gap-1">
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-xs"
                    onClick={() => void toggle(selection, true)}
                  >
                    Enable
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-xs"
                    onClick={() => void toggle(selection, false)}
                  >
                    Disable
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-2 text-xs text-destructive"
                    onClick={() => void remove(selection)}
                  >
                    Delete
                  </Button>
                </span>
              )}
            </div>
          )}
          <ul className="min-h-0 flex-1 overflow-auto" aria-label="Templates">
            {shown.map((t) => (
              <li
                key={t.file}
                className={`flex items-start gap-2 border-b border-border px-3 py-2 ${t.file === draft?.name ? "bg-primary/10" : "hover:bg-muted/50"}`}
              >
                <input
                  type="checkbox"
                  className="mt-1"
                  aria-label={`Select ${t.file}`}
                  checked={checked.has(t.file)}
                  onChange={(e) => {
                    const next = new Set(checked);
                    if (e.target.checked) next.add(t.file);
                    else next.delete(t.file);
                    setChecked(next);
                  }}
                />
                <button
                  type="button"
                  className={`min-w-0 flex-1 text-left ${t.enabled ? "" : "opacity-60"}`}
                  onClick={() => void open(t.file)}
                >
                  <span className="flex items-center gap-2">
                    <Severity value={t.severity} />
                    <span className="truncate text-sm font-medium">{t.name}</span>
                  </span>
                  <span className="mt-1 block truncate font-mono text-[10px] text-muted-foreground">
                    {t.id}
                  </span>
                  <span className="mt-1 flex flex-wrap gap-1">
                    {!t.runnable && (
                      <Badge
                        variant="outline"
                        className="h-4 border-destructive/50 px-1 text-[10px] font-normal text-destructive"
                        title={t.problems.join("\n")}
                      >
                        cannot run
                      </Badge>
                    )}
                    {t.tags.slice(0, 5).map((tag) => (
                      <Badge
                        key={tag}
                        variant="secondary"
                        className="h-4 px-1 text-[10px] font-normal"
                      >
                        {tag}
                      </Badge>
                    ))}
                  </span>
                </button>
                <Switch
                  aria-label={`Enable ${t.file}`}
                  checked={t.enabled}
                  onCheckedChange={(on) => void toggle([t.file], on)}
                />
              </li>
            ))}
            {!shown.length && (
              <li className="p-6 text-center text-sm text-muted-foreground">
                {list.length
                  ? "No template matches the filters."
                  : "No templates yet. Import .yaml files from a Nuclei template folder, or choose New template and paste one."}
              </li>
            )}
          </ul>
        </aside>
        {draft ? (
          <TemplateEditor
            draft={draft}
            summary={list.find((t) => t.file === draft.name) ?? null}
            onChange={(yaml) => setDraft({ ...draft, yaml })}
            onSaved={(name, yaml) => {
              // Keep anything typed while the save was in flight.
              setDraft((d) => (d ? { ...d, name, saved: yaml } : d));
              void reload();
            }}
            onDuplicate={() =>
              startNew(
                draft.yaml.replace(
                  /^id:[ \t]*(\S+).*$/m,
                  (_, id: string) => `id: ${id.replace(/["']/g, "")}-copy`,
                ),
              )
            }
            onDelete={() => (draft.name ? void remove([draft.name]) : setDraft(null))}
          />
        ) : (
          <div className="p-6 text-sm text-muted-foreground">
            Choose a template to edit it, or add a new one.
          </div>
        )}
      </div>
    </div>
  );
}

function TemplateEditor({
  draft,
  summary,
  onChange,
  onSaved,
  onDuplicate,
  onDelete,
}: {
  draft: Draft;
  summary: TemplateSummary | null;
  onChange: (yaml: string) => void;
  onSaved: (name: string, yaml: string) => void;
  onDuplicate: () => void;
  onDelete: () => void;
}) {
  const [info, setInfo] = useState<TemplateInfo | null>(null);
  const [invalid, setInvalid] = useState("");
  const [saving, setSaving] = useState(false);
  const { yaml, name, saved } = draft;
  useEffect(() => {
    if (!yaml.trim()) {
      setInfo(null);
      setInvalid("");
      return;
    }
    let current = true;
    const timer = setTimeout(
      () =>
        validateTemplate(yaml).then(
          (r) => {
            if (!current) return;
            setInfo(r);
            setInvalid("");
          },
          (e: unknown) => {
            if (!current) return;
            setInfo(null);
            setInvalid(message(e));
          },
        ),
      300,
    );
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [yaml]);
  const dirty = yaml !== saved;
  const save = async () => {
    if (saving || !yaml.trim() || (name !== null && !dirty)) return;
    setSaving(true);
    try {
      let result;
      if (name) result = await updateTemplate(name, { yaml });
      else
        try {
          result = await createTemplate(yaml);
        } catch (e) {
          if (!/already exists/.test(message(e)) || !window.confirm(`${message(e)}. Replace it?`))
            throw e;
          result = await createTemplate(yaml, true);
        }
      onSaved(result.file, yaml);
      toast.success(`Saved ${result.file}.yaml`);
    } catch (e) {
      toast.error(message(e));
    } finally {
      setSaving(false);
    }
  };
  const download = () => {
    const url = URL.createObjectURL(new Blob([yaml], { type: "application/yaml" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${info?.id ?? name ?? "template"}.yaml`;
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <section
      className="flex min-h-0 min-w-0 flex-col overflow-auto"
      aria-label="Template editor"
      onKeyDown={(e) => {
        if ((e.metaKey || e.ctrlKey) && e.key === "s") {
          e.preventDefault();
          void save();
        }
      }}
    >
      <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
        <span className="min-w-0 truncate font-mono text-sm">
          {name ? `${name}.yaml` : "New template"}
          {dirty && <span className="ml-1 text-muted-foreground">· unsaved</span>}
        </span>
        <div className="ml-auto flex flex-wrap gap-1">
          <Button
            size="sm"
            variant="ghost"
            title="Copy YAML"
            aria-label="Copy YAML"
            onClick={() =>
              navigator.clipboard.writeText(yaml).then(
                () => toast.success("Copied YAML"),
                () => toast.error("Could not copy"),
              )
            }
          >
            <Copy className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            title="Download YAML"
            aria-label="Download YAML"
            onClick={download}
          >
            <Download className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            title="Duplicate"
            aria-label="Duplicate template"
            onClick={onDuplicate}
          >
            <CopyPlus className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="text-destructive"
            title={name ? "Delete" : "Discard"}
            aria-label={name ? "Delete template" : "Discard template"}
            onClick={onDelete}
          >
            <Trash2 className="size-3.5" />
          </Button>
          <Button
            size="sm"
            disabled={saving || !!invalid || !yaml.trim() || (name !== null && !dirty)}
            onClick={() => void save()}
          >
            {saving ? <Loader2 className="size-3.5 animate-spin" /> : <Save className="size-3.5" />}{" "}
            Save
          </Button>
        </div>
      </div>
      <div
        className="max-h-48 shrink-0 space-y-1 overflow-auto border-b border-border p-3 text-xs"
        role="status"
      >
        {invalid ? (
          <p className="flex gap-2 text-destructive">
            <XCircle className="size-4 shrink-0" /> {invalid}
          </p>
        ) : !info ? (
          <p className="text-muted-foreground">Paste a Nuclei HTTP template below.</p>
        ) : (
          <>
            {info.runnable ? (
              <p className="flex gap-2">
                <CheckCircle2 className="size-4 shrink-0 text-emerald-600" />
                <span>
                  Ready: <b>{info.name}</b>, up to {info.requests} request
                  {info.requests === 1 ? "" : "s"}
                  {info.requests > 100 ? " (a run stops at 100 per template)" : ""}
                  {summary && !summary.enabled ? ". Disabled" : ""}
                </span>
              </p>
            ) : (
              <>
                <p className="flex gap-2 text-destructive">
                  <AlertTriangle className="size-4 shrink-0" /> Can be saved, but cannot run:
                </p>
                <ul className="list-disc pl-10">
                  {info.problems.map((p) => (
                    <li key={p}>{p}</li>
                  ))}
                </ul>
              </>
            )}
            {info.warnings.map((w) => (
              <p key={w} className="text-muted-foreground">
                Note: {w}
              </p>
            ))}
            {info.oast && (
              <p className="text-muted-foreground">
                Uses {"{{interactsh-url}}"}: it runs only while Slurp's OAST collector is enabled.
              </p>
            )}
          </>
        )}
      </div>
      <div className="flex min-h-64 flex-1 flex-col">
        <NumberedRequestEditor
          label="Template YAML"
          value={yaml}
          onChange={onChange}
          invalid={!!invalid}
        />
      </div>
    </section>
  );
}

function RunPanel({
  selection,
  ready,
  onClose,
}: {
  selection: string[];
  ready: number;
  onClose: () => void;
}) {
  const { session } = useInspector();
  const workspace = session?.target === "workspace" ? session.workspace_id : null;
  const id = workspace ?? "temporary";
  const profiles = useAuthProfiles()?.document.profiles ?? [];
  const [url, setUrl] = useState(() => sessionStorage.getItem("slurp:template-target") ?? "");
  const [profile, setProfile] = useState("");
  const [rate, setRate] = useState(10);
  const [allowed, setAllowed] = useState(false);
  const [run, setRun] = useState<TemplateRun | null>(null);
  const [busy, setBusy] = useState(false);
  const active = run?.status === "running";
  useEffect(() => {
    let current = true;
    setRun(null);
    setProfile("");
    const read = () =>
      fetchTemplateRun(id).then(
        (r) => {
          if (current) setRun(r);
        },
        () => {},
      );
    void read();
    const timer = setInterval(() => void read(), 1000);
    return () => {
      current = false;
      clearInterval(timer);
    };
  }, [id]);
  const start = async () => {
    setBusy(true);
    try {
      sessionStorage.setItem("slurp:template-target", url);
      setRun(
        await startTemplateRun(id, {
          url: url.trim(),
          rate,
          ...(selection.length && { templates: selection }),
          ...(profile && { profile }),
        }),
      );
    } catch (e) {
      toast.error(message(e));
    } finally {
      setBusy(false);
    }
  };
  const count = selection.length || ready;
  const noted = run?.results.filter((r) => r.matched || r.notes.length) ?? [];
  return (
    <section
      aria-label="Run templates"
      className="max-h-[45vh] space-y-3 overflow-auto border-b border-border bg-muted/30 p-4 text-xs"
    >
      <div className="flex flex-wrap items-end gap-3">
        <label className="min-w-64 flex-1 space-y-1">
          <span>Target base URL</span>
          <input
            className={`${control} block w-full font-mono`}
            placeholder="https://app.example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </label>
        {workspace && (
          <label className="space-y-1">
            <span>Auth profile</span>
            <select
              className={`${control} block`}
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
            >
              <option value="">None (anonymous)</option>
              {profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <label className="space-y-1">
          <span>Requests per second</span>
          <input
            type="number"
            min={1}
            max={50}
            className={`${control} block w-24`}
            value={rate}
            onChange={(e) => setRate(Math.max(1, Math.min(50, Number(e.target.value) || 1)))}
          />
        </label>
        {active ? (
          <Button
            size="sm"
            variant="destructive"
            onClick={() =>
              void stopTemplateRun(id).then(setRun, (e: unknown) => toast.error(message(e)))
            }
          >
            <Square className="size-3.5" /> Stop
          </Button>
        ) : (
          <Button
            size="sm"
            disabled={busy || !allowed || !url.trim() || !count}
            onClick={() => void start()}
          >
            <Play className="size-3.5" /> Run {count} {selection.length ? "selected" : "enabled"}
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={allowed} onChange={(e) => setAllowed(e.target.checked)} />I
        am authorized to test this target; templates send attack requests to it.
      </label>
      {run && (
        <div className="space-y-2" role="status">
          <p className="flex flex-wrap items-center gap-2">
            {active && <Loader2 className="size-3.5 animate-spin" />}
            <span>
              {active
                ? `Running ${run.current ?? ""} (${run.done}/${run.total})`
                : `${run.status}: ${run.message}`}{" "}
              · {run.sent} requests · {run.matched} matched · {run.url}
            </span>
            {!active && run.status !== "failed" && (
              <Link to="/dashboard" className="text-primary underline">
                Open in Scan Dashboard
              </Link>
            )}
          </p>
          <ul className="space-y-1">
            {noted.map((r) => (
              <li key={r.id} className="flex flex-wrap items-baseline gap-2">
                <Severity value={r.severity} />
                <span className="font-mono">{r.id}</span>
                <span className={r.matched ? "font-medium" : "text-muted-foreground"}>
                  {r.matched ? "matched" : "no match"}
                  {r.notes.length ? ` — ${r.notes.join("; ")}` : ""}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
