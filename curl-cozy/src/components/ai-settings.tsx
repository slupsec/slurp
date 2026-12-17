import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Pencil, Plus, Trash2 } from "lucide-react";
import { authorizedFetch } from "@/lib/api-auth";
import { API_BASE } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { AgentEditor } from "@/components/agents-custom";
import { deleteAgent, type AgentDefinition } from "@/lib/agents-api";

export type AiProvider = {
  id: string;
  name: string;
  docs: string;
  base_url: string;
  base_url_editable: boolean;
  key_required: boolean;
  has_key: boolean;
  key_hint: string | null;
  model: string | null;
  configured: boolean;
};

type AgentChoice = AgentDefinition;
type AiSettingsView = {
  default: string | null;
  providers: AiProvider[];
  agents?: AgentChoice[];
};

async function call<T>(
  path: string,
  method: string,
  body?: unknown,
  root = "/api/settings/ai",
): Promise<T> {
  const init: RequestInit = { method };
  if (body !== undefined) {
    init.headers = { "Content-Type": "application/json" };
    init.body = JSON.stringify(body);
  }
  const response = await authorizedFetch(`${API_BASE}${root}${path}`, init);
  const data = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

function ProviderCard({
  provider,
  isDefault,
  onChange,
}: {
  provider: AiProvider;
  isDefault: boolean;
  onChange: (view: AiSettingsView) => void;
}) {
  const [key, setKey] = useState("");
  const [model, setModel] = useState(provider.model ?? "");
  const [baseUrl, setBaseUrl] = useState(provider.base_url);
  const [models, setModels] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    setModel(provider.model ?? "");
    setBaseUrl(provider.base_url);
  }, [provider.model, provider.base_url]);

  // Unsaved values are tried as-is; the server falls back to what is stored.
  const probe = () => ({
    ...(key.trim() ? { api_key: key.trim() } : {}),
    ...(provider.base_url_editable && baseUrl.trim() ? { base_url: baseUrl.trim() } : {}),
    ...(model.trim() ? { model: model.trim() } : {}),
  });

  async function run(label: string, action: () => Promise<void>) {
    setBusy(label);
    try {
      await action();
    } catch (error) {
      toast.error(message(error));
    } finally {
      setBusy(null);
    }
  }

  const save = (extra: Record<string, unknown> = {}) =>
    run("save", async () => {
      const body: Record<string, unknown> = { model: model.trim(), ...extra };
      if (key.trim()) body["api_key"] = key.trim();
      if (provider.base_url_editable) body["base_url"] = baseUrl.trim();
      onChange(await call<AiSettingsView>(`/${provider.id}`, "PUT", body));
      setKey("");
      toast.success(`${provider.name} saved`);
    });

  const status = provider.configured
    ? "Ready"
    : provider.key_required && !provider.has_key
      ? "No API key"
      : "Choose a model";

  return (
    <div
      className="space-y-3 rounded-md border border-border p-4"
      aria-label={provider.name}
      role="group"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-medium">{provider.name}</h3>
          <span
            className={`rounded px-1.5 py-0.5 text-[10px] ${
              provider.configured
                ? "bg-emerald-500/15 text-emerald-400"
                : "bg-muted text-muted-foreground"
            }`}
          >
            {status}
          </span>
          {isDefault && (
            <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10px] text-primary">
              Default
            </span>
          )}
        </div>
        <a
          className="text-xs text-muted-foreground underline"
          href={provider.docs}
          target="_blank"
          rel="noreferrer"
        >
          {provider.key_required ? "Get a key" : "Docs"}
        </a>
      </div>

      {provider.base_url_editable ? (
        <label className="block space-y-1 text-xs text-muted-foreground">
          <span>Server URL (OpenAI-compatible)</span>
          <Input
            aria-label={`${provider.name} server URL`}
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="http://127.0.0.1:11434/v1"
          />
        </label>
      ) : (
        <p className="font-mono text-[11px] text-muted-foreground">{provider.base_url}</p>
      )}

      <label className="block space-y-1 text-xs text-muted-foreground">
        <span>API key{provider.key_required ? "" : " (optional)"}</span>
        <Input
          type="password"
          autoComplete="off"
          aria-label={`${provider.name} API key`}
          value={key}
          onChange={(event) => setKey(event.target.value)}
          placeholder={
            provider.has_key ? `Saved (${provider.key_hint}). Type to replace` : "Paste the API key"
          }
        />
      </label>

      <label className="block space-y-1 text-xs text-muted-foreground">
        <span>Model</span>
        <Input
          aria-label={`${provider.name} model`}
          list={`ai-models-${provider.id}`}
          value={model}
          onChange={(event) => setModel(event.target.value)}
          placeholder={
            models.length
              ? "Pick from the list or type a model id"
              : "Load models or type a model id"
          }
        />
        <datalist id={`ai-models-${provider.id}`}>
          {models.map((name) => (
            <option key={name} value={name} />
          ))}
        </datalist>
      </label>

      <div className="flex flex-wrap gap-2">
        <Button size="sm" disabled={busy !== null} onClick={() => save()}>
          Save
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={busy !== null}
          onClick={() =>
            run("models", async () => {
              const result = await call<{ models: string[] }>(
                `/${provider.id}/models`,
                "POST",
                probe(),
              );
              setModels(result.models);
              const first = result.models[0];
              if (!model && first) setModel(first);
              toast.success(`${provider.name}: ${result.models.length} models available`);
            })
          }
        >
          {busy === "models" ? "Loading…" : "Load models"}
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={busy !== null}
          onClick={() =>
            run("test", async () => {
              const result = await call<{ model: string; reply: string; ms: number }>(
                `/${provider.id}/test`,
                "POST",
                probe(),
              );
              toast.success(`${result.model} answered in ${result.ms} ms: ${result.reply}`);
            })
          }
        >
          {busy === "test" ? "Testing…" : "Test"}
        </Button>
        {!isDefault && (
          <Button
            size="sm"
            variant="outline"
            disabled={busy !== null}
            onClick={() => save({ make_default: true })}
          >
            Use as default
          </Button>
        )}
        {provider.has_key && (
          <Button
            size="sm"
            variant="ghost"
            disabled={busy !== null}
            onClick={() =>
              run("remove", async () => {
                onChange(
                  await call<AiSettingsView>(`/${provider.id}`, "PUT", { remove_key: true }),
                );
                toast.success(`${provider.name} API key removed`);
              })
            }
          >
            Remove key
          </Button>
        )}
      </div>
    </div>
  );
}

export function AiSettings() {
  const [view, setView] = useState<AiSettingsView | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    call<AiSettingsView>("", "GET").then(setView, (failure) => setError(message(failure)));
  }, []);

  return (
    <section className="mt-8 space-y-3 border-b border-border pb-6" aria-label="AI providers">
      <h2 className="text-sm font-medium">AI providers</h2>
      <p className="text-xs leading-5 text-muted-foreground">
        Keys are stored in <code>~/.slurp/ai-providers.json</code>, readable only by your user, and
        are never shown again or exposed to MCP clients. Requests go straight to the provider, not
        through the Slurp proxy. Slurp&apos;s AI features use the default provider.
      </p>
      {error && <p className="text-xs text-destructive">{error}</p>}
      {view && (
        <div className="space-y-3">
          {view.providers.map((provider) => (
            <ProviderCard
              key={provider.id}
              provider={provider}
              isDefault={view.default === provider.id}
              onChange={setView}
            />
          ))}
        </div>
      )}
      {view?.agents && <AgentModels view={view} onChange={setView} />}
    </section>
  );
}

/** Provider and model per AI agent; empty uses the default provider and its model. */
function AgentModels({
  view,
  onChange,
}: {
  view: AiSettingsView;
  onChange: (view: AiSettingsView) => void;
}) {
  const fallback = view.providers.find((p) => p.id === view.default);
  const [editing, setEditing] = useState<string | null>(null);
  const saved = (agents: AgentDefinition[]) => {
    onChange({ ...view, agents });
    setEditing(null);
  };
  const remove = async (agent: AgentChoice) => {
    if (!window.confirm(`Delete the agent "${agent.name}"?`)) return;
    try {
      onChange({ ...view, agents: (await deleteAgent(agent.id)).agents });
      toast.success(`${agent.name} deleted`);
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  const save = async (agent: AgentChoice, provider: string | null, model: string | null) => {
    try {
      onChange(
        await call<AiSettingsView>(
          `/${agent.id}`,
          "PUT",
          { provider: provider || null, model: model?.trim() || null },
          "/api/settings/ai-agents",
        ),
      );
      toast.success(
        `${agent.name} uses ${provider ? (view.providers.find((p) => p.id === provider)?.name ?? provider) : "the default provider"}${model?.trim() ? ` · ${model.trim()}` : ""}`,
      );
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  return (
    <div className="space-y-2 pt-3" aria-label="AI agent models" role="group">
      <h3 className="text-sm font-medium">AI Agents</h3>
      <p className="text-xs leading-5 text-muted-foreground">
        Each agent can use its own provider and model, for example a fast model for Recon and a
        stronger one for planning and reports. Leave empty to use the default
        {fallback ? ` (${fallback.name}${fallback.model ? ` · ${fallback.model}` : ""})` : ""}.
        Customize adds your own instructions; you can also add your own agents.
      </p>
      {view.agents?.map((agent) => (
        <div key={agent.id} className="space-y-2">
          <div className="grid items-center gap-2 text-xs sm:grid-cols-[8rem_1fr_1fr_7rem]">
            <span className="font-medium">
              {agent.name}
              {!agent.builtin && (
                <span className="block font-normal text-muted-foreground">custom</span>
              )}
            </span>
            <select
              aria-label={`${agent.name} provider`}
              className="rounded border border-border bg-background px-2 py-1.5"
              value={agent.provider ?? ""}
              onChange={(event) => void save(agent, event.target.value || null, agent.model)}
            >
              <option value="">Default provider</option>
              {view.providers
                .filter((p) => p.has_key || !p.key_required)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
            </select>
            <Input
              key={`${agent.id}-${agent.model ?? ""}`}
              aria-label={`${agent.name} model`}
              defaultValue={agent.model ?? ""}
              placeholder={
                (view.providers.find((p) => p.id === (agent.provider ?? view.default))?.model ??
                  "") ||
                "Model"
              }
              onBlur={(event) => {
                if ((event.target.value.trim() || null) !== agent.model)
                  void save(agent, agent.provider, event.target.value);
              }}
            />
            <div className="flex gap-1">
              <Button
                size="sm"
                variant="ghost"
                aria-label={`Customize ${agent.name}`}
                onClick={() => setEditing(editing === agent.id ? null : agent.id)}
              >
                <Pencil className="size-3.5" />
                {agent.builtin && agent.instructions ? " Edited" : ""}
              </Button>
              {!agent.builtin && (
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Delete ${agent.name}`}
                  onClick={() => void remove(agent)}
                >
                  <Trash2 className="size-3.5" />
                </Button>
              )}
            </div>
          </div>
          {editing === agent.id && (
            <AgentEditor agent={agent} onCancel={() => setEditing(null)} onSaved={saved} />
          )}
        </div>
      ))}
      {editing === "new" ? (
        <AgentEditor onCancel={() => setEditing(null)} onSaved={saved} />
      ) : (
        <Button size="sm" variant="outline" onClick={() => setEditing("new")}>
          <Plus className="size-3.5" /> New agent
        </Button>
      )}
    </div>
  );
}
