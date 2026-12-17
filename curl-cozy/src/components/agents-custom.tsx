import { useEffect, useState } from "react";
import { Copy, Download, Pencil, Play, Plus, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "./ui/button";
import { Badge } from "./ui/badge";
import { Input } from "./ui/input";
import { Textarea } from "./ui/textarea";
import { ChatMarkdown } from "./chat-markdown";
import {
  CUSTOM_INPUT_LABELS,
  CUSTOM_OUTPUT_LABELS,
  createAgent,
  deleteAgent,
  fetchAgentDefinitions,
  updateAgent,
  type AgentDefinition,
  type AgentDocument,
  type AgentOutput,
  type CustomInput,
  type CustomOutput,
} from "@/lib/agents-api";
import { fetchScanFindings, type DashboardFinding } from "@/lib/scan-api";
import { by, message, select, when } from "./agents-ui";

type FindingRef = { runId: string; findingId: string };

const BUILT_IN_ROLES: Record<string, string> = {
  recon: "Maps endpoints, roles and flows from captured traffic",
  planner: "Writes the prioritized test plan",
  verifier: "Re-tests scan findings with approved requests",
  payloads: "Prepares payload sets for a testcase or finding",
  reporter: "Drafts HackerOne reports",
};

/** Create or edit an agent. Built-in agents only take instructions. */
export function AgentEditor({
  agent,
  onSaved,
  onCancel,
}: {
  agent?: AgentDefinition;
  onSaved: (agents: AgentDefinition[], created?: string) => void;
  onCancel: () => void;
}) {
  const builtin = agent?.builtin ?? false;
  const [name, setName] = useState(agent?.name ?? "");
  const [description, setDescription] = useState(agent?.description ?? "");
  const [input, setInput] = useState<CustomInput>(agent?.input ?? "model");
  const [output, setOutput] = useState<CustomOutput>(agent?.output ?? "markdown");
  const [instructions, setInstructions] = useState(agent?.instructions ?? "");
  const [busy, setBusy] = useState(false);
  const payloadsAllowed = input === "testcase" || input === "finding";
  const save = async () => {
    setBusy(true);
    try {
      const view = builtin
        ? await updateAgent(agent!.id, { instructions })
        : agent
          ? await updateAgent(agent.id, { name, description, input, output, instructions })
          : await createAgent({ name, description, input, output, instructions });
      toast.success(`${builtin ? agent!.name : name} saved`);
      onSaved(view.agents, view.created);
    } catch (failure) {
      toast.error(message(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      aria-label={agent ? `Edit ${agent.name}` : "New agent"}
      className="space-y-2 rounded-lg border border-primary/40 p-3 text-xs"
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
      {!builtin && (
        <div className="grid gap-2 sm:grid-cols-2">
          <label className="space-y-1">
            <span className="font-medium">Name</span>
            <Input
              aria-label="Agent name"
              value={name}
              maxLength={60}
              placeholder="e.g. Business logic hunter"
              onChange={(event) => setName(event.target.value)}
            />
          </label>
          <label className="space-y-1">
            <span className="font-medium">Description</span>
            <Input
              aria-label="Agent description"
              value={description}
              maxLength={300}
              placeholder="Shown on the agent card"
              onChange={(event) => setDescription(event.target.value)}
            />
          </label>
          <label className="space-y-1">
            <span className="font-medium">Reads</span>
            <select
              aria-label="Agent input"
              className={`${select} w-full`}
              value={input}
              onChange={(event) => {
                const next = event.target.value as CustomInput;
                setInput(next);
                if (output === "payloads" && next !== "testcase" && next !== "finding")
                  setOutput("markdown");
              }}
            >
              {Object.entries(CUSTOM_INPUT_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="font-medium">Produces</span>
            <select
              aria-label="Agent output"
              className={`${select} w-full`}
              value={output}
              onChange={(event) => setOutput(event.target.value as CustomOutput)}
            >
              {Object.entries(CUSTOM_OUTPUT_LABELS).map(([value, label]) => (
                <option
                  key={value}
                  value={value}
                  disabled={value === "payloads" && !payloadsAllowed}
                >
                  {label}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
      <label className="block space-y-1">
        <span className="font-medium">
          {builtin ? `Extra instructions for ${agent!.name}` : "Instructions"}
        </span>
        <Textarea
          aria-label="Agent instructions"
          rows={5}
          maxLength={8000}
          value={instructions}
          placeholder={
            builtin
              ? "e.g. The API is GraphQL behind /graphql. Prefer tests for tenant isolation. Write in Vietnamese."
              : "What the agent should do, e.g. Review the test plan for business-logic gaps around coupons, refunds and limits, and add testcases for them."
          }
          onChange={(event) => setInstructions(event.target.value)}
        />
        <span className="block text-muted-foreground">
          {builtin
            ? "Added to the agent's own prompt. Slurp's scope and safety rules still apply."
            : "Custom agents only read redacted data Slurp gives them and never send requests. Choose their model in Settings → AI."}
        </span>
      </label>
      <div className="flex gap-2">
        <Button
          type="submit"
          size="sm"
          disabled={busy || (!builtin && (!name.trim() || !instructions.trim()))}
        >
          Save
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

export function CustomAgentsPanel({
  workspace,
  document,
  locked,
  onRun,
  onDeleteOutput,
}: {
  workspace: string;
  document: AgentDocument;
  locked: boolean;
  onRun: (agent: AgentDefinition, target: { testcase?: string; finding?: FindingRef }) => void;
  onDeleteOutput: (id: string) => void;
}) {
  const [agents, setAgents] = useState<AgentDefinition[] | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    fetchAgentDefinitions().then(setAgents, (failure) => setError(message(failure)));
  }, []);
  const remove = async (agent: AgentDefinition) => {
    if (!window.confirm(`Delete the agent "${agent.name}"? Its documents stay.`)) return;
    try {
      setAgents((await deleteAgent(agent.id)).agents);
      toast.success(`${agent.name} deleted`);
    } catch (failure) {
      toast.error(message(failure));
    }
  };
  const custom = agents?.filter((a) => !a.builtin) ?? [];
  const builtins = agents?.filter((a) => a.builtin) ?? [];
  const outputs = document.outputs ?? [];
  return (
    <div className="space-y-4 text-xs">
      <section aria-label="Custom agents" className="space-y-2">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-medium">Custom agents</h3>
          <Button size="sm" variant="outline" className="ml-auto" onClick={() => setEditing("new")}>
            <Plus className="size-3.5" /> New agent
          </Button>
        </div>
        <p className="text-muted-foreground">
          Write your own agent: give it a task, choose what it reads and what it produces. You can
          also run agents from AI Chat (“run the Logic hunter on TC-003”).
        </p>
        {error && <p className="text-destructive">{error}</p>}
        {editing === "new" && (
          <AgentEditor
            onCancel={() => setEditing(null)}
            onSaved={(next) => {
              setAgents(next);
              setEditing(null);
            }}
          />
        )}
        {agents && custom.length === 0 && editing !== "new" && (
          <p className="rounded border border-dashed border-border p-4 text-center text-muted-foreground">
            No custom agents yet.
          </p>
        )}
        <ul className="space-y-2">
          {custom.map((agent) =>
            editing === agent.id ? (
              <li key={agent.id}>
                <AgentEditor
                  agent={agent}
                  onCancel={() => setEditing(null)}
                  onSaved={(next) => {
                    setAgents(next);
                    setEditing(null);
                  }}
                />
              </li>
            ) : (
              <CustomAgentCard
                key={agent.id}
                workspace={workspace}
                agent={agent}
                document={document}
                locked={locked}
                onRun={(target) => onRun(agent, target)}
                onEdit={() => setEditing(agent.id)}
                onDelete={() => void remove(agent)}
              />
            ),
          )}
        </ul>
      </section>

      <section aria-label="Built-in agents" className="space-y-2">
        <h3 className="text-sm font-medium">Built-in agents</h3>
        <ul className="space-y-1.5">
          {builtins.map((agent) =>
            editing === agent.id ? (
              <li key={agent.id}>
                <AgentEditor
                  agent={agent}
                  onCancel={() => setEditing(null)}
                  onSaved={(next) => {
                    setAgents(next);
                    setEditing(null);
                  }}
                />
              </li>
            ) : (
              <li
                key={agent.id}
                className="flex flex-wrap items-center gap-2 rounded border border-border p-2"
              >
                <span className="font-medium">{agent.name}</span>
                <span className="text-muted-foreground">{BUILT_IN_ROLES[agent.id]}</span>
                {agent.instructions && <Badge variant="secondary">custom instructions</Badge>}
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  aria-label={`Customize ${agent.name}`}
                  onClick={() => setEditing(agent.id)}
                >
                  <Pencil className="size-3.5" /> Customize
                </Button>
              </li>
            ),
          )}
        </ul>
      </section>

      <section aria-label="Agent documents" className="space-y-2">
        <h3 className="text-sm font-medium">Documents ({outputs.length})</h3>
        {outputs.length === 0 ? (
          <p className="text-muted-foreground">Markdown notes from custom agents appear here.</p>
        ) : (
          <ul className="space-y-2">
            {outputs.map((output) => (
              <OutputCard
                key={output.id}
                output={output}
                locked={locked}
                onDelete={() => onDeleteOutput(output.id)}
              />
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function CustomAgentCard({
  workspace,
  agent,
  document,
  locked,
  onRun,
  onEdit,
  onDelete,
}: {
  workspace: string;
  agent: AgentDefinition;
  document: AgentDocument;
  locked: boolean;
  onRun: (target: { testcase?: string; finding?: FindingRef }) => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [target, setTarget] = useState("");
  const [findings, setFindings] = useState<DashboardFinding[]>([]);
  useEffect(() => {
    if (agent.input !== "finding") return;
    let live = true;
    fetchScanFindings(workspace, 0, "", "").then(
      (page) => live && setFindings(page.data),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [workspace, agent.input]);
  const testcases = (document.plan?.testcases ?? []).filter(
    (t) => agent.output !== "payloads" || t.sampleId,
  );
  const ready =
    agent.input === "model"
      ? Boolean(document.model)
      : agent.input === "plan"
        ? Boolean(document.plan)
        : Boolean(target);
  const missing =
    agent.input === "model" && !document.model
      ? "Run Recon first"
      : agent.input === "plan" && !document.plan
        ? "Plan tests first"
        : undefined;
  const run = () => {
    if (agent.input === "testcase") onRun({ testcase: target });
    else if (agent.input === "finding") {
      const [runId = "", ...rest] = target.split(":");
      onRun({ finding: { runId, findingId: rest.join(":") } });
    } else onRun({});
  };
  return (
    <li className="space-y-2 rounded-lg border border-border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium">{agent.name}</span>
        <Badge variant="outline" className="font-normal">
          {CUSTOM_INPUT_LABELS[agent.input!]} → {CUSTOM_OUTPUT_LABELS[agent.output!]}
        </Badge>
        {agent.model && <span className="text-muted-foreground">{agent.model}</span>}
        <div className="ml-auto flex gap-1">
          <Button size="sm" variant="ghost" aria-label={`Edit ${agent.name}`} onClick={onEdit}>
            <Pencil className="size-3.5" />
          </Button>
          <Button size="sm" variant="ghost" aria-label={`Delete ${agent.name}`} onClick={onDelete}>
            <Trash2 className="size-3.5" />
          </Button>
        </div>
      </div>
      {agent.description && <p className="text-muted-foreground">{agent.description}</p>}
      <div className="flex flex-wrap items-center gap-2">
        {agent.input === "testcase" && (
          <select
            aria-label={`Testcase for ${agent.name}`}
            className={`${select} min-w-0 max-w-full flex-1 truncate sm:max-w-md`}
            value={target}
            onChange={(event) => setTarget(event.target.value)}
          >
            <option value="">Choose a testcase…</option>
            {testcases.map((t) => (
              <option key={t.id} value={t.id}>
                {t.id} {t.title}
              </option>
            ))}
          </select>
        )}
        {agent.input === "finding" && (
          <select
            aria-label={`Finding for ${agent.name}`}
            className={`${select} min-w-0 max-w-full flex-1 truncate sm:max-w-md`}
            value={target}
            onChange={(event) => setTarget(event.target.value)}
          >
            <option value="">Choose a finding…</option>
            {findings.map((f) => (
              <option key={`${f.runId}:${f.finding.id}`} value={`${f.runId}:${f.finding.id}`}>
                [{f.finding.severity}] {f.finding.title} — {f.method} {f.url}
              </option>
            ))}
          </select>
        )}
        <Button size="sm" disabled={locked || !ready} title={missing} onClick={run}>
          <Play className="size-3.5" /> Run {agent.name}
        </Button>
        {missing && <span className="text-muted-foreground">{missing}</span>}
      </div>
    </li>
  );
}

function OutputCard({
  output,
  locked,
  onDelete,
}: {
  output: AgentOutput;
  locked: boolean;
  onDelete: () => void;
}) {
  const [open, setOpen] = useState(false);
  const text = `# ${output.title}\n\n${output.markdown}`;
  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/markdown" }));
    const link = window.document.createElement("a");
    link.href = url;
    link.download = `${(output.title || output.agentName).replace(/[^\w-]+/g, "-").slice(0, 60)}.md`;
    link.click();
    URL.revokeObjectURL(url);
  };
  return (
    <li className="rounded-lg border border-border">
      <div className="flex flex-wrap items-center gap-2 p-3">
        <button
          type="button"
          className="min-w-0 flex-1 text-left"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          <span className="text-sm font-medium">{output.title || "Untitled"}</span>
          <span className="block text-muted-foreground">
            {output.agentName} · {output.target} · {when(output.generatedAt)} · {by(output.agent)}
          </span>
        </button>
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Copy ${output.title}`}
          onClick={() =>
            void navigator.clipboard.writeText(text).then(() => toast.success("Copied"))
          }
        >
          <Copy className="size-3.5" />
        </Button>
        <Button
          size="sm"
          variant="ghost"
          aria-label={`Download ${output.title}`}
          onClick={download}
        >
          <Download className="size-3.5" />
        </Button>
        <Button
          size="sm"
          variant="ghost"
          disabled={locked}
          aria-label={`Delete ${output.title}`}
          onClick={onDelete}
        >
          <Trash2 className="size-3.5" />
        </Button>
      </div>
      {open && (
        <div className="border-t border-border p-3 text-sm">
          <ChatMarkdown text={output.markdown} />
        </div>
      )}
    </li>
  );
}
