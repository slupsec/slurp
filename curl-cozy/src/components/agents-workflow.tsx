import { useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Loader2,
  Play,
  Plus,
  RotateCcw,
  Trash2,
  Workflow as WorkflowIcon,
  XCircle,
} from "lucide-react";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { AgentEditor } from "./agents-custom";
import {
  CUSTOM_INPUT_LABELS,
  CUSTOM_OUTPUT_LABELS,
  MAX_STEP_ITEMS,
  isActive,
  newId,
  targetKinds,
  type AgentDefinition,
  type AgentJob,
  type StepStatus,
  type StepTarget,
  type TargetKind,
  type Workflow,
  type WorkflowPhase,
  type WorkflowStep,
  WORKFLOW_TEMPLATE,
} from "@/lib/agents-api";
import { select, when } from "./agents-ui";

const TESTCASE_STATUSES = ["todo", "in-progress", "vulnerable", "not-vulnerable", "blocked"];
const PRIORITIES = ["high", "medium", "low"];
const FINDING_STATUSES = ["suspected", "verified", "needs_review", "false_positive"];
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const NEW_AGENT = "__new__";

const defaultTarget = (kind: TargetKind): StepTarget =>
  kind === "none" ? { kind } : { kind, limit: 5, skipDone: true };

function move<T>(list: T[], index: number, by: number): T[] {
  const next = [...list];
  const to = index + by;
  if (to < 0 || to >= next.length) return list;
  [next[index], next[to]] = [next[to]!, next[index]!];
  return next;
}

export function WorkflowBoard({
  workflow,
  stepStatus,
  job,
  agents,
  locked,
  onChange,
  onRun,
  onAgentsChanged,
}: {
  workflow: Workflow;
  stepStatus: Record<string, StepStatus>;
  job: AgentJob | null;
  agents: AgentDefinition[];
  locked: boolean;
  onChange: (workflow: Workflow) => void;
  onRun: (only: { phase?: string; step?: string }) => void;
  onAgentsChanged: (agents: AgentDefinition[]) => void;
}) {
  const phases = workflow.phases;
  const setPhases = (next: WorkflowPhase[]) => onChange({ phases: next });
  const setPhase = (id: string, change: (phase: WorkflowPhase) => WorkflowPhase) =>
    setPhases(phases.map((p) => (p.id === id ? change(p) : p)));
  const enabled = phases.reduce((n, p) => n + p.steps.filter((s) => s.enabled).length, 0);
  const runningStep =
    job?.stage === "workflow" && isActive(job)
      ? Object.entries(stepStatus).find(([, s]) => s.status === "running")?.[0]
      : undefined;
  return (
    <section aria-label="Workflow" className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="flex items-center gap-2 text-sm font-medium">
          <WorkflowIcon className="size-4" /> Workflow
        </h2>
        <span className="text-xs text-muted-foreground">
          {phases.length} phase{phases.length === 1 ? "" : "s"} · {enabled} enabled step
          {enabled === 1 ? "" : "s"}
        </span>
        <div className="ml-auto flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="ghost"
            disabled={locked}
            onClick={() => {
              if (window.confirm("Replace the workflow with the starting template?"))
                onChange(structuredClone(WORKFLOW_TEMPLATE));
            }}
          >
            <RotateCcw className="size-3.5" /> Template
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={locked || phases.length >= 12}
            onClick={() =>
              setPhases([
                ...phases,
                { id: newId("p"), name: `Phase ${phases.length + 1}`, steps: [] },
              ])
            }
          >
            <Plus className="size-3.5" /> Add phase
          </Button>
          <Button size="sm" disabled={locked || enabled === 0} onClick={() => onRun({})}>
            <Play className="size-3.5" /> Run workflow
          </Button>
        </div>
      </div>
      <p className="text-xs leading-5 text-muted-foreground">
        Build your own phases and steps and give each step any agent, built-in or your own. Phases
        run in order, then the steps inside them. A step that works on testcases or findings picks
        them with its filter when it runs, so it sees what earlier steps produced.
      </p>
      {phases.length === 0 && (
        <p className="rounded border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
          No phases. Add a phase, or start from the template.
        </p>
      )}
      <ol className="space-y-3">
        {phases.map((phase, index) => (
          <li
            key={phase.id}
            aria-label={`Phase ${phase.name}`}
            className="space-y-2 rounded-lg border border-border p-3"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-muted-foreground">{index + 1}.</span>
              <Input
                key={`${phase.id}-${phase.name}`}
                aria-label={`Name of phase ${index + 1}`}
                defaultValue={phase.name}
                maxLength={120}
                disabled={locked}
                className="h-8 max-w-xs text-sm font-medium"
                onBlur={(event) => {
                  const name = event.target.value.trim();
                  if (name && name !== phase.name) setPhase(phase.id, (p) => ({ ...p, name }));
                }}
              />
              <div className="ml-auto flex flex-wrap gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Move phase ${phase.name} up`}
                  disabled={locked || index === 0}
                  onClick={() => setPhases(move(phases, index, -1))}
                >
                  <ArrowUp className="size-3.5" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Move phase ${phase.name} down`}
                  disabled={locked || index === phases.length - 1}
                  onClick={() => setPhases(move(phases, index, 1))}
                >
                  <ArrowDown className="size-3.5" />
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Delete phase ${phase.name}`}
                  disabled={locked}
                  onClick={() => {
                    if (
                      phase.steps.length === 0 ||
                      window.confirm(`Delete the phase "${phase.name}" and its steps?`)
                    )
                      setPhases(phases.filter((p) => p.id !== phase.id));
                  }}
                >
                  <Trash2 className="size-3.5" />
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`Run phase ${phase.name}`}
                  disabled={locked || !phase.steps.some((s) => s.enabled)}
                  onClick={() => onRun({ phase: phase.id })}
                >
                  <Play className="size-3.5" /> Run phase
                </Button>
              </div>
            </div>
            <ol className="space-y-2">
              {phase.steps.map((step, stepIndex) => (
                <StepCard
                  key={step.id}
                  step={step}
                  status={stepStatus[step.id]}
                  running={runningStep === step.id}
                  agents={agents}
                  locked={locked}
                  first={stepIndex === 0}
                  last={stepIndex === phase.steps.length - 1}
                  onChange={(next) =>
                    setPhase(phase.id, (p) => ({
                      ...p,
                      steps: p.steps.map((s) => (s.id === step.id ? next : s)),
                    }))
                  }
                  onMove={(by) =>
                    setPhase(phase.id, (p) => ({ ...p, steps: move(p.steps, stepIndex, by) }))
                  }
                  onDelete={() =>
                    setPhase(phase.id, (p) => ({
                      ...p,
                      steps: p.steps.filter((s) => s.id !== step.id),
                    }))
                  }
                  onRun={() => onRun({ step: step.id })}
                  onAgentsChanged={onAgentsChanged}
                />
              ))}
            </ol>
            <Button
              size="sm"
              variant="ghost"
              disabled={locked}
              onClick={() =>
                setPhase(phase.id, (p) => ({
                  ...p,
                  steps: [
                    ...p.steps,
                    {
                      id: newId("s"),
                      name: `Step ${p.steps.length + 1}`,
                      agent: "recon",
                      enabled: true,
                      target: { kind: "none" },
                    },
                  ],
                }))
              }
            >
              <Plus className="size-3.5" /> Add step
            </Button>
          </li>
        ))}
      </ol>
    </section>
  );
}

function StepCard({
  step,
  status,
  running,
  agents,
  locked,
  first,
  last,
  onChange,
  onMove,
  onDelete,
  onRun,
  onAgentsChanged,
}: {
  step: WorkflowStep;
  status: StepStatus | undefined;
  running: boolean;
  agents: AgentDefinition[];
  locked: boolean;
  first: boolean;
  last: boolean;
  onChange: (step: WorkflowStep) => void;
  onMove: (by: number) => void;
  onDelete: () => void;
  onRun: () => void;
  onAgentsChanged: (agents: AgentDefinition[]) => void;
}) {
  const [creating, setCreating] = useState(false);
  const agent = agents.find((a) => a.id === step.agent);
  const kinds = targetKinds(agent);
  const chooseAgent = (id: string, list = agents) => {
    const next = list.find((a) => a.id === id);
    const allowed = targetKinds(next);
    onChange({
      ...step,
      agent: id,
      target: allowed.includes(step.target.kind) ? step.target : defaultTarget(allowed[0]!),
    });
  };
  const builtins = agents.filter((a) => a.builtin);
  const customs = agents.filter((a) => !a.builtin);
  return (
    <li
      aria-label={`Step ${step.name}`}
      className={`space-y-2 rounded border p-2 text-xs ${running ? "border-primary/60 bg-primary/5" : "border-border"} ${step.enabled ? "" : "opacity-60"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="checkbox"
          aria-label={`Enable ${step.name}`}
          checked={step.enabled}
          disabled={locked}
          onChange={(event) => onChange({ ...step, enabled: event.target.checked })}
        />
        <Input
          key={`${step.id}-${step.name}`}
          aria-label={`Name of step ${step.name}`}
          defaultValue={step.name}
          maxLength={120}
          disabled={locked}
          className="h-7 min-w-0 flex-1 text-xs sm:max-w-xs"
          onBlur={(event) => {
            const name = event.target.value.trim();
            if (name && name !== step.name) onChange({ ...step, name });
          }}
        />
        <select
          aria-label={`Agent for ${step.name}`}
          className={select}
          value={agent ? step.agent : ""}
          disabled={locked}
          onChange={(event) => {
            if (event.target.value === NEW_AGENT) setCreating(true);
            else chooseAgent(event.target.value);
          }}
        >
          {!agent && <option value="">Missing agent ({step.agent})</option>}
          <optgroup label="Built-in">
            {builtins.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </optgroup>
          {customs.length > 0 && (
            <optgroup label="Your agents">
              {customs.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </optgroup>
          )}
          <option value={NEW_AGENT}>+ New agent…</option>
        </select>
        <StatusBadge status={status} running={running} />
        <div className="ml-auto flex gap-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2"
            aria-label={`Move ${step.name} up`}
            disabled={locked || first}
            onClick={() => onMove(-1)}
          >
            <ArrowUp className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2"
            aria-label={`Move ${step.name} down`}
            disabled={locked || last}
            onClick={() => onMove(1)}
          >
            <ArrowDown className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 px-2"
            aria-label={`Delete step ${step.name}`}
            disabled={locked}
            onClick={onDelete}
          >
            <Trash2 className="size-3.5" />
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-7 px-2"
            aria-label={`Run step ${step.name}`}
            disabled={locked || !agent}
            onClick={onRun}
          >
            <Play className="size-3.5" />
          </Button>
        </div>
      </div>
      {agent && !agent.builtin && (
        <p className="text-muted-foreground">
          {CUSTOM_INPUT_LABELS[agent.input!]} → {CUSTOM_OUTPUT_LABELS[agent.output!]}
        </p>
      )}
      {kinds.length > 0 && kinds[0] !== "none" && (
        <TargetEditor
          step={step}
          kinds={kinds}
          locked={locked}
          onChange={(target) => onChange({ ...step, target })}
        />
      )}
      {status?.message && !running && (
        <p className={status.status === "failed" ? "text-destructive" : "text-muted-foreground"}>
          {status.message} · {when(status.at)}
        </p>
      )}
      {creating && (
        <AgentEditor
          onCancel={() => setCreating(false)}
          onSaved={(next, created) => {
            onAgentsChanged(next);
            setCreating(false);
            if (created) chooseAgent(created, next);
          }}
        />
      )}
    </li>
  );
}

function StatusBadge({ status, running }: { status: StepStatus | undefined; running: boolean }) {
  if (running)
    return (
      <span className="flex items-center gap-1 text-primary">
        <Loader2 className="size-3.5 animate-spin" /> Running
      </span>
    );
  if (status?.status === "done")
    return (
      <span className="flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="size-3.5" /> Done
      </span>
    );
  if (status?.status === "failed")
    return (
      <span className="flex items-center gap-1 text-destructive">
        <XCircle className="size-3.5" /> Failed
      </span>
    );
  return null;
}

function Chips({
  label,
  values,
  chosen,
  locked,
  onChange,
}: {
  label: string;
  values: string[];
  chosen: string[];
  locked: boolean;
  onChange: (values: string[]) => void;
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1">
      <span className="text-muted-foreground">{label}:</span>
      {values.map((value) => {
        const on = chosen.includes(value);
        return (
          <button
            key={value}
            type="button"
            aria-pressed={on}
            disabled={locked}
            className={`rounded border px-1.5 py-0.5 ${on ? "border-primary bg-primary/10 text-primary" : "border-border text-muted-foreground"}`}
            onClick={() => onChange(on ? chosen.filter((v) => v !== value) : [...chosen, value])}
          >
            {value.replace("_", " ")}
          </button>
        );
      })}
      {chosen.length === 0 && <span className="text-muted-foreground">(any)</span>}
    </div>
  );
}

function TargetEditor({
  step,
  kinds,
  locked,
  onChange,
}: {
  step: WorkflowStep;
  kinds: TargetKind[];
  locked: boolean;
  onChange: (target: StepTarget) => void;
}) {
  const target = step.target;
  const set = (patch: Partial<StepTarget>) => onChange({ ...target, ...patch });
  const testcases = target.kind === "testcases";
  return (
    <div className="space-y-1.5 rounded bg-muted/40 p-2">
      <div className="flex flex-wrap items-center gap-2">
        {kinds.length > 1 ? (
          <select
            aria-label={`Works on for ${step.name}`}
            className={select}
            value={target.kind}
            disabled={locked}
            onChange={(event) => onChange(defaultTarget(event.target.value as TargetKind))}
          >
            <option value="testcases">Testcases</option>
            <option value="findings">Scan findings</option>
          </select>
        ) : (
          <span className="font-medium">{testcases ? "Testcases" : "Scan findings"}</span>
        )}
        <label className="flex items-center gap-1">
          at most
          <Input
            key={`${step.id}-limit-${target.limit ?? 10}`}
            type="number"
            aria-label={`Limit for ${step.name}`}
            min={1}
            max={MAX_STEP_ITEMS}
            defaultValue={target.limit ?? 10}
            disabled={locked}
            className="h-7 w-16 text-xs"
            onBlur={(event) => {
              const limit = Math.min(Math.max(Number(event.target.value) || 1, 1), MAX_STEP_ITEMS);
              if (limit !== target.limit) set({ limit });
            }}
          />
        </label>
        <label className="flex items-center gap-1">
          <input
            type="checkbox"
            aria-label={`Skip done items for ${step.name}`}
            checked={target.skipDone ?? true}
            disabled={locked}
            onChange={(event) => set({ skipDone: event.target.checked })}
          />
          skip items this agent already handled
        </label>
      </div>
      <Chips
        label="Status"
        values={testcases ? TESTCASE_STATUSES : FINDING_STATUSES}
        chosen={target.status ?? []}
        locked={locked}
        onChange={(status) => set({ status })}
      />
      <Chips
        label={testcases ? "Priority" : "Severity"}
        values={testcases ? PRIORITIES : SEVERITIES}
        chosen={(testcases ? target.priority : target.severity) ?? []}
        locked={locked}
        onChange={(values) => set(testcases ? { priority: values } : { severity: values })}
      />
      <label className="flex flex-wrap items-center gap-1">
        <span className="text-muted-foreground">Only these:</span>
        <Input
          key={`${step.id}-ids-${(target.ids ?? []).join(",")}`}
          aria-label={`Only these items for ${step.name}`}
          defaultValue={(target.ids ?? []).join(", ")}
          placeholder={testcases ? "TC-001, TC-004 (empty: all that match)" : "runId:findingId, …"}
          disabled={locked}
          className="h-7 min-w-0 flex-1 text-xs"
          onBlur={(event) => {
            const ids = event.target.value
              .split(/[\s,]+/)
              .map((v) => v.trim())
              .filter(Boolean)
              .slice(0, 50);
            if (ids.join(",") !== (target.ids ?? []).join(",")) set({ ids });
          }}
        />
      </label>
    </div>
  );
}
