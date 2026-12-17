import { createFileRoute } from "@tanstack/react-router";
import { AgentsView } from "@/components/agents";
export const Route = createFileRoute("/agents")({
  head: () => ({
    meta: [
      { title: "AI Agents — Slurp" },
      {
        name: "description",
        content: "Recon, test planning and HackerOne report drafting with AI agents.",
      },
    ],
  }),
  component: AgentsView,
});
