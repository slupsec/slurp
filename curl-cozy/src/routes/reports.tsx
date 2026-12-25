import { createFileRoute } from "@tanstack/react-router";
import { ReportsView } from "@/components/reports";
export const Route = createFileRoute("/reports")({
  head: () => ({
    meta: [
      { title: "Reports — Slurp" },
      {
        name: "description",
        content:
          "Collect findings from scans, AI agents and MCP into HackerOne and Bugcrowd reports.",
      },
    ],
  }),
  component: ReportsView,
});
