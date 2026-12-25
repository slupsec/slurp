import { createFileRoute } from "@tanstack/react-router";
import { TemplatesView } from "@/components/templates";
export const Route = createFileRoute("/templates")({
  head: () => ({
    meta: [
      { title: "Scan templates — Slurp" },
      {
        name: "description",
        content: "Add, edit and run Nuclei-format YAML templates for new vulnerabilities.",
      },
    ],
  }),
  component: TemplatesView,
});
