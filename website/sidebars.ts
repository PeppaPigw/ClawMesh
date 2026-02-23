import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const sidebars: SidebarsConfig = {
  tutorialSidebar: [
    "index",
    "getting-started",
    {
      type: "category",
      label: "Concepts",
      items: ["concepts/layers", "concepts/2pc", "concepts/evidence-and-audit"],
    },
    {
      type: "category",
      label: "Security",
      items: ["security-model"],
    },
    {
      type: "category",
      label: "Reference",
      items: ["api", "tool-mapping", "support-matrix", "mcp", "deployment"],
    },
    {
      type: "category",
      label: "Operations",
      items: ["runbook", "architecture"],
    },
  ],
};

export default sidebars;

