import type { Config } from "@docusaurus/types";
import type * as Preset from "@docusaurus/preset-classic";
import { themes as prismThemes } from "prism-react-renderer";

const config: Config = {
  title: "ClawMesh Personal",
  tagline: "Security-first browser control mesh for personal devices only.",
  favicon: "img/logo.svg",

  // GitHub Pages settings (replace as needed).
  url: "https://peppapigw.github.io",
  baseUrl: "/ClawMesh/",
  organizationName: "PeppaPigw",
  projectName: "ClawMesh",

  onBrokenLinks: "throw",
  trailingSlash: false,

  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },

  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: "warn",
    },
  },
  themes: ["@docusaurus/theme-mermaid"],

  presets: [
    [
      "classic",
      {
        docs: {
          routeBasePath: "docs",
          sidebarPath: require.resolve("./sidebars.ts"),
          editUrl: "https://github.com/PeppaPigw/ClawMesh/edit/main/website/",
        },
        blog: {
          showReadingTime: true,
          editUrl: "https://github.com/PeppaPigw/ClawMesh/edit/main/website/",
        },
        theme: {
          customCss: require.resolve("./src/css/custom.css"),
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    navbar: {
      title: "ClawMesh",
      items: [
        { to: "/docs", label: "Docs", position: "left" },
        { to: "/docs/api", label: "API", position: "left" },
        { to: "/blog", label: "Blog", position: "left" },
        {
          href: "https://github.com/PeppaPigw/ClawMesh",
          label: "GitHub",
          position: "right",
        },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "Docs",
          items: [
            { label: "Getting Started", to: "/docs/getting-started" },
            { label: "Security Model", to: "/docs/security-model" },
            { label: "API", to: "/docs/api" },
            { label: "Runbook", to: "/docs/runbook" },
          ],
        },
        {
          title: "Community",
          items: [
            { label: "Discord (coming soon)", href: "https://example.com" },
            { label: "GitHub", href: "https://github.com/PeppaPigw/ClawMesh" },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} ClawMesh`,
    },
    colorMode: {
      defaultMode: "dark",
      disableSwitch: false,
      respectPrefersColorScheme: true,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
