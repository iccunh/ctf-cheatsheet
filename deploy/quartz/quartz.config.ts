import { QuartzConfig } from "./quartz/cfg"
import * as Plugin from "./quartz/plugins"

const config: QuartzConfig = {
  configuration: {
    pageTitle: "CTF Cheatsheet",
    pageTitleSuffix: " · citsit",
    enableSPA: true,
    enablePopovers: true,
    analytics: null,
    locale: "en-US",
    baseUrl: "citsit.168-138-184-104.sslip.io",
    ignorePatterns: ["private", "templates", ".obsidian"],
    defaultDateType: "modified",
    theme: {
      fontOrigin: "googleFonts",
      cdnCaching: true,
      typography: {
        header: {
          name: "Manrope",
          weights: [500, 600, 700, 800],
        },
        body: {
          name: "Inter",
          weights: [400, 500, 600],
          includeItalic: true,
        },
        code: {
          name: "JetBrains Mono",
          weights: [400, 500, 600],
          includeItalic: false,
        },
      },
      colors: {
        lightMode: {
          light: "#f8f8f5",
          lightgray: "#e6e7e1",
          gray: "#8b918a",
          darkgray: "#3f4642",
          dark: "#171b19",
          secondary: "#0f766e",
          tertiary: "#0b5c56",
          highlight: "rgba(15, 118, 110, 0.10)",
          textHighlight: "#fde68a99",
        },
        darkMode: {
          light: "#0f1412",
          lightgray: "#26302c",
          gray: "#7d8a84",
          darkgray: "#c7d1cc",
          dark: "#f1f5f3",
          secondary: "#72cbbd",
          tertiary: "#a3e2d6",
          highlight: "rgba(114, 203, 189, 0.13)",
          textHighlight: "#eab30855",
        },
      },
    },
  },
  plugins: {
    transformers: [
      Plugin.FrontMatter(),
      Plugin.CreatedModifiedDate({
        priority: ["frontmatter", "filesystem"],
      }),
      Plugin.SyntaxHighlighting({
        theme: {
          light: "github-light",
          dark: "github-dark",
        },
        keepBackground: false,
      }),
      Plugin.ObsidianFlavoredMarkdown({ enableInHtmlEmbed: false }),
      Plugin.GitHubFlavoredMarkdown(),
      Plugin.TableOfContents({ maxDepth: 4 }),
      Plugin.CrawlLinks({
        markdownLinkResolution: "absolute",
        prettyLinks: false,
      }),
      Plugin.Description(),
      Plugin.Latex({ renderEngine: "katex" }),
    ],
    filters: [Plugin.RemoveDrafts()],
    emitters: [
      Plugin.AliasRedirects(),
      Plugin.ComponentResources(),
      Plugin.ContentPage(),
      Plugin.FolderPage(),
      Plugin.TagPage(),
      Plugin.ContentIndex({
        enableSiteMap: true,
        enableRSS: true,
      }),
      Plugin.Assets(),
      Plugin.Static(),
      Plugin.Favicon(),
      Plugin.NotFoundPage(),
    ],
  },
}

export default config
