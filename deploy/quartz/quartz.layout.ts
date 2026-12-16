import { PageLayout, SharedLayout } from "./quartz/cfg"
import * as Component from "./quartz/components"
import { Options as ExplorerOptions } from "./quartz/components/Explorer"

const explorerConfig: Partial<ExplorerOptions> = {
  title: "Categories",
  folderDefaultState: "collapsed",
  folderClickBehavior: "link",
  useSavedState: true,
  sortFn: (a, b) => {
    const order: Record<string, number> = /* __SUMMARY_ORDER__ */ {}
    const rankA = order[a.slug] ?? 999999
    const rankB = order[b.slug] ?? 999999
    if (rankA !== rankB) {
      return rankA - rankB
    }
    if ((!a.isFolder && !b.isFolder) || (a.isFolder && b.isFolder)) {
      return a.displayName.localeCompare(b.displayName, undefined, {
        numeric: true,
        sensitivity: "base",
      })
    }
    return !a.isFolder && b.isFolder ? 1 : -1
  },
}

const breadcrumbs = Component.Breadcrumbs({
  spacerSymbol: "/",
  rootName: "Home",
  resolveFrontmatterTitle: true,
  showCurrentPage: true,
})

const sidebarLeft = [
  Component.PageTitle(),
  Component.MobileOnly(Component.Spacer()),
  Component.Flex({
    components: [
      {
        Component: Component.Search(),
        grow: true,
      },
      { Component: Component.Darkmode() },
      { Component: Component.ReaderMode() },
    ],
  }),
  Component.Explorer(explorerConfig),
]

const tableOfContents = Component.DesktopOnly(
  Component.ConditionalRender({
    component: Component.TableOfContents(),
    condition: (page) => page.fileData.slug !== "index",
  }),
)

export const sharedPageComponents: SharedLayout = {
  head: Component.Head(),
  header: [],
  afterBody: [],
  footer: Component.Footer({
    links: {
      GitHub: "https://github.com/iccunh/ctf-cheatsheet",
      Quartz: "https://quartz.jzhao.xyz/",
    },
  }),
}

export const defaultContentPageLayout: PageLayout = {
  beforeBody: [
    Component.ConditionalRender({
      component: breadcrumbs,
      condition: (page) => page.fileData.slug !== "index",
    }),
    Component.ArticleTitle(),
  ],
  left: sidebarLeft,
  right: [tableOfContents],
}

export const defaultListPageLayout: PageLayout = {
  beforeBody: [breadcrumbs, Component.ArticleTitle()],
  left: sidebarLeft,
  right: [Component.DesktopOnly(Component.TableOfContents())],
}
