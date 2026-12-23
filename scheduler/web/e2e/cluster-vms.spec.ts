import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const shotsDir = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");

test("unified queue and cluster/vms screenshots and controls", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const state: MockState = { lending: false, cordoned: false };
  const srv = await startMockServer(state);
  const viewports = [
    { name: "1440", width: 1440, height: 900 },
    { name: "360", width: 360, height: 800 },
  ];
  const themes = ["light", "dark"] as const;

  try {
    for (const theme of themes) {
      for (const vp of viewports) {
        const ctx = await browser.newContext({
          viewport: { width: vp.width, height: vp.height },
          colorScheme: theme,
        });
        const page = await ctx.newPage();
        await page.addInitScript((chosenTheme) => {
          document.documentElement.setAttribute("data-theme", chosenTheme);
          try {
            localStorage.setItem("nexus-theme", chosenTheme);
          } catch {
            /* ignore */
          }
        }, theme);

        await page.goto(`${srv.url}/ui/#/`);
        await expect(page.locator("void-nav-bar")).toContainText("nexus");
        await expect(page.locator('[data-field="machine-select"]')).toContainText("primary-node");
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `phase7-queue-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        await page.goto(`${srv.url}/ui/#/cluster`);
        await expect(page.locator('[data-card="unified-memory"]')).toContainText("384 GiB across 2/2 nodes");
        await expect(page.locator('[data-card="umem-inference"]')).toContainText("184 GiB");
        await expect(page.locator('[data-card="umem-vms"]')).toContainText("agent-sandbox");
        await expect(page.locator('[data-card="cluster-node"]')).toContainText("primary-node");
        await page.waitForTimeout(400);
        await page.screenshot({ path: join(shotsDir, `phase7-cluster-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        // Verify Cluster tabs (MicroVMs, Drives, Storage (NFS)) do not overflow even at 360px mobile.
        for (const tabValue of ["vms", "drives", "nfs"]) {
          await page.locator(`void-tabs-trigger[value="${tabValue}"]`).click();
          await page.waitForTimeout(150);
          expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        }

        await page.goto(`${srv.url}/ui/#/networks`);
        await expect(page.locator("main")).toContainText("agents-vpc");
        await page.waitForTimeout(250);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        await page.goto(`${srv.url}/ui/#/machines`);
        await expect(page.locator('[data-field="machines"]')).toContainText("peer-node");
        await page.waitForTimeout(250);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        await ctx.close();
      }
    }

    // Verify the memory lending toggle works against the unified endpoint.
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    const page = await ctx.newPage();
    await page.goto(`${srv.url}/ui/#/cluster`);
    await expect(page.locator('[data-action="toggle-lend"]')).toContainText("Lend memory");
    await page.locator('[data-action="toggle-lend"]').click();
    await expect(page.locator('[data-field="badge-lending"]')).toContainText("lending memory");
    await expect(page.locator('[data-action="toggle-lend"]')).toContainText("Reclaim memory");
    await ctx.close();
  } finally {
    await srv.close();
  }
});

test("embedded Scope mount: mobile header, hash routing, 401 error recovery, and scroll contract", async ({ browser }) => {
  const state: MockState = { lending: false, cordoned: false, unauthorized: true };
  const srv = await startMockServer(state);
  try {
    const ctx = await browser.newContext({ viewport: { width: 393, height: 851 }, colorScheme: "dark" });
    const page = await ctx.newPage();

    await page.goto(`${srv.url}/forts/default/nexus`.replace("/forts/default/nexus", "/host-embedded.html"));

    // 1. Embedded mode hides standalone brand & host address and keeps nav on a single row at 393px.
    await expect(page.locator(".ls-app[data-embedded='true']")).toBeVisible();
    await expect(page.locator(".ls-brand")).toHaveCount(0);
    await expect(page.locator(".ls-hostaddr")).toHaveCount(0);
    await expect(page.locator("body")).not.toContainText("This page has no login");
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Nexus Cluster");

    const navMetrics = await page.evaluate(() => {
      const nav = document.querySelector("void-nav-bar");
      const app = document.querySelector(".ls-app");
      const cs = app ? getComputedStyle(app) : null;
      return {
        navHeight: nav?.getBoundingClientRect().height ?? 999,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        overflowY: cs?.overflowY ?? "",
        flexGrow: cs?.flexGrow ?? "",
      };
    });
    expect(navMetrics.navHeight).toBeLessThanOrEqual(56);
    expect(navMetrics.scrollWidth).toBeLessThanOrEqual(navMetrics.innerWidth + 1);
    expect(navMetrics.overflowY).toBe("auto");
    expect(navMetrics.flexGrow).toBe("1");

    // 2. HTTP 401 shows explicit authentication error state + Retry instead of spinning forever.
    await expect(page.locator('[data-card="connection-error"]')).toContainText("HTTP 401");
    await expect(page.locator('[data-card="queue-error"]')).toContainText("valid authentication credentials required");
    await expect(page.locator('void-spinner[label="Loading the queue"]')).toHaveCount(0);

    // 3. Tapping Cluster & VMs switches view even under 401 errors.
    await page.locator('a[data-action="cluster"]').click();
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");
    await expect(page.locator('[data-card="cluster-load-error"]')).toContainText("HTTP 401");
    await expect(page.locator('[data-field="umem-error"]')).toContainText("HTTP 401");

    // 4. Switching back to Queue & recovering to 200 shows real machine title (primary-node).
    await page.locator('a[data-action="queue"]').click();
    state.unauthorized = false;
    await page.locator('[data-action="retry-queue"]').click();
    await expect(page.locator(".ls-pagehead h1")).toHaveText("primary-node");
    await expect(page.locator('[data-card="queue-error"]')).toHaveCount(0);

    // 5. Even when a host listener calls history.pushState on link click, Cluster & VMs switches cleanly.
    await page.evaluate(() => {
      document.addEventListener("click", (e) => {
        const a = (e.target as Element | null)?.closest?.("a[href]");
        if (a && e.defaultPrevented) {
          history.pushState(null, "", a.getAttribute("href") ?? "#/");
        }
      });
    });
    await page.locator('a[data-action="cluster"]').click();
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");
    await expect(page.locator('[data-card="unified-memory"]')).toContainText("384 GiB across 2/2 nodes");

    // 6. Cluster sub-tabs stay on a single horizontally scrollable row at 393px and Machines shows peer self name.
    const tabsMetrics = await page.evaluate(() => {
      const list = document.querySelector("void-tabs-list");
      return {
        height: list?.getBoundingClientRect().height ?? 999,
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      };
    });
    expect(tabsMetrics.height).toBeLessThanOrEqual(52);
    expect(tabsMetrics.scrollWidth).toBeLessThanOrEqual(tabsMetrics.innerWidth + 1);

    await page.locator('a[data-action="machines"]').click();
    await expect(page.locator('[data-field="machines-note"]')).toContainText("primary-node");
    await expect(page.locator('[data-field="machines-note"]')).not.toContainText("127.0.0.1");

    // 7. Scope workfort:deep-link event switches active view without requiring location.hash change,
    //    and options.route on mount() selects the target view on initial render.
    await page.evaluate(() => {
      window.dispatchEvent(
        new CustomEvent("workfort:deep-link", {
          detail: { rawRoute: "/nexus#/cluster", serviceRoute: "#/cluster", hash: "#/cluster", path: "/forts/default/nexus" },
        }),
      );
    });
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");

    await page.evaluate(() => {
      window.dispatchEvent(
        new CustomEvent("workfort:deep-link", {
          detail: { serviceRoute: "/networks" },
        }),
      );
    });
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Networks & VPN");

    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus#/cluster")}`);
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");

    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus#/jobs")}`);
    await expect(page.locator(".ls-pagehead h1")).toHaveText("primary-node");

    await ctx.close();
  } finally {
    await srv.close();
  }
});

test("drives shared by several VMs: screenshots and controls", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const srv = await startMockServer({ lending: false, cordoned: false });
  try {
    for (const theme of ["light", "dark"] as const) {
      for (const vp of [
        { name: "1440", width: 1440, height: 900 },
        { name: "390", width: 390, height: 844 },
      ]) {
        const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme });
        const page = await ctx.newPage();
        await page.addInitScript((chosenTheme) => {
          document.documentElement.setAttribute("data-theme", chosenTheme);
          try {
            localStorage.setItem("nexus-theme", chosenTheme);
          } catch {
            /* ignore */
          }
        }, theme);
        await page.goto(`${srv.url}/ui/#/cluster`);
        await page.locator('void-tabs-trigger[value="drives"]').click();
        const shared = page.locator("void-tabs-content[value='drives'] tr", { hasText: "shared-tools" });
        const single = page.locator("void-tabs-content[value='drives'] tr", { hasText: "runner-data" });
        const spare = page.locator("void-tabs-content[value='drives'] tr", { hasText: "spare" });
        const narrow = vp.width < 761;
        if (narrow) {
          // on a phone each drive is a compact card: its actions stay folded until asked for
          await expect(shared.locator("[data-field='drive-attachments']")).toBeVisible();
          // the snapshot count and a full snapshot space stay on the card
          await expect(shared.locator("[data-field='drive-snapshots']")).toContainText("space full");
          await page.waitForTimeout(300);
          await page.screenshot({ path: join(shotsDir, `drives-shared-${vp.name}-${theme}-compact.png`), fullPage: true });
          // a drive is a few lines tall: one per fact, one per attached VM, and the snapshot count (a small button, a taller line)
          for (const [row, lines] of [[shared, 6], [single, 4], [spare, 4]] as const) {
            await expect(row.locator("select")).toBeHidden();
            expect((await row.boundingBox())!.height).toBeLessThan(lines * 24 + 36 + 30);
          }
          expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
          for (const row of [shared, single, spare]) {
            await row.locator("[data-action='row-actions']").click();
            await expect(row.locator("[data-action='row-actions']")).toHaveAttribute("aria-expanded", "true");
          }
        } else {
          await expect(shared.locator("[data-action='row-actions']")).toBeHidden();
        }
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("ci-runner-alpha ro");
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("dev-sandbox rw");
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("vm-gone ro");
        await expect(shared.locator("void-button", { hasText: "Detach dev-sandbox" })).toBeVisible();
        await expect(shared.locator("void-button", { hasText: "Delete" })).toHaveAttribute("disabled", /.*/);
        // the attached VMs are not offered again, and a drive with a writer attaches read-only
        await expect(shared.locator("select option")).toHaveCount(1);
        await expect(shared.locator("input[type='checkbox']")).toBeChecked();
        await expect(single.locator("void-button", { hasText: /^Detach$/ })).toBeVisible();
        await expect(spare.locator("[data-field='drive-attachments']")).toHaveText("unattached");
        await expect(spare.locator("input[type='checkbox']")).not.toBeChecked();
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `drives-shared-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        // the snapshot count opens the drive's snapshot panel, on a card as in the table
        await single.locator("[data-field='drive-snapshots'] void-button").click();
        await expect(page.locator('[data-card="drive-snapshots"]')).toContainText("Snapshots · runner-data");
        await ctx.close();
      }
    }
  } finally {
    await srv.close();
  }
});

test("VM deep links: /nexus/vms and /nexus/vms/<id> pick the MicroVMs tab and focus a row", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const srv = await startMockServer({ lending: false, cordoned: false });
  const activeTab = (page: import("@playwright/test").Page) => page.locator("void-tabs").evaluate((el) => (el as HTMLElement & { value?: string }).value ?? el.getAttribute("value"));
  const clusterLink = 'a[data-action="cluster"]';
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    const page = await ctx.newPage();

    // 1. mount(el, { route }) with Scope's canonical VM routes.
    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus/vms")}`);
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");
    await expect(page.locator(clusterLink)).toHaveAttribute("aria-current", "page");
    await expect.poll(() => activeTab(page)).toBe("vms");
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toBeVisible();
    await expect(page.locator('tr[data-focused="true"]')).toHaveCount(0);

    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus/vms/vm-02")}`);
    await expect.poll(() => activeTab(page)).toBe("vms");
    await expect(page.locator('tr[data-vm-id="vm-02"]')).toHaveAttribute("data-focused", "true");
    await expect(page.locator('tr[data-focused="true"]')).toHaveCount(1);

    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/forts/default/nexus/vms/vm-01")}`);
    await expect.poll(() => activeTab(page)).toBe("vms");
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toHaveAttribute("data-focused", "true");

    // trailing slash: /nexus/vms/ is the list, /nexus/jobs/ the queue.
    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus/vms/")}`);
    await expect.poll(() => activeTab(page)).toBe("vms");
    await expect(page.locator('tr[data-focused="true"]')).toHaveCount(0);
    await page.goto(`${srv.url}/host-embedded.html?route=${encodeURIComponent("/nexus/jobs/")}`);
    await expect(page.locator(".ls-pagehead h1")).toHaveText("primary-node");

    // 2. workfort:deep-link while Cluster & VMs is already mounted.
    const deepLink = (detail: unknown) =>
      page.evaluate((d) => window.dispatchEvent(new CustomEvent("workfort:deep-link", { detail: d })), detail);
    await deepLink({ serviceRoute: "#/cluster" });
    await expect(page.locator(".ls-pagehead h1")).toHaveText("Cluster & VMs");
    await expect.poll(() => activeTab(page)).toBe("cluster");
    await deepLink({ serviceRoute: "/vms/vm-01" });
    await expect.poll(() => activeTab(page)).toBe("vms");
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toHaveAttribute("data-focused", "true");
    await deepLink("/nexus#/vms/vm-02");
    await expect(page.locator('tr[data-vm-id="vm-02"]')).toHaveAttribute("data-focused", "true");
    await expect(page.locator('tr[data-vm-id="vm-01"]')).not.toHaveAttribute("data-focused", /.*/);
    // by name when no id matches
    await deepLink({ serviceRoute: "/vms/ci-runner-alpha" });
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toHaveAttribute("data-focused", "true");
    await deepLink({ serviceRoute: "/cluster" });
    await expect.poll(() => activeTab(page)).toBe("cluster");
    // manual tab clicks still work and stay put until the route changes
    await page.locator('void-tabs-trigger[value="drives"]').click();
    await expect.poll(() => activeTab(page)).toBe("drives");
    await page.waitForTimeout(300);
    await expect.poll(() => activeTab(page)).toBe("drives");
    await page.locator('void-tabs-trigger[value="vms"]').click();
    await expect.poll(() => activeTab(page)).toBe("vms");
    await deepLink({ serviceRoute: "/vms/vm-02" });
    await expect(page.locator('tr[data-vm-id="vm-02"]')).toHaveAttribute("data-focused", "true");
    await page.locator('void-tabs-trigger[value="nfs"]').click();
    await expect.poll(() => activeTab(page)).toBe("nfs");
    await page.waitForTimeout(300);
    await expect.poll(() => activeTab(page)).toBe("nfs");
    await ctx.close();

    // 3. Standalone hash routes, focused-row screenshots, and a VM that is not there.
    for (const theme of ["light", "dark"] as const) {
      for (const vp of [
        { name: "1440", width: 1440, height: 900 },
        { name: "390", width: 390, height: 844 },
      ]) {
        const c = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme });
        const p = await c.newPage();
        await p.addInitScript((chosenTheme) => {
          document.documentElement.setAttribute("data-theme", chosenTheme);
          try {
            localStorage.setItem("nexus-theme", chosenTheme);
          } catch {
            /* ignore */
          }
        }, theme);
        await p.goto(`${srv.url}/ui/#/vms/vm-01`);
        await expect(p.locator(clusterLink)).toHaveAttribute("aria-current", "page");
        await expect.poll(() => activeTab(p)).toBe("vms");
        await expect(p.locator('tr[data-vm-id="vm-01"]')).toHaveAttribute("data-focused", "true");
        await expect(p.locator('[data-card="vm-not-found"]')).toHaveCount(0);
        await p.waitForTimeout(300);
        await p.screenshot({ path: join(shotsDir, `vms-focused-${vp.name}-${theme}.png`), fullPage: true });
        expect(await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        await c.close();
      }
    }

    const c = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "light" });
    const p = await c.newPage();
    await p.goto(`${srv.url}/ui/#/vms`);
    await expect.poll(() => activeTab(p)).toBe("vms");
    await expect(p.locator('tr[data-focused="true"]')).toHaveCount(0);
    await expect(p.locator('[data-card="vm-not-found"]')).toHaveCount(0);
    await p.goto(`${srv.url}/ui/#/vms/no-such-vm`);
    await expect(p.locator('[data-card="vm-not-found"]')).toContainText("no-such-vm");
    await expect(p.locator('tr[data-focused="true"]')).toHaveCount(0);
    await p.screenshot({ path: join(shotsDir, `vms-not-found-1440-light.png`), fullPage: true });
    await p.locator('[data-action="clear-vm-focus"]').click();
    await expect(p.locator('[data-card="vm-not-found"]')).toHaveCount(0);
    await expect.poll(() => p.evaluate(() => location.hash)).toBe("#/vms");
    await expect.poll(() => activeTab(p)).toBe("vms");
    await c.close();
  } finally {
    await srv.close();
  }
});

test("Scope route sync: shallow views and Cluster & VMs tabs live in /forts/<fort>/nexus paths", async ({ browser }) => {
  const srv = await startMockServer({ lending: false, cordoned: false });
  const activeTab = (page: import("@playwright/test").Page) => page.locator("void-tabs").evaluate((el) => (el as HTMLElement & { value?: string }).value ?? el.getAttribute("value"));
  const where = (page: import("@playwright/test").Page) => page.evaluate(() => ({ path: location.pathname + location.search, hash: location.hash }));
  const h1 = (page: import("@playwright/test").Page) => page.locator(".ls-pagehead h1");
  const base = "/forts/default/nexus";
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    const page = await ctx.newPage();

    // 1. Restore from props.route (the address the host was loaded at).
    for (const [sub, tab] of [
      ["/cluster", "cluster"],
      ["/vms", "vms"],
      ["/vms/vm-01", "vms"],
      ["/drives", "drives"],
      ["/nfs", "nfs"],
    ] as const) {
      await page.goto(`${srv.url}${base}${sub}`);
      await expect(page.locator(".ls-app[data-embedded='true']")).toBeVisible();
      await expect(h1(page)).toHaveText("Cluster & VMs");
      await expect.poll(() => activeTab(page)).toBe(tab);
      expect(await where(page)).toEqual({ path: `${base}${sub}`, hash: "" });
    }
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toHaveCount(1);
    await page.goto(`${srv.url}${base}/vms/vm-01`);
    await expect(page.locator('tr[data-vm-id="vm-01"]')).toHaveAttribute("data-focused", "true");
    await page.goto(`${srv.url}${base}/disk`);
    await expect(h1(page)).toHaveText("Disks and models");
    expect(await where(page)).toEqual({ path: `${base}/disk`, hash: "" });

    // A legacy hash route is restored and rewritten in place to its path form; one-shot jump
    // parameters leave the address, other query parameters stay.
    await page.goto(`${srv.url}${base}?seq=4&keep=1#/cluster`);
    await expect(h1(page)).toHaveText("Cluster & VMs");
    await expect.poll(() => where(page)).toEqual({ path: `${base}/cluster?keep=1`, hash: "" });

    // 2. In-app navigation pushes clean path URLs (no hash).
    await page.goto(`${srv.url}${base}`);
    await expect(h1(page)).toHaveText("primary-node");
    const historyStart = await page.evaluate(() => history.length);
    await page.locator('a[data-action="cluster"]').click();
    await expect(h1(page)).toHaveText("Cluster & VMs");
    expect(await where(page)).toEqual({ path: `${base}/cluster`, hash: "" });
    await page.locator('void-tabs-trigger[value="vms"]').click();
    await expect.poll(() => where(page)).toEqual({ path: `${base}/vms`, hash: "" });
    await page.locator('void-tabs-trigger[value="drives"]').click();
    await expect.poll(() => where(page)).toEqual({ path: `${base}/drives`, hash: "" });
    await page.locator('void-tabs-trigger[value="nfs"]').click();
    await expect.poll(() => where(page)).toEqual({ path: `${base}/nfs`, hash: "" });
    await page.locator('void-tabs-trigger[value="cluster"]').click();
    await expect.poll(() => where(page)).toEqual({ path: `${base}/cluster`, hash: "" });
    await page.locator('a[data-action="disk"]').click();
    await expect(h1(page)).toHaveText("Disks and models");
    expect(await where(page)).toEqual({ path: `${base}/disk`, hash: "" });
    await page.locator('a[data-action="networks"]').click();
    await expect(h1(page)).toHaveText("Networks & VPN");
    expect(await where(page)).toEqual({ path: `${base}/networks`, hash: "" });
    await page.locator('a[data-action="queue"]').click();
    await expect(h1(page)).toHaveText("primary-node");
    expect(await where(page)).toEqual({ path: base, hash: "" });
    // clicking the screen already shown adds no history entry
    await page.locator('a[data-action="queue"]').click();
    expect(await page.evaluate(() => history.length)).toBe(historyStart + 8);

    // 3. Back and Forward restore screens and tabs (popstate).
    await page.goBack();
    await expect(h1(page)).toHaveText("Networks & VPN");
    await page.goBack();
    await expect(h1(page)).toHaveText("Disks and models");
    await page.goBack();
    await expect(h1(page)).toHaveText("Cluster & VMs");
    await expect.poll(() => activeTab(page)).toBe("cluster");
    await page.goBack();
    await expect.poll(() => activeTab(page)).toBe("nfs");
    await page.goBack();
    await expect.poll(() => activeTab(page)).toBe("drives");
    await page.goForward();
    await expect.poll(() => activeTab(page)).toBe("nfs");
    expect(await where(page)).toEqual({ path: `${base}/nfs`, hash: "" });

    // 4. A host reload restores the exact screen and tab.
    await page.goto(`${srv.url}${(await where(page)).path}`);
    await expect(h1(page)).toHaveText("Cluster & VMs");
    await expect.poll(() => activeTab(page)).toBe("nfs");

    // 5. The host going to another of its pages is not followed, and history is left alone.
    await page.locator('void-tabs-trigger[value="drives"]').click();
    await expect.poll(() => where(page)).toEqual({ path: `${base}/drives`, hash: "" });
    await page.evaluate(() => {
      history.pushState(null, "", "/forts/default/chat");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.waitForTimeout(200);
    expect(await where(page)).toEqual({ path: "/forts/default/chat", hash: "" });
    await expect(h1(page)).toHaveText("Cluster & VMs");
    await expect.poll(() => activeTab(page)).toBe("drives");
    await page.goBack();
    await expect(h1(page)).toHaveText("Cluster & VMs");
    expect(await where(page)).toEqual({ path: `${base}/drives`, hash: "" });
    await ctx.close();

    // 6. Standalone hash routes keep working, and tab clicks keep hash URLs.
    const sctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    const sp = await sctx.newPage();
    for (const [route, tab] of [
      ["#/cluster", "cluster"],
      ["#/vms", "vms"],
      ["#/vms/vm-01", "vms"],
      ["#/drives", "drives"],
      ["#/nfs", "nfs"],
    ] as const) {
      await sp.goto(`${srv.url}/ui/${route}`);
      await expect(h1(sp)).toHaveText("Cluster & VMs");
      await expect.poll(() => activeTab(sp)).toBe(tab);
    }
    await sp.locator('void-tabs-trigger[value="drives"]').click();
    await expect.poll(() => where(sp)).toEqual({ path: "/ui/", hash: "#/drives" });
    await sp.goBack();
    await expect.poll(() => activeTab(sp)).toBe("nfs");
    await sctx.close();
  } finally {
    await srv.close();
  }
});

// Interrupting an agent VM: the confirm dialog names the VM and who runs in it, the row then reads
// paused and held with Resume, Stop and Release. Resume asks to continue the interrupted command;
// Release asks, then stops the VM and releases it.
test("interrupt a VM from the MicroVMs tab", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const sizes = [
    { name: "1440", width: 1440, height: 900 },
    { name: "390", width: 390, height: 844 },
  ];
  for (const theme of ["light", "dark"] as const) {
    for (const vp of sizes) {
      const srv = await startMockServer({ lending: false, cordoned: false });
      try {
        const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme });
        const page = await ctx.newPage();
        await page.addInitScript((chosen) => {
          document.documentElement.setAttribute("data-theme", chosen);
          try {
            localStorage.setItem("nexus-theme", chosen);
          } catch {
            /* ignore */
          }
        }, theme);
        await page.goto(`${srv.url}/ui/#/cluster`);
        await page.locator('void-tabs-trigger[value="vms"]').click();
        const row = page.locator('tr[data-vm-id="vm-01"]');
        await expect(row).toContainText("running");
        await row.locator('[data-action="interrupt-vm"]').click();

        const dialog = page.locator('[data-card="vm-interrupt-confirm"]');
        await expect(dialog.locator('[data-field="interrupt-name"]')).toHaveText("ci-runner-alpha");
        await expect(dialog.locator('[data-field="interrupt-runs-as"]')).toHaveText("agent-ci");
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `vm-interrupt-1-confirm-${vp.name}-${theme}.png`), fullPage: true });

        await dialog.locator('[data-action="confirm-interrupt"]').click();
        await expect(row).toContainText("paused");
        await expect(row.locator('[data-field="vm-held"]')).toBeVisible();
        await expect(row.locator('[data-action="resume-vm"]')).toBeVisible();
        await expect(row.locator('[data-action="stop-vm"]')).toBeVisible();
        await expect(row.locator('[data-action="release-vm"]')).toBeVisible();
        await expect(row.locator('[data-action="interrupt-vm"]')).toHaveCount(0);
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `vm-interrupt-2-held-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        // Resume on a held VM asks first: it continues the interrupted command.
        await row.locator('[data-action="resume-vm"]').click();
        const ask = page.locator('[data-card="vm-release-confirm"]');
        await expect(ask.locator('[data-action="confirm-release"]')).toHaveText("Continue the interrupted command");
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `vm-interrupt-3-continue-${vp.name}-${theme}.png`), fullPage: true });
        await ask.locator('[data-action="confirm-release"]').click();
        await expect(row).toContainText("running");
        await expect(row.locator('[data-field="vm-held"]')).toHaveCount(0);

        // Release of an interrupted VM stops it, after saying so.
        await row.locator('[data-action="interrupt-vm"]').click();
        await dialog.locator('[data-action="confirm-interrupt"]').click();
        await expect(row).toContainText("paused");
        await row.locator('[data-action="release-vm"]').click();
        await expect(ask.locator('[data-field="release-effect"]')).toContainText("stopped, never thawed");
        await expect(ask.locator('[data-action="confirm-release"]')).toHaveText("Stop and release");
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `vm-interrupt-4-release-${vp.name}-${theme}.png`), fullPage: true });
        await ask.locator('[data-action="confirm-release"]').click();
        await expect(row).toContainText("stopped");
        await expect(row.locator('[data-field="vm-held"]')).toHaveCount(0);
        await ctx.close();
      } finally {
        await srv.close();
      }
    }
  }
});

test("memory lending: Cluster & VMs in both states (reserved and lending) at 1440 and 390, light and dark", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  for (const lending of [false, true]) {
    const srv = await startMockServer({ lending, cordoned: false });
    const stateName = lending ? "lending" : "reserved";
    try {
      for (const theme of ["light", "dark"] as const) {
        for (const vp of [
          { name: "1440", width: 1440, height: 900 },
          { name: "390", width: 390, height: 844 },
        ]) {
          const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme });
          const page = await ctx.newPage();
          await page.addInitScript((chosenTheme) => {
            try {
              localStorage.setItem("nexus-theme", chosenTheme);
            } catch {
              /* ignore */
            }
            document.documentElement?.setAttribute("data-theme", chosenTheme);
          }, theme);
          await page.goto(`${srv.url}/ui/#/cluster`);
          const toggle = page.locator('[data-action="toggle-lend"]');
          await expect(toggle).toContainText(lending ? "Reclaim memory" : "Lend memory");
          await expect(page.locator('[data-field="badge-lending"]')).toHaveCount(lending ? 1 : 0);
          // the toggle's label stays on one line
          const box = await toggle.boundingBox();
          expect(box?.height ?? 999).toBeLessThanOrEqual(48);
          await page.waitForTimeout(300);
          await page.screenshot({ path: join(shotsDir, `lend-${stateName}-${vp.name}-${theme}.png`), fullPage: true });
          expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
          await ctx.close();
        }
      }
    } finally {
      await srv.close();
    }
  }
});

test("drive snapshots panel: snapshots, schedules and admin-only changes", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const viewports = [
    { name: "1440", width: 1440, height: 900 },
    { name: "390", width: 390, height: 844 },
  ];
  for (const role of ["admin", "agent"] as const) {
    const state: MockState = { lending: false, cordoned: false, snapshotAdmin: role === "admin" };
    const srv = await startMockServer(state);
    try {
      for (const theme of ["light", "dark"] as const) {
        for (const vp of viewports) {
          const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height }, colorScheme: theme });
          const page = await ctx.newPage();
          await page.addInitScript((chosenTheme) => {
            document.documentElement.setAttribute("data-theme", chosenTheme);
            try {
              localStorage.setItem("nexus-theme", chosenTheme);
            } catch {
              /* ignore */
            }
          }, theme);
          await page.goto(`${srv.url}/ui/#/drives/drv-data`);
          const panel = page.locator('[data-card="drive-snapshots"]');
          await expect(panel).toContainText("Snapshots · runner-data");
          await expect(panel.locator('[data-field="drive-snapshots-table"]')).toContainText("before-upgrade");
          // the schedules covering the drive: by its tag and by "every drive", not another owner's
          await expect(panel.locator('[data-field="drive-schedules-table"]')).toContainText("agent-state");
          await expect(panel.locator('[data-field="drive-schedules-table"]')).toContainText("weekly-all");
          await expect(panel.locator('[data-field="drive-schedules-table"]')).not.toContainText("other-agent");
          await expect(page.locator('[data-field="drives-table"]')).toContainText("space full");
          // anyone who may write takes, restores and rolls back; only snapshot admins change the rest
          await expect(panel.locator('[data-field="take-drive-snapshot"]')).toBeVisible();
          await expect(panel.locator('tr[data-snapshot="before-upgrade"]')).toContainText("Roll back");
          const admin = role === "admin";
          await expect(panel.getByText("New schedule")).toHaveCount(admin ? 1 : 0);
          await expect(panel.locator('tr[data-snapshot="before-upgrade"]').getByText("Delete")).toHaveCount(admin ? 1 : 0);
          await expect(panel.locator('tr[data-schedule="agent-state"]').getByText("Pause")).toHaveCount(admin ? 1 : 0);
          await page.waitForTimeout(300);
          await page.screenshot({ path: join(shotsDir, `drive-snapshots-${role}-${vp.name}-${theme}.png`), fullPage: true });
          expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
          await ctx.close();
        }
      }

      // Take a snapshot through the form, and (admin) pause a schedule.
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
      const page = await ctx.newPage();
      await page.goto(`${srv.url}/ui/#/drives/drv-data`);
      const panel = page.locator('[data-card="drive-snapshots"]');
      await panel.getByLabel("Snapshot name").fill(`e2e-${role}`);
      await panel.locator('[data-field="take-drive-snapshot"] void-button[type="submit"]').click();
      await expect(panel.locator('[data-field="drive-snapshots-table"]')).toContainText(`e2e-${role}`);
      if (role === "admin") {
        await panel.locator('tr[data-schedule="agent-state"]').getByText("Pause").click();
        await expect(panel.locator('tr[data-schedule="agent-state"]')).toContainText("paused");
        await panel.locator('tr[data-schedule="agent-state"]').getByText("Resume").click();
        await expect(panel.locator('tr[data-schedule="agent-state"]')).not.toContainText("paused");
        await panel.locator(`tr[data-snapshot="e2e-${role}"]`).getByText("Delete").click();
        await panel.locator(`tr[data-snapshot="e2e-${role}"]`).getByText("Confirm delete").click();
        await expect(panel.locator('[data-field="drive-snapshots-table"]')).not.toContainText(`e2e-${role}`);
      }
      await ctx.close();
    } finally {
      await srv.close();
    }
  }
});
