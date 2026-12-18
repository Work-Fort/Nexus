import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { expect, test } from "@playwright/test";
import { startMockServer, type MockState } from "./mock";

const shotsDir = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");

test("unified queue and cluster/vms screenshots and controls", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const state: MockState = { away: false, cordoned: false };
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

    // Verify interactive Away toggle works against unified endpoint.
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    const page = await ctx.newPage();
    await page.goto(`${srv.url}/ui/#/cluster`);
    await expect(page.locator('[data-action="toggle-away"]')).toContainText("Go away");
    await page.locator('[data-action="toggle-away"]').click();
    await expect(page.locator('[data-field="badge-away"]')).toContainText("away");
    await expect(page.locator('[data-action="toggle-away"]')).toContainText("Come back");
    await ctx.close();
  } finally {
    await srv.close();
  }
});

test("embedded Scope mount: mobile header, hash routing, 401 error recovery, and scroll contract", async ({ browser }) => {
  const state: MockState = { away: false, cordoned: false, unauthorized: true };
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
  const srv = await startMockServer({ away: false, cordoned: false });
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
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("ci-runner-alpha ro");
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("dev-sandbox rw");
        await expect(shared.locator("[data-field='drive-attachments']")).toContainText("vm-gone ro");
        await expect(shared.locator("void-button", { hasText: "Detach dev-sandbox" })).toBeVisible();
        await expect(shared.locator("void-button", { hasText: "Delete" })).toHaveAttribute("disabled", /.*/);
        // the attached VMs are not offered again, and a drive with a writer attaches read-only
        await expect(shared.locator("select option")).toHaveCount(1);
        await expect(shared.locator("input[type='checkbox']")).toBeChecked();
        const single = page.locator("void-tabs-content[value='drives'] tr", { hasText: "runner-data" });
        await expect(single.locator("void-button", { hasText: /^Detach$/ })).toBeVisible();
        const spare = page.locator("void-tabs-content[value='drives'] tr", { hasText: "spare" });
        await expect(spare.locator("[data-field='drive-attachments']")).toHaveText("unattached");
        await expect(spare.locator("input[type='checkbox']")).not.toBeChecked();
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `drives-shared-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
        if (vp.width < 1000) {
          // the table scrolls sideways on a phone: show its actions too
          await page.locator("[data-field='drives-table']").evaluate((el) => {
            for (const n of [el, ...el.querySelectorAll("*")]) if (n.scrollWidth > n.clientWidth + 1) n.scrollLeft = n.scrollWidth;
          });
          await page.waitForTimeout(200);
          await page.screenshot({ path: join(shotsDir, `drives-shared-${vp.name}-${theme}-actions.png`), fullPage: true });
        }
        await ctx.close();
      }
    }
  } finally {
    await srv.close();
  }
});

test("VM deep links: /nexus/vms and /nexus/vms/<id> pick the MicroVMs tab and focus a row", async ({ browser }) => {
  mkdirSync(shotsDir, { recursive: true });
  const srv = await startMockServer({ away: false, cordoned: false });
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
