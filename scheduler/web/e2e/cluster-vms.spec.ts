import { createServer, type Server } from "node:http";
import { mkdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { expect, test } from "@playwright/test";

const distDir = resolve(process.cwd(), "dist");
const shotsDir = process.env.NEXUS_SHOTS ?? resolve(process.cwd(), "e2e/screenshots");

const mimeTypes: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

interface MockState {
  away: boolean;
  cordoned: boolean;
  unauthorized?: boolean;
}

function startMockServer(state: MockState): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolvePromise, reject) => {
    const server: Server = createServer((req, res) => {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      let path = reqUrl.pathname;

      if (path === "/host-embedded.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <style>
    html, body { margin: 0; height: 100%; }
    .shell { display: flex; flex-direction: column; height: 640px; }
    .shell-bar { height: 48px; flex: 0 0 auto; }
    .shell-content { display: flex; flex-direction: column; flex: 1 1 auto; min-height: 0; overflow: hidden; }
  </style>
</head>
<body>
  <div class="shell">
    <div class="shell-bar">WorkFort</div>
    <div class="shell-content" id="mount-root"></div>
  </div>
  <script type="module">
    const remote = await import("/ui/remoteEntry.js");
    await remote.init({});
    const mod = await (await remote.get("./index"))();
    const mountOpts = new URLSearchParams(location.search);
    const route = mountOpts.get("route") ?? undefined;
    mod.mount(document.getElementById("mount-root"), { fort: "default", ...(route ? { route } : {}) });
  </script>
</body>
</html>`);
        return;
      }

      if (path.startsWith("/forts/default/api/nexus/")) {
        path = path.slice("/forts/default/api/nexus".length);
      }

      if (path.startsWith("/ui")) {
        let rel = path.slice(3);
        if (rel === "" || rel === "/") rel = "/index.html";
        const full = resolve(distDir, "." + rel);
        if (!full.startsWith(distDir)) {
          res.writeHead(403).end();
          return;
        }
        try {
          if (statSync(full).isFile()) {
            const ct = mimeTypes[extname(full)] ?? "application/octet-stream";
            res.writeHead(200, { "Content-Type": ct });
            res.end(readFileSync(full));
            return;
          }
        } catch {
          res.writeHead(404).end();
          return;
        }
      }

      if (state.unauthorized && path.startsWith("/v1/")) {
        res.writeHead(401, { "Content-Type": "application/problem+json" }).end(
          JSON.stringify({
            status: 401,
            title: "unauthorized",
            detail: "valid authentication credentials required",
          }),
        );
        return;
      }

      res.setHeader("Content-Type", "application/json");

      if (path === "/v1/changes") {
        // Hold long-poll open cleanly until aborted.
        req.on("close", () => {
          if (!res.writableEnded) res.end();
        });
        return;
      }

      if (path === "/v1/queue") {
        res.end(
          JSON.stringify({
            seq: 1,
            installed: "baseline",
            machine: "primary-node",
            labels: { arch: "gfx1151", link: "rdma" },
            version: "dev-unified",
            paused: false,
            steps_detached: true,
            outputs_enabled: true,
            engine: { name: "vllm", job: "job-42", image_tag: "rocm-7.0", healthy: true },
            memory: {
              capacity_gib: 128,
              reserved_gib: 16,
              usable_gib: 112,
              main: "job-42",
              main_gib: 64,
              builds: 1,
              builds_gib: 8,
              kept_gib: 0,
              free_gib: 40,
            },
            counts: { running: 1, pending: 0, done: 12 },
          }),
        );
        return;
      }

      if (path === "/v1/node/telemetry") {
        res.end(
          JSON.stringify({
            node: "primary-node",
            timestamp: "2026-12-11T17:00:00Z",
            uptime_seconds: 86400,
            load_avg: [1.2, 0.9, 0.7],
            memory: { total_gib: 128, available_gib: 42, used_gib: 86, swap_total_gib: 0, swap_free_gib: 0 },
            filesystems: [],
          }),
        );
        return;
      }

      if (path === "/v1/queue/order") {
        res.end(JSON.stringify({ jobs: [] }));
        return;
      }

      if (path === "/v1/jobs") {
        res.end(JSON.stringify({ jobs: [], total: 0 }));
        return;
      }

      if (path === "/v1/peers") {
        res.end(
          JSON.stringify({
            self: "primary-node",
            allow_write: true,
            peers: [
              {
                name: "peer-node",
                health: "up",
                machine: "peer-node",
                queue: "running",
                job: "job-99",
                pending: 0,
                builds: 0,
                memory: {
                  capacity_gib: 256,
                  reserved_gib: 24,
                  usable_gib: 232,
                  main: "job-99",
                  main_gib: 120,
                  builds: 0,
                  builds_gib: 0,
                  kept_gib: 0,
                  free_gib: 112,
                },
              },
            ],
          }),
        );
        return;
      }

      if (path === "/v1/peers/peer-node/v1/node/telemetry") {
        res.end(
          JSON.stringify({
            node: "peer-node",
            timestamp: "2026-12-11T17:00:00Z",
            uptime_seconds: 86400,
            load_avg: [2.1, 1.8, 1.5],
            memory: { total_gib: 256, available_gib: 110, used_gib: 146, swap_total_gib: 0, swap_free_gib: 0 },
            filesystems: [],
          }),
        );
        return;
      }

      if (path === "/v1/peers/peer-node/v1/queue") {
        res.end(
          JSON.stringify({
            seq: 1,
            installed: "state",
            installed_state: "qwen-72b",
            machine: "peer-node",
            paused: false,
            engine: { name: "llamacpp", job: "job-99", image_tag: "rocm", healthy: true },
            memory: {
              capacity_gib: 256,
              reserved_gib: 24,
              usable_gib: 232,
              main: "job-99",
              main_gib: 120,
              builds: 0,
              builds_gib: 0,
              kept_gib: 0,
              free_gib: 112,
            },
            counts: { running: 1, pending: 0, done: 8 },
          }),
        );
        return;
      }

      if (path === "/v1/peers/peer-node/v1/vms") {
        res.end(
          JSON.stringify([
            {
              id: "vm-03",
              node_id: "peer-node",
              name: "agent-sandbox",
              tags: ["agent"],
              state: "running",
              image: "ghcr.io/example/agent:latest",
              runtime: "kata-clh",
              ip: "10.77.1.22",
              gateway: "10.77.1.1",
              created_at: "2026-12-10T12:00:00Z",
            },
          ]),
        );
        return;
      }

      if (path === "/v1/networks") {
        res.end(
          JSON.stringify([
            {
              id: "net-01",
              node_id: "primary-node",
              name: "agents-vpc",
              cidr: "10.77.0.0/24",
              gateway: "10.77.0.1",
              bridge_name: "br-agents",
              isolation: "vpc",
              vpn_expose: true,
              firewall_rules: [],
              created_at: "2026-12-10T08:00:00Z",
            },
          ]),
        );
        return;
      }

      if (path === "/v1/vpn/status") {
        res.end(
          JSON.stringify({
            provider: "tailscale",
            connected: true,
            interface: "tailscale0",
            node_ip: "100.64.0.10",
            advertised_routes: ["10.77.0.0/24"],
          }),
        );
        return;
      }

      if (path === "/v1/changes") {
        const timer = setTimeout(() => {
          if (!res.writableEnded) {
            res.end(JSON.stringify({ seq: 1, changed: false }));
          }
        }, 1500);
        res.on("close", () => clearTimeout(timer));
        return;
      }

      const buildNodeStatus = () => ({
        name: "primary-node",
        schedule: {
          name: "primary-node",
          cordoned: state.cordoned,
          draining: false,
          ephemeral: false,
          taints: state.away ? [{ key: "nexus.workfort.io/away", effect: "NoSchedule" }] : [],
        },
        away: {
          mode: state.away ? "away" : "available",
          borrowed_preemptible_gib: state.away ? 32 : 0,
        },
        consensus: {
          enabled: true,
          term: 7,
          leader: true,
          leader_id: "primary-node",
          commit_index: 1284,
          holding_vip: true,
          vip_cidr: "10.88.0.10/24",
        },
        rdma_ports: [{ ibdev: "rocep193s0f0", port: 1, state: "ACTIVE", link_layer: "Ethernet" }],
      });

      if (path === "/v1/node/status") {
        res.end(JSON.stringify(buildNodeStatus()));
        return;
      }

      if (path === "/v1/node/away" && req.method === "POST") {
        state.away = true;
        res.end(JSON.stringify(buildNodeStatus()));
        return;
      }

      if (path === "/v1/node/back" && req.method === "POST") {
        state.away = false;
        res.end(JSON.stringify(buildNodeStatus()));
        return;
      }

      if (path === "/v1/node/cordon" && req.method === "POST") {
        let body = "";
        req.on("data", (chunk) => (body += String(chunk)));
        req.on("end", () => {
          try {
            const parsed = JSON.parse(body || "{}") as { cordoned?: boolean };
            state.cordoned = Boolean(parsed.cordoned);
          } catch {
            /* ignore */
          }
          res.end(JSON.stringify(buildNodeStatus().schedule));
        });
        return;
      }

      if (path === "/v1/cluster/consensus") {
        res.end(JSON.stringify(buildNodeStatus().consensus));
        return;
      }

      if (path === "/v1/storage/nfs") {
        res.end(
          JSON.stringify({
            mounts: [
              {
                name: "shared-datasets",
                mount_point: "/mnt/nexus/datasets",
                mounted: true,
                active_transport: "rdma",
                source: "10.88.0.11:/exports/datasets",
              },
              {
                name: "shared-artifacts",
                mount_point: "/mnt/nexus/artifacts",
                mounted: true,
                active_transport: "tcp",
                source: "10.88.0.12:/exports/artifacts",
              },
            ],
          }),
        );
        return;
      }

      if (path === "/v1/vms") {
        res.end(
          JSON.stringify([
            {
              id: "vm-01",
              name: "ci-runner-alpha",
              tags: ["builder", "linux"],
              state: "running",
              image: "ghcr.io/example/runner:latest",
              runtime: "kata-clh",
              ip: "10.77.0.14",
              gateway: "10.77.0.1",
              created_at: "2026-12-10T10:00:00Z",
            },
            {
              id: "vm-02",
              name: "dev-sandbox",
              tags: ["ephemeral"],
              state: "stopped",
              image: "ghcr.io/example/debian:13",
              runtime: "containerd",
              ip: "",
              gateway: "10.77.0.1",
              created_at: "2026-12-10T09:00:00Z",
            },
          ]),
        );
        return;
      }

      res.writeHead(404).end(JSON.stringify({ detail: "not found" }));
    });

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("unexpected server address"));
        return;
      }
      resolvePromise({
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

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
