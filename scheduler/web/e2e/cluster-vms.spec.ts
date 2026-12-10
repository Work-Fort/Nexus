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
}

function startMockServer(state: MockState): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolvePromise, reject) => {
    const server: Server = createServer((req, res) => {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const path = reqUrl.pathname;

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

      res.setHeader("Content-Type", "application/json");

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
        res.end(JSON.stringify({ self: "primary-node", allow_write: true, peers: [] }));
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
          away: state.away,
          reason: state.away ? "interactive session active" : "",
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
        rdma_ports: [{ device: "rocep193s0f0", port: 1, state: "ACTIVE", link_layer: "Ethernet" }],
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
    { name: "390", width: 390, height: 844 },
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
        await expect(page.locator('[data-field="machine-name"]')).toContainText("primary-node");
        await page.waitForTimeout(300);
        await page.screenshot({ path: join(shotsDir, `phase7-queue-${vp.name}-${theme}.png`), fullPage: true });
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);

        await page.goto(`${srv.url}/ui/#/cluster`);
        await expect(page.locator('[data-card="cluster-node"]')).toContainText("primary-node");
        await expect(page.locator('[data-card="cluster-nfs"]')).toContainText("shared-datasets");
        await expect(page.locator('[data-card="cluster-vms"]')).toContainText("ci-runner-alpha");
        await page.waitForTimeout(400);
        await page.screenshot({ path: join(shotsDir, `phase7-cluster-${vp.name}-${theme}.png`), fullPage: true });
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
