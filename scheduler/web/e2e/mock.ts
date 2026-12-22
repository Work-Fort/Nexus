import { createServer, type Server } from "node:http";
import { readFileSync, statSync } from "node:fs";
import { extname, resolve } from "node:path";

const distDir = resolve(process.cwd(), "dist");

const mimeTypes: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

export interface MockState {
  away: boolean;
  cordoned: boolean;
  unauthorized?: boolean;
  build?: string; // the build id of the page it serves (none: the page cannot tell builds apart)
}

interface MockVM {
  id: string;
  name: string;
  tags: string[];
  state: string;
  image: string;
  runtime: string;
  ip: string;
  gateway: string;
  runs_as?: string;
  held: boolean;
  hold_generation?: number;
  hold_reason?: string;
  created_at: string;
}

// hostShell is a host page that loads the remote and runs mountScript (with mod in scope).
function hostShell(meta: string, mountScript: string): string {
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  ${meta}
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
    window.nexusRemote = mod;
    ${mountScript}
  </script>
</body>
</html>`;
}

// startMockServer serves the built page (dist), a host page that mounts it, and a fixed API.
export function startMockServer(state: MockState): Promise<{ url: string; close: () => Promise<void> }> {
  const buildMeta = () => (state.build ? `<meta name="nexus-ui-build" content="${state.build}" />` : "");
  const vms: MockVM[] = [
    {
      id: "vm-01",
      name: "ci-runner-alpha",
      tags: ["builder", "linux"],
      state: "running",
      image: "ghcr.io/example/runner:latest",
      runtime: "kata-clh",
      ip: "10.77.0.14",
      gateway: "10.77.0.1",
      runs_as: "agent-ci",
      held: false,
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
      held: false,
      created_at: "2026-12-10T09:00:00Z",
    },
  ];
  return new Promise((resolvePromise, reject) => {
    const server: Server = createServer((req, res) => {
      const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      let path = reqUrl.pathname;

      if (path === "/host-embedded.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(
          hostShell(
            buildMeta(),
            `const mountOpts = new URLSearchParams(location.search);
    const route = mountOpts.get("route") ?? undefined;
    mod.mount(document.getElementById("mount-root"), { fort: "default", ...(route ? { route } : {}) });`,
          ),
        );
        return;
      }

      // A Scope-like host: Nexus is mounted under /forts/<fort>/nexus..., and (as Scope does on a
      // restore) the address it was loaded at is passed as the mount's route.
      const fortRoute = path.match(/^\/forts\/([^/]+)\/nexus(?:\/|$)/);
      if (fortRoute) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(
          hostShell(
            buildMeta(),
            `mod.mount(document.getElementById("mount-root"), {
      fort: ${JSON.stringify(decodeURIComponent(fortRoute[1]))},
      route: location.pathname + location.search + location.hash,
    });`,
          ),
        );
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
            if (rel === "/index.html" && state.build) {
              res.end(readFileSync(full, "utf8").replace("<head>", `<head>${buildMeta()}`));
              return;
            }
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
        if (state.build) {
          // a test of new builds: the page asks for the queue again every half second
          const timer = setTimeout(() => res.end(JSON.stringify({ seq: 1, changed: false })), 500);
          res.on("close", () => clearTimeout(timer));
          return;
        }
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
            ui_build: state.build,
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

      if (path === "/v1/drives") {
        res.end(
          JSON.stringify([
            {
              id: "drv-tools",
              name: "shared-tools",
              node_id: "primary-node",
              size_bytes: 4 * 1024 ** 3,
              mount_path: "/opt/tools",
              attachments: [
                { vm_id: "vm-01", read_only: true },
                { vm_id: "vm-02", read_only: false },
                { vm_id: "vm-gone", read_only: true },
              ],
              created_at: "2026-12-10T08:00:00Z",
            },
            {
              id: "drv-data",
              name: "runner-data",
              node_id: "primary-node",
              size_bytes: 20 * 1024 ** 3,
              mount_path: "/data",
              vm_id: "vm-01",
              attachments: [{ vm_id: "vm-01", read_only: false }],
              created_at: "2026-12-10T08:30:00Z",
            },
            {
              id: "drv-spare",
              name: "spare",
              node_id: "primary-node",
              size_bytes: 1024 ** 3,
              mount_path: "/spare",
              attachments: [],
              created_at: "2026-12-10T09:00:00Z",
            },
          ]),
        );
        return;
      }

      if (path === "/v1/vms") {
        res.end(JSON.stringify(vms));
        return;
      }

      // Interrupt, resume and release a mock VM, as the daemon does: resume is refused while held, a
      // release must name the current generation, and releasing a paused VM stops it unless resume=true.
      const vmAction = /^\/v1\/vms\/([^/]+)\/(interrupt|resume|hold)$/.exec(path);
      if (vmAction) {
        const vm = vms.find((v) => v.id === decodeURIComponent(vmAction[1]));
        if (!vm) {
          res.writeHead(404).end(JSON.stringify({ detail: "vm not found" }));
          return;
        }
        const action = vmAction[2] === "hold" && req.method === "DELETE" ? "release" : vmAction[2];
        const q = new URL(req.url ?? "", "http://x").searchParams;
        if (action === "interrupt" || action === "hold") {
          if (!vm.held) {
            vm.held = true;
            vm.hold_generation = (vm.hold_generation ?? 0) + 1;
            vm.hold_reason = action === "interrupt" ? "interrupted from the web UI" : undefined;
          }
          if (action === "interrupt" && vm.state === "running") vm.state = "paused";
        } else if (action === "resume") {
          if (vm.held) {
            res.writeHead(409).end(JSON.stringify({ detail: `vm ${vm.name} is held; release the hold first` }));
            return;
          }
          if (vm.state === "paused") vm.state = "running";
        } else if (vm.held) {
          if (q.get("force") !== "true" && Number(q.get("generation")) !== vm.hold_generation) {
            res.writeHead(409).end(JSON.stringify({ detail: "stale hold generation", check: "hold_generation" }));
            return;
          }
          if (vm.state === "paused") vm.state = q.get("resume") === "true" ? "running" : "stopped";
          vm.held = false;
          vm.hold_reason = undefined;
        }
        res.end(JSON.stringify(vm));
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
