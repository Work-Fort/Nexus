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
  lending: boolean;
  cordoned: boolean;
  unauthorized?: boolean;
  // snapshotAdmin false: /v1/auth/me says the caller does not hold drive:snapshot-admin (absent:
  // the page finds no /v1/auth/me and offers everything, as without a policy)
  snapshotAdmin?: boolean;
  // vmOwnerAdmin: /v1/auth/me (served with snapshotAdmin) says the caller may change a VM's owner
  vmOwnerAdmin?: boolean;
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
function hostShell(meta: string, mountScript: string, beside = ""): string {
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
  ${beside}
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

// Another app's elements, named like the ones app.css styles in Nexus (Voidable elements,
// data-state, data-field, data-action, table rows). Nexus's styles must not reach them.
const FOREIGN_APP = `<div id="foreign-app">
    <input id="foreign-input" data-field="stalled" value="message" />
    <void-button id="foreign-button" data-action="priority"><svg width="12" height="12" viewBox="0 0 12 12"></svg>Send</void-button>
    <void-button id="foreign-menu" data-action="menu">Menu</void-button>
    <void-button id="foreign-copy" data-action="copy"><svg width="12" height="12" viewBox="0 0 12 12"></svg></void-button>
    <void-tabs id="foreign-tabs"><void-tabs-list id="foreign-tabs-list"><void-tabs-trigger value="a">A</void-tabs-trigger></void-tabs-list></void-tabs>
    <void-textarea id="foreign-textarea"></void-textarea>
    <div id="foreign-state" data-state="paused">paused</div>
    <p id="foreign-field" data-field="error-detail">detail</p>
    <button id="foreign-action" data-action="cancel">Cancel</button>
    <table><tbody><tr draggable="true" class="ls-moved"><td data-field="outcome"><void-badge>ok</void-badge></td></tr></tbody></table>
  </div>`;

// startMockServer serves the built page (dist), a host page that mounts it, and a fixed API.
// Drive snapshots and schedules the mock serves (shared by every server it starts; the
// specs only add and remove their own).
const driveSnapshots: Record<string, any>[] = [
  { id: "ds-4", drive_id: "drv-data", drive_name: "runner-data", size_bytes: 20 * 1024 ** 3, name: "agent-state-20261223T090000Z", kind: "scheduled", schedule_id: "sch-1", created_at: "2026-12-23T09:00:00Z", created_by: "daemon", expires_at: "2026-12-30T09:00:00Z", exclusive_bytes: 182 * 1024 ** 2 },
  { id: "ds-3", drive_id: "drv-data", drive_name: "runner-data", size_bytes: 20 * 1024 ** 3, name: "pre-rollback-261222-174210", kind: "pre-rollback", created_at: "2026-12-22T17:42:10Z", created_by: "agent-a", expires_at: "2026-12-29T17:42:10Z", exclusive_bytes: 1.4 * 1024 ** 3 },
  { id: "ds-2", drive_id: "drv-data", drive_name: "runner-data", size_bytes: 20 * 1024 ** 3, name: "before-upgrade", kind: "manual", created_at: "2026-12-22T16:05:00Z", created_by: "agent-a", exclusive_bytes: 640 * 1024 ** 2 },
  { id: "ds-1", drive_id: "drv-data", drive_name: "runner-data", size_bytes: 20 * 1024 ** 3, name: "agent-state-20261222T090000Z", kind: "scheduled", schedule_id: "sch-1", created_at: "2026-12-22T09:00:00Z", created_by: "daemon", expires_at: "2026-12-29T09:00:00Z", exclusive_bytes: 96 * 1024 ** 2 },
];
const driveSchedules: Record<string, any>[] = [
  { id: "sch-1", name: "agent-state", tags: ["agent-state"], interval: "24h0m0s", offset: "9h0m0s", keep: 7, max_age: "168h0m0s", snapshot_space_bytes: 20 * 1024 ** 3, enabled: true, created_by: "kaz", created_at: "2026-12-20T10:00:00Z", updated_at: "2026-12-20T10:00:00Z", last_run_at: "2026-12-23T09:00:00Z", next_run_at: "2026-12-24T09:00:00Z" },
  { id: "sch-2", name: "weekly-all", all: true, interval: "168h0m0s", offset: "0s", keep: 4, snapshot_space_bytes: 0, enabled: false, created_by: "kaz", created_at: "2026-12-20T10:00:00Z", updated_at: "2026-12-21T10:00:00Z", last_error: "drive shared-tools: skipped: cold" },
  { id: "sch-3", name: "other-agent", owner: "agent-b", interval: "1h0m0s", offset: "0s", keep: 24, snapshot_space_bytes: 0, enabled: true, created_by: "kaz", created_at: "2026-12-20T10:00:00Z", updated_at: "2026-12-20T10:00:00Z", next_run_at: "2026-12-23T11:00:00Z" },
];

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
  // the VMs of peer-node: the daemon's own list holds them too
  const peerVMs = [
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

      // A host with another app's elements beside the mount point: Nexus is loaded, and mounted
      // only when the test calls window.mountNexus(), so the page can be looked at before and after.
      if (path === "/host-foreign.html") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(
          hostShell(
            "",
            `window.mountNexus = () => mod.mount(document.getElementById("mount-root"), { fort: "default", route: "/nexus#/states" });
    window.unmountNexus = () => mod.unmount(document.getElementById("mount-root"));`,
            FOREIGN_APP,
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

      if (path === "/v1/auth/me" && state.snapshotAdmin !== undefined) {
        res.end(JSON.stringify({ authenticated: true, subject: "agent-a", can_console: true, is_admin: false, can_snapshot_admin: state.snapshotAdmin, can_set_vm_owner: state.vmOwnerAdmin ?? false }));
        return;
      }

      if (path === "/v1/drive-snapshots" && req.method === "GET") {
        const drive = new URL(req.url ?? "", "http://x").searchParams.get("drive");
        res.end(JSON.stringify(driveSnapshots.filter((s) => !drive || s.drive_id === drive || s.drive_name === drive)));
        return;
      }
      if (path === "/v1/drive-snapshots" && req.method === "POST") {
        let body = "";
        req.on("data", (chunk) => (body += String(chunk)));
        req.on("end", () => {
          const parsed = JSON.parse(body || "{}") as { drive: string; name?: string };
          const snap = {
            id: `ds-${driveSnapshots.length + 1}`,
            drive_id: parsed.drive,
            drive_name: parsed.drive === "drv-data" ? "runner-data" : parsed.drive,
            size_bytes: 20 * 1024 ** 3,
            name: parsed.name || "manual-261223-101500",
            kind: "manual",
            created_at: "2026-12-23T10:15:00Z",
            created_by: "agent-a",
            exclusive_bytes: 0,
          };
          driveSnapshots.unshift(snap);
          res.writeHead(201).end(JSON.stringify(snap));
        });
        return;
      }
      const snapMatch = /^\/v1\/drive-snapshots\/([^/]+)$/.exec(path);
      if (snapMatch && req.method === "DELETE") {
        const i = driveSnapshots.findIndex((s) => s.id === decodeURIComponent(snapMatch[1]));
        if (i >= 0) driveSnapshots.splice(i, 1);
        res.writeHead(204).end();
        return;
      }
      if (path === "/v1/drive-snapshot-schedules" && req.method === "GET") {
        res.end(JSON.stringify(driveSchedules));
        return;
      }
      const schedMatch = /^\/v1\/drive-snapshot-schedules\/([^/]+)$/.exec(path);
      if (schedMatch && req.method === "PATCH") {
        let body = "";
        req.on("data", (chunk) => (body += String(chunk)));
        req.on("end", () => {
          const sc = driveSchedules.find((x) => x.id === decodeURIComponent(schedMatch[1]));
          if (!sc) {
            res.writeHead(404).end(JSON.stringify({ detail: "schedule not found" }));
            return;
          }
          Object.assign(sc, JSON.parse(body || "{}"));
          res.end(JSON.stringify(sc));
        });
        return;
      }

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
        res.end(JSON.stringify(peerVMs));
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
          taints: [],
        },
        lend: {
          mode: state.lending ? "lending" : "reserved",
          borrowed_preemptible_gib: state.lending ? 32 : 0,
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

      if (path === "/v1/node/lend" && req.method === "POST") {
        state.lending = true;
        res.end(JSON.stringify(buildNodeStatus()));
        return;
      }

      if (path === "/v1/node/reclaim" && req.method === "POST") {
        state.lending = false;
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

      // one page of buckets per kind, as a daemon with many of them answers
      if (path === "/v1/storage/usage") {
        const second = reqUrl.searchParams.get("page_token") === "p2";
        const buckets = second
          ? [
              { kind: "artifact", id: "job-41", live_bytes: String(700 * 1024 ** 2) },
              { kind: "artifact", id: "job-42", live_bytes: String(324 * 1024 ** 2) },
            ]
          : [
              { kind: "drive", id: "drv-data", name: "runner-data", live_bytes: String(9 * 1024 ** 3) },
              { kind: "drive", id: "drv-tools", name: "shared-tools", live_bytes: String(3 * 1024 ** 3) },
            ];
        res.end(
          JSON.stringify({
            service: "nexus",
            as_of: "2026-12-10T12:00:00Z",
            incomplete: true,
            incomplete_reason: "STORAGE_INCOMPLETE_REASON_NOT_MEASURED",
            buckets,
            ...(second ? {} : { next_page_token: "p2" }),
          }),
        );
        return;
      }

      if (path === "/v1/host-shares") {
        res.end(
          JSON.stringify([
            { name: "accounts", container_path: "/run/accounts", writable: true, subpaths_only: true, restricted: true, attachable: true, attachable_subpaths: ["team-a", "team-c/x"] },
            { name: "cache", container_path: "/cache", writable: true, restricted: true, attachable: false },
            { name: "models", container_path: "/models", writable: false, auto_attach: true, attachable: true },
          ]),
        );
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
              snapshot_count: 1,
              snapshot_space_bytes: 4 * 1024 ** 3,
              snapshot_space_full: true,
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
              owner: "agent-a",
              tags: ["agent-state"],
              snapshot_count: driveSnapshots.filter((s) => s.drive_id === "drv-data").length,
              snapshot_space_bytes: 20 * 1024 ** 3,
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
        res.end(JSON.stringify([...vms.map((v) => ({ node_id: "primary-node", ...v })), ...peerVMs]));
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
