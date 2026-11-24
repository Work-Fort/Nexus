// A nexus daemon for the walk-through: the real binary (built with the page inside),
// a directory standing in for the test machine, and the mock model server.
import { spawn, type ChildProcess } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const binary = process.env.NEXUS_BIN ?? join(root, "build", "nexus");

function freePort(): Promise<number> {
  return new Promise((done, fail) => {
    const srv = createServer();
    srv.once("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as { port: number };
      srv.close(() => done(port));
    });
  });
}

export const RAM16 = { flags: { "--cache-ram-bytes": "17179869184", "--log-level": "debug" } };
export const RAM4 = { flags: { "--cache-ram-bytes": "4294967296" }, volumes: { "~/.local/share/gufo/cache-disk": "/cache" } };

// A variant with many long values, as a real experiment has.
export const LONG_VARIANT = {
  image_tag: "0.35.0",
  flags: {
    "--cache-ram-bytes": "17179869184",
    "--context": "135168",
    "--dflash-model": null,
    "--model": "/models/example-model-mini/UD-Q4_K_XL-example/Example-Model-Mini-UD-Q4_K_XL-long-file-name.gguf",
    "--served-model-name": "example-model-mini",
    "--sessions": "4",
    "--speculative": "off",
  },
  volumes: { "~/.local/share/gufo/extensions-example-variant-with-a-long-name": "/opt/gufo/share/extensions-with-a-long-target-path" },
  service: { TimeoutStartSec: "20min" },
};

export function jobDoc(id: string, server: unknown, priority: number, ...args: string[]) {
  return { id, owner: "walk", priority, server, steps: [{ tool: "fake", args: ["exp1", ...args] }] };
}

export class Daemon {
  dir = "";
  url = "";
  private proc: ChildProcess | null = null;
  env: NodeJS.ProcessEnv = {};

  // stallMinutes sets limits.stall_minutes (the page's stall check); the default is the daemon's.
  static async create(options: { stallMinutes?: number; gpu?: boolean; fixed?: string[] } = {}): Promise<Daemon> {
    if (!existsSync(binary)) throw new Error(`${binary} is missing: run "mise run release:ui" first`);
    const d = new Daemon();
    d.dir = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "nexus-walk-"));
    const [port, mock] = [await freePort(), await freePort()];
    d.url = `http://127.0.0.1:${port}`;
    const machine = join(d.dir, "machine");
    mkdirSync(machine, { recursive: true });
    mkdirSync(join(d.dir, "config", "nexus"), { recursive: true });
    copyFileSync(join(root, "testdata", "gufo.container"), join(machine, "gufo.container"));
    writeFileSync(join(machine, "port"), String(mock));
    writeFileSync(join(machine, "images"), ["0.33.0", "0.34.0", "0.35.0"].map((t) => `ghcr.io/gufo-org/toolboxes/gufo-runtime:${t}\n`).join(""));
    writeFileSync(
      join(machine, "mock_cmd.json"),
      JSON.stringify(["python3", "-I", join(root, "testdata", "mock_gufo.py"), "--port", "{port}", "--slots", "{slots}", "--n-ctx", "{n_ctx}", "--gufo"]),
    );
    if (options.gpu) {
      // a fake GPU in the machine directory (gpu_clocks.driver fake): generic levels, each clock at its lowest
      const g = join(machine, "gpu");
      mkdirSync(g, { recursive: true });
      const domains = [
        { name: "sclk", mhz: [600, 1500, 2500] },
        { name: "mclk", mhz: [400, 800, 1000] },
        { name: "fclk", mhz: [400, 1000, 1600] },
        { name: "socclk", mhz: [600, 900, 1200] },
      ];
      const clocks = Object.fromEntries(domains.map((d) => [d.name, d.mhz[0]]));
      if (options.fixed) writeFileSync(join(g, "fixed"), options.fixed.join("\n") + "\n"); // clocks the machine cannot set (read when the daemon starts)
      writeFileSync(join(g, "device.json"), JSON.stringify({ id: "fake-0", levels: ["auto", "manual", "high", "low"], pin_level: "manual", domains, level: "auto", clocks }));
    }
    const sha = createHash("sha256").update(readFileSync(join(machine, "gufo.container"))).digest("hex");
    writeFileSync(
      join(d.dir, "config", "nexus", "config.yaml"),
      `listen: 127.0.0.1:${port}
server:
  base_url: http://localhost:${mock}
  health_timeout: 8s
  health_poll: 100ms
baseline:
  unit_sha256: ${sha}
machine:
  name: walk-box
  kind: fake
  fake_root: ${machine}
results_root: ${join(d.dir, "results")}
ntfy:
  sink_file: ${join(d.dir, "ntfy.jsonl")}
  topic: walk
runner:
  guard_poll: 500ms
  unit_check: 500ms
  step_launch: child
  idle_poll: 200ms
  shutdown_timeout: 30s
limits:
  companions: ["side-lock.service"]
  local_image_name: localhost/gufo-runtime
  local_image_tags: ["^(main|pr)-[0-9a-f]{12}$"]
  background_tools: [fake]
  stall_minutes: ${options.stallMinutes ?? 15}
${options.gpu ? "gpu_clocks:\n  driver: fake\n  settle_seconds: 0\n" : ""}tools:
  multi:
    argv: [python3, -I, ${join(root, "testdata", "fake_tool.py")}]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    pause: file
    pause_wait: 5m
  build:
    argv: [python3, -I, ${join(root, "testdata", "fake_tool.py")}]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    needs_server: false
    builds_images: true
    resumable: true
  fake:
    argv: [python3, -I, ${join(root, "testdata", "fake_tool.py")}]
    subcommands: [exp1, exp3]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
  yielder:
    argv: [python3, -I, ${join(root, "testdata", "fake_tool.py")}]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    yield_exits: [75]
`,
    );
    d.env = { ...process.env, XDG_CONFIG_HOME: join(d.dir, "config"), XDG_DATA_HOME: join(d.dir, "data") };
    await d.start();
    return d;
  }

  // seedFinished stores n finished jobs with spans straight into the daemon's database, the
  // way a long-lived queue has them: about a hundred jobs of forty spans each, most done, some
  // failed or cancelled. The daemon is stopped while the rows are written and started again.
  // It needs one finished job to copy from (submit and wait for one first).
  async seedFinished(n: number, spansPerJob = 40) {
    await this.stop();
    const db = new DatabaseSync(join(this.dir, "data", "nexus", "nexus.db"));
    try {
      const tpl = db.prepare("SELECT owner, server_key, spec, run FROM jobs WHERE state = 5 LIMIT 1").get() as Record<string, any> | undefined;
      if (!tpl) throw new Error("seedFinished needs a finished job to copy");
      const base = BigInt(Date.now()) * 1_000_000n - BigInt(n) * 60_000_000_000n - 3_600_000_000_000n; // nanoseconds
      const addJob = db.prepare(
        "INSERT INTO jobs (id, owner, priority, position, attempt, retry_of, state, server_key, error, cancel_requested, submitted_at, started_at, finished_at, spec, run) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      );
      const addSpan = db.prepare("INSERT INTO spans (job_id, step, name, data, created_at) VALUES (?,?,?,?,?)");
      db.exec("BEGIN");
      for (let i = 0; i < n; i++) {
        const id = `old-run-${String(i).padStart(3, "0")}`;
        const state = i % 7 === 3 ? 6 : i % 7 === 5 ? 7 : 5; // failed, cancelled, else done
        const at = base + BigInt(i) * 60_000_000_000n;
        const spec = JSON.parse(tpl.spec);
        spec.id = id;
        addJob.run(id, tpl.owner, 0, 0, 1, "", state, tpl.server_key, "", 0, at, at + 1_000_000_000n, at + 50_000_000_000n, JSON.stringify(spec), tpl.run);
        for (let k = 0; k < spansPerJob; k++) {
          addSpan.run(id, "01-exp1", `exp1-case-${k}-rep1-s${String(k).padStart(2, "0")}@old`, JSON.stringify({ ttft_s: 1.2 + k / 100, tokens: 40 + k, nested: { n: k, values: [1, 2, 3, 4, 5, 6, 7, 8] } }), at + BigInt(k) * 1_000_000n);
        }
      }
      db.exec("COMMIT");
    } finally {
      db.close();
    }
    await this.start();
  }

  imagesPath() {
    return join(this.dir, "machine", "images");
  }

  unitPath() {
    return join(this.dir, "machine", "gufo.container");
  }

  async start() {
    this.proc = spawn(binary, ["daemon"], { env: this.env, stdio: "ignore", detached: true });
    for (let i = 0; i < 100; i++) {
      try {
        if ((await fetch(this.url + "/v1/health")).ok) return;
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("the daemon did not start");
  }

  // stop ends the daemon (it restores the baseline first) and the mock server it started.
  async stop() {
    const proc = this.proc;
    this.proc = null;
    if (proc && proc.exitCode === null) {
      const gone = new Promise((r) => proc.once("exit", r));
      proc.kill("SIGTERM");
      await Promise.race([gone, new Promise((r) => setTimeout(r, 40_000))]);
      try {
        process.kill(-proc.pid!, "SIGKILL");
      } catch {
        /* the group is gone */
      }
    }
    try {
      process.kill(Number(readFileSync(join(this.dir, "machine", "mock.pid"), "utf8")), "SIGKILL");
    } catch {
      /* no mock server left */
    }
  }

  async api(method: string, path: string, body?: unknown): Promise<any> {
    const resp = await fetch(this.url + path, {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
    });
    const text = await resp.text();
    return text ? JSON.parse(text) : null;
  }

  submit(doc: unknown) {
    return this.api("POST", "/v1/jobs", doc);
  }

  async waitJob(id: string, ...states: string[]) {
    for (let i = 0; i < 300; i++) {
      const job = await this.api("GET", "/v1/jobs/" + encodeURIComponent(id));
      if (states.includes(job?.state)) return job;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`job ${id} did not reach ${states.join(" or ")}`);
  }

  // waitJobLong is waitJob with its own limit in ms, for a job that must run for a minute or more.
  async waitJobLong(id: string, ms: number, ...states: string[]) {
    for (let i = 0; i < ms / 200; i++) {
      const job = await this.api("GET", "/v1/jobs/" + encodeURIComponent(id));
      if (states.includes(job?.state)) return job;
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error(`job ${id} did not reach ${states.join(" or ")}`);
  }

  async waitQueue(what: string, ok: (q: any) => boolean) {
    for (let i = 0; i < 300; i++) {
      const q = await this.api("GET", "/v1/queue");
      if (ok(q)) return q;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("the queue never reached: " + what);
  }
}

// stateFixtures reads the state documents in e2e/fixtures/states (each {description, server}),
// as the API takes them; the file name is the state's name.
export function stateFixtures(): [string, { description: string; server: unknown }][] {
  const dir = new URL("./fixtures/states/", import.meta.url);
  return readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => [f.slice(0, -5), JSON.parse(readFileSync(new URL(f, dir), "utf8"))]);
}
