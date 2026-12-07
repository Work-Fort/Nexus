// A nexus daemon for the walk-through: the real binary (built with the page inside),
// a directory standing in for the test machine, and the mock model server.
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
// the repository's one nexus binary (mise run build), with the page inside
const binary = process.env.NEXUS_BIN ?? join(root, "..", "build", "nexus");

// The configuration file is nexus's: the scheduler's keys go under scheduler:, and the VM
// service is off. nest writes a document of the scheduler's keys as that file; unnest reads
// the document back out of it.
const HEADER = "vm-enabled: false\nscheduler:\n  enabled: true\n";
function nest(doc: string): string {
  return HEADER + doc.split("\n").map((l) => (l === "" ? l : "  " + l)).join("\n");
}
function unnest(file: string): string {
  if (!file.startsWith(HEADER)) throw new Error("not a configuration file written by nest");
  return file.slice(HEADER.length).split("\n").map((l) => l.replace(/^ {2}/, "")).join("\n");
}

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

// The engines block of the configuration the engine tests use: llama-server over the fake
// machine, with generic values.
const ENGINE_CONFIG = `engines:
  llama_server:
    unit: nexus-llama-server
    image_name: localhost/llamacpp-image
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    devices: [/dev/kfd, /dev/dri/renderD128]
    extra_run_args: ["--init"]
    health_timeout_min: 1
    allowed_flags: ["--model", "-m", "-md", "--ctx-size", "--parallel", "--flash-attn", "--alias", "--jinja"]
    model_flags: ["--model", "-m", "-md"]
  env_engine:
    name: env-engine
    params: env
    unit: nexus-env-engine
    image_name: localhost/example-engine
    models_root_host: /path/to/models
    models_mount: job_dir
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 1
    allowed_env:
      EXAMPLE_CTX: {range: [1024, 1048576]}
      EXAMPLE_MODE: {pattern: "^(fast|slow)$"}
      EXAMPLE_TEMP: {positive_number: true}
    forbidden_env: [EXAMPLE_FETCH_URL, "EXAMPLE_DOWNLOAD*"]
    env_path_vars: [EXAMPLE_MODEL_FILE]
    extra_mounts:
      - {from: tokenizer, to: /tokenizer}
`;

// The engines block of the configuration the config-file scene uses: one engine that reads its
// settings from a YAML file the daemon renders (its command prints the file, as the container
// would see it).
const CONFIG_ENGINE_CONFIG = `engines:
  config_engine:
    name: config-engine
    params: config_file
    unit: nexus-config-engine
    image_name: localhost/example-config-engine
    models_root_host: /path/to/models
    container_port: 8731
    publish: ["127.0.0.1:8080:8731"]
    health_timeout_min: 1
    command: [cat, "{config}"]
    config_file: {container_path: /etc/engine/config.yaml, format: yaml}
    config_base:
      server: {log-level: info, port: 8731}
      models:
        main: {dtype: auto, max-num-seqs: 4}
    allowed_config:
      models.*.max-num-seqs: {range: [1, 16]}
      models.*.dtype: {pattern: "^(auto|fp8)$"}
      models.*.temperature: {positive_number: true}
      server.log-level: {pattern: "^(info|debug)$"}
    config_path_keys: [models.*.path]
`;

// The config engine's image, and a job's server block for it: the settings merged over the base.
export const CONFIG_ENGINE_IMAGE = "localhost/example-config-engine:v1";
export const CONFIG_ENGINE_SERVER = {
  engine: "config-engine",
  image_tag: "v1",
  config: { models: { main: { "max-num-seqs": 8, path: "family/model-Q4.gguf", temperature: 0.7 } }, server: { "log-level": "debug" } },
  memory_gib: 64,
};

// The engine's image, as the fake machine's store lists it.
export const ENGINE_IMAGE = "localhost/llamacpp-image:12d47ba-r2";

// The env engine's image, and a job's server block for it: one directory of the models root
// (mounted read-only, with its tokenizer directory) and the variables the engine takes.
export const ENV_ENGINE_IMAGE = "localhost/example-engine:v1";
export const ENV_ENGINE_SERVER = {
  engine: "env-engine",
  image_tag: "v1",
  models_dir: "family/variant",
  env: { EXAMPLE_CTX: "65536", EXAMPLE_MODE: "fast", EXAMPLE_TEMP: "0.7", EXAMPLE_MODEL_FILE: "weights/model.bin" },
  memory_gib: 64,
};

// An engine job's server block: a model and its draft model (paths relative to the models root).
export const ENGINE_SERVER = {
  engine: "llama-server",
  image_tag: "12d47ba-r2",
  flags: { "--model": "example-model-mini/Example-Model-Mini-Q4_K_M.gguf", "-md": "example-model-mini/draft-Q8_0.gguf", "--ctx-size": "131072", "--parallel": "4", "--flash-attn": "on", "--alias": "example-model-mini" },
  memory_gib: 100,
};

// The resources block of the configuration the resource tests use: a host "harness" that the fake
// machine simulates with files (see resourceFiles), woken and checked every 5 s (noWake leaves out
// the wake command: the queue then only polls).
const resourceConfig = (wake: boolean) => `resources:
  harness:
${wake ? "    wake: [/opt/example-ctl, wake, harness]\n" : ""}    ready: [/opt/example-ctl, ready, harness]
    keepalive: [/opt/example-ctl, keepalive, harness]
    ready_timeout_min: 1
    poll_seconds: 5
    keepalive_minutes: 1
    yield_exits: [69]
`;

const GiB = 2 ** 30;

// The disk block of the tiering scene: a fast models root (the llama-server engine's) and a cold
// one, each on a volume, and the daemon moving models between them by itself.
const tierDiskConfig = (dir: string, off = false) => `disk:
  volumes:
    - {name: fast, path: ${dir}/vol-fast, min_free_gib: 100}
    - {name: cold, path: ${dir}/vol-cold, min_free_gib: 100}
  model_roots:
    - {name: models, path: ${dir}/fast-models, volume: fast}
    - {name: cold-models, path: ${dir}/cold-models, volume: cold}
  scan_minutes: 15
  tiering: {enabled: ${!off}, fast_root: models, cold_root: cold-models, serve: [cold, fast]${off ? `, keep: [bge-m3/model.safetensors, ${dir}/fast-models/not-here]` : ""}}
peers:
  accept_workers_from: [127.0.0.1]
`;

// tierFixture makes the fast and the cold root of the tiering scene, with files of a few MiB
// standing for models, and the free space of the two volumes.
function tierFixture(dir: string, machine: string) {
  const mib = (n: number) => Buffer.alloc(n * 1024 * 1024, 7);
  const put = (root: string, rel: string, n: number) => {
    mkdirSync(dirname(join(dir, root, rel)), { recursive: true });
    writeFileSync(join(dir, root, rel), mib(n));
  };
  put("fast-models", "example-model-mini/Example-Model-Mini-Q4_K_M.gguf", 6);
  put("fast-models", "bge-m3/model.safetensors", 3);
  put("cold-models", "Qwen3.5-27B-Instruct/Q4_K_M.gguf", 24);
  put("cold-models", "Qwen3.5-27B-Instruct/draft-Q8_0.gguf", 4);
  const vol = (sizeGiB: number, freeGiB: number) => ({ size_bytes: Math.round(sizeGiB * GiB), used_bytes: Math.round((sizeGiB - freeGiB) * GiB), free_bytes: Math.round(freeGiB * GiB) });
  const model = (name: string, files: [string, number][]) => ({
    name,
    bytes: files.reduce((a, f) => a + f[1], 0) * 1024 * 1024,
    newest: new Date(Date.now() - 3 * 86_400_000).toISOString(),
    variants: [],
  });
  const part = { count: 0, bytes: 0, cache_bytes: 0, largest: [] };
  writeFileSync(
    join(machine, "disk_scan.json"),
    JSON.stringify({
      [`${dir}/fast-models`]: { total_bytes: 9 * 1024 * 1024, models: [model("example-model-mini", [["a", 6]]), model("bge-m3", [["b", 3]])], partials: part },
      [`${dir}/cold-models`]: { total_bytes: 28 * 1024 * 1024, models: [model("Qwen3.5-27B-Instruct", [["a", 24], ["b", 4]])], partials: part },
    }),
  );
  writeFileSync(join(machine, "disk_free.json"), JSON.stringify({ [`${dir}/vol-fast`]: vol(1.8 * 1024, 900), [`${dir}/vol-cold`]: vol(7.3 * 1024, 5200) }));
}

// The disk block of the configuration the panel's tests use: two volumes and two model roots.
const DISK_CONFIG = `disk:
  volumes:
    - {name: root, path: /, min_free_gib: 60}
    - {name: cold, path: /mnt/cold, min_free_gib: 100}
  model_roots:
    - {name: models, path: /models}
    - {name: cold-models, path: /mnt/cold/models, volume: cold}
  scan_minutes: 15
`;

// diskFixture writes what the fake machine answers to the disk reads: root 1.8 TiB with 44 GiB
// free (below its minimum of 60), cold 7.3 TiB with room, a root of models of 4 to 400 GiB with
// two to four variants each, and 256 GiB of abandoned partial downloads under the cold root.
// Names are generic but shaped like real ones. Times are relative to now.
export function diskFixture(machine: string) {
  const days = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
  setDiskFree(machine, 44, 2150);
  const v = (name: string, gib: number, ago: number) => ({ name, bytes: Math.round(gib * GiB), newest: days(ago) });
  const model = (name: string, ago: number, variants: [string, number, number][]) => ({
    name,
    bytes: Math.round(variants.reduce((a, x) => a + x[1], 0) * GiB),
    newest: days(ago),
    variants: variants.map(([n, g, a]) => v(n, g, a)),
  });
  const sort = (m: ReturnType<typeof model>[]) => m.sort((a, b) => b.bytes - a.bytes);
  const total = (m: ReturnType<typeof model>[]) => m.reduce((a, x) => a + x.bytes, 0) + 4096;
  const hot = sort([
    model("DeepSeek-V4.1-Flash", 6, [["FP8-block-scaled-safetensors", 285, 6], ["UD-Q4_K_XL-gguf", 115, 6]]),
    model("Qwen3.5-27B-Instruct", 2, [["BF16-safetensors", 54, 40], ["Q8_0-gguf", 28.7, 9], ["UD-Q4_K_XL-gguf", 17.6, 2], ["Q4_K_M-gguf", 16.4, 2]]),
    model("Llama-4.1-Scout-17B-16E-Instruct-Original-Release", 21, [["Q4_K_M-gguf", 61, 21], ["IQ3_XXS-gguf", 41.5, 21], ["Q8_0-gguf", 113, 33]]),
    model("Mistral-Small-3.3-24B-Instruct-2506", 12, [["BF16-gguf", 47.2, 12], ["Q6_K-gguf", 19.3, 12], ["Q4_K_M-gguf", 14.3, 12]]),
    model("gemma-4-12b-it-qat", 3, [["Q4_0-qat-gguf", 7.6, 3], ["BF16-safetensors", 24.4, 52]]),
    model("bge-m3", 90, [["fp16-safetensors", 4.3, 90]]),
  ]);
  const cold = sort([
    model("Qwen3-235B-A22B-Instruct-2507", 130, [["Q4_K_M-gguf", 142, 130], ["Q2_K_XL-gguf", 88, 130], ["BF16-safetensors", 470, 140]]),
    model("Qwen3-Coder-480B-A35B-Instruct-1M-extended-context", 75, [["UD-Q2_K_XL-gguf", 182, 75], ["UD-Q4_K_XL-gguf", 276, 80]]),
    model("GLM-4.6-Air-FP8", 160, [["FP8-safetensors", 110, 160]]),
  ]);
  const part = (path: string, gib: number, ago: number) => ({ path, bytes: Math.round(gib * GiB), mtime: days(ago) });
  const dl = (model: string, file: string) => `${model}/.cache/huggingface/download/${file}.incomplete`;
  const partials = [
    part(dl("Qwen3-235B-A22B-Instruct-2507", "Q4_K_M/Qwen3-235B-A22B-Instruct-2507-Q4_K_M-00001-of-00005.gguf.9f3c1e0a7b5d4c2e8a6f"), 49.6, 140),
    part(dl("Qwen3-235B-A22B-Instruct-2507", "Q4_K_M/Qwen3-235B-A22B-Instruct-2507-Q4_K_M-00002-of-00005.gguf.2b7d95c4e1a03f68d9ab"), 48.8, 140),
    part(dl("Qwen3-Coder-480B-A35B-Instruct-1M-extended-context", "UD-Q4_K_XL/Qwen3-Coder-480B-A35B-Instruct-1M-UD-Q4_K_XL-00003-of-00006.gguf.c41e08d7a2b95f36e170"), 47.9, 82),
    part(dl("Qwen3-Coder-480B-A35B-Instruct-1M-extended-context", "UD-Q4_K_XL/Qwen3-Coder-480B-A35B-Instruct-1M-UD-Q4_K_XL-00004-of-00006.gguf.7a90b3e6d1c48f25a0be"), 46.2, 82),
    part(dl("GLM-4.6-Air-FP8", "model-00007-of-00024.safetensors.e5a18c3f70b2d946a1c8"), 20.4, 161),
    part(dl("GLM-4.6-Air-FP8", "model-00008-of-00024.safetensors.1d6f92b0a7c3e854f2a9"), 19.8, 161),
    part(dl("Qwen3-235B-A22B-Instruct-2507", "BF16/model-00031-of-00094.safetensors.b08e47a15c9d3f62e7a0"), 18.1, 141),
    part(dl("Qwen3-235B-A22B-Instruct-2507", "BF16/model-00032-of-00094.safetensors.4c7a1e93d5b0f82a6e19"), 5.2, 141),
  ].sort((a, b) => b.bytes - a.bytes);
  const partialBytes = partials.reduce((a, x) => a + x.bytes, 0);
  const scan = {
    "/models": { total_bytes: total(hot), models: hot, partials: { count: 0, bytes: 0, cache_bytes: 0, largest: [] } },
    "/mnt/cold/models": {
      total_bytes: total(cold),
      models: cold,
      partials: { count: partials.length, bytes: partialBytes, cache_bytes: Math.round(257.3 * GiB), largest: partials },
    },
  };
  writeFileSync(join(machine, "disk_scan.json"), JSON.stringify(scan));
}

// setDiskFree sets the free space the fake machine reports for the root volume (1.8 TiB) and
// the cold volume (7.3 TiB), in GiB.
// With coldMounted false the cold volume is not a mount point (a removable disk that is out).
export function setDiskFree(machine: string, rootGiB: number, coldGiB: number, coldMounted = true) {
  const vol = (sizeGiB: number, freeGiB: number) => ({ size_bytes: Math.round(sizeGiB * GiB), used_bytes: Math.round((sizeGiB - freeGiB) * GiB), free_bytes: Math.round(freeGiB * GiB) });
  writeFileSync(join(machine, "disk_free.json"), JSON.stringify({ "/": vol(1.8 * 1024, rootGiB), "/mnt/cold": coldMounted ? vol(7.3 * 1024, coldGiB) : { not_mounted: true } }));
}

export function jobDoc(id: string, server: unknown, priority: number, ...args: string[]) {
  return { id, owner: "walk", priority, server, steps: [{ tool: "fake", args: ["exp1", ...args] }] };
}

// The worker's image and the two machines' halves of a job on two machines (see the README, "A
// job on two machines"): the peripheral's rpc-worker engine and the head's llama-rpc engine.
export const RPC_IMAGE = "localhost/llamacpp-image";
export const RPC_SERVER = {
  engine: "llama-rpc",
  image_tag: "t1",
  flags: { "--model": "example-model-mini/Example-Model-Mini-Q4_K_M.gguf", "--ctx-size": "4096" },
  worker: { image_tag: "w1", flags: { "--threads": "2" } },
};
const rpcConfig = (mock: number, peer?: { url: string; mock: number }) =>
  peer
    ? `engines:
  llama_rpc:
    unit: nexus-llama-rpc
    image_name: ${RPC_IMAGE}
    models_root_host: /path/to/models
    publish: ["127.0.0.1:8080:8080"]
    health_timeout_min: 1
    allowed_flags: ["--model", "--ctx-size"]
    model_flags: ["--model"]
    worker: {peer: periph, engine: rpc-worker, port: ${peer.mock}}
peers:
  allow_write: false
  list:
    - {name: periph, url: "${peer.url}", link: 127.0.0.1}
  lease: {ttl_s: 30, heartbeat_s: 2, link_timeout_s: 3, retry_window_min: 1}
`
    : `engines:
  rpc_worker:
    role: worker
    unit: nexus-rpc-worker
    image_name: ${RPC_IMAGE}
    models_root_host: /path/to/models
    container_port: ${mock}
    publish: ["127.0.0.1:${mock}:${mock}"]
    command: [rpc-server, --host, 0.0.0.0, --port, "{port}"]
    health_timeout_min: 1
    allowed_flags: ["--threads"]
peers:
  accept_workers_from: [127.0.0.1]
  lease: {ttl_s: 30, heartbeat_s: 5}
`;

// Every daemon that is running, so that a failed test, a crash of the runner or a signal cannot
// leave one behind. The daemon also watches this process (NEXUS_EXIT_WITH_PARENT) and stops
// when it is gone, which covers a SIGKILL that no hook here can catch.
const running = new Set<ChildProcess>();

// The scratch directories (nexus-walk-*) of every daemon this process made. They are removed
// when the run ends (stopAll, the exit and signal hooks, a daemon that failed to start), not in
// stop(): a test may stop a daemon and start it again on the same directory. Set NEXUS_KEEP_TMP=1
// to keep them for debugging. Screenshots (NEXUS_SHOTS) are never removed: a directory that
// holds them is kept.
const scratch = new Set<string>();

function removeDir(dir: string) {
  scratch.delete(dir);
  if (process.env.NEXUS_KEEP_TMP === "1") return;
  const shots = resolve(process.env.NEXUS_SHOTS ?? "e2e/screenshots");
  if (shots === dir || shots.startsWith(dir + sep)) return; // screenshots live inside: keep them
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    /* busy or gone: nothing more to do here */
  }
}

function removeScratch() {
  for (const dir of [...scratch]) removeDir(dir);
}

function killGroups(signal: NodeJS.Signals) {
  for (const p of running) {
    try {
      process.kill(-p.pid!, signal);
    } catch {
      /* the group is gone */
    }
  }
}

process.on("exit", () => {
  killGroups("SIGKILL");
  removeScratch();
});
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
  process.once(sig, () => {
    killGroups("SIGKILL");
    removeScratch();
    process.kill(process.pid, sig);
  });
}

// buildsConfig makes a tiny bare git repository under dir (two commits) and returns a memory and
// builds block for it: the profile "app" whose steps are the stand-in build script (compile waits
// while the file hold exists in dir, then writes target/release/PACKAGE), claiming 24 GiB of 64.
// The fake machine counts the workspace root as a RAM disk.
function buildsConfig(dir: string): string {
  const work = join(dir, "src-work");
  const bare = join(dir, "repo.git");
  const git = (cwd: string, ...args: string[]) =>
    execFileSync("git", args, {
      cwd,
      env: { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org", GIT_CONFIG_GLOBAL: "/dev/null" },
      stdio: "pipe",
    });
  mkdirSync(join(work, "src"), { recursive: true });
  git(dir, "init", "-q", "-b", "main", work);
  writeFileSync(join(work, "README"), "demo\n");
  writeFileSync(join(work, "src", "main.txt"), "one\n");
  git(work, "add", "-A");
  git(work, "commit", "-q", "-m", "first");
  git(dir, "clone", "-q", "--bare", work, bare);
  const script = join(root, "testdata", "fake_build.py");
  return `memory:
  capacity_gib: 64
  reserved_gib: 4
  baseline_gib: 16
builds:
  workspace_root: ${join(dir, "ws")}
  slots: 2
  serve_artifacts: true
  quiet_lanes: []
  profiles:
    app:
      repos: {demo: "${bare}"}
      repo_patterns: ['^https://git\\.example\\.org/team/[a-z0-9-]+\\.git$']
      refs: ['^main$']
      params:
        package: {values: [cli, server], default: cli}
      steps:
        - {name: compile, argv: [python3, -I, ${script}, compile, --hold-file, ${join(dir, "hold")}, --write, "target/release/{package}", --size, "2048"]}
        - {name: check, argv: [python3, -I, ${script}, check]}
      artifacts: ["target/release/{package}"]
      memory_gib: 24
      timeout_min: 10
`;
}

export class Daemon {
  // stopAll stops every daemon still running (for afterAll, which runs after a failure too), then
  // removes their scratch directories.
  static async stopAll() {
    const all = [...running];
    killGroups("SIGTERM");
    await Promise.all(all.map((p) => (p.exitCode === null && p.signalCode === null ? Promise.race([new Promise((r) => p.once("exit", r)), new Promise((r) => setTimeout(r, 10_000))]) : null)));
    killGroups("SIGKILL");
    removeScratch();
  }

  dir = "";
  mock = 0;
  url = "";
  private proc: ChildProcess | null = null;
  env: NodeJS.ProcessEnv = {};

  // stallMinutes sets limits.stall_minutes (the page's stall check); the default is the daemon's.
  // disk turns the Disk panel on over the fake machine's disk files (see diskFixture). engine
  // configures llama-server as an engine and puts its image in the machine's store. outputs
  // turns on outputs.serve (the job view's Output panel). accept takes worker leases and cluster
  // placements from 127.0.0.1; cluster is the body of a cluster block (indented YAML).
  static async create(options: { stallMinutes?: number; gpu?: boolean; fixed?: string[]; disk?: boolean; tier?: boolean; tierOff?: boolean; engine?: boolean; configEngine?: boolean; resources?: boolean; noWake?: boolean; outputs?: boolean; name?: string; peers?: { name: string; url: string; labels?: Record<string, string> }[]; peerWrite?: boolean; rpcPeriph?: boolean; rpcHead?: Daemon; labels?: Record<string, string>; builds?: boolean; accept?: boolean; cluster?: string; noModel?: boolean } = {}): Promise<Daemon> {
    if (!existsSync(binary)) throw new Error(`${binary} is missing: run "mise run build" first`);
    const d = new Daemon();
    d.dir = mkdtempSync(join(tmpdir(), "nexus-walk-")); // tmpdir() honors TMPDIR
    scratch.add(d.dir);
    const [port, mock] = [await freePort(), await freePort()];
    d.url = `http://127.0.0.1:${port}`;
    d.mock = mock;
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
    if (options.disk) diskFixture(machine);
    if (options.tier) tierFixture(d.dir, machine);
    if (options.engine || options.tier) {
      appendFileSync(join(machine, "images"), ENGINE_IMAGE + "\n" + ENV_ENGINE_IMAGE + "\n");
      // the directories of the env engine's model, as the fake machine has them under its fs/
      mkdirSync(join(machine, "fs", "path", "to", "models", "family", "variant", "tokenizer"), { recursive: true });
    }
    if (options.configEngine) appendFileSync(join(machine, "images"), CONFIG_ENGINE_IMAGE + "\n");
    if (options.rpcPeriph || options.rpcHead) {
      // both machines have the engine's image and the worker's
      appendFileSync(join(machine, "images"), `${RPC_IMAGE}:t1\n${RPC_IMAGE}:w1\n`);
      mkdirSync(join(machine, "fs", "path", "to", "models", "example-model-mini"), { recursive: true });
    }
    const builds = options.builds ? buildsConfig(d.dir) : "";
    const sha = createHash("sha256").update(readFileSync(join(machine, "gufo.container"))).digest("hex");
    writeFileSync(
      join(d.dir, "config", "nexus", "config.yaml"),
      nest(`listen: 127.0.0.1:${port}
server:
  base_url: http://localhost:${mock}
  health_timeout: 8s
  health_poll: 100ms
baseline:
  unit_sha256: ${sha}
machine:
  name: ${options.name ?? "walk-box"}
${options.labels ? "  labels:\n" + Object.entries(options.labels).map(([k, v]) => `    ${k}: "${v}"\n`).join("") : ""}  kind: fake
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
${options.gpu ? "gpu_clocks:\n  driver: fake\n  settle_seconds: 0\n" : ""}${options.disk ? DISK_CONFIG : options.tier ? tierDiskConfig(d.dir, options.tierOff) : ""}${options.tier ? ENGINE_CONFIG.replace("models_root_host: /path/to/models", `models_root_host: ${d.dir}/fast-models`) : options.engine ? ENGINE_CONFIG : options.configEngine ? CONFIG_ENGINE_CONFIG : ""}${options.outputs ? "outputs:\n  serve: true\n" : ""}${options.rpcPeriph ? rpcConfig(mock) : options.rpcHead ? rpcConfig(mock, { url: options.rpcHead.url, mock: options.rpcHead.mock }) : ""}${options.accept && !options.peers ? "peers:\n  accept_workers_from: [127.0.0.1]\n" : ""}${options.cluster ? `cluster:\n${options.cluster}` : ""}${options.peers ? `peers:\n  allow_write: ${options.peerWrite ? "true" : "false"}\n${options.accept ? "  accept_workers_from: [127.0.0.1]\n" : ""}  list:\n${options.peers.map((p) => `    - {name: ${p.name}, url: "${p.url}"${p.labels ? ", labels: {" + Object.entries(p.labels).map(([k, v]) => `${k}: "${v}"`).join(", ") + "}" : ""}}\n`).join("")}` : ""}${options.resources ? resourceConfig(!options.noWake) : ""}${builds}tools:
${options.resources ? `  needy:
    argv: [python3, -I, ${join(root, "testdata", "fake_tool.py")}]
    subcommands: [exp1]
    inject: {"--out": out, "--config-tag": job_id, "--server-flags": server_flags, "--base-url": base_url}
    resumable: true
    requires: [harness]
` : ""}  multi:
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
`),
    );
    if (options.noModel) {
      // a machine without a model server: baseline.manage false, no server block, no unit hash, no tool, no engine
      const file = join(d.dir, "config", "nexus", "config.yaml");
      const out: string[] = [];
      let skip = false;
      for (const line of unnest(readFileSync(file, "utf8")).split("\n")) {
        if (/^[a-z_]+:/.test(line)) skip = /^(server|baseline|tools|engines):/.test(line);
        if (/^ {2}baseline_gib:/.test(line)) continue; // nothing claims it
        if (line.startsWith("baseline:")) out.push("baseline:", "  manage: false");
        if (!skip) out.push(line);
      }
      writeFileSync(file, nest(out.join("\n")));
    }
    d.env = { ...process.env, XDG_CONFIG_HOME: join(d.dir, "config"), XDG_DATA_HOME: join(d.dir, "data"), NEXUS_EXIT_WITH_PARENT: String(process.pid) };
    try {
      await d.start();
    } catch (err) {
      removeDir(d.dir); // the daemon never came up: nothing in its directory is needed
      throw err;
    }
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

  // reconfigure stops the daemon, changes its configuration file with edit and starts it again.
  async reconfigure(edit: (config: string) => string) {
    await this.stop();
    const path = join(this.dir, "config", "nexus", "config.yaml");
    writeFileSync(path, nest(edit(unnest(readFileSync(path, "utf8")))));
    await this.start();
  }

  // setDiskFree changes what the fake machine says is free (GiB on the root and the cold volume).
  setDiskFree(rootGiB: number, coldGiB: number, coldMounted = true) {
    setDiskFree(join(this.dir, "machine"), rootGiB, coldGiB, coldMounted);
  }

  // The files of the fake machine that stand for the resource "harness": ready (it is up), never
  // (it does not come up), ready_after (after a wake, the Nth check finds it up) and calls.log.
  resourceFile(name: string) {
    return join(this.dir, "machine", "resources", "harness", name);
  }

  // setResource puts the host up ("up"), takes it down so that a wake brings it up only after
  // very many checks ("down"), or makes it never come up ("never").
  setResource(how: "up" | "down" | "never") {
    const dir = join(this.dir, "machine", "resources", "harness");
    mkdirSync(dir, { recursive: true });
    for (const f of ["ready", "never", "waking"]) rmSync(join(dir, f), { force: true });
    writeFileSync(join(dir, "ready_after"), "1000");
    if (how === "up") writeFileSync(join(dir, "ready"), "1");
    if (how === "never") writeFileSync(join(dir, "never"), "1");
  }

  imagesPath() {
    return join(this.dir, "machine", "images");
  }

  unitPath() {
    return join(this.dir, "machine", "gufo.container");
  }

  async start() {
    const proc = spawn(binary, ["daemon"], { env: this.env, stdio: "ignore", detached: true });
    this.proc = proc;
    running.add(proc);
    proc.once("exit", () => running.delete(proc));
    for (let i = 0; i < 100; i++) {
      try {
        if ((await fetch(this.url + "/v1/health")).ok) return;
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    await this.stop();
    throw new Error("the daemon did not start");
  }

  // stop ends the daemon (it restores the baseline first) and the mock server it started.
  async stop() {
    const proc = this.proc;
    this.proc = null;
    if (proc) {
      if (proc.exitCode === null && proc.signalCode === null) {
        const gone = new Promise((r) => proc.once("exit", r));
        proc.kill("SIGTERM");
        await Promise.race([gone, new Promise((r) => setTimeout(r, 40_000))]);
      }
      try {
        process.kill(-proc.pid!, "SIGKILL"); // whatever the daemon left in its group
      } catch {
        /* the group is gone */
      }
      running.delete(proc);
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
