import type { GpuClocks, ModelMove, PausePending, ResourceRun, ServerSpec, Staging, TierIntake } from "./api";

export function duration(seconds: number | undefined): string {
  if (seconds === undefined || !isFinite(seconds) || seconds < 0) return "";
  const s = Math.round(seconds);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min ${s % 60} s`;
  return `${s} s`;
}

export function when(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// edits lists a server variant's changes to the baseline as short labels.
export function edits(spec: ServerSpec | undefined): string[] {
  if (!spec || spec === "baseline") return [];
  if (spec === "stopped") return ["Gufo stopped"];
  const out: string[] = [];
  if (spec.engine) {
    out.push(`${spec.engine} ${spec.image_tag ?? ""}`.trim());
    if (spec.memory_gib) out.push(`memory ${spec.memory_gib} GiB`);
    if (spec.models_dir) out.push(`models_dir ${spec.models_dir}`);
  } else if (spec.image_tag) out.push(spec.image_name ? `local image ${spec.image_tag}` : `image ${spec.image_tag}`);
  for (const [name, v] of Object.entries(spec.env ?? {})) out.push(`${name}=${v}`);
  for (const [flag, v] of Object.entries(spec.flags ?? {})) {
    out.push(v === null ? `remove ${flag}` : v === true ? flag : `${flag} ${v}`);
  }
  for (const [host, path] of Object.entries(spec.volumes ?? {})) out.push(`volume ${host} at ${path}`);
  for (const [key, v] of Object.entries(spec.service ?? {})) out.push(`${key} ${v}`);
  for (const [unit, what] of Object.entries(spec.companions ?? {})) if (what === "stop") out.push(`stop ${unit}`);
  return out;
}

// engineStopWords says in words how an engine's container ended (the record's engine_stop).
export function engineStopWords(how: string | undefined): string {
  switch (how) {
    case "clean":
      return "clean: the container went with its unit";
    case "stopped":
      return "the container outlived its unit and was stopped by name";
    case "forced":
      return "the container survived podman stop and was removed by force (podman rm -f)";
    case "failed":
      return "failed: the container could not be removed, the queue halted and Gufo was not started";
    default:
      return how ?? "";
  }
}

const stateColors: Record<string, string> = {
  pending: "default",
  installing: "info",
  running: "info",
  collecting: "info",
  restoring: "notice",
  done: "success",
  failed: "error",
  cancelled: "warning",
  ok: "success",
  skipped: "default",
  guard: "error",
  guard_unreadable: "error",
  timeout: "error",
  stalled: "error",
  spawn_failed: "error",
};

export const stateColor = (state: string | undefined) => stateColors[state ?? ""] ?? "default";

// flatten turns a span's cleaned data into dotted keys with scalar values.
export function flatten(value: unknown, prefix = "", out: Record<string, string> = {}): Record<string, string> {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value)) flatten(v, prefix ? `${prefix}.${k}` : k, out);
  } else if (Array.isArray(value)) {
    out[prefix] = value.map((v) => (typeof v === "object" ? JSON.stringify(v) : String(v))).join(", ");
  } else if (value !== null && value !== undefined) {
    out[prefix] = String(value);
  }
  return out;
}

export const exact = when;

// relative says how long ago a time was, in the largest unit that fits.
export function relative(iso: string | undefined, nowMs: number): string {
  if (!iso) return "";
  const s = Math.max(0, Math.round((nowMs - Date.parse(iso)) / 1000));
  if (s < 10) return "just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return d < 30 ? `${d} d ago` : when(iso);
}

// clock shows a running time as h:mm:ss or m:ss.
export function clock(seconds: number | undefined): string {
  if (seconds === undefined || !isFinite(seconds) || seconds < 0) return "";
  const s = Math.floor(seconds);
  const pad = (n: number) => String(n).padStart(2, "0");
  const h = Math.floor(s / 3600);
  return h > 0 ? `${h}:${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}` : `${Math.floor(s / 60)}:${pad(s % 60)}`;
}

// about says a length of time the way an estimate should be said: rounded, never exact.
export function about(seconds: number | undefined): string {
  if (seconds === undefined || !isFinite(seconds) || seconds < 0) return "";
  if (seconds < 45) return "less than a minute";
  const min = Math.round(seconds / 60);
  if (min < 60) return `about ${min} min`;
  const h = Math.floor(min / 60);
  const m = Math.round((min % 60) / 5) * 5;
  return m === 0 ? `about ${h} h` : m === 60 ? `about ${h + 1} h` : `about ${h} h ${m} min`;
}

// gpuWords says a GPU clock setting in a few words: "auto", "mclk 1000 · fclk 1700". The
// clock names are the device's own, shown in the order given (sorted when none is).
export function gpuWords(g: GpuClocks | undefined, order: string[] = []): string {
  if (g === undefined) return "";
  if (g === "auto") return "auto";
  const names = Object.keys(g).filter((k) => k !== "performance_level");
  names.sort((a, b) => rank(order, a) - rank(order, b) || a.localeCompare(b));
  const parts = names.map((d) => {
    const v = g[d];
    return `${d} ${Array.isArray(v) ? v.join("/") : v}`;
  });
  return parts.length > 0 ? parts.join(" · ") : (g.performance_level ?? "auto");
}

const rank = (order: string[], d: string) => {
  const i = order.indexOf(d);
  return i < 0 ? order.length : i;
};

// gpuDomains lists the clock names to show as columns: the device's order when the queue
// state has one, then any others the steps' summaries have.
export function gpuDomains(order: string[] | undefined, seen: string[]): string[] {
  const out = [...(order ?? [])];
  for (const d of [...seen].sort()) if (!out.includes(d)) out.push(d);
  return out;
}

// gpuStat shows a clock's least, mean and greatest MHz: one number when they agree.
export function gpuStat(s: { min: number; mean: number; max: number } | undefined): string {
  if (!s) return "";
  const n = (v: number) => String(Math.round(v * 10) / 10);
  return s.min === s.max ? n(s.max) : `${n(s.min)}–${n(s.max)} (mean ${n(s.mean)})`;
}

// size says a byte count as a human size: 512 B, 1.5 KiB, 4.2 GiB. Three significant figures at most, so the
// figure stays short.
export function size(bytes: number | undefined): string {
  if (bytes === undefined || !isFinite(bytes) || bytes < 0) return "";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  if (i === 0) return `${Math.round(v)} B`;
  return `${parseFloat(v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2))} ${units[i]}`;
}

// progressWords says what a tool's progress report counts: "14 of 36 spans", "12 of 16 tasks",
// "1.2 GiB of 4.5 GiB". A unit of bytes or MiB is shown as a size; any other unit is the word
// the tool reported (items when it named none).
export function progressWords(r: { done: number; total: number; unit?: string }): string {
  switch (r.unit) {
    case "bytes":
      return `${size(r.done)} of ${size(r.total)}`;
    case "MiB":
      return `${size(r.done * 1048576)} of ${size(r.total * 1048576)}`;
    default:
      return `${r.done} of ${r.total} ${r.unit || "items"}`;
  }
}

// unitWord is the singular of a report's unit for "pausing after the current ...": span, task,
// unit when the count is a size or has no named unit.
export function unitWord(unit: string | undefined): string {
  if (!unit || unit === "items" || unit === "bytes" || unit === "MiB") return "unit";
  return unit.replace(/s$/, "") || "unit";
}

// yieldWords says why a job that its tool parked waits, and what resume-job does. step is the
// name of the step ("03-name"); its number is the part before the first dash.
export function yieldWords(step: string | undefined, exit: number | undefined): string {
  const no = (step ?? "").split("-")[0] || "the step";
  return `yielded: the tool exited ${exit ?? "with a yield status"} (temporary failure); resume-job reruns step ${no} with its results kept`;
}

// waitedFor says how long a wait has lasted, in whole minutes ("<1 min" before the first).
export function waitedFor(sinceIso: string | undefined, nowMs: number): string {
  const s = Math.max(0, Math.floor((nowMs - Date.parse(sinceIso ?? "")) / 1000));
  if (!isFinite(s)) return "";
  if (s < 60) return "<1 min";
  const m = Math.floor(s / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

// pausePendingWords is the line of a pause that waits: "Pausing (yield) since 10:42, 1 h 12 min ·
// waiting for task t7 started 09:58 · use pause-job --now to stop it now". The unit's time is
// only an estimate, and says so.
export function pausePendingWords(p: PausePending | undefined, nowMs: number): string {
  if (!p) return "";
  const clock = (iso: string) => new Date(iso).toTimeString().slice(0, 5);
  const started = p.current_task_started_at ? ` started ${clock(p.current_task_started_at)}` : "";
  const unit = (p.unit ?? "").replace(/s$/, "");
  const unitName = !unit || ["item", "byte", "MiB"].includes(unit) ? "unit" : unit;
  let wait: string;
  if (p.wait === "install") wait = "waiting for the install to finish";
  else if (p.wait === "tasks")
    wait = `waiting for the running tasks of step ${p.step ?? ""} to finish${p.current_task_started_at ? `, asked ${clock(p.current_task_started_at)}` : ""}${p.force_after_seconds ? `, stopped by signal after ${duration(p.force_after_seconds).replace(/ 0 s$/, "")}` : ""}`;
  else if (p.wait === "step") wait = `waiting for step ${p.current_task ?? p.step ?? ""} to end${started} (its tool reports no progress)`;
  else {
    wait = p.current_task ? `waiting for ${unitName} ${p.current_task}${started}${p.total ? ` (${p.done ?? 0} of ${p.total} done)` : ""}` : p.total ? `waiting for ${unitName} ${(p.done ?? 0) + 1} of ${p.total}${started}` : `waiting for the unit in flight${started}`;
    if (p.task_seconds_estimate !== undefined) wait += ` · estimate: units took about ${duration(p.task_seconds_estimate)} each so far`;
  }
  return `Pausing (${p.server}) since ${clock(p.pause_requested_at)}, ${waitedFor(p.pause_requested_at, nowMs)} · ${wait} · use pause-job --now to stop it now`;
}

// waitingWords is the words on a job that waits for a resource: "waiting for harness · 3 min".
export function waitingWords(resource: string | undefined, sinceIso: string | undefined, nowMs: number): string {
  if (!resource) return "";
  const t = waitedFor(sinceIso, nowMs);
  return `waiting for ${resource}${t ? ` · ${t}` : ""}`;
}

// workerWords says where a job's lease on a peer's lane stands, as the job shows it:
// "waiting for periph's lane (after its current job)", "worker up on periph", "worker up on periph ·
// waiting for own lane" (the job's own machine is busy), and so on.
export function workerWords(w: { peer: string; state: string; position?: string; error?: string } | undefined): string {
  if (!w) return "";
  switch (w.state) {
    case "waiting":
      return `waiting for ${w.peer}'s lane${w.position ? ` (${w.position})` : ""}`;
    case "granted":
      return `worker up on ${w.peer}${w.position ? ` · ${w.position}` : ""}`;
    case "released":
      return `worker on ${w.peer} released`;
    case "failed":
      return `worker${w.peer ? ` on ${w.peer}` : ""} failed${w.error ? `: ${w.error}` : ""}`;
  }
  return `worker on ${w.peer}: ${w.state}`;
}

// runWords says how a resource's command last ended, and when: "ok · 2 min ago", "exit 255 · 1 min ago", "never".
export function runWords(r: ResourceRun | undefined, nowMs: number): string {
  if (!r) return "never";
  const what = r.result === "exit" && r.exit !== undefined ? `exit ${r.exit}` : r.result === "error" ? "could not run" : r.result;
  return `${what} · ${relative(r.at, nowMs)}`;
}

// resourceStateWords is a resource's state in words.
export function resourceStateWords(state: string): string {
  return state === "not_ready" ? "not ready" : state;
}

// resourceYieldWords says what happens to a job that yielded because a resource went away.
export function resourceYieldWords(resource: string, step: string | undefined, exit: number | undefined): string {
  const no = (step ?? "").split("-")[0] || "the step";
  return `yielded: the tool exited ${exit ?? "with a yield status"} because ${resource} went away; Compute wakes ${resource} and puts the job back in line by itself, and step ${no} then runs again with its results kept`;
}

// machineTime shows an RFC 3339 time as the machine's own wall clock, "2030-05-04 10:00:00", without
// converting it to the browser's zone: the saved journal is read against the machine's clock.
export function machineTime(iso: string | undefined): string {
  const m = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)/.exec(iso ?? "");
  return m ? `${m[1]} ${m[2]}` : "";
}

// journalWindow says a saved journal's window: "2030-05-04 10:00:00 to 10:42:17 (42 min 17 s)". The
// end is left out while the job runs.
export function journalWindow(since: string, until: string): string {
  const from = machineTime(since);
  if (!from) return "";
  const to = machineTime(until);
  if (!to) return `from ${from}`;
  const sameDay = from.slice(0, 10) === to.slice(0, 10);
  const secs = (Date.parse(until) - Date.parse(since)) / 1000;
  return `${from} to ${sameDay ? to.slice(11) : to} (${duration(secs)})`;
}

// journalErrorWords explains a capture's error code.
export function journalErrorWords(code: string): string {
  switch (code) {
    case "zstd_missing":
      return "zstd is not installed on the machine";
    case "journal_failed":
      return "journalctl failed";
    case "zstd_failed":
      return "zstd failed";
    case "write_failed":
      return "the file could not be written";
    case "clock_unreadable":
      return "the machine's clock could not be read";
    default:
      return "the capture failed";
  }
}

// hours writes seconds as hours with two decimals: the unit the ledger is reported in.
export function hours(seconds: number | undefined): string {
  const h = (seconds ?? 0) / 3600;
  return h > 0 && h < 0.005 ? "<0.01" : h.toFixed(2);
}

// percent writes a 0 to 1 figure as a percentage, or a dash when there is none.
export function percent(p: number | null | undefined): string {
  return p == null ? "–" : (p * 100).toFixed(1) + "%";
}

// kwh writes watt-hours as kilowatt-hours; a dash when there is no figure.
export function kwh(wh: number | null | undefined): string {
  return wh == null ? "–" : (wh / 1000).toFixed(wh < 1000 ? 3 : 2);
}

// usageKindWords names an interval kind of the ledger in words.
const usageKindWords: Record<string, string> = {
  idle_empty: "nothing to run",
  idle_paused: "queue paused",
  idle_halted: "queue halted",
  idle_reserved: "reserved, no job on it",
  idle_unknown: "not known",
  daemon_down: "daemon not running",
  install: "installing the server",
  step: "a step runs",
  wait_resource: "waiting for a resource",
  collect: "collecting results",
  restore: "restoring the server",
  paused_hold: "paused, holding the server",
  setup: "set up",
  state_change: "changing the server's state",
  worker: "holding a peer's worker",
};
export const usageKind = (k: string) => usageKindWords[k] ?? k;

// startWaitWords says why a pending job with a start_when has not started yet.
export function startWaitWords(w: { since: string; error?: string } | undefined, nowMs: number): string {
  if (!w) return "";
  const t = waitedFor(w.since, nowMs);
  const why = w.error ? `its start_when cannot be evaluated: ${w.error}` : "its start_when is false";
  return `waiting: ${why}${t ? ` · ${t}` : ""}`;
}

// gateWords shows the result a gate recorded: true, false, or the evaluation error.
export function gateWords(result: string | undefined): string {
  return result ? result : "not evaluated";
}

// moveVerb says what a move did: "retired to cold storage", "retired to store's cold storage", "staged on the fast disk".
export function moveVerb(m: ModelMove): string {
  return m.direction === "stage" ? "staged on the fast disk" : m.direction === "intake" ? `taken into cold storage from ${m.peer}` : m.peer ? `retired to ${m.peer}'s cold storage` : "retired to cold storage";
}

// copiedWords says when a move copied less than the unit: "nothing copied: cold storage held it already",
// "1.2 GiB copied: cold storage held the rest"; "" when it copied all of it or that is not known.
export function copiedWords(m: ModelMove): string {
  if (m.skipped || m.copied_bytes == null || m.copied_bytes >= m.bytes) return "";
  return m.copied_bytes === 0 ? "nothing copied: cold storage held it already" : `${size(m.copied_bytes)} copied: cold storage held the rest`;
}

// moveWords says in one line what a model move was: "fam retired to cold storage · 41 GiB in 380 s".
export function moveWords(m: ModelMove): string {
  const verb = moveVerb(m);
  if (m.skipped) return `${m.unit} not ${verb}: ${m.skipped}`;
  const copied = copiedWords(m);
  return `${m.unit} ${verb} · ${size(m.bytes)} in ${Math.round(m.seconds)} s${copied ? ` · ${copied}` : ""}`;
}

// coldName names cold storage: its root here, or the peer's cold storage it is.
export function coldName(t: { cold_root: string; cold_peer?: string }): string {
  return t.cold_peer ? `${t.cold_peer}'s cold storage` : t.cold_root;
}

// intakeWords says how a peer's unit taken into cold storage here stands: "Qwen from laptop into cold storage: copying · 3.2 GiB of 41 GiB".
export function intakeWords(i: TierIntake): string {
  const head = `${i.unit} from ${i.peer} into cold storage: ${i.state}`;
  if (i.detail) return `${head}: ${i.detail}`;
  return i.state === "copying" && i.total_bytes > 0 ? `${head} · ${size(i.done_bytes)} of ${size(i.total_bytes)}` : head;
}

// stagingWords is what a job says while its models are prepared: "staging fam from cold storage · verifying · 3.2 GiB of 41 GiB".
export function stagingWords(s: Staging): string {
  const total = s.total_bytes ?? 0;
  const head = s.step ? `${s.text} · ${s.step}` : s.text;
  return total > 0 ? `${head} · ${size(s.done_bytes ?? 0)} of ${size(total)}` : head;
}

// gibWords: a size in GiB with at most one decimal (no decimal from 10 up).
export function gibWords(g: number): string {
  if (!isFinite(g)) return "";
  return g >= 10 || Number.isInteger(g) ? String(Math.round(g)) : g.toFixed(1);
}

// memoryWords: what claims the machine's memory, in words.
export function memoryWords(m: { main: string; main_gib: number; builds: number; builds_gib: number; kept_gib: number; free_gib: number; reserved_gib: number }): string {
  const parts = [`${m.builds} ${m.builds === 1 ? "build" : "builds"} ${gibWords(m.builds_gib)}`];
  // the main lane's claim; none on a machine without a model server (nothing claims it)
  if (m.main !== "baseline" || m.main_gib > 0) parts.unshift(`${m.main === "baseline" ? "Gufo" : m.main} ${gibWords(m.main_gib)}`);
  if (m.kept_gib >= 0.05) parts.push(`kept workspaces ${gibWords(m.kept_gib)}`);
  parts.push(`free ${gibWords(m.free_gib)}`);
  if (m.reserved_gib > 0) parts.push(`reserved ${gibWords(m.reserved_gib)}`);
  return parts.join(" · ") + " GiB";
}

// claimedFraction: the part of the usable memory that is claimed, 0 to 1.
export function claimedFraction(m: { usable_gib: number; main_gib: number; builds_gib: number; kept_gib: number }): number {
  if (m.usable_gib <= 0) return 0;
  return Math.max(0, Math.min(1, (m.main_gib + m.builds_gib + m.kept_gib) / m.usable_gib));
}

// heldWords: why the build lane holds its builds, as the queue says it.
export function heldWords(held: string): string {
  if (held === "memory") return "the next build's claim does not fit";
  return held;
}
