import type { GpuClocks, ServerSpec } from "./api";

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
  if (spec.image_tag) out.push(spec.image_name ? `local image ${spec.image_tag}` : `image ${spec.image_tag}`);
  for (const [flag, v] of Object.entries(spec.flags ?? {})) {
    out.push(v === null ? `remove ${flag}` : v === true ? flag : `${flag} ${v}`);
  }
  for (const [host, path] of Object.entries(spec.volumes ?? {})) out.push(`volume ${host} at ${path}`);
  for (const [key, v] of Object.entries(spec.service ?? {})) out.push(`${key} ${v}`);
  for (const [unit, what] of Object.entries(spec.companions ?? {})) if (what === "stop") out.push(`stop ${unit}`);
  return out;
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

// GPU clock domains in the order they are shown.
export const gpuDomains = ["sclk", "mclk", "fclk", "socclk"] as const;

// gpuWords says a GPU clock setting in a few words: "auto", "mclk 1000 · fclk 1700".
export function gpuWords(g: GpuClocks | undefined): string {
  if (g === undefined) return "";
  if (g === "auto") return "auto";
  const parts: string[] = [];
  for (const d of gpuDomains) {
    const v = g[d];
    if (v !== undefined) parts.push(`${d} ${Array.isArray(v) ? v.join("/") : v}`);
  }
  return parts.length > 0 ? parts.join(" · ") : (g.performance_level ?? "auto");
}

// gpuStat shows a domain's least, mean and greatest clock: one number when they agree.
export function gpuStat(s: { min: number; mean: number; max: number } | undefined): string {
  if (!s) return "";
  const n = (v: number) => String(Math.round(v * 10) / 10);
  return s.min === s.max ? n(s.max) : `${n(s.min)}–${n(s.max)} (mean ${n(s.mean)})`;
}
