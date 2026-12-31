// The rows of the Jobs screen: what runs, what is queued, what ended. The daemon tells them in
// several lists (the main lane, the two lanes beside it, a cluster head's jobs, paused jobs); here
// they become one shape. The sidebar counts the first two.
import { about, heldWords, relative, startWaitWords, waitingWords, workerWords } from "./format";
import { reservedFor } from "./Reserve";
import { active, finished, now, order, queue } from "./store";
import type { JobProgress, JobSummary, QueueEntry } from "./api";

export type JobTab = "running" | "queued" | "recent";

export interface JobRow {
  id: string;
  tab: JobTab;
  owner: string;
  lane: string;
  state: string;
  aside: string; // the right end of the row: time left, start estimate, why it waits
  progress?: JobProgress;
  since?: string; // running: when it began
  why?: string; // queued: what it waits for, in a sentence
  startsIn?: number;
  entry?: QueueEntry; // a main-lane job in the order: it can be moved
  paused?: boolean; // a job paused by itself, not by the queue
  resumeRequested?: boolean;
  ended?: JobSummary;
}

const summaryOf = (id: string) => active().find((j) => j.id === id);

// short says an estimate without "about": "18 min", "2 h 5 min", "<1 min".
export const short = (seconds: number) => (seconds < 45 ? "<1 min" : about(seconds).replace(/^about /, ""));

export function elapsedOf(since: string | undefined): number | undefined {
  const t = Date.parse(since ?? "");
  return isNaN(t) ? undefined : Math.max(0, (now() - t) / 1000);
}

function runningAside(p: JobProgress | undefined, since: string | undefined): string {
  if (p?.eta_seconds !== undefined) return `${short(p.eta_seconds)} left`;
  const e = elapsedOf(since);
  return e === undefined ? "" : short(e);
}

export function runningRows(): JobRow[] {
  const q = queue();
  if (!q) return [];
  const rows: JobRow[] = [];
  const add = (id: string, lane: string, state: string, owner: string | undefined, progress?: JobProgress, since?: string) =>
    rows.push({ id, tab: "running", lane, state, owner: owner ?? summaryOf(id)?.owner ?? "", progress, since, aside: runningAside(progress, since) });
  if (q.current_job) add(q.current_job, "main", q.current_state || "running", undefined, q.progress, q.current_since);
  for (const r of q.builds ?? []) add(r.id, "build", r.state, r.owner, r.progress, r.since);
  for (const r of q.background ?? []) add(r.id, "background", r.state, r.owner, r.progress, r.since);
  for (const e of q.cluster?.placed ?? [])
    rows.push({ id: e.id, tab: "running", lane: e.lane, owner: e.owner, state: e.member_state ?? "pending", aside: e.member ?? "" });
  return rows;
}

// queueStop says what keeps every queued job back: "halted", "paused" or "".
export const queueStop = () => (queue()?.halted ? "halted" : queue()?.paused ? "paused" : "");

function queuedAside(startsIn: number | undefined, waits: boolean): string {
  if (queueStop()) return queueStop();
  if (startsIn !== undefined && !waits) return startsIn <= 0 ? "next" : `starts in ${short(startsIn)}`;
  return waits ? "waiting" : "queued";
}

export function queuedRows(): JobRow[] {
  const q = queue();
  if (!q) return [];
  const rows: JobRow[] = [];
  for (const j of order()) {
    const reserved = reservedFor(j.owner, "main");
    const why = reserved
      ? `reserved for ${reserved}`
      : j.dependency_wait || (j.start_wait ? startWaitWords(j.start_wait, now()) : "") || j.hold || (j.worker ? workerWords(j.worker) : "") || (j.waiting_for ? waitingWords(j.waiting_for, j.waiting_since, now()) : "");
    rows.push({ id: j.id, tab: "queued", owner: j.owner, lane: j.lane ?? "main", state: "queued", why, startsIn: j.starts_in_seconds, aside: queuedAside(j.starts_in_seconds, !!why), entry: j });
  }
  for (const w of q.builds_waiting ?? []) {
    const why = w.hold || (q.builds_held ? `builds held: ${heldWords(q.builds_held)}` : "");
    rows.push({ id: w.id, tab: "queued", owner: w.owner, lane: "build", state: "queued", why, aside: q.builds_held ? "builds held" : queuedAside(undefined, !!why) });
  }
  for (const w of q.background_waiting ?? []) {
    const reserved = reservedFor(w.owner, "background");
    const why = reserved ? `reserved for ${reserved}` : (w.hold ?? "");
    rows.push({ id: w.id, tab: "queued", owner: w.owner, lane: "background", state: "queued", why, aside: queuedAside(undefined, !!why) });
  }
  for (const e of q.cluster?.unplaced ?? [])
    rows.push({ id: e.id, tab: "queued", owner: e.owner, lane: e.lane, state: "queued", why: e.waiting, aside: queuedAside(undefined, !!e.waiting) });
  // a paused job asked to resume is in the order already
  for (const p of q.paused_jobs ?? [])
    if (!rows.some((r) => r.id === p.id))
      rows.push({
        id: p.id,
        tab: "queued",
        owner: summaryOf(p.id)?.owner ?? "",
        lane: p.lane ?? "main",
        state: "paused",
        why: p.waiting_for ? waitingWords(p.waiting_for, p.waiting_since, now()) : "",
        aside: "job paused",
        paused: true,
        resumeRequested: p.resume_requested,
      });
  return rows;
}

export const recentRows = (): JobRow[] =>
  finished().map((j) => ({ id: j.id, tab: "recent", owner: j.owner, lane: j.lane ?? "main", state: j.state, aside: "", ended: j }));

export const sub = (r: JobRow) => [r.lane, r.owner, r.ended ? relative(r.ended.finished_at, now()) : ""].filter(Boolean).join(" · ");

export const matches = (r: JobRow, want: string) => !want || [r.id, r.owner, r.lane].some((t) => t.toLowerCase().includes(want));
