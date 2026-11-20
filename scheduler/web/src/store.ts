import { createSignal } from "solid-js";
import { createStore, reconcile } from "solid-js/store";
import { api, ApiError, type JobSummary, type QueueEntry, type QueueState } from "./api";

export const [queue, setQueue] = createSignal<QueueState | null>(null);
// The job lists are reconciled by id, so a row on the page stays the same element when the
// data is loaded again (a drag in progress, or the keyboard focus, survives an update).
const [lists, setLists] = createStore<{ order: QueueEntry[]; finished: JobSummary[] }>({ order: [], finished: [] });
export const order = () => lists.order;
export const finished = () => lists.finished;
// How many finished jobs the History shows: ten, or what this browser's user last chose.
// A convenience of this one viewer, so it is kept in the browser and not in the daemon.
const HISTORY_KEY = "nexus.history";
export const HISTORY_SHORT = 10;
const stored = () => {
  try {
    const n = Number(localStorage.getItem(HISTORY_KEY));
    return Number.isInteger(n) && n >= HISTORY_SHORT && n <= 500 ? n : HISTORY_SHORT;
  } catch {
    return HISTORY_SHORT;
  }
};
export const [historyShown, setHistoryShownRaw] = createSignal(stored());
export const [historyTotal, setHistoryTotal] = createSignal(0);
export function setHistoryShown(n: number) {
  const v = Math.max(HISTORY_SHORT, Math.min(500, n));
  setHistoryShownRaw(v);
  try {
    localStorage.setItem(HISTORY_KEY, String(v));
  } catch {
    /* a browser without storage shows ten every time */
  }
  void refresh().catch(() => undefined);
}
export const [online, setOnline] = createSignal(true);
// seq changes whenever the queue does; views that show one job reload on it.
export const [seq, setSeq] = createSignal(0);
export const [now, setNow] = createSignal(Date.now());
export const [route, setRoute] = createSignal(location.hash);

export function toast(message: string, color: "success" | "error" | "info" = "info") {
  const container = customElements.get("void-toast-container") as any;
  container?.show({ message, color, duration: color === "error" ? 10000 : 5000, dismissable: true });
}

// act runs one action and reports a failure as a toast.
export async function act<T>(what: string, fn: () => Promise<T>): Promise<T | undefined> {
  try {
    const out = await fn();
    await refresh().catch(() => undefined);
    return out;
  } catch (e) {
    const err = e as ApiError;
    toast(`${what}: ${[err.message, ...(err.problems ?? [])].join("; ")}`, "error");
    return undefined;
  }
}

let newest = 0;

export async function refresh() {
  const [q, o, f] = await Promise.all([api.queue(), api.order(), api.finished(historyShown())]);
  // Two loads can be under way at once (an action's own, and the one that follows the
  // queue). An answer older than what is already shown is dropped, or it would put a
  // stale picture over a newer one and leave it there until the next change.
  if (q.seq < newest) return newest;
  newest = q.seq;
  setQueue(q);
  setLists("order", reconcile(o.jobs ?? [], { key: "id" }));
  setLists("finished", reconcile(f.jobs ?? [], { key: "id" }));
  setHistoryTotal(f.total ?? (f.jobs ?? []).length);
  setSeq(q.seq);
  setOnline(true);
  return q.seq;
}

// follow keeps the page current: load everything, then wait on the change endpoint.
export function follow() {
  const stop = new AbortController();
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  (async () => {
    while (!stop.signal.aborted) {
      try {
        const at = await refresh();
        await api.changes(at, stop.signal);
      } catch {
        if (stop.signal.aborted) return;
        setOnline(false);
        await sleep(3000);
      }
    }
  })();
  const tick = setInterval(() => setNow(Date.now()), 1000);
  const onHash = () => setRoute(location.hash);
  window.addEventListener("hashchange", onHash);
  return () => {
    stop.abort();
    clearInterval(tick);
    window.removeEventListener("hashchange", onHash);
  };
}
