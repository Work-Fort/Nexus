import { createSignal } from "solid-js";
import { createStore, reconcile } from "solid-js/store";
import { api, ApiError, type JobSummary, type QueueEntry, type QueueState } from "./api";

export const [queue, setQueue] = createSignal<QueueState | null>(null);
// The job lists are reconciled by id, so a row on the page stays the same element when the
// data is loaded again (a drag in progress, or the keyboard focus, survives an update).
const [lists, setLists] = createStore<{ order: QueueEntry[]; finished: JobSummary[] }>({ order: [], finished: [] });
export const order = () => lists.order;
export const finished = () => lists.finished;
export const [online, setOnline] = createSignal(true);
// seq changes whenever the queue does; views that show one job reload on it.
export const [seq, setSeq] = createSignal(0);
export const [now, setNow] = createSignal(Date.now());
export const [route, setRoute] = createSignal(location.hash);

export function toast(message: string, color: "success" | "error" | "info" = "info") {
  const container = customElements.get("void-toast-container") as any;
  container?.show({ message, color, duration: color === "error" ? 8000 : 3000, dismissable: true });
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

export async function refresh() {
  const [q, o, f] = await Promise.all([api.queue(), api.order(), api.finished()]);
  setQueue(q);
  setLists("order", reconcile(o.jobs ?? [], { key: "id" }));
  setLists("finished", reconcile(f.jobs ?? [], { key: "id" }));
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
