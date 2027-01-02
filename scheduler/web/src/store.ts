import { createSignal, createStore, flush, reconcile } from "solid-js";
import { duration, unitWord } from "./format";
import { api, ApiError, type JobSummary, type PeerList, type QueueEntry, type QueueState } from "./api";
import { viewing } from "./machine";

export const [queue, setQueue] = createSignal<QueueState | null>(null);
// The job lists are reconciled by id, so a row on the page stays the same element when the
// data is loaded again (a drag in progress, or the keyboard focus, survives an update).
const [lists, setLists] = createStore<{ order: QueueEntry[]; finished: JobSummary[] }>({ order: [], finished: [] });
export const order = () => lists.order;
export const finished = () => lists.finished;
// The jobs that run or are paused, as the job list tells them: the queue state names some of them
// without their owner.
export const [active, setActive] = createSignal<JobSummary[]>([]);
// How many finished jobs the History shows: ten, or more on request until the page is loaded again.
export const HISTORY_SHORT = 10;
export const [historyShown, setHistoryShownRaw] = createSignal(HISTORY_SHORT);
export const [historyTotal, setHistoryTotal] = createSignal(0);
export function setHistoryShown(n: number) {
  const v = Math.max(HISTORY_SHORT, Math.min(500, n));
  setHistoryShownRaw(v);
  flush(); // refresh below reads the new length: a write is only read back after a flush
  void refresh().catch(() => undefined);
}
export const [online, setOnline] = createSignal(true);
export interface QueueError {
  status?: number;
  message: string;
}
export const [queueError, setQueueError] = createSignal<QueueError | null>(null);

function recordQueueError(e: unknown) {
  setOnline(false);
  if (e instanceof ApiError) {
    setQueueError({ status: e.status, message: e.message });
    return;
  }
  setQueueError({ message: e instanceof Error && e.message ? e.message : "The daemon cannot be reached." });
}
// The peers of the daemon that serves this page (empty when it has none), read from that
// daemon whichever machine is shown. The selector and the Machines screen show them.
export const [peers, setPeers] = createSignal<PeerList | null>(null);

// readOnly: the page shows a peer through a proxy that refuses writes (peers.allow_write is
// off, or not known yet). No control that changes something is offered then: it could only
// answer 403. The page's own machine is never read-only.
export const readOnly = () => viewing !== "" && peers()?.allow_write !== true;
export async function loadPeers() {
  try {
    setPeers(await api.peers());
  } catch {
    /* an older daemon has no peers route: the page then has one machine */
  }
}
// seq changes whenever the queue does; views that show one job reload on it.
export const [seq, setSeq] = createSignal(0);
export const [now, setNow] = createSignal(Date.now());
export const [route, setRoute] = createSignal(location.hash);

export interface DeepLinkDetail {
  rawRoute?: string;
  serviceRoute?: string;
  path?: string;
  search?: string;
  hash?: string;
}

function extractSubRoute(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    return trimmed.slice(hashIdx + 1).split("?")[0];
  }
  let p = trimmed.split("?")[0];
  p = p.replace(/^\/forts\/[^/]+/, "");
  p = p.replace(/^\/nexus(?=\/|$)/, "");
  return p;
}

// normalizeDeepLinkRoute maps Scope's mount options.route or workfort:deep-link event detail
// (e.g. "/nexus", "/nexus#/jobs", "/nexus/cluster", "/nexus/vms/<id>", "#/job/<id>") to a Nexus hash route.
// Trailing slashes are dropped, so "/nexus/vms/" is "#/vms" and "/nexus/jobs/" is "#/".
export function normalizeDeepLinkRoute(input?: DeepLinkDetail | string): string {
  if (!input) return "#/";
  let candidate = "";
  if (typeof input === "string") {
    candidate = extractSubRoute(input);
  } else {
    candidate = extractSubRoute(input.hash || input.serviceRoute || input.path || input.rawRoute || "");
  }
  const clean = candidate.replace(/^#+/, "");
  const sub = clean === "" || clean === "/" ? "" : clean.startsWith("/") ? clean : `/${clean}`;
  const trimmed = sub.length > 1 ? sub.replace(/\/+$/, "") : sub;
  if (trimmed === "" || trimmed === "/jobs" || trimmed === "/queue") return "#/";
  if (trimmed.startsWith("/jobs/")) return `#/job/${trimmed.slice("/jobs/".length)}`;
  return `#${trimmed}`;
}

// One-shot message-jump parameters a host may pass along: they never stay in the address.
const ONE_SHOT_PARAMS = ["seq", "message_id", "messageId"];

// cleanSearch drops the one-shot parameters from a query string ("" or "?a=b").
export function cleanSearch(search: string): string {
  const params = new URLSearchParams(search);
  for (const k of ONE_SHOT_PARAMS) params.delete(k);
  const out = params.toString();
  return out ? `?${out}` : "";
}

// canonicalRoute maps any route spelling ("", "/", "#", "cluster", "#/vms/x") to "#/" or "#/<subpath>".
export function canonicalRoute(target: string): string {
  const clean = target.replace(/^#+/, "").replace(/^\/+/, "");
  return clean === "" ? "#/" : `#/${clean}`;
}

// routeToUrl is the address for a route: under a Scope fort the route is a path below the
// embedded base (/forts/<fort>/nexus/<subpath>, no hash); standalone it stays a hash route.
export function routeToUrl(hashRoute: string, embeddedBase: string, search: string, pathname = location.pathname): string {
  const route = canonicalRoute(hashRoute);
  if (!embeddedBase) return `${pathname}${search}${route}`;
  const rest = route.slice(2);
  return `${embeddedBase}${rest ? `/${rest}` : ""}${cleanSearch(search)}`;
}

// embeddedBaseFor resolves the address prefix Nexus owns when mounted in Scope: the
// /forts/<fort>/nexus the address is already under, else the given fort's, else "" (hash routes).
export function embeddedBaseFor(pathname: string, fort?: string): string {
  const match = pathname.match(/^(\/forts\/[^/]+\/nexus)(?:\/|$)/);
  if (match) return match[1];
  if (fort) return `/forts/${encodeURIComponent(fort)}/nexus`;
  return "";
}

// The embedded base of the mounted page ("" standalone); set by follow while it runs.
let activeBase = "";

const underBase = (base: string) => location.pathname === base || location.pathname.startsWith(`${base}/`);

// navigate shows another screen and records it in the address (a new history entry, or the
// current one replaced).
export function navigate(target: string, opts?: { replace?: boolean }) {
  const next = canonicalRoute(target);
  const url = routeToUrl(next, activeBase, location.search);
  if (url !== `${location.pathname}${location.search}${location.hash}`) {
    if (opts?.replace) history.replaceState(null, "", url);
    else history.pushState(null, "", url);
  }
  setRoute(next);
}

// notesInFlow keeps the strip of notes in the page's flow. Voidable shows its container as a
// popover, which takes it out of the flow and lays it over the page's head. Only an open dialog
// needs that: a note in the flow would be hidden behind it. Voidable leaves an "inline" container
// where it is, so a note that comes while a dialog is open gives the strip a corner: Voidable then
// moves it into the dialog, where it can be pressed. Once the dialog is gone the strip goes back
// into the flow, with the notes it still shows.
export function notesInFlow(strip: HTMLElement) {
  const raise = strip.showPopover;
  const dialogOpen = () => document.querySelector("void-dialog[open]") !== null;
  const dialogs = new MutationObserver(() => {
    if (dialogOpen()) return;
    dialogs.disconnect();
    strip.setAttribute("placement", "inline");
    if (strip.matches(":popover-open")) strip.hidePopover();
  });
  strip.showPopover = () => {
    if (dialogOpen()) raise.call(strip);
  };
  new MutationObserver(() => {
    if (!strip.querySelector("void-toast") || !dialogOpen()) return;
    strip.setAttribute("placement", "top-right");
    dialogs.observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
  }).observe(strip, { childList: true });
}

export function toast(message: string, color: "success" | "error" | "info" = "info") {
  const container = customElements.get("void-toast-container") as any;
  container?.show({ description: message, color, duration: color === "error" ? 10000 : 5000, dismissable: true });
}

// waitOf finds the resource a job waits for in the queue state: the resource's name and since
// when. Undefined when the job waits for none.
export function waitOf(job: string | undefined): { resource: string; since: string; why: string } | undefined {
  if (!job) return undefined;
  for (const r of queue()?.resources ?? []) {
    const w = r.waiting.find((x) => x.job === job);
    if (w) return { resource: r.name, since: w.since, why: w.why };
  }
  return undefined;
}

// pausingWords says what a pause of the running job waits for. A tool that runs several
// things at once is asked to finish them; the words then say how long that has taken.
export function pausingWords(q: QueueState | null | undefined): string {
  if (!q?.pausing) return "";
  if (q.pausing === "tasks") {
    const waited = q.pausing_since ? duration(Math.max(0, (now() - Date.parse(q.pausing_since)) / 1000)) : "";
    const limit = q.pausing_limit_seconds ? ` · stopped by signal after ${duration(q.pausing_limit_seconds).replace(/ 0 s$/, "")}` : "";
    return `pausing: waiting for running tasks to finish${waited ? ` · ${waited}` : ""}${limit}`;
  }
  if (q.pausing === "step") return "pausing when this step ends";
  return `pausing after the current ${unitWord(q.progress?.report?.unit)}`;
}

// ---------- a newer build of the page ----------
// The daemon writes the build id of the page it serves into index.html, and every queue
// state carries the id it serves now. When they differ, a new version was deployed while
// this page was open: the page loads itself again, once, at a moment when nothing typed
// can be lost. If the id still differs after that reload, it says so and stops: no loop.
export const ownBuild = document.querySelector('meta[name="nexus-ui-build"]')?.getAttribute("content") ?? "";
// "": nothing new. Otherwise why the page has not reloaded by itself: "busy" (a dialog
// or typed text is open; it reloads when that is gone) or "stuck" (it reloaded already).
export const [newBuild, setNewBuild] = createSignal<"" | "busy" | "stuck">("");
// The build a page reloaded itself for, kept in the address because it must outlive the reload.
// It leaves the address once the page is that build.
const RELOADED_FOR = "_reloaded";

// Set only by the page that Nexus has to itself (index.tsx). Mounted in a host, Nexus never
// reloads: the page is the host's, which watches for new builds and reads data-wf-busy.
let isBusy: (() => boolean) | undefined;
export function reloadOnNewBuild(busy: () => boolean) {
  isBusy = busy;
}

let waiting: ReturnType<typeof setInterval> | undefined;
function checkBuild(serving: string | undefined) {
  if (!isBusy) return;
  const busy = isBusy;
  if (!serving || !ownBuild || serving === ownBuild) {
    if (serving && serving === ownBuild) {
      if (newBuild() !== "") setNewBuild("");
      const url = new URL(location.href);
      if (url.searchParams.has(RELOADED_FOR)) {
        url.searchParams.delete(RELOADED_FOR);
        history.replaceState(history.state, "", url);
      }
    }
    return;
  }
  if (new URLSearchParams(location.search).get(RELOADED_FOR) === serving) return void setNewBuild("stuck");
  const go = () => {
    if (busy()) return false;
    const url = new URL(location.href); // the rest of the address, with its #/route, stays
    url.searchParams.set(RELOADED_FOR, serving);
    location.replace(url);
    return true;
  };
  if (go()) return;
  setNewBuild("busy");
  waiting ??= setInterval(() => {
    if (go()) clearInterval(waiting);
  }, 500);
}

export function reloadNow() {
  location.reload();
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
let newestLists = 0;
// false until the pending order and the history have been loaded once: the page shows the
// queue as soon as the queue state is in, and these two panels say "loading" until then.
export const [listsReady, setListsReady] = createSignal(false);

// refresh loads the queue state, the pending order and the history at once. The page is
// painted from the queue state alone, as soon as it arrives; the two lists fill in when they
// are in and never hold the first paint back. The returned promise ends when all three are in.
export async function refresh() {
  const limit = historyShown();
  const ordered = api.order();
  const done = api.finished(limit);
  api.active().then((r) => setActive(r.jobs ?? []), () => undefined); // an extra: nothing waits for it
  ordered.catch(() => undefined); // an unread failure is reported by the await below
  done.catch(() => undefined);
  const q = await api.queue();
  // Two loads can be under way at once (an action's own, and the one that follows the
  // queue). An answer older than what is already shown is dropped, or it would put a
  // stale picture over a newer one and leave it there until the next change.
  const current = q.seq >= newest;
  if (current) {
    newest = q.seq;
    // a peer serves its own build of the page, not the one this page runs: nothing to compare
    if (!viewing) checkBuild(q.ui_build);
    setQueue(q);
    setSeq(q.seq);
    setQueueError(null);
    setOnline(true);
  }
  const [o, f] = await Promise.all([ordered, done]);
  if (q.seq >= newestLists) {
    newestLists = q.seq;
    setLists((l) => {
      reconcile(o.jobs ?? [], "id")(l.order);
      reconcile(f.jobs ?? [], "id")(l.finished);
    });
    setHistoryTotal(f.total ?? (f.jobs ?? []).length);
    setListsReady(true);
  }
  return Math.max(q.seq, newest);
}

export async function retryNow(): Promise<void> {
  try {
    await refresh();
    void loadPeers();
  } catch (e) {
    recordQueueError(e);
  }
}

// follow keeps the page current: load everything, then wait on the change endpoint. The wait
// is a long poll that holds one connection (a browser allows six to one address, shared by
// all its tabs). A tab that is not shown therefore lets go of it, and loads everything again
// when it is shown, so tabs left open in the background do not use the connections up.
export function follow(initialRoute?: string, embeddedBase = "") {
  const stop = new AbortController();
  let poll: AbortController | null = null;
  activeBase = embeddedBase;
  const ours = embeddedBase !== "" && underBase(embeddedBase);
  let first = "";
  if (initialRoute) first = normalizeDeepLinkRoute(initialRoute);
  else if (embeddedBase) first = normalizeDeepLinkRoute(location.hash || (ours ? location.pathname : ""));
  else first = location.hash;
  setRoute(first);
  // A legacy hash route under the base (/forts/<fort>/nexus#/cluster) becomes its path form in
  // place (no new history entry), and one-shot jump parameters leave the address.
  if (ours && (location.hash || cleanSearch(location.search) !== location.search)) {
    history.replaceState(history.state, "", routeToUrl(first, embeddedBase, location.search));
  }
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  const shown = () =>
    new Promise<void>((done) => {
      const on = () => {
        if (!document.hidden) {
          document.removeEventListener("visibilitychange", on);
          done();
        }
      };
      document.addEventListener("visibilitychange", on);
    });
  const onVisibility = () => document.hidden && poll?.abort();
  document.addEventListener("visibilitychange", onVisibility);
  (async () => {
    while (!stop.signal.aborted) {
      poll = null;
      try {
        if (document.hidden) await Promise.race([shown(), new Promise((r) => stop.signal.addEventListener("abort", r))]);
        if (stop.signal.aborted) return;
        const at = await refresh();
        if (document.hidden) continue;
        poll = new AbortController();
        const cancel = () => poll?.abort();
        stop.signal.addEventListener("abort", cancel);
        try {
          await api.changes(at, poll.signal);
        } finally {
          stop.signal.removeEventListener("abort", cancel);
        }
      } catch (e) {
        if (stop.signal.aborted) return;
        if (poll?.signal.aborted) continue; // the tab was hidden: wait until it is shown
        recordQueueError(e);
        await sleep(3000);
      }
    }
  })();
  const tick = setInterval(() => setNow(Date.now()), 1000);
  const onHash = () => {
    if (!embeddedBase) {
      setRoute(location.hash);
      return;
    }
    // The host went to another of its pages (e.g. Back to its chat): not ours to follow.
    if (!underBase(embeddedBase)) return;
    setRoute(normalizeDeepLinkRoute(location.hash || location.pathname));
  };
  const onDeepLink = (e: Event) => {
    const detail = (e as CustomEvent<DeepLinkDetail | string | undefined>).detail;
    if (detail !== undefined) {
      setRoute(normalizeDeepLinkRoute(detail));
    }
  };
  window.addEventListener("hashchange", onHash);
  window.addEventListener("popstate", onHash);
  window.addEventListener("workfort:deep-link", onDeepLink);
  return () => {
    stop.abort();
    clearInterval(tick);
    window.removeEventListener("hashchange", onHash);
    window.removeEventListener("popstate", onHash);
    window.removeEventListener("workfort:deep-link", onDeepLink);
    document.removeEventListener("visibilitychange", onVisibility);
    if (activeBase === embeddedBase) activeBase = "";
  };
}
