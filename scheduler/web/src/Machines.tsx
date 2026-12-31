import { For, Show, createEffect, createSignal, onSettled, createStore, reconcile } from "solid-js";
import { api, type MemoryClaims, type PeerRow, type QueueState } from "./api";
import { gibWords, memoryWords } from "./format";
import { viewing, switchMachine } from "./machine";
import { loadPeers, peers, queue } from "./store";
import { MachineStatus } from "./MachineStatus";
import { PageHead, listen } from "./ui";

// One machine as the overview shows it: this daemon's own queue, or a peer's as that peer
// answered this daemon a moment ago.
interface Card {
  key: string; // "" for this machine, otherwise the peer's name
  name: string;
  up: boolean;
  why: string;
  queue: string; // idle, running, paused, halted
  job: string;
  pending: number;
  reservedFor: string;
  version: string;
  labels: [string, string][];
  builds: number;
  memory?: MemoryClaims;
}

const pairs = (l?: Record<string, string>): [string, string][] => Object.entries(l ?? {}).sort(([a], [b]) => (a < b ? -1 : 1));

const own = (name: string, q: QueueState): Card => ({
  key: "",
  name,
  up: true,
  why: "",
  queue: q.halted ? "halted" : q.paused ? "paused" : q.current_job ? "running" : "idle",
  job: q.current_job ? q.current_job + (q.current_step ? " / " + q.current_step : "") : "",
  pending: q.counts?.pending ?? 0,
  reservedFor: q.reservation?.owner ?? "",
  version: q.version ?? "",
  labels: pairs(q.labels),
  builds: (q.builds ?? []).length,
  memory: q.memory,
});

const peer = (p: PeerRow): Card => ({
  key: p.name,
  name: p.name,
  up: p.health === "up",
  why: p.health.replace(/^down: /, ""),
  queue: p.queue ?? "",
  job: p.job ?? "",
  pending: p.pending,
  reservedFor: p.reserved_for ?? "",
  version: p.version ?? "",
  labels: pairs(p.labels),
  builds: p.builds ?? 0,
  memory: p.memory,
});

// Machines: every machine this daemon knows, in one place. A card says what the machine is
// doing; "Show this machine" loads the page for it (the selector in the menu does the same).
export function Machines() {
  const [self, setSelf] = createSignal<Card | null>(null);
  const load = async () => {
    await loadPeers();
    try {
      const q = await api.ownQueue();
      setSelf(own(peers()?.self || q.machine || "this machine", q));
    } catch {
      /* the page's own banner says the daemon cannot be reached */
    }
  };
  onSettled(() => {
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  });
  // The cards are reconciled by key, so the poll keeps each card's element (a click on "Show this
  // machine" is not lost to the reload that replaces it).
  const [shown, setShown] = createStore<{ cards: Card[] }>({ cards: [] });
  createEffect(
    () => [...(self() ? [self()!] : []), ...(peers()?.peers ?? []).map(peer)],
    (cards) => setShown((d) => void reconcile(cards, "key")(d.cards)),
  );
  const cards = () => shown.cards;
  return (
    <>
      <PageHead crumb="Machines" title="Machines">
        <span class="ls-muted ls-small" data-field="machines-note">
          Read through this daemon: <span class="ls-name">{peers()?.self || location.host}</span>
        </span>
        <Show when={!peers()?.peers.length && pairs(queue()?.labels).length > 0}>
          <span class="ls-mono ls-small ls-muted" data-field="machine-labels" title="machine.labels of this daemon">
            {pairs(queue()?.labels)
              .map(([k, v]) => `${k}=${v}`)
              .join(" ")}
          </span>
        </Show>
      </PageHead>
      <Show
        when={(peers()?.peers.length ?? 0) > 0}
      >
        <div class="ls-resources" data-field="machines">
          <For each={cards()}>
            {(c) => (
              <section class="ls-resource ls-machine-card" data-card="machine" data-machine={c.name} data-status={c.up ? "up" : "down"} data-current={c.key === viewing ? "true" : undefined} aria-label={`Machine ${c.name}`}>
                <header class="ls-resource-head">
                  <h3 class="ls-name">{c.name}</h3>
                  <span class="ls-grow" />
                  <span class="ls-state" data-state={!c.up ? "failed" : c.queue === "halted" ? "failed" : c.queue === "paused" ? "paused" : c.queue === "running" ? "running" : "ready"} data-field="machine-state">
                    <i class="ls-dot" />
                    {c.up ? c.queue : "down"}
                  </span>
                </header>
                <Show when={c.labels.length > 0}>
                  <ul class="ls-mlabels" data-field="machine-labels" aria-label="Labels">
                    <For each={c.labels}>
                      {([k, v]) => (
                        <li class="ls-mlabel ls-mono" data-label={k}>
                          {k}={v}
                        </li>
                      )}
                    </For>
                  </ul>
                </Show>
                <Show when={c.up} fallback={<p class="ls-muted ls-small" data-field="machine-down">{c.why}</p>}>
                  <dl class="ls-resource-facts">
                    <dt>Running</dt>
                    <dd class="ls-name ls-small" data-field="machine-job">
                      {c.job || <span class="ls-muted">nothing</span>}
                    </dd>
                    <dt>Pending</dt>
                    <dd class="ls-num" data-field="machine-pending">
                      {c.pending}
                    </dd>
                    <Show when={c.builds > 0}>
                      <dt>Builds</dt>
                      <dd class="ls-num" data-field="machine-builds">
                        {c.builds} running
                      </dd>
                    </Show>
                    <Show when={c.memory}>
                      {(m) => (
                        <>
                          <dt>Memory</dt>
                          <dd class="ls-num ls-small" data-field="machine-memory" title={memoryWords(m())}>
                            {gibWords(m().main_gib + m().builds_gib + m().kept_gib)} of {gibWords(m().usable_gib)} GiB claimed
                          </dd>
                        </>
                      )}
                    </Show>
                    <Show when={c.reservedFor}>
                      <dt>Reserved</dt>
                      <dd data-field="machine-reserved">main lane for {c.reservedFor}</dd>
                    </Show>
                    <Show when={c.version}>
                      <dt>Version</dt>
                      <dd class="ls-mono ls-small">{c.version}</dd>
                    </Show>
                  </dl>
                </Show>
                <div class="ls-row">
                  <Show
                    when={c.key !== viewing}
                    fallback={
                      <span class="ls-muted ls-small" data-field="machine-shown">
                        shown now
                      </span>
                    }
                  >
                    <void-button data-action="show-machine" size="sm" disabled={!c.up} ref={listen("void-click", () => switchMachine(c.key))}>
                      Show this machine
                    </void-button>
                  </Show>
                </div>
              </section>
            )}
          </For>
        </div>
      </Show>
      <MachineStatus />
    </>
  );
}
