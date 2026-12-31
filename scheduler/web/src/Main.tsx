// The Jobs screen: what the machine has room for, the jobs in three lists, and the chosen job
// beside them. On a phone the chosen job takes the whole screen.
import { For, Show, createMemo, createSignal, flush, onSettled } from "solid-js";
import { api } from "./api";
import { Banner, PeerBanner } from "./Banner";
import { claimedFraction, gibWords } from "./format";
import { JobPane } from "./JobPane";
import { matches, queuedRows, recentRows, runningRows, sub, type JobRow, type JobTab } from "./jobs";
import { QueueLoading } from "./MachineStatus";
import { ReservationBanner, ReserveForm, setReserveOpen } from "./Reserve";
import { act, historyShown, historyTotal, listsReady, navigate, queue, readOnly, setHistoryShown, toast } from "./store";
import { Bar, RowMenu, RowMenuItem, State, listen } from "./ui";

const TABS: JobTab[] = ["running", "queued", "recent"];
const TAB_WORDS: Record<JobTab, string> = { running: "Running", queued: "Queued", recent: "Recent jobs" };
const EMPTY: Record<JobTab, [string, string]> = {
  running: ["No active jobs", "Jobs you submit appear here while they run."],
  queued: ["No queued jobs", "Jobs waiting for a slot appear here."],
  recent: ["No recent jobs", "Finished and failed jobs appear here."],
};

export function Main() {
  const [tab, setTab] = createSignal<JobTab>("running");
  const [search, setSearch] = createSignal("");
  const [chosen, setChosen] = createSignal<Partial<Record<JobTab, string>>>({});
  const narrowScreen = window.matchMedia("(max-width: 760px)");
  const [narrow, setNarrow] = createSignal(narrowScreen.matches);
  let root: HTMLDivElement | undefined;
  onSettled(() => {
    const change = () => setNarrow(narrowScreen.matches);
    narrowScreen.addEventListener("change", change);
    return () => narrowScreen.removeEventListener("change", change);
  });
  const all = createMemo<Record<JobTab, JobRow[]>>(() => ({ running: runningRows(), queued: queuedRows(), recent: recentRows() }));
  const listed = createMemo(() => all()[tab()].filter((r) => matches(r, search().trim().toLowerCase())));
  // the chosen job, else, where there is room beside the list, the first
  const shown = createMemo(() => listed().find((r) => r.id === chosen()[tab()]) ?? (narrow() ? undefined : listed()[0]));
  const alone = () => narrow() && !!shown(); // a phone shows the job and nothing else
  const choose = (id: string | undefined) => {
    const from = shown()?.id;
    setChosen((c) => ({ ...c, [tab()]: id }));
    if (!narrow()) return;
    flush();
    // the pressed button goes away with its view: the focus moves to the new one
    root?.querySelector<HTMLElement>(id ? "[data-action='jobs-back']" : `[data-job-row="${CSS.escape(from ?? "")}"]`)?.focus();
    if (id) root?.scrollIntoView();
  };
  const ready = (t: JobTab) => t === "running" || listsReady();
  const empty = () => (
    <div class="ls-jobs-empty" data-field="jobs-empty">
      <Show when={all()[tab()].length === 0} fallback={<p class="ls-jobs-empty-title">No matching jobs</p>}>
        <p class="ls-jobs-empty-title">{EMPTY[tab()][0]}</p>
        <p class="ls-small ls-muted">{EMPTY[tab()][1]}</p>
      </Show>
    </div>
  );

  return (
    <div class="ls-jobs" ref={(el: HTMLDivElement) => (root = el)}>
      <Show when={!alone()}>
        <header class="ls-jobs-head">
          <h1>Jobs</h1>
          <input type="search" placeholder="Search" aria-label="Search" data-field="jobs-search" value={search()} onInput={(e) => setSearch(e.currentTarget.value)} />
          <span class="ls-grow" />
          <Show when={!readOnly()}>
            <void-button variant="filled" data-action="submit-a-job" ref={listen("void-click", () => navigate("#/submit"))}>
              Submit a job
            </void-button>
            <RowMenu action="queue-menu">
              <Show
                when={queue()?.paused}
                fallback={
                  <RowMenuItem action="pause-queue" onSelect={() => void act("Pause", api.pause)}>
                    Pause queue
                  </RowMenuItem>
                }
              >
                <RowMenuItem action="resume-queue" onSelect={() => void act("Resume", api.resume)}>
                  Resume queue
                </RowMenuItem>
              </Show>
              <Show when={queue() && !queue()!.no_model_server && !queue()!.reservation}>
                <RowMenuItem action="reserve" onSelect={() => setReserveOpen(true)}>
                  Reserve main lane
                </RowMenuItem>
              </Show>
            </RowMenu>
          </Show>
        </header>
        <PeerBanner />
      </Show>
      <Show when={queue()} fallback={<QueueLoading />}>
        <Show when={!alone()}>
          <QueueBanner />
          <Show when={!readOnly()}>
            <ReserveForm />
          </Show>
          <ReservationBanner />
          <Capacity />
        </Show>
        <div class="ls-jobs-split" data-alone={alone() ? "" : undefined}>
          <Show when={!alone()}>
            <void-tabs
              class="ls-jobs-side"
              value={tab()}
              ref={listen("void-change", (e: CustomEvent<{ value: string }>) => {
                if ((TABS as string[]).includes(e.detail.value)) setTab(e.detail.value as JobTab);
              })}
            >
              <void-tabs-list aria-label="Jobs">
                <For each={TABS}>
                  {(t) => (
                    <void-tabs-trigger value={t}>
                      {TAB_WORDS[t]}
                      <Show when={t !== "recent" && all()[t].length > 0}>
                        {" "}
                        <span class="ls-num ls-muted" data-field={`count-${t}`}>
                          {all()[t].length}
                        </span>
                      </Show>
                    </void-tabs-trigger>
                  )}
                </For>
              </void-tabs-list>
              <For each={TABS}>
                {(t) => (
                  <void-tabs-content value={t}>
                    <Show when={tab() === t}>
                      <Show when={ready(t)} fallback={<void-spinner label="Loading the jobs" />}>
                        <Show when={listed().length > 0} fallback={<Show when={narrow()}>{empty()}</Show>}>
                          <div role="list" class="ls-jobs-list" data-field="jobs-list">
                            <For each={listed()} keyed={(r) => r.id}>
                              {(r) => <Row row={r()} shown={shown()?.id === r().id} onShow={() => choose(r().id)} />}
                            </For>
                          </div>
                          <Show when={t === "recent" && historyTotal() > all().recent.length}>
                            <div class="ls-jobs-more">
                              <void-button size="sm" variant="outline" data-action="show-more-jobs" ref={listen("void-click", () => setHistoryShown(historyShown() + 20))}>
                                Show more
                              </void-button>
                            </div>
                          </Show>
                        </Show>
                      </Show>
                    </Show>
                  </void-tabs-content>
                )}
              </For>
            </void-tabs>
          </Show>
          <Show when={!narrow() || shown()}>
            <div class="ls-jobs-detail">
              {/* keyed by id: a reload brings a new row for the same job, and its log goes on */}
              <For each={shown() ? [shown()!] : []} keyed={(r) => `${r.tab} ${r.id}`} fallback={<Show when={ready(tab())}>{empty()}</Show>}>
                {(r) => <JobPane row={r()} onBack={narrow() ? () => choose(undefined) : undefined} />}
              </For>
            </div>
          </Show>
        </div>
      </Show>
    </div>
  );
}

function Row(props: { row: JobRow; shown: boolean; onShow: () => void }) {
  return (
    <div role="listitem">
      <button type="button" class="ls-job-row" data-job-row={props.row.id} aria-current={props.shown ? "true" : undefined} onClick={() => props.onShow()}>
        <span class="ls-job-row-name">{props.row.id}</span>
        <Show when={props.row.ended} fallback={<span class="ls-small ls-muted ls-num" data-field="row-aside">{props.row.aside}</span>}>
          <span class="ls-small">
            <State state={props.row.state} />
          </span>
        </Show>
        <span class="ls-small ls-muted ls-job-row-sub">{sub(props.row)}</span>
        <Show when={props.row.tab === "running"}>
          <Bar value={props.row.progress?.fraction} label={`Progress of ${props.row.id}`} text={props.row.aside} />
        </Show>
      </button>
    </div>
  );
}

// QueueBanner says that the queue starts nothing, and offers to go on.
function QueueBanner() {
  const q = queue;
  const clear = async () => {
    const res = await act("Clear the halt", api.unhalt);
    if (res) toast(res.message ? `Halt cleared: ${res.message}` : "Halt cleared", "success");
  };
  return (
    <Show
      when={q()?.halted}
      fallback={
        <Show when={q()?.paused}>
          <Banner
            card="queue-paused"
            state="cancelled"
            title="Queue paused"
            action={
              <Show when={!readOnly()}>
                <void-button size="sm" variant="outline" data-action="resume-queue-banner" ref={listen("void-click", () => void act("Resume", api.resume))}>
                  Resume
                </void-button>
              </Show>
            }
          >
            Running jobs will finish. Queued jobs wait until you resume.
          </Banner>
        </Show>
      }
    >
      <Banner
        card="queue-halted"
        state="failed"
        title="Queue halted"
        action={
          <Show when={!readOnly()}>
            <void-button size="sm" variant="outline" data-action="clear-the-halt" ref={listen("void-click", () => void clear())}>
              Clear the halt
            </void-button>
          </Show>
        }
      >
        The queue stopped due to an error. Review the details below before resuming.{" "}
        <span class="ls-mono ls-break" data-field="halt-reason">
          {[q()?.halted, q()?.halted_detail].filter(Boolean).join(": ")}
        </span>
      </Banner>
    </Show>
  );
}

// Capacity: how much of the machine is taken.
function Capacity() {
  const q = queue;
  const slots = (n: number) => (n === 1 ? "slot" : "slots");
  const serverWords = () => {
    const s = q()!;
    if (s.engine) return s.engine.name;
    if (s.server_stopped) return "Stopped";
    return s.installed === "state" ? (s.installed_state ?? "") : s.installed === "foreign" ? "Changed outside Nexus" : s.installed === "variant" ? "Variant" : s.installed === "baseline" ? "Baseline" : "Unknown";
  };
  const meter = (card: string, label: string, used: string, of: string, value: number) => (
    <div class="ls-meter" data-card={card}>
      <span class="ls-muted">{label}</span>
      <span class="ls-num">
        <strong>{used}</strong> <span class="ls-muted">of {of}</span>
      </span>
      <Bar value={value} label={label} text={`${used} of ${of}`} />
    </div>
  );
  return (
    <div class="ls-capacity" data-field="capacity">
      <Show when={q()?.memory}>{(m) => <>{meter("cap-memory", "Memory claimed", gibWords(m().main_gib + m().builds_gib + m().kept_gib), `${gibWords(m().usable_gib)} GiB`, claimedFraction(m()))}</>}</Show>
      <Show when={q()?.build_slots}>
        {(n) => <>{meter("cap-builds", "Builds", String((q()?.builds ?? []).length), `${n()} ${slots(n())}`, (q()?.builds ?? []).length / n())}</>}
      </Show>
      <Show when={q()?.background_slots}>
        {(n) => <>{meter("cap-background", "Background", String((q()?.background ?? []).length), `${n()} ${slots(n())}`, (q()?.background ?? []).length / n())}</>}
      </Show>
      <Show when={!q()?.no_model_server}>
        <div class="ls-meter" data-card="cap-server">
          <span class="ls-muted">Model server</span>
          <a href="#/machines" class="ls-break">
            {serverWords()}
          </a>
        </div>
      </Show>
    </div>
  );
}
