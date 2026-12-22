import { For, Show, createEffect, createSignal } from "solid-js";
import { api, type ClusterEntry, type ClusterHold, type ClusterLink, type ClusterPair, type MemberStatus, type QueueEntry } from "./api";
import { memberJobHref, viewing } from "./machine";
import { PauseControls, ReleaseServer, resumePaused } from "./Pause";
import { DiskLine } from "./Disk";
import { ReservationBanner, ReserveButton, ReserveForm, hhmm, reservedFor } from "./Reserve";
import { Resources } from "./Resources";
import { HISTORY_SHORT, pausingWords as pausingNow, act, finished, historyShown, historyTotal, listsReady, navigate, now, order, peers, queue, queueError, readOnly, retryNow, seq, setHistoryShown, toast, waitOf } from "./store";
import { about, claimedFraction, clock, duration, gibWords, heldWords, memoryWords, engineStopWords, gpuWords, pausePendingWords, progressWords, relative, resourceYieldWords, startWaitWords, waitingWords, workerWords, yieldWords } from "./format";
import { Bar, Config, ConfigDisclosure, Empty, Icons, FixedBadge, KindBadge, PageHead, Panel, Rel, StallBadge, State, listen } from "./ui";

const jobHref = (id: string) => "#/job/" + encodeURIComponent(id);

// A queue with a job on an engine changes the model server for it (Gufo stops and the engine starts), so "Gufo restarts" would mislead.
const engineAhead = () => order().some((j) => typeof j.server_spec === "object" && !!j.server_spec.engine);
const serverWord = () => (engineAhead() ? "server" : "Gufo");
const serverChange = () => (engineAhead() ? { one: "change", many: "changes" } : { one: "restart", many: "restarts" });

// Loading stands in a panel whose list is on its way: the page is already there, so only
// this part says that it is still coming.
function Loading(props: { what: string }) {
  return (
    <p class="ls-loading ls-muted ls-small" role="status" data-field="loading">
      Loading {props.what}…
    </p>
  );
}

// The top of the page: one headline that says what the machine is doing, the running job's
// steps as a strip, then a row of key figures.
function Now() {
  const q = queue;
  const state = () => (q()?.halted ? "halted" : q()?.paused ? "paused" : q()?.current_job ? "running" : "idle");
  const counts = () => q()?.counts ?? {};
  const finishedCount = () => (counts().done ?? 0) + (counts().failed ?? 0) + (counts().cancelled ?? 0);
  const elapsed = () => (q()?.current_since ? Math.max(0, (now() - Date.parse(q()!.current_since!)) / 1000) : undefined);
  const restarts = () => order().filter((j) => j.restart_before).length;
  // how far the memory reading is above the floor, for the slim bar: full at 4 times the floor
  const headroom = () => {
    const mem = q()?.mem_available_gib;
    const floor = q()?.min_mem_available_gib || 0;
    return mem === undefined || floor <= 0 ? 0 : Math.max(0, Math.min(100, ((mem - floor) / (3 * floor)) * 100));
  };
  // the running job's steps, for the strip: read again whenever the queue changes
  const [steps, setSteps] = createSignal<{ name: string; state: string }[]>([]);
  createEffect(
    () => [q()?.current_job, seq()] as const,
    ([id]) => {
      void (async () => {
        if (!id) return void setSteps([]);
        try {
          const j = await api.job(id);
          const ran = j.run.steps ?? [];
          setSteps(
            (j.spec.steps as unknown[]).map((_, i) => ({
              name: ran[i]?.name ?? `step ${i + 1}`,
              state: ran[i]?.outcome || "waiting",
            })),
          );
        } catch {
          /* the strip is an extra; the headline does not depend on it */
        }
      })();
    },
  );
  const stepNo = () => {
    const i = steps().findIndex((s) => s.state === "running");
    return i >= 0 ? `step ${i + 1} of ${steps().length}` : "";
  };
  const mainOnlyHalt = () => !!q()?.halted && q()?.held_lanes?.length === 1 && q()!.held_lanes![0] === "main";
  const held = () => (!q()?.halted && !q()?.paused ? q()?.held_by : undefined);
  // a state is what the machine serves while the queue has no experiment; it has no end
  const serving = () => (q()?.installed === "state" && !q()?.halted ? q()?.installed_state : undefined);
  const headline = () => (state() === "halted" ? "Halted" : state() === "paused" ? "Paused" : held() ? "Main lane held" : serving() ? "Serving" : "Idle");
  const pausingWords = () => pausingNow(q());
  // pending jobs of other owners wait for the reservation of the main lane
  const reservedWaits = () => !!q()?.reservation && order().some((j) => reservedFor(j.owner, "main"));
  // the second half of the headline sentence
  // jobs that will run: the pending ones and those that wait for their turn to resume
  // the main lane's: not the background jobs, the builds, or a cluster head's jobs to place
  const waitingCount = () => (counts().pending ?? 0) - (q()?.background_pending ?? 0) - (q()?.builds_pending ?? 0) - (q()?.cluster?.unplaced.length ?? 0) + (q()?.resuming ?? 0);
  const haltWords: Record<string, string> = { foreign_unit: "the Gufo unit was changed by someone else" };
  const detail = () => {
    if (q()?.halted) return haltWords[q()!.halted!] ?? q()!.halted!;
    if (q()?.paused) return `${waitingCount()} waiting${q()?.resuming ? ` (${q()!.resuming} resuming)` : ""}`;
    if (held()) return "";
    if (serving()) return serving()!;
    // a unit someone else changed is headline news only when a job is about to run on it
    if (q()?.installed === "foreign") return (counts().pending ?? 0) > 0 ? "the Gufo unit was changed outside nexus" : "";
    return q()?.installed === "variant" ? "a variant is installed" : q()?.installed === "baseline" ? "baseline installed" : "";
  };
  // the running job in words: the same information its bar shows
  const jobWords = () => {
    const p = q()?.progress;
    if (!p) return "";
    const parts: string[] = [];
    if (p.step > 0) parts.push(`step ${p.step} of ${p.steps}`);
    if (p.report) parts.push(progressWords(p.report));
    if (p.eta_seconds !== undefined) parts.push(`${about(p.eta_seconds)} left`);
    else if (p.step_eta_seconds !== undefined) parts.push(`${about(p.step_eta_seconds)} left in this step`);
    return parts.join(" · ");
  };
  // how full the segment of step i is: 1 when done, the tool's fraction for the current one
  const stepFill = (i: number, st: string) => {
    const p = q()?.progress;
    if (st === "running") return p && p.step === i + 1 && p.report ? p.report.done / p.report.total : undefined;
    return st === "waiting" ? 0 : 1;
  };
  const runWords = () => {
    const r = q()?.run;
    if (!r) return "";
    const jobs = `${r.finished} of ${r.total} ${r.total === 1 ? "job" : "jobs"}`;
    if (q()?.halted) return `${jobs} · halted`;
    if (q()?.paused) return `${jobs} · paused`;
    if (q()?.held_by && !q()?.current_job) return `${jobs} · waiting for the paused job`;
    return r.eta_seconds !== undefined ? `${jobs} · ${about(r.eta_seconds)} left` : `${jobs} · no estimate yet`;
  };
  return (
    <>
      <section class="ls-status" data-state={state()} aria-label="What the machine is doing now">
        <div class="ls-status-top" data-card="queue">
          <span class="ls-label ls-state" data-state={state() === "idle" ? (held() ? "cancelled" : "done") : state() === "paused" ? "cancelled" : state() === "halted" ? "failed" : "running"}>
            <i class="ls-dot" />
            <span data-field="state">{state() === "idle" && held() ? "job paused" : state() === "idle" && serving() ? "serving" : state()}</span>
          </span>
          <span class="ls-grow" />
          <label class="ls-inline ls-write">
            <span class="ls-label">Paused</span>
            <void-switch
              data-busy-ignore
              checked={!!q()?.paused}
              color="warning"
              aria-label="Paused"
              ref={listen("void-change", async (e: CustomEvent<{ checked: boolean }>) => {
                const el = e.currentTarget as HTMLElement & { checked: boolean };
                await act(e.detail.checked ? "Pause" : "Resume", e.detail.checked ? api.pause : api.resume);
                el.checked = !!q()?.paused; // show what the daemon says, also when the call failed
              })}
            />
          </label>
          <ReserveButton />
          <Show when={q()?.paused && !q()?.halted}>
            <p class="ls-muted ls-small ls-wide">The runner finishes the job it is working on, restores the baseline Gufo and waits.</p>
          </Show>
        </div>
        <ReserveForm />

        <div class="ls-status-main" data-card="running">
          <Show
            when={q()?.current_job}
            fallback={
              <div>
                <p class="ls-headline">
                  {headline()}
                  <Show when={held() && state() === "idle"}>
                    <span data-field="held-by">
                      {" by paused job "}
                      <a href={jobHref(held()!)}>{held()}</a>
                    </span>
                  </Show>
                  <Show when={detail()}>
                    <span class="ls-headline-sub"> · {detail()}</span>
                  </Show>
                  <Show when={serving() && state() === "idle" && !held() && q()?.installed_state_since}>
                    <span class="ls-headline-sub ls-headline-since" data-field="serving-since">
                      {" · since "}
                      <time datetime={q()?.installed_state_since} title={q()?.installed_state_since}>
                        {relative(q()?.installed_state_since, now()).replace(/ ago$/, "")}
                      </time>
                    </span>
                  </Show>
                </p>
                <p class="ls-muted">
                  Nothing is running.{" "}
                  {q()?.halted
                    ? mainOnlyHalt()
                      ? "No main-lane job runs until the halt is cleared; background jobs and builds go on. Look at the test machine first."
                      : "No job runs until the halt is cleared. Look at the test machine first."
                    : q()?.paused
                      ? "Pending jobs wait until the queue is resumed."
                      : held()
                        ? "The variant stays installed and pending jobs wait: resume-job continues the paused job, cancel releases the lane. pause-job --yield lets other jobs run."
                        : reservedWaits()
                          ? `Pending jobs wait: main lane reserved for ${q()!.reservation!.owner} until ${hhmm(q()!.reservation!.ends_at)}. Its jobs start by themselves.`
                          : serving()
                          ? "It stays until a job is queued. The next pending job starts by itself and takes the machine."
                          : "The next pending job starts by itself."}
                </p>
                <Show when={q()?.halted}>
                  <p class="ls-halt-action" data-card="halt">
                    <void-button data-action="clear-the-halt" color="error" variant="filled" size="sm" ref={listen("void-click", async () => {
                      const res = await act("Clear the halt", api.unhalt);
                      if (res) toast(res.message ? `Halt cleared: ${res.message}` : "Halt cleared", "success");
                    })}>
                      Clear the halt
                    </void-button>
                    <span class="ls-muted ls-small ls-halt-fact">
                      error code <span class="ls-mono">{q()?.halted}</span>
                    </span>
                    <Show when={q()?.held_lanes?.length}>
                      <span class="ls-muted ls-small ls-halt-fact" data-field="held-lanes">
                        {"held: "}
                        {q()!.held_lanes!.join(", ")}
                      </span>
                    </Show>
                  </p>
                  <Show when={q()?.halted_detail}>
                    <p class="ls-small" data-field="halt-detail">
                      {q()?.halted_detail}
                    </p>
                  </Show>
                  <Show when={q()?.halted === "engine_stop_failed"}>
                    <p class="ls-muted ls-small" data-field="halt-help">
                      Gufo was not started: an engine's container is still on the test machine and would share its memory. Clearing the halt stops and removes the container first; if it
                      cannot be removed the queue halts again.
                    </p>
                  </Show>
                </Show>
              </div>
            }
          >
            <div class="ls-status-job">
              <p class="ls-headline">
                <span class="ls-headline-sub">Running </span>
                <a href={jobHref(q()!.current_job!)}>{q()!.current_job}</a>
              </p>
              <Show when={q()?.lease}>
                {(l) => (
                  <p class="ls-lease" data-card="lease" data-up={l().up ? "true" : "false"}>
                    <void-badge color={l().up ? "success" : "info"} variant="outline" data-field="lease-state">
                      {l().up ? "worker up" : "starting the worker"}
                    </void-badge>{" "}
                    <span data-field="lease-words">
                      Holding this machine's lane for the worker of <span class="ls-mono">{l().holder}</span>. It ends when that job releases it, or when its heartbeat stops.
                    </span>
                  </p>
                )}
              </Show>
              <Show when={q()?.current_worker}>
                {(w) => (
                  <p class="ls-lease" data-card="worker" data-state={w().state}>
                    <span data-field="worker-words">{workerWords(w())}</span>
                    <Show when={w().lease}>
                      {" · "}
                      <a href={`?machine=${encodeURIComponent(w().peer)}#/job/${encodeURIComponent(w().lease!)}`} data-field="worker-link">
                        its lease on {w().peer}
                      </a>
                    </Show>
                  </p>
                )}
              </Show>
              <p class="ls-muted" data-field="job-words" hidden={!!q()?.lease}>
                <Show when={jobWords()} fallback={stepNo() || "starting Gufo"}>
                  <span class="ls-num">{jobWords()}</span>
                </Show>
                <Show when={q()!.current_state && q()!.current_state !== "running"}> · {q()!.current_state}</Show>
                <Show when={pausingWords()}>
                  <span data-field="pausing"> · {pausingWords()}</span>
                </Show>
                <Show when={q()!.pause_pending}>
                  <span class="ls-small" data-field="pause-wait" style={{ display: "block" }}>
                    {pausePendingWords(q()!.pause_pending, now())}
                  </span>
                </Show>
                <Show when={waitOf(q()!.current_job)}>
                  {(w) => (
                    <span class="ls-waiting-for" data-field="waiting-for">
                      {" · "}
                      {waitingWords(w().resource, w().since, now())}
                    </span>
                  )}
                </Show>
                <StallBadge since={q()?.progress?.stalled_since} nowMs={now()} />
              </p>
            </div>
            <div class="ls-status-clock">
              <span class="ls-label">Elapsed</span>
              <span class="ls-clock ls-num" data-field="elapsed">
                {clock(elapsed())}
              </span>
            </div>
            <div class="ls-status-actions">
              <Show when={!q()?.lease && !q()?.current_worker}>
                <PauseControls job={q()!.current_job!} />
              </Show>
              <void-button data-action="cancel" color="error" size="sm" ref={listen("void-click", () => act("Cancel", () => api.cancel(q()!.current_job!)))}>
                Cancel
              </void-button>
            </div>
            <Show when={steps().length > 0 && !q()?.lease}>
              {/* The job's bar is the strip of its steps: a determinate bar when the current
                  step's tool reports how far it is, a moving one when it does not. */}
              <div
                class="ls-jobbar"
                data-card="job-progress"
                role="progressbar"
                aria-label="Progress of the running job"
                aria-valuemin={q()?.progress?.fraction === undefined ? undefined : 0}
                aria-valuemax={q()?.progress?.fraction === undefined ? undefined : 100}
                aria-valuenow={q()?.progress?.fraction === undefined ? undefined : Math.round(q()!.progress!.fraction! * 100)}
                aria-valuetext={[jobWords() || stepNo(), q()?.progress?.stalled_since ? "stalled" : ""].filter(Boolean).join(", ")}
                data-determinate={String(q()?.progress?.fraction !== undefined)}
              >
                <ol class="ls-steps">
                  <For each={steps()}>
                    {(s, i) => (
                      <li data-state={s.state} data-determinate={String(stepFill(i(), s.state) !== undefined)} title={`${s.name}: ${s.state}`}>
                        <span class="ls-step-bar">
                          <i style={stepFill(i(), s.state) === undefined ? undefined : { width: `${Math.round(stepFill(i(), s.state)! * 100)}%` }} />
                        </span>
                        <span class="ls-mono">{s.name}</span>
                      </li>
                    )}
                  </For>
                </ol>
              </div>
            </Show>
          </Show>
        </div>
        <Show when={q()?.run}>
          <div class="ls-run" data-card="run-progress">
            <span class="ls-label">This run of the queue</span>
            <span class="ls-num ls-small" data-field="run-words">
              {runWords()}
            </span>
            <Bar value={q()!.run!.fraction} label="Progress of the queue" text={runWords()} state={q()?.halted ? "failed" : q()?.paused ? "paused" : "running"} />
          </div>
        </Show>
      </section>
      <ReservationBanner />
      <Show when={q()?.held_for}>
        <void-alert color="info" data-field="held-for">
          <span>
            <strong>{q()!.held_for}.</strong> This machine finishes what runs and starts nothing of its own until the cluster job releases it; its jobs wait.
          </span>
        </void-alert>
      </Show>
      <DiskLine />

      <section class="ls-figures" aria-label="Key figures">
        <div class="ls-figure" data-card="pending-count">
          <span class="ls-label">Pending</span>
          <span class="ls-value ls-num">{waitingCount()}</span>
          <span class="ls-muted ls-small">
            <Show when={q()?.resuming}>
              <span data-field="resuming-count">{q()?.resuming} resuming · </span>
            </Show>
            <Show when={!q()?.no_model_server}>
              <Show when={listsReady()} fallback={<span data-field="restarts-loading">loading the order…</span>}>
                {restarts()} {serverWord()} {restarts() === 1 ? serverChange().one : serverChange().many} ahead
              </Show>
            </Show>
          </span>
        </div>
        <Show when={(q()?.background_slots ?? 0) > 0}>
          <div class="ls-figure" data-card="background">
            <span class="ls-label">Background</span>
            <span class="ls-value ls-num" data-field="background-running">
              {(q()?.background ?? []).length} of {q()?.background_slots} <small>{q()?.background_slots === 1 ? "slot" : "slots"} running</small>
            </span>
            <span class="ls-muted ls-small ls-num" data-field="background-pending">
              {q()?.background_pending ?? 0} pending · runs beside the main job{q()?.no_model_server ? "" : ", never with Gufo"}
            </span>
          </div>
        </Show>
        <Show when={(q()?.build_slots ?? 0) > 0}>
          <div class="ls-figure" data-card="builds">
            <span class="ls-label">Builds</span>
            <span class="ls-value ls-num" data-field="builds-running">
              {(q()?.builds ?? []).length} of {q()?.build_slots} <small>{q()?.build_slots === 1 ? "slot" : "slots"} running</small>
            </span>
            <span class="ls-muted ls-small ls-num" data-field="builds-pending">
              {q()?.builds_pending ?? 0} pending
              <Show when={q()?.builds_held} fallback={<> · low priority, beside the main job</>}>
                {" "}
                · <span data-field="builds-held">builds held: {heldWords(q()!.builds_held!)}</span>
              </Show>
            </span>
          </div>
        </Show>
        <Show when={q()?.memory}>
          {(m) => (
            <div class="ls-figure" data-card="memory-claims">
              <span class="ls-label">Memory claimed</span>
              <span class="ls-value ls-num" data-field="memory-claimed">
                {gibWords(m().main_gib + m().builds_gib + m().kept_gib)} <small>of {gibWords(m().usable_gib)} GiB</small>
              </span>
              <Bar value={claimedFraction(m())} label="Memory claimed" text={memoryWords(m())} state="running" />
              <span class="ls-muted ls-small ls-num" data-field="memory-words">
                {memoryWords(m())}
              </span>
            </div>
          )}
        </Show>
        <Show when={q()?.no_model_server}>
          <div class="ls-figure" data-card="server" data-none="true">
            <span class="ls-label">Model server</span>
            <span class="ls-value ls-value-words" data-field="installed">None</span>
            <span class="ls-muted ls-small" data-field="no-model-server">
              This machine runs no model server (baseline.manage is false and no engine is configured): it takes builds, holds and leases, and moves models for tiering.
            </span>
          </div>
        </Show>
        <div class="ls-figure" data-card="server" hidden={q()?.no_model_server}>
          <span
            class="ls-label ls-state"
            data-state={
              q()?.server_stopped ? "stopped" : q()?.installed === "variant" ? "variant" : q()?.installed === "baseline" || q()?.installed === "state" ? "baseline" : q()?.installed === "foreign" ? "foreign" : "unknown"
            }
          >
            Gufo <i class="ls-dot" />
          </span>
          <Show when={q()?.installed === "foreign"}>
            <span class="ls-value ls-value-words">Changed outside nexus</span>
            <span class="ls-muted ls-small">
              Not the baseline, and not a variant this queue installed. Unit sha256{" "}
              <span class="ls-mono">{q()?.installed_sha}…</span>, first seen{" "}
              <time datetime={q()?.installed_seen} title={q()?.installed_seen}>
                {relative(q()?.installed_seen, now())}
              </time>
              . The queue leaves it alone, and halts instead of running a job on it.
            </span>
          </Show>
          <Show when={q()?.installed !== "foreign"}>
            <span class={["ls-value", { "ls-value-words": q()?.installed === "state" }]} data-field="installed">
              {q()?.server_stopped ? "Stopped" : q()?.installed === "variant" ? "Variant" : q()?.installed === "baseline" ? "Baseline" : q()?.installed === "state" ? q()?.installed_state : "Unknown"}
            </span>
          </Show>
          <span class="ls-muted ls-small" hidden={q()?.installed === "foreign"}>
            <Show when={q()?.installed_image && !q()?.server_stopped}>
              image <span class="ls-mono">{q()?.installed_image}</span>
              <Show when={q()?.installed_image_id}>
                {" "}
                <span class="ls-mono" data-field="image-id" title="The start of the image's id in the machine's store">
                  ({q()?.installed_image_id})
                </span>
              </Show>
              {" · "}
            </Show>
            <Show when={q()?.installed === "variant"}>
              variant for <a href={jobHref(q()?.installed_job ?? "")}>{q()?.installed_job}</a>
            </Show>
            <Show when={q()?.installed === "state"}>
              <span data-field="state-role">
                {q()?.installed_state === q()?.default_state ? "the default state" : `a state applied by hand · not the default (${q()?.default_state || "the baseline unit"})`}
              </span>
            </Show>
            <Show when={q()?.installed === "baseline" && !q()?.server_stopped}>The baseline configuration is in place.</Show>
            <Show when={q()?.server_stopped}>
              <span data-field="server-stopped">
                <Show
                  when={q()?.engine}
                  fallback={
                    <>
                      Stopped for <a href={jobHref(q()?.installed_job ?? "")}>{q()?.installed_job}</a>. The baseline unit is in place; Gufo is started again and checked when the job ends.
                    </>
                  }
                >
                  {(e) => (
                    <>
                      Gufo stopped ·{" "}
                      <span class="ls-engine" data-field="engine" data-health={e().healthy ? "ok" : "loading"}>
                        <span class="ls-state" data-state={e().healthy ? "ok" : "waiting"} data-field="engine-health">
                          <i class="ls-dot" />
                          <span class="ls-sr">{e().healthy ? "healthy" : "loading"}</span>
                        </span>{" "}
                        {e().name} running for job <a href={jobHref(e().job)}>{e().job}</a>
                        <Show when={e().image_tag}>
                          {" "}
                          · image tag <span class="ls-mono">{e().image_tag}</span>
                        </Show>
                        {" · "}
                        {e().healthy ? "answering" : "loading the model"}
                      </span>
                      .{" "}
                      {q()?.halted === "engine_stop_failed"
                        ? "The container is still on the machine: Gufo stays stopped until it is removed."
                        : "Gufo is started again and checked when the job ends."}
                    </>
                  )}
                </Show>
              </span>
            </Show>
          </span>
          <Show when={q()?.installed === "variant" || q()?.installed === "state"}>
            <ConfigDisclosure spec={q()?.installed_server} what={q()?.installed === "state" ? "baseline unit" : "baseline"} />
          </Show>
          <Show when={(q()?.engine_sweeps ?? []).length > 0}>
            <span class="ls-small" data-field="engine-sweeps">
              <For each={q()!.engine_sweeps}>
                {(s) => (
                  <span class="ls-sweep" data-container={s.container}>
                    Removed container <span class="ls-mono ls-break">{s.container}</span>: no job owned it
                    <Show when={s.job}>
                      {" "}
                      (it was job <span class="ls-mono">{s.job}</span>'s)
                    </Show>
                    , {s.how === "forced" ? "removed by force" : "stopped"} <time datetime={s.at}>{relative(s.at, now())}</time>.{" "}
                  </span>
                )}
              </For>
            </span>
          </Show>
          <span class="ls-muted ls-small" data-field="idle-state" hidden={q()?.installed === "foreign"}>
            When the queue is empty: <a href="#/states">{q()?.state_when_idle ? (q()?.state_when_idle === "-" ? "the baseline unit" : q()?.state_when_idle) + " (once)" : q()?.default_state || "the baseline unit"}</a>
            <Show when={q()?.state_failed}>
              {" · "}
              <span class="ls-state" data-state="failed">
                <i class="ls-dot" />
                <span class="ls-mono">{q()?.state_failed}</span> could not be installed
              </span>
            </Show>
          </span>
        </div>
        <div class="ls-figure" data-card="memory">
          <span class="ls-label">Memory available</span>
          <Show
            when={q()?.mem_available_gib !== undefined}
            fallback={
              <>
                <span class="ls-value ls-muted">–</span>
                <span class="ls-muted ls-small">
                  Read while a step runs
                  <Show when={q()?.min_mem_available_gib}>; the step is stopped below {q()?.min_mem_available_gib} GiB</Show>.
                </span>
              </>
            }
          >
            <span class="ls-value ls-num">
              {q()!.mem_available_gib!.toFixed(1)} <small>GiB</small>
            </span>
            <void-progress value={headroom()} max={100} size="sm" color={headroom() < 15 ? "warning" : "success"} aria-label="Memory above the guard's floor" />
            <span class="ls-muted ls-small">The step is stopped below {q()!.min_mem_available_gib} GiB.</span>
          </Show>
        </div>
        <div class="ls-figure" data-card="finished-count">
          <span class="ls-label">Finished</span>
          <span class="ls-value ls-num">{finishedCount()}</span>
          <span class="ls-muted ls-small ls-num" aria-label="Finished jobs by state">
            {counts().done ?? 0} done · {counts().failed ?? 0} failed · {counts().cancelled ?? 0} cancelled
          </span>
        </div>
      </section>
      <GpuClocks />
    </>
  );
}

// GpuClocks is a compact row under the key figures: the GPU's performance level and the clock
// each domain runs at, with a "pinned" badge while nexus has a setting applied. It is not
// there at all while gpu_clocks is off.
function GpuClocks() {
  const reason: Record<string, string> = {
    no_device: "no supported GPU found",
    several_devices: "more than one supported GPU; name one in the driver's device setting",
    device_not_supported: "the configured device is not a supported GPU",
    bad_device: "the configured device is not an address",
    helper_missing: "the root helper is not installed",
    sudo_denied: "sudo does not allow the root helper",
  };
  return (
    <Show when={queue()?.gpu_clocks}>
      {(g) => {
        const readable = () => !!g().level || Object.keys(g().clocks ?? {}).length > 0;
        return (
        <section class="ls-gpu" data-card="gpu-clocks" aria-label="GPU clocks">
          <span class="ls-label">GPU clocks</span>
          <Show
            when={g().available}
            fallback={
              <span class="ls-muted ls-small" data-field="gpu-unavailable">
                unavailable: {reason[g().reason ?? ""] ?? "not readable"}
              </span>
            }
          >
            {/* a row of dashes says nothing: without a reading it says why */}
            <Show
              when={readable()}
              fallback={
                <span class="ls-muted ls-small" data-field="gpu-unreadable">
                  {g().reason === "clocks_unreadable" ? "clocks unreadable" : "no reading yet"}
                </span>
              }
            >
              <span class="ls-gpu-level ls-mono" data-field="gpu-level">
                {g().level || "–"}
              </span>
              <dl class="ls-gpu-clocks" aria-label="Clock in use, MHz">
                <For each={g().domains ?? Object.keys(g().clocks ?? {})}>
                  {(d) => (
                    <div data-domain={d} data-fixed={g().fixed?.includes(d) ? "" : undefined}>
                      <dt>{d}</dt>
                      <dd class="ls-num" data-field={"gpu-" + d}>
                        {g().clocks?.[d] ?? "–"} <small>MHz</small>
                      </dd>
                      <Show when={g().fixed?.includes(d)}>
                        <FixedBadge />
                      </Show>
                    </div>
                  )}
                </For>
              </dl>
            </Show>
            <Show when={g().pinned}>
              <span class="ls-gpu-pin">
                <void-badge color="info" variant="outline" data-field="gpu-pinned" title="nexus has a GPU clock setting applied; it is put back when the step ends.">
                  pinned
                </void-badge>
                <Show when={g().requested}>
                  <span class="ls-small ls-muted" data-field="gpu-requested">
                    {gpuWords(g().requested, g().domains)}
                  </span>
                </Show>
              </span>
            </Show>
          </Show>
        </section>
        );
      }}
    </Show>
  );
}

// BackgroundRuns: the jobs of a lane beside the main one (background, or builds) that work now,
// each with its own bar.
function BackgroundRuns(props: { lane?: "background" | "build" }) {
  const lane = () => props.lane ?? "background";
  const runs = () => (lane() === "build" ? queue()?.builds : queue()?.background) ?? [];
  const slots = () => (lane() === "build" ? queue()?.build_slots : queue()?.background_slots) ?? 0;
  return (
    <Show when={runs().length > 0}>
      <Panel
        card={lane() === "build" ? "build-runs" : "background-runs"}
        title={lane() === "build" ? "Build lane" : "Background lane"}
        flush
        count={runs().length}
        meta={`${runs().length} of ${slots()} ${slots() === 1 ? "slot" : "slots"} running`}
      >
        <void-table class="ls-table ls-cards">
          <table>
            <thead>
              <tr>
                <th>Job</th>
                <th>State</th>
                <th>Step</th>
                <th>Progress</th>
              </tr>
            </thead>
            <tbody>
              <For each={runs()}>
                {(run) => {
                  // what the tool reported, or the plain fact that it reported nothing usable
                  const words = () => (run.progress?.report ? progressWords(run.progress.report) : "");
                  // how long the step has run, as the main job's area shows its elapsed time
                  const elapsed = () => {
                    const t = Date.parse(run.step_since ?? run.since ?? "");
                    return isNaN(t) ? "" : clock(Math.max(0, (now() - t) / 1000));
                  };
                  const barText = () => [words() || "no progress reported", elapsed() ? `running ${elapsed()}` : ""].filter(Boolean).join(", ");
                  return (
                    <tr data-job={run.id} data-lane={lane()} data-state={run.state}>
                      <td data-label="Job">
                        <a class="ls-job" href={jobHref(run.id)}>
                          {run.id}
                        </a>
                        <span class="ls-sub">
                          {run.owner} · <span data-field="lane">{lane()}</span>
                        </span>
                      </td>
                      <td data-label="State">
                        <State state={run.state} />
                      </td>
                      <td class="ls-mono" data-label="Step" data-field="step">
                        {run.step ?? ""}
                      </td>
                      <td data-label="Progress">
                        <div class="ls-bgcell">
                        <Bar value={run.progress?.fraction} label={`Progress of ${lane()} job ${run.id}`} text={barText()} state="running" />
                        <span class="ls-bgwords ls-num ls-small">
                          <Show when={words()} fallback={<span class="ls-muted" data-field="background-words">no progress reported</span>}>
                            <span class="ls-muted" data-field="background-words">{words()}</span>
                          </Show>
                          <Show when={elapsed()}>
                            <span data-field="background-elapsed" title="How long the step has run">
                              {elapsed()}
                            </span>
                          </Show>
                        </span>
                        <StallBadge since={run.progress?.stalled_since} nowMs={now()} />
                        <Show when={waitOf(run.id)}>
                          {(w) => (
                            <span class="ls-small ls-waiting-for" data-field="waiting-for">
                              {waitingWords(w().resource, w().since, now())}
                            </span>
                          )}
                        </Show>
                        </div>
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
        </void-table>
      </Panel>
    </Show>
  );
}

// memberRoom: a member's room as the head last read it, in words.
function memberRoom(m: MemberStatus): string {
  const c = m.claims;
  if (!m.up) return m.error ? `does not answer: ${m.error}` : "not read yet";
  if (!c) return "";
  const parts: string[] = [];
  if (c.models) parts.push(`${c.models.free_gib.toFixed(0)} GiB free for models`);
  if (c.builds) parts.push(`${c.builds.free_gib.toFixed(0)} GiB free for builds`);
  if (!c.memory) parts.push("no memory block");
  if (c.build_slots > 0) parts.push(`${c.builds_running} of ${c.build_slots} build slots in use`);
  if (c.held) parts.unshift(c.held);
  else if (c.main_busy) parts.push(`main lane: ${c.main_busy}`);
  if (c.paused) parts.push("queue paused");
  if (c.halted) parts.push(`halted (${c.halted})`);
  return parts.join(" · ");
}

// Cluster: on a cluster head, the jobs it places on its members (those waiting for a member,
// then those placed, each with its member and its state there) and the members' room.
function Cluster() {
  const c = () => queue()?.cluster;
  const jobs = () => [...(c()?.unplaced ?? []), ...(c()?.placed ?? [])];
  const row = (e: ClusterEntry) => (
    <tr data-job={e.id} data-cluster={e.member ? "placed" : "unplaced"}>
      <td data-label="Job">
        <a class="ls-job" href={jobHref(e.id)}>
          {e.id}
        </a>
        <span class="ls-sub">
          {e.owner} · {e.lane} lane{e.priority ? ` · priority ${e.priority}` : ""}
        </span>
      </td>
      <td data-label="Member" data-field="member">
        <Show when={e.member} fallback={<span class="ls-muted">not placed</span>}>
          <span class="ls-mono">{e.member}</span>
          <span class="ls-sub">
            <a class="ls-mono ls-small" href={memberJobHref(e.member!, e.member_job!)} data-field="member-job">
              {e.member_job}
            </a>
            {(e.placements ?? 0) > 1 ? <span class="ls-muted ls-small"> · placement {e.placements}</span> : ""}
          </span>
        </Show>
      </td>
      <td class="ls-wrap" data-label="On the member" data-field="member-state">
        <Show when={e.member} fallback={<span class="ls-small ls-break" data-field="cluster-waiting">{e.waiting || "waits for the next look at the members"}</span>}>
          <State state={e.member_state === "unknown" ? "unknown" : (e.member_state ?? "pending")} />
          <Show when={e.member_state === "unknown"}>
            <span class="ls-sub ls-muted ls-small">the member does not answer</span>
          </Show>
          <Show when={e.member_step}>
            <span class="ls-sub ls-mono ls-small">{e.member_step}</span>
          </Show>
        </Show>
      </td>
    </tr>
  );
  return (
    <Show when={c()}>
      <Panel
        card="cluster"
        title="Cluster"
        flush
        count={jobs().length}
        meta={`${c()!.unplaced.length} waiting for a member · ${c()!.placed.length} placed · ${c()!.members.filter((m) => m.up).length} of ${c()!.members.length} members answer`}
      >
        <Show when={c()!.job}>
          {(cj) => <ClusterJobHolds id={cj().id} state={cj().state} hold={cj().hold} />}
        </Show>
        <Show when={jobs().length > 0} fallback={<Empty icon={<Icons.idle />} title="No job to place: jobs submitted with place wait here until a member can start them." />}>
          <void-table class="ls-table ls-cards">
            <table>
              <thead>
                <tr>
                  <th>Job</th>
                  <th>Member</th>
                  <th>On the member</th>
                </tr>
              </thead>
              <tbody>
                <For each={jobs()}>{row}</For>
              </tbody>
            </table>
          </void-table>
        </Show>
        <Show when={(c()!.links ?? []).length > 0}>
          <ClusterLinks pairs={c()!.links!} />
        </Show>
        <dl class="ls-facts ls-pad" data-card="cluster-members">
          <For each={c()!.members}>
            {(m) => (
              <>
                <dt>
                  <a class="ls-mono" href={`${location.pathname}?machine=${encodeURIComponent(m.name)}#/`} data-member={m.name}>
                    {m.name}
                  </a>
                </dt>
                <dd class="ls-small ls-break" data-field="member-room" data-up={m.up ? "true" : "false"}>
                  {memberRoom(m)}
                </dd>
              </>
            )}
          </For>
        </dl>
      </Panel>
    </Show>
  );
}

// linkRate says what was measured on a link: "40 Gb/s rdma · 31.5 Gb/s ip", or "not measured".
function linkRate(l: ClusterLink): string {
  const parts = [l.rdma_gbps !== undefined ? `${l.rdma_gbps} Gb/s rdma` : "", l.ip_gbps !== undefined ? `${l.ip_gbps} Gb/s ip` : ""].filter(Boolean);
  return parts.length ? parts.join(" · ") : "not measured";
}

// pairTotal says what a pair carries, the sum of its measured links: "79.4 Gb/s rdma (2 links)",
// "50 Gb/s rdma (2 links, partly measured)", "unmeasured".
function pairTotal(p: ClusterPair): string {
  const t = p.total;
  if (!t) return "";
  const notes = [t.links > 1 ? `${t.links} links` : "", t.measured > 0 && t.measured < t.links ? "partly measured" : ""].filter(Boolean);
  const head = t.measured > 0 ? `${Math.round(t.gbps * 10) / 10} Gb/s ${t.kind ?? ""}`.trim() : "unmeasured";
  return notes.length ? `${head} (${notes.join(", ")})` : head;
}

// ClusterLinks: the head's link graph (cluster.links), a pair per row with each of its links.
function ClusterLinks(props: { pairs: ClusterPair[] }) {
  return (
    <div class="ls-pad ls-stack" data-card="cluster-links">
      <p class="ls-small">
        <strong>Links</strong> · <span class="ls-muted">a pair carries the sum of its measured links; a cluster job that names its machines holds the members whose pairs with the head are fastest, and each worker is reached on its best single link</span>
      </p>
      <void-table class="ls-table ls-cards">
        <table>
          <thead>
            <tr>
              <th>Machines</th>
              <th>Link</th>
              <th>Addresses</th>
              <th class="ls-right">Rails</th>
              <th>Measured</th>
            </tr>
          </thead>
          <tbody>
            <For each={props.pairs}>
              {(p) => (
                <For each={p.links}>
                  {(l, i) => (
                    <tr data-pair={`${p.machines[0]}-${p.machines[1]}`} data-link={l.name ?? String(i() + 1)}>
                      <td data-label="Machines">
                        <div>
                          <span class="ls-mono">
                            {p.machines[0]} – {p.machines[1]}
                          </span>
                          <Show when={i() === 0 && p.total}>
                            <span class={["ls-sub ls-small", { "ls-muted": !p.total!.measured }]} data-field="pair-total">
                              {pairTotal(p)}
                            </span>
                          </Show>
                        </div>
                      </td>
                      <td data-label="Link" data-field="link-rate">
                        <div>
                          <span class="ls-mono">{l.name ?? `link ${i() + 1}`}</span>
                          <span class={["ls-sub ls-small", { "ls-muted": l.rdma_gbps === undefined && l.ip_gbps === undefined }]}>
                            {linkRate(l)}
                          </span>
                        </div>
                      </td>
                      <td data-label="Addresses" class="ls-mono ls-small ls-break">
                        {l.addresses[0]} – {l.addresses[1]}
                      </td>
                      <td data-label="Rails" class="ls-right ls-num">
                        {l.rails}
                      </td>
                      <td data-label="Measured" class="ls-small ls-muted">
                        {l.measured_at ?? "—"}
                      </td>
                    </tr>
                  )}
                </For>
              )}
            </For>
          </tbody>
        </table>
      </void-table>
    </div>
  );
}

// ClusterJobHolds: a cluster job's drain and holds, member by member (the head's Cluster panel
// and the job's view).
export function ClusterJobHolds(props: { id: string; state: string; hold?: ClusterHold; link?: boolean }) {
  const phase = () => props.hold?.phase ?? "draining";
  const words = () =>
    phase() === "waiting"
      ? `waiting for members: ${props.hold?.waiting ?? ""}`
      : phase() === "draining"
        ? "draining: the members finish what runs and start nothing new; nothing is placed on them meanwhile"
        : phase() === "held"
          ? "every member it needs is held for it"
          : phase() === "released"
            ? "the holds are released"
            : `a hold failed${props.hold?.error ? ` (${props.hold.error})` : ""}`;
  return (
    <div class="ls-pad ls-stack" data-card="cluster-job" data-phase={phase()}>
      <p class="ls-small">
        <strong>
          Cluster job{" "}
          <Show when={props.link !== false} fallback={<span class="ls-mono">{props.id}</span>}>
            <a class="ls-mono" href={jobHref(props.id)}>
              {props.id}
            </a>
          </Show>
        </strong>{" "}
        · <span data-field="cluster-job-phase">{words()}</span>
      </p>
      <Show when={props.hold?.reason}>
        <p class="ls-small ls-muted" data-field="cluster-job-reason">
          {props.hold!.reason}
        </p>
      </Show>
      <dl class="ls-facts">
        <For each={props.hold?.members ?? []}>
          {(m) => (
            <>
              <dt class="ls-mono">{m.member}</dt>
              <dd data-member-hold={m.member} data-state={m.state} class="ls-small ls-break">
                <span class="ls-state" data-state={m.state === "granted" ? "running" : m.state === "waiting" ? "pending" : m.state === "failed" ? "failed" : "done"}>
                  <i class="ls-dot" />
                  <span data-field="member-hold">
                    {m.state === "granted" ? `holds for it${m.evicted ? ` · ${m.evicted}` : ""}` : m.state === "waiting" ? m.waiting || "asked for its hold" : m.state === "released" ? "released" : `${m.error ?? "failed"}${m.detail ? `: ${m.detail}` : ""}`}
                  </span>
                  <Show when={m.link}>
                    <span class="ls-muted" data-field="member-link">
                      {" "}
                      · worker at <span class="ls-mono">{m.address}</span> on {m.link}
                    </span>
                  </Show>
                </span>
              </dd>
            </>
          )}
        </For>
      </dl>
    </div>
  );
}

function Pending() {
  const [editing, setEditing] = createSignal<QueueEntry | null>(null);
  const [priority, setPriority] = createSignal(0);
  const [dragged, setDragged] = createSignal<QueueEntry | null>(null);
  const [over, setOver] = createSignal("");
  // the background jobs waiting for a slot, then the builds: listed after the main lane, with no moves
  const waiting = () => [
    ...(queue()?.background_waiting ?? []).map((w) => ({ ...w, lane: "background" as const })),
    ...(queue()?.builds_waiting ?? []).map((w) => ({ ...w, lane: "build" as const })),
  ];
  // the neighbour within the same priority level, if any
  const neighbour = (i: number, step: number) => {
    const jobs = order();
    const other = jobs[i + step];
    return other && jobs[i] && other.priority === jobs[i].priority ? other.id : undefined;
  };
  const move = (id: string, to: string, ref?: string) => act("Move", () => api.move(id, to, ref));
  const save = async () => {
    const job = editing();
    if (!job) return;
    setEditing(null);
    if (await act("Change priority", () => api.priority(job.id, priority()))) toast(`${job.id} now has priority ${priority()}`, "success");
  };
  const restarts = () => order().filter((j) => j.restart_before).length;
  // the restarts ahead, said once and in words
  const summary = () => {
    const n = order().length + waiting().length;
    const jobs = `${n} ${n === 1 ? "job" : "jobs"}`;
    const r = restarts();
    if (r === 0) return jobs;
    if (n > 1 && r === n) return `${jobs} · ${serverWord()} ${serverChange().many} before each`;
    return `${jobs} · ${r} ${serverWord()} ${r === 1 ? serverChange().one : serverChange().many}`;
  };
  // a start time is shown only when the queue has an estimate
  const estimates = () => order().some((j) => j.starts_in_seconds !== undefined);
  // choose runs a menu item and closes its menu
  const choose = (e: Event, fn: () => unknown) => {
    const menu = (e.currentTarget as HTMLElement).closest("void-dropdown-menu") as (HTMLElement & { open: boolean }) | null;
    if (menu) menu.open = false;
    (menu?.firstElementChild as HTMLElement | null)?.focus();
    void fn();
  };

  return (
    <Panel
      card="pending"
      title="Pending"
      count={order().length}
      flush
      meta={
        order().length + waiting().length > 0
          ? summary()
          : undefined
      }
    >
      <Show
        when={order().length + waiting().length > 0}
        fallback={
          <Show when={listsReady()} fallback={<Loading what="the pending jobs" />}>
            <Empty icon={<Icons.queue />} title="No pending jobs.">
              Submit a job from the top bar, the command line or an agent's tools.
            </Empty>
          </Show>
        }
      >
        <void-table hoverable class="ls-table ls-cards">
          <table>
            <thead>
              <tr>
                <th class="ls-col-grip">
                  <span class="ls-sr">Drag to move</span>
                </th>
                <th class="ls-right">#</th>
                <th>Job</th>
                <th class="ls-right">Priority</th>
                <th>Server configuration</th>
                <th class="ls-right">Steps</th>
                <Show when={estimates()}>
                  <th class="ls-right">Starts</th>
                </Show>
                <th>
                  <span class="ls-sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For each={order()}>
                {(job, i) => {
                  let row: HTMLTableRowElement | undefined;
                  // a row that changes place settles with a short highlight
                  createEffect(
                    () => job.index,
                    () => {
                      row?.classList.remove("ls-moved");
                      void row?.offsetWidth;
                      row?.classList.add("ls-moved");
                    },
                    { defer: true },
                  );
                  return (
                    <>
                      <tr
                        ref={row}
                        data-job={job.id}
                        data-restart-before={job.restart_before ? "" : undefined}
                        draggable={!readOnly() && !!(neighbour(i(), -1) || neighbour(i(), 1)) ? "true" : "false"}
                        class={{ "ls-drop": over() === job.id }}
                        onDragStart={(e) => {
                          setDragged(job);
                          e.dataTransfer?.setData("text/plain", job.id);
                          if (e.dataTransfer) e.dataTransfer.effectAllowed = "move";
                        }}
                        onDragOver={(e) => {
                          // only a job of the same priority is a place to drop
                          if (dragged() && dragged()!.id !== job.id && dragged()!.priority === job.priority) {
                            e.preventDefault();
                            setOver(job.id);
                          }
                        }}
                        onDragLeave={() => over() === job.id && setOver("")}
                        onDragEnd={() => {
                          setDragged(null);
                          setOver("");
                        }}
                        onDrop={(e) => {
                          e.preventDefault();
                          const from = dragged();
                          setDragged(null);
                          setOver("");
                          if (!from || from.id === job.id || from.priority !== job.priority) return;
                          // dropped on a job further down: go after it; further up: before it
                          void move(from.id, from.index < job.index ? "after" : "before", job.id);
                        }}
                      >
                        <td class="ls-col-grip" aria-hidden="true">
                          <span class="ls-grip" title="Drag onto another job of the same priority">
                            <Icons.grip />
                          </span>
                        </td>
                        <td class="ls-right ls-num ls-muted" data-label="Order">
                          {job.index}
                        </td>
                        <td data-label="Job">
                          <a class="ls-job" href={jobHref(job.id)}>
                            {job.id}
                          </a>{" "}
                          <KindBadge kind={job.kind} />
                          <span class="ls-sub">
                            {job.owner}
                            <Show when={job.attempt > 1}> · attempt {job.attempt}</Show>
                          </span>
                          <Show when={reservedFor(job.owner, "main")}>
                            <span class="ls-sub ls-reserved-wait" data-field="reserved-wait" title={`The main lane is reserved for ${reservedFor(job.owner, "main")} until ${hhmm(queue()!.reservation!.ends_at)}`}>
                              waiting: reserved for {reservedFor(job.owner, "main")}
                            </span>
                          </Show>
                          <Show when={job.dependency_wait}>
                            <span class="ls-sub ls-worker-wait" data-field="dependency-wait" title="Runs after the jobs it waits for are done">
                              {job.dependency_wait}
                            </span>
                          </Show>
                          <Show when={job.start_wait}>
                            <span class="ls-sub ls-worker-wait" data-field="start-wait" title={job.start_when}>
                              {startWaitWords(job.start_wait, now())}
                            </span>
                          </Show>
                          <Show when={job.hold}>
                            <span class="ls-sub ls-worker-wait" data-field="hold">
                              {job.hold}
                            </span>
                          </Show>
                          <Show when={job.worker}>
                            <span class="ls-sub ls-worker-wait" data-field="worker-wait" data-state={job.worker!.state} title="The job starts once the worker is up on the other machine; this machine's lane stays free for other jobs meanwhile">
                              {workerWords(job.worker)}
                            </span>
                          </Show>
                          <Show when={job.lease}>
                            {" "}
                            <void-badge color="info" variant="outline" data-field="lease" title="A worker for another machine's job: it takes this machine's lane at the next job boundary, ahead of the queue">
                              lease for {job.lease}
                            </void-badge>
                          </Show>
                          <Show when={job.resumes}>
                            {" "}
                            <void-badge color="info" variant="outline" data-field="resumes" title="A paused job that gave the server away. It waits for its turn here and continues with the results it has.">
                              resumes
                            </void-badge>
                          </Show>
                        </td>
                        <td class="ls-right" data-label="Priority">
                          <Show when={readOnly()}>
                            <span class="ls-num" data-field="priority-value">
                              {job.priority}
                            </span>
                          </Show>
                          <void-button
                            data-action="priority"
                            size="sm"
                            title="Change priority"
                            aria-label={`Priority ${job.priority} of ${job.id}; change it`}
                            ref={listen("void-click", () => {
                              setPriority(job.priority);
                              setEditing(job);
                            })}
                          >
                            {job.priority}
                          </void-button>
                        </td>
                        <td class="ls-wrap" data-label="Server configuration">
                          {/* only what differs is shown: a job on the configuration of the one before it saves a restart */}
                          <Show when={!job.restart_before && i() > 0} fallback={<Config spec={job.server_spec} />}>
                            <span class="ls-muted ls-same" data-field="same">
                              same as above
                            </span>
                          </Show>
                          <Show when={job.image_absent}>
                            {" "}
                            <void-badge color="warning" variant="outline" data-field="image-absent" title="The image is not in the machine's store. It is never pulled: the job fails with image_absent unless the image is built before its turn.">
                              image not built yet
                            </void-badge>
                          </Show>
                        </td>
                        <td class="ls-right ls-num" data-label="Steps">
                          {job.steps}
                        </td>
                        <Show when={estimates()}>
                          <td class="ls-right ls-num ls-muted" data-label="Starts" data-field="starts">
                            {job.starts_in_seconds === undefined ? "" : job.starts_in_seconds <= 0 ? "next" : `in ${about(job.starts_in_seconds)}`}
                          </td>
                        </Show>
                        <td class="ls-right ls-col-menu">
                          <void-dropdown-menu side="bottom" align="end">
                            <void-dropdown-menu-trigger>
                              <void-button
                                data-action="menu"
                                size="sm"
                                aria-label={`Actions for ${job.id}`}
                                aria-haspopup="menu"
                                title="Move, change priority or cancel"
                                onKeyDown={(e: KeyboardEvent) => {
                                  // void-button answers Enter and Space with void-click only; the menu opens on a click
                                  if (e.key === "Enter" || e.key === " ") (e.currentTarget as HTMLElement).click();
                                }}
                              >
                                <Icons.dots />
                              </void-button>
                            </void-dropdown-menu-trigger>
                            <void-dropdown-menu-content>
                              <void-dropdown-menu-item data-action="top" disabled={!neighbour(i(), -1)} ref={listen("void-select", (e: Event) => choose(e, () => move(job.id, "top")))}>
                                Move to the top
                              </void-dropdown-menu-item>
                              <void-dropdown-menu-item
                                data-action="up"
                                disabled={!neighbour(i(), -1)}
                                ref={listen("void-select", (e: Event) => choose(e, () => move(job.id, "before", neighbour(i(), -1))))}
                              >
                                Move up
                              </void-dropdown-menu-item>
                              <void-dropdown-menu-item
                                data-action="down"
                                disabled={!neighbour(i(), 1)}
                                ref={listen("void-select", (e: Event) => choose(e, () => move(job.id, "after", neighbour(i(), 1))))}
                              >
                                Move down
                              </void-dropdown-menu-item>
                              <void-dropdown-menu-item data-action="bottom" disabled={!neighbour(i(), 1)} ref={listen("void-select", (e: Event) => choose(e, () => move(job.id, "bottom")))}>
                                Move to the bottom
                              </void-dropdown-menu-item>
                              <void-dropdown-menu-item data-action="cancel" destructive ref={listen("void-select", (e: Event) => choose(e, () => act("Cancel", () => api.cancel(job.id))))}>
                                Cancel the job
                              </void-dropdown-menu-item>
                            </void-dropdown-menu-content>
                          </void-dropdown-menu>
                        </td>
                      </tr>
                    </>
                  );
                }}
              </For>
              <For each={waiting()}>
                {(job) => (
                  <tr data-job={job.id} data-lane={job.lane} class="ls-bg-row">
                    <td class="ls-col-grip" aria-hidden="true" />
                    <td class="ls-right ls-num ls-muted" data-label="Order">
                      {job.index}
                    </td>
                    <td data-label="Job">
                      <a class="ls-job" href={jobHref(job.id)}>
                        {job.id}
                      </a>
                      <span class="ls-sub">{job.owner}</span>
                      <Show when={reservedFor(job.owner, "background")}>
                        <span class="ls-sub ls-reserved-wait" data-field="reserved-wait">
                          waiting: reserved for {reservedFor(job.owner, "background")}
                        </span>
                      </Show>
                      <Show when={job.hold}>
                        <span class="ls-sub ls-worker-wait" data-field="hold">
                          {job.hold}
                        </span>
                      </Show>{" "}
                      <void-badge
                        color="info"
                        variant="outline"
                        data-field="lane"
                        title={
                          job.lane === "build"
                            ? "A build: it fetches a commit and runs a build profile's commands on the RAM disk, beside the main job, at low priority, within its memory claim."
                            : "A background job: it runs beside the main job, never with the model server, and it does not move or restart Gufo."
                        }
                      >
                        {job.lane}
                      </void-badge>
                    </td>
                    <td class="ls-right" data-label="Priority">
                      {job.priority}
                    </td>
                    <td class="ls-wrap" data-label="Server configuration">
                      <span class="ls-muted">no server</span>
                    </td>
                    <td class="ls-right ls-num" data-label="Steps">
                      {job.steps}
                    </td>
                    <Show when={estimates()}>
                      <td class="ls-right ls-num ls-muted" data-label="Starts" />
                    </Show>
                    <td class="ls-right ls-col-menu">
                      <void-button
                        data-action="cancel-background"
                        size="sm"
                        aria-label={`Cancel ${job.lane} job ${job.id}`}
                        ref={listen("void-click", () => act("Cancel", () => api.cancel(job.id)))}
                      >
                        Cancel
                      </void-button>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
      {/* A new dialog for every opening: void-dialog 0.6.1 keeps its content only until it is first closed. */}
      <Show when={editing()}>
        <void-dialog open size="sm" ref={listen("void-close", () => setEditing(null))}>
          <void-dialog-title>Change priority</void-dialog-title>
          <void-dialog-body>
            <div class="ls-stack">
              <p>
                Priority of <span class="ls-mono">{editing()?.id}</span>, from -100 to 100. Higher runs first. A new priority forgets any move.
              </p>
              <void-field label="Priority">
                <void-number-input
                  min={-100}
                  max={100}
                  step={1}
                  value={priority()}
                  ref={listen("void-change", (e: CustomEvent<{ value: number | null }>) => {
                    if (e.detail.value !== null) setPriority(Math.round(Number(e.detail.value)));
                  })}
                />
              </void-field>
            </div>
          </void-dialog-body>
          <void-dialog-actions>
            <void-button data-action="keep-it" size="sm" ref={listen("void-click", () => setEditing(null))}>
              Keep it
            </void-button>
            <void-button data-action="change-priority" size="sm" variant="filled" color="info" ref={listen("void-click", save)}>
              Change priority
            </void-button>
          </void-dialog-actions>
        </void-dialog>
      </Show>
    </Panel>
  );
}

// PausedJobs lists the jobs that were paused: each keeps its results and waits for
// "Resume" or "Cancel". The section is absent when no job is paused.
function PausedJobs() {
  const jobs = () => queue()?.paused_jobs ?? [];
  const resume = resumePaused;
  return (
    <Show when={jobs().length > 0}>
      <Panel card="paused-jobs" title="Paused jobs" flush count={jobs().length} meta="each keeps its results until it is resumed or cancelled">
        <void-table class="ls-table ls-cards">
          <table>
            <thead>
              <tr>
                <th>State</th>
                <th>Job</th>
                <th>Stopped in</th>
                <th>Paused</th>
                <th>Gufo</th>
                <th>
                  <span class="ls-sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For each={jobs()}>
                {(job) => (
                  <tr data-job={job.id} data-server={job.server}>
                    <td data-label="State">
                      <State state="paused" />
                    </td>
                    <td data-label="Job">
                      <a class="ls-mono" href={jobHref(job.id)}>
                        {job.id}
                      </a>
                      <Show when={job.waiting_for}>
                        <div class="ls-small ls-yield ls-waiting-for" data-field="waiting-for" data-resource={job.waiting_for}>
                          {waitingWords(job.waiting_for, job.waiting_since, now())}
                        </div>
                      </Show>
                      <Show when={job.yield_reason}>
                        <div class="ls-muted ls-small ls-yield" data-field="yielded">
                          {job.waiting_for ? resourceYieldWords(job.waiting_for, job.step, job.yield_exit) : yieldWords(job.step, job.yield_exit)}
                        </div>
                      </Show>
                      <Show when={job.wait_failed}>
                        <div class="ls-small ls-yield" data-field="wait-failed">
                          The resource was not ready in time: resume-job once it is back.
                        </div>
                      </Show>
                    </td>
                    <td data-label="Stopped in" class="ls-mono">
                      {job.step || "between two steps"}
                    </td>
                    <td data-label="Paused">
                      <Rel iso={job.at} />
                    </td>
                    <td data-label="Gufo" data-field="server">
                      {job.lane === "background"
                        ? "background slot freed · main lane continues"
                        : job.server === "yield"
                          ? "baseline restored · other jobs run"
                          : "variant kept · no other job runs"}
                    </td>
                    <td class="ls-right">
                      <span class="ls-inline">
                        <Show
                          when={!job.resume_requested}
                          fallback={
                            <span class="ls-muted ls-small" data-field="resuming">
                              {queue()?.paused ? "resumes when the queue does" : job.server === "yield" ? "resumes in its turn" : "resuming"}
                            </span>
                          }
                        >
                          <ReleaseServer job={job} />
                          <void-button data-action="resume-job" size="sm" variant="filled" color="info" ref={listen("void-click", () => resume(job.id))}>
                            Resume
                          </void-button>
                        </Show>
                        <void-button data-action="cancel" size="sm" color="error" ref={listen("void-click", () => act("Cancel", () => api.cancel(job.id)))}>
                          Cancel
                        </void-button>
                      </span>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Panel>
    </Show>
  );
}

function Finished() {
  return (
    <Panel
      card="finished"
      title="History"
      flush
      count={finished().length}
      meta={finished().length > 0 ? `the last ${finished().length} of ${historyTotal()} finished, newest first` : undefined}
    >
      <Show
        when={finished().length > 0}
        fallback={
          <Show when={listsReady()} fallback={<Loading what="the history" />}>
            <Empty icon={<Icons.history />} title="No finished jobs yet.">
              Jobs appear here when they are done, have failed or were cancelled.
            </Empty>
          </Show>
        }
      >
        <void-table hoverable class="ls-table ls-cards">
          <table>
            <thead>
              <tr>
                <th>State</th>
                <th>Job</th>
                <th>Finished</th>
                <th class="ls-right">Took</th>
                <th class="ls-right">Steps</th>
                <th class="ls-right">Exit codes</th>
                <th>Error</th>
                <th>
                  <span class="ls-sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For each={finished()}>
                {(job) => (
                  <tr data-job={job.id}>
                    <td data-label="State">
                      <State state={job.state} />
                    </td>
                    <td data-label="Job">
                      <a class="ls-job" href={jobHref(job.id)}>
                        {job.id}
                      </a>{" "}
                      <KindBadge kind={job.kind} />
                      <span class="ls-sub">
                        {job.owner}
                        <Show when={job.attempt > 1}> · attempt {job.attempt}</Show>
                        <Show when={job.engine_state}>
                          {" "}
                          · <span data-field="history-engine-state">engine state {job.engine_state}</span>
                        </Show>
                      </span>
                    </td>
                    <td data-label="Finished">
                      <Rel iso={job.finished_at} />
                    </td>
                    <td class="ls-right ls-num" data-label="Took">
                      {job.started_at && job.finished_at ? duration(job.seconds ?? 0) : ""}
                    </td>
                    <td class="ls-right ls-num" data-label="Steps">
                      {job.steps_done}/{job.steps}
                    </td>
                    <td class="ls-right ls-num" data-label="Exit codes" data-field="exits">
                      {(job.exits ?? []).join(", ")}
                    </td>
                    <td class="ls-mono ls-expr ls-muted" data-label="Error" title={job.error_detail || undefined}>
                      {job.error}
                      <Show when={job.error_detail}>
                        <span class="ls-sub ls-error-detail" data-field="history-error-detail">
                          {job.error_detail}
                        </span>
                      </Show>
                      <Show when={job.engine_stop === "failed" || job.engine_stop === "forced"}>
                        <span
                          class="ls-sub ls-engine-stop"
                          data-field="history-engine-stop"
                          data-how={job.engine_stop}
                          title={engineStopWords(job.engine_stop)}
                        >
                          {job.engine_stop === "failed" ? "engine stop failed" : "engine forced to stop"}
                        </span>
                      </Show>
                    </td>
                    <td class="ls-right ls-col-menu">
                      <Show when={job.state === "failed" || job.state === "cancelled"}>
                        <void-button
                          data-action="requeue"
                          size="sm"
                          ref={listen("void-click", async () => {
                            const again = await act("Requeue", () => api.requeue(job.id));
                            if (again) toast(`Queued ${again.id} (attempt ${again.attempt})`, "success");
                          })}
                        >
                          Requeue
                        </void-button>
                      </Show>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
        <Show when={historyTotal() > finished().length || historyShown() > HISTORY_SHORT}>
          <p class="ls-more">
            <Show when={historyTotal() > finished().length}>
              <void-button data-action="show-more" size="sm" ref={listen("void-click", () => setHistoryShown(historyShown() + 20))}>
                Show more
              </void-button>
            </Show>
            <Show when={historyShown() > HISTORY_SHORT}>
              <void-button data-action="show-fewer" size="sm" ref={listen("void-click", () => setHistoryShown(HISTORY_SHORT))}>
                Show the last {HISTORY_SHORT}
              </void-button>
            </Show>
            <span class="ls-muted ls-small">This browser remembers the choice.</span>
          </p>
        </Show>
      </Show>
    </Panel>
  );
}

export function Main(props: { embedded?: boolean } = {}) {
  const title = () => {
    if (viewing) return queue()?.machine || viewing;
    if (queue()?.machine) return queue()!.machine;
    if (peers()?.self) return peers()!.self;
    return props.embedded ? "Nexus Cluster" : location.hostname;
  };
  return (
    <>
      <PageHead crumb="Queue" title={title()}>
        <Show when={(queue()?.notifications_waiting ?? 0) > 0}>
          <span class="ls-state ls-small ls-muted" data-state="cancelled" data-card="notifications" title="Posts to ntfy that are kept and tried again">
            <i class="ls-dot" />
            <span class="ls-num">
              {queue()!.notifications_waiting} {queue()!.notifications_waiting === 1 ? "notification" : "notifications"} waiting
              <Show when={queue()!.notifications_cause}>
                {" "}
                (<span class="ls-mono">{queue()!.notifications_cause}</span>)
              </Show>
            </span>
          </span>
        </Show>
        <void-button data-action="new-job" variant="filled" size="sm" ref={listen("void-click", () => navigate("#/submit"))}>
          Submit a job
        </void-button>
      </PageHead>
      <Show
        when={queue()}
        fallback={
          <Show when={queueError()} fallback={<void-spinner label="Loading the queue" />}>
            {(err) => (
              <Panel
                card="queue-error"
                title={err().status === 401 ? "Authentication required" : err().status === 403 ? "Access denied" : "Daemon unreachable"}
              >
                <div class="ls-stack ls-pad">
                  <p class="ls-muted" data-field="queue-error-detail">
                    {err().status ? `HTTP ${err().status}: ` : ""}
                    {err().message}
                  </p>
                  <div>
                    <void-button size="sm" variant="filled" data-action="retry-queue" ref={listen("void-click", () => void retryNow())}>
                      Retry
                    </void-button>
                  </div>
                </div>
              </Panel>
            )}
          </Show>
        }
      >
        <Now />
        <Resources />
        <PausedJobs />
        <BackgroundRuns />
        <BackgroundRuns lane="build" />
        <Cluster />
        <Pending />
        <Finished />
      </Show>
    </>
  );
}
