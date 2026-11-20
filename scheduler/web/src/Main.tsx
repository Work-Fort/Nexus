import { For, Show, createEffect, createSignal, on } from "solid-js";
import { api, type QueueEntry } from "./api";
import { HISTORY_SHORT, act, finished, historyShown, historyTotal, now, order, queue, seq, setHistoryShown, toast } from "./store";
import { about, clock, duration, relative } from "./format";
import { Bar, Config, Empty, Icons, PageHead, Panel, Rel, State } from "./ui";

const jobHref = (id: string) => "#/job/" + encodeURIComponent(id);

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
    on([() => q()?.current_job, seq], async ([id]) => {
      if (!id) return setSteps([]);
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
    }),
  );
  const stepNo = () => {
    const i = steps().findIndex((s) => s.state === "running");
    return i >= 0 ? `step ${i + 1} of ${steps().length}` : "";
  };
  const held = () => (!q()?.halted && !q()?.paused ? q()?.held_by : undefined);
  // a state is what the machine serves while the queue has no experiment; it has no end
  const serving = () => (q()?.installed === "state" && !q()?.halted ? q()?.installed_state : undefined);
  const headline = () => (state() === "halted" ? "Halted" : state() === "paused" ? "Paused" : held() ? "Job paused" : serving() ? "Serving" : "Idle");
  // pausing the running job: what was asked for, said back in words
  const pauseJob = async (now: boolean, server: string) => {
    const r = await act("Pause the job", () => api.pauseJob(q()!.current_job!, now, server));
    if (!r) return;
    const when = r.restarts_step
      ? "Stopped now. Its tool cannot resume: the step starts from the beginning on resume."
      : r.loses_unit
        ? "Stopped now. The unit in flight is lost and is done again on resume."
        : r.wait === "unit"
          ? "Pausing after the current unit."
          : "Pausing when this step ends: its tool reports no progress.";
    toast(`${r.job}: ${when} ${r.server === "yield" ? "The baseline is restored and other jobs run." : "The variant stays installed and no other job runs."}`);
  };
  const unitWord = () => (q()?.progress?.report?.unit ?? "unit").replace(/s$/, "") || "unit";
  const pausingWords = () => (q()?.pausing === "unit" ? `pausing after the current ${unitWord()}` : q()?.pausing === "step" ? "pausing when this step ends" : "");
  const pick = (e: Event, fn: () => unknown) => {
    const menu = (e.currentTarget as HTMLElement).closest("void-dropdown-menu") as (HTMLElement & { open: boolean }) | null;
    if (menu) menu.open = false;
    (menu?.firstElementChild as HTMLElement | null)?.focus();
    void fn();
  };
  // the second half of the headline sentence
  const haltWords: Record<string, string> = { foreign_unit: "the Gufo unit was changed by someone else" };
  const detail = () => {
    if (q()?.halted) return haltWords[q()!.halted!] ?? q()!.halted!;
    if (q()?.paused) return `${counts().pending ?? 0} waiting`;
    if (held()) return `${held()} holds Gufo`;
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
    if (p.report) parts.push(`${p.report.done} of ${p.report.total} ${p.report.unit || "done"}`);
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
          <label class="ls-inline">
            <span class="ls-label">Paused</span>
            <void-switch
              checked={!!q()?.paused}
              color="warning"
              aria-label="Paused"
              on:void-change={async (e: CustomEvent<{ checked: boolean }>) => {
                const el = e.currentTarget as HTMLElement & { checked: boolean };
                await act(e.detail.checked ? "Pause" : "Resume", e.detail.checked ? api.pause : api.resume);
                el.checked = !!q()?.paused; // show what the daemon says, also when the call failed
              }}
            />
          </label>
          <Show when={q()?.paused && !q()?.halted}>
            <p class="ls-muted ls-small ls-wide">The runner finishes the job it is working on, restores the baseline Gufo and waits.</p>
          </Show>
        </div>

        <div class="ls-status-main" data-card="running">
          <Show
            when={q()?.current_job}
            fallback={
              <div>
                <p class="ls-headline">
                  {headline()}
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
                    ? "No job runs until the halt is cleared. Look at the test machine first."
                    : q()?.paused
                      ? "Pending jobs wait until the queue is resumed."
                      : held()
                        ? "The variant stays installed. Pending jobs wait until the paused job is resumed or cancelled."
                        : serving()
                          ? "It stays until a job is queued. The next pending job starts by itself and takes the machine."
                          : "The next pending job starts by itself."}
                </p>
                <Show when={q()?.halted}>
                  <p class="ls-halt-action" data-card="halt">
                    <void-button data-action="clear-the-halt" color="error" variant="filled" size="sm" on:void-click={() => act("Clear the halt", api.unhalt)}>
                      Clear the halt
                    </void-button>
                    <span class="ls-muted ls-small">
                      error code <span class="ls-mono">{q()?.halted}</span>
                    </span>
                  </p>
                </Show>
              </div>
            }
          >
            <div class="ls-status-job">
              <p class="ls-headline">
                <span class="ls-headline-sub">Running </span>
                <a href={jobHref(q()!.current_job!)}>{q()!.current_job}</a>
              </p>
              <p class="ls-muted" data-field="job-words">
                <Show when={jobWords()} fallback={stepNo() || "starting Gufo"}>
                  <span class="ls-num">{jobWords()}</span>
                </Show>
                <Show when={q()!.current_state && q()!.current_state !== "running"}> · {q()!.current_state}</Show>
                <Show when={pausingWords()}>
                  <span data-field="pausing"> · {pausingWords()}</span>
                </Show>
              </p>
            </div>
            <div class="ls-status-clock">
              <span class="ls-label">Elapsed</span>
              <span class="ls-clock ls-num" data-field="elapsed">
                {clock(elapsed())}
              </span>
            </div>
            <div class="ls-status-actions">
              <Show
                when={!q()?.pausing}
                fallback={
                  <void-button
                    data-action="keep-running"
                    size="sm"
                    title="Take the pause back"
                    on:void-click={() => act("Keep running", () => api.resumeJob(q()!.current_job!))}
                  >
                    Keep running
                  </void-button>
                }
              >
                <Show when={q()?.current_state === "running"}>
                  <void-dropdown-menu position="bottom-end">
                    <void-button
                      data-action="pause-job"
                      size="sm"
                      aria-haspopup="menu"
                      title="Pause this job and keep its results"
                      onKeyDown={(e: KeyboardEvent) => {
                        if (e.key === "Enter" || e.key === " ") (e.currentTarget as HTMLElement).click();
                      }}
                    >
                      Pause job
                    </void-button>
                    <void-dropdown-menu-item data-action="pause-unit-hold" on:void-select={(e: Event) => pick(e, () => pauseJob(false, "hold"))}>
                      After the current unit · keep the variant, nothing else runs
                    </void-dropdown-menu-item>
                    <void-dropdown-menu-item data-action="pause-unit-yield" on:void-select={(e: Event) => pick(e, () => pauseJob(false, "yield"))}>
                      After the current unit · restore the baseline, other jobs run
                    </void-dropdown-menu-item>
                    <void-dropdown-menu-item data-action="pause-now-hold" on:void-select={(e: Event) => pick(e, () => pauseJob(true, "hold"))}>
                      Now, losing the unit in flight · keep the variant
                    </void-dropdown-menu-item>
                    <void-dropdown-menu-item data-action="pause-now-yield" on:void-select={(e: Event) => pick(e, () => pauseJob(true, "yield"))}>
                      Now, losing the unit in flight · restore the baseline
                    </void-dropdown-menu-item>
                  </void-dropdown-menu>
                </Show>
              </Show>
              <void-button data-action="cancel" color="error" size="sm" on:void-click={() => act("Cancel", () => api.cancel(q()!.current_job!))}>
                Cancel
              </void-button>
            </div>
            <Show when={steps().length > 0}>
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
                aria-valuetext={jobWords() || stepNo()}
                data-determinate={q()?.progress?.fraction !== undefined}
              >
                <ol class="ls-steps">
                  <For each={steps()}>
                    {(s, i) => (
                      <li data-state={s.state} data-determinate={stepFill(i(), s.state) !== undefined} title={`${s.name}: ${s.state}`}>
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

      <section class="ls-figures" aria-label="Key figures">
        <div class="ls-figure" data-card="pending-count">
          <span class="ls-label">Pending</span>
          <span class="ls-value ls-num">{counts().pending ?? 0}</span>
          <span class="ls-muted ls-small">
            {restarts()} Gufo {restarts() === 1 ? "restart" : "restarts"} ahead
          </span>
        </div>
        <div class="ls-figure" data-card="server">
          <span
            class="ls-label ls-state"
            data-state={
              q()?.installed === "variant" ? "variant" : q()?.installed === "baseline" || q()?.installed === "state" ? "baseline" : q()?.installed === "foreign" ? "foreign" : "unknown"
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
            <span class="ls-value" classList={{ "ls-value-words": q()?.installed === "state" }} data-field="installed">
              {q()?.installed === "variant" ? "Variant" : q()?.installed === "baseline" ? "Baseline" : q()?.installed === "state" ? q()?.installed_state : "Unknown"}
            </span>
          </Show>
          <span class="ls-muted ls-small" hidden={q()?.installed === "foreign"}>
            <Show when={q()?.installed_image}>
              image <span class="ls-mono">{q()?.installed_image}</span>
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
            <Show when={q()?.installed === "baseline"}>The baseline configuration is in place.</Show>
          </span>
          <Show when={q()?.installed === "variant" || q()?.installed === "state"}>
            <Config spec={q()?.installed_server} />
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
    </>
  );
}

function Pending() {
  const [editing, setEditing] = createSignal<QueueEntry | null>(null);
  const [priority, setPriority] = createSignal(0);
  const [dragged, setDragged] = createSignal<QueueEntry | null>(null);
  const [over, setOver] = createSignal("");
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
    const n = order().length;
    const jobs = `${n} ${n === 1 ? "job" : "jobs"}`;
    const r = restarts();
    if (r === 0) return jobs;
    if (n > 1 && r === n) return `${jobs} · Gufo restarts before each`;
    return `${jobs} · ${r} Gufo ${r === 1 ? "restart" : "restarts"}`;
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
        order().length > 0
          ? summary()
          : undefined
      }
    >
      <Show
        when={order().length > 0}
        fallback={
          <Empty icon={<Icons.queue />} title="No pending jobs.">
            Submit a job from the top bar, the command line or an agent's tools.
          </Empty>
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
                <th>Gufo configuration</th>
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
                    on(
                      () => job.index,
                      () => {
                        row?.classList.remove("ls-moved");
                        void row?.offsetWidth;
                        row?.classList.add("ls-moved");
                      },
                      { defer: true },
                    ),
                  );
                  return (
                    <>
                      <tr
                        ref={row}
                        data-job={job.id}
                        data-restart-before={job.restart_before ? "" : undefined}
                        draggable={!!(neighbour(i(), -1) || neighbour(i(), 1))}
                        classList={{ "ls-drop": over() === job.id }}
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
                          </a>
                          <span class="ls-sub">
                            {job.owner}
                            <Show when={job.attempt > 1}> · attempt {job.attempt}</Show>
                          </span>
                        </td>
                        <td class="ls-right" data-label="Priority">
                          <void-button
                            data-action="priority"
                            size="sm"
                            title="Change priority"
                            aria-label={`Priority ${job.priority} of ${job.id}; change it`}
                            on:void-click={() => {
                              setPriority(job.priority);
                              setEditing(job);
                            }}
                          >
                            {job.priority}
                          </void-button>
                        </td>
                        <td class="ls-wrap" data-label="Gufo">
                          {/* only what differs is shown: a job on the configuration of the one before it saves a restart */}
                          <Show when={!job.restart_before && i() > 0} fallback={<Config spec={job.server_spec} />}>
                            <span class="ls-muted ls-same" data-field="same">
                              same as above
                            </span>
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
                          <void-dropdown-menu position="bottom-end">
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
                            <void-dropdown-menu-item data-action="top" disabled={!neighbour(i(), -1)} on:void-select={(e: Event) => choose(e, () => move(job.id, "top"))}>
                              Move to the top
                            </void-dropdown-menu-item>
                            <void-dropdown-menu-item
                              data-action="up"
                              disabled={!neighbour(i(), -1)}
                              on:void-select={(e: Event) => choose(e, () => move(job.id, "before", neighbour(i(), -1)))}
                            >
                              Move up
                            </void-dropdown-menu-item>
                            <void-dropdown-menu-item
                              data-action="down"
                              disabled={!neighbour(i(), 1)}
                              on:void-select={(e: Event) => choose(e, () => move(job.id, "after", neighbour(i(), 1)))}
                            >
                              Move down
                            </void-dropdown-menu-item>
                            <void-dropdown-menu-item data-action="bottom" disabled={!neighbour(i(), 1)} on:void-select={(e: Event) => choose(e, () => move(job.id, "bottom"))}>
                              Move to the bottom
                            </void-dropdown-menu-item>
                            <void-dropdown-menu-item data-action="cancel" destructive on:void-select={(e: Event) => choose(e, () => act("Cancel", () => api.cancel(job.id)))}>
                              Cancel the job
                            </void-dropdown-menu-item>
                          </void-dropdown-menu>
                        </td>
                      </tr>
                    </>
                  );
                }}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
      {/* A new dialog for every opening: void-dialog 0.6.1 keeps its content only until it is first closed. */}
      <Show when={editing()}>
        <void-dialog open heading="Change priority" size="sm" on:void-close={() => setEditing(null)}>
          <div class="ls-stack">
            <p>
              Priority of <span class="ls-mono">{editing()?.id}</span>, from -100 to 100. Higher runs first. A new priority forgets any move.
            </p>
            <void-number-input
              label="Priority"
              min={-100}
              max={100}
              step={1}
              value={priority()}
              on:void-change={(e: CustomEvent<{ value: number }>) => setPriority(Math.round(Number(e.detail.value)))}
            />
            <div class="ls-row">
              <span class="ls-grow" />
              <void-button data-action="keep-it" size="sm" on:void-click={() => setEditing(null)}>
                Keep it
              </void-button>
              <void-button data-action="change-priority" size="sm" variant="filled" color="info" on:void-click={save}>
                Change priority
              </void-button>
            </div>
          </div>
        </void-dialog>
      </Show>
    </Panel>
  );
}

// PausedJobs lists the jobs that were paused: each keeps its results and waits for
// "Resume" or "Cancel". The section is absent when no job is paused.
function PausedJobs() {
  const jobs = () => queue()?.paused_jobs ?? [];
  const resume = async (id: string) => {
    const r = await act("Resume", () => api.resumeJob(id));
    if (!r) return;
    const what = r.restarts_step ? `step ${r.step} starts from the beginning` : r.step ? `step ${r.step} continues from its finished units` : "its next step starts";
    toast(`${r.job}: ${what}${r.queue_paused ? ", when the queue is resumed" : ""}.`);
  };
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
                    </td>
                    <td data-label="Stopped in" class="ls-mono">
                      {job.step || "between two steps"}
                    </td>
                    <td data-label="Paused">
                      <Rel iso={job.at} />
                    </td>
                    <td data-label="Gufo" data-field="server">
                      {job.server === "yield" ? "baseline restored · other jobs run" : "variant kept · no other job runs"}
                    </td>
                    <td class="ls-right">
                      <span class="ls-inline">
                        <Show
                          when={!job.resume_requested}
                          fallback={
                            <span class="ls-muted ls-small" data-field="resuming">
                              {queue()?.paused ? "resumes when the queue does" : "resuming"}
                            </span>
                          }
                        >
                          <void-button data-action="resume-job" size="sm" variant="filled" color="info" on:void-click={() => resume(job.id)}>
                            Resume
                          </void-button>
                        </Show>
                        <void-button data-action="cancel" size="sm" color="error" on:void-click={() => act("Cancel", () => api.cancel(job.id))}>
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
          <Empty icon={<Icons.history />} title="No finished jobs yet.">
            Jobs appear here when they are done, have failed or were cancelled.
          </Empty>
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
                      </a>
                      <span class="ls-sub">
                        {job.owner}
                        <Show when={job.attempt > 1}> · attempt {job.attempt}</Show>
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
                    <td class="ls-mono ls-muted" data-label="Error">
                      {job.error}
                    </td>
                    <td class="ls-right ls-col-menu">
                      <Show when={job.state === "failed" || job.state === "cancelled"}>
                        <void-button
                          data-action="requeue"
                          size="sm"
                          on:void-click={async () => {
                            const again = await act("Requeue", () => api.requeue(job.id));
                            if (again) toast(`Queued ${again.id} (attempt ${again.attempt})`, "success");
                          }}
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
              <void-button data-action="show-more" size="sm" on:void-click={() => setHistoryShown(historyShown() + 20)}>
                Show more
              </void-button>
            </Show>
            <Show when={historyShown() > HISTORY_SHORT}>
              <void-button data-action="show-fewer" size="sm" on:void-click={() => setHistoryShown(HISTORY_SHORT)}>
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

export function Main() {
  return (
    <>
      <PageHead crumb="Queue" title={location.hostname}>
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
        <void-button data-action="new-job" variant="filled" size="sm" on:void-click={() => (location.hash = "#/submit")}>
          Submit a job
        </void-button>
      </PageHead>
      <Show when={queue()} fallback={<void-spinner label="Loading the queue" />}>
        <Now />
        <PausedJobs />
        <Pending />
        <Finished />
      </Show>
    </>
  );
}
