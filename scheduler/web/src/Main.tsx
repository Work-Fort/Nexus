import { For, Show, createEffect, createSignal, on } from "solid-js";
import { api, type QueueEntry } from "./api";
import { act, finished, now, order, queue, toast } from "./store";
import { clock, duration } from "./format";
import { Config, Empty, Icons, PageHead, Panel, Rel, State } from "./ui";

const jobHref = (id: string) => "#/job/" + encodeURIComponent(id);

// The top of the page: what the machine is doing right now. The running job leads.
function Now() {
  const q = queue;
  const state = () => (q()?.halted ? "halted" : q()?.paused ? "paused" : q()?.current_job ? "running" : "idle");
  const color = () => ({ halted: "error", paused: "warning", running: "info", idle: "success" })[state()];
  const counts = () => q()?.counts ?? {};
  const elapsed = () => (q()?.current_since ? Math.max(0, (now() - Date.parse(q()!.current_since!)) / 1000) : undefined);
  // how far the memory reading is above the floor, for the slim bar: full at 4 times the floor
  const headroom = () => {
    const mem = q()?.mem_available_gib;
    const floor = q()?.min_mem_available_gib || 0;
    return mem === undefined || floor <= 0 ? 0 : Math.max(0, Math.min(100, ((mem - floor) / (3 * floor)) * 100));
  };
  return (
    <section class="ls-now" data-state={state()} aria-label="What the machine is doing now">
      <div class="ls-now-cell ls-now-running" data-card="running">
        <div class="ls-label">Running now</div>
        <Show
          when={q()?.current_job}
          fallback={
            <div class="ls-now-idle">
              <p class="ls-now-title ls-muted">Nothing is running.</p>
              <p class="ls-muted">{q()?.paused ? "The queue is paused." : q()?.halted ? "The queue is halted." : "The next pending job starts by itself."}</p>
            </div>
          }
        >
          <div class="ls-row">
            <a class="ls-now-title ls-mono" href={jobHref(q()!.current_job!)}>
              {q()!.current_job}
            </a>
            <State state={q()!.current_state} />
            <span class="ls-grow" />
            <void-button data-action="cancel" color="error" size="sm" on:void-click={() => act("Cancel", () => api.cancel(q()!.current_job!))}>
              Cancel
            </void-button>
          </div>
          <dl class="ls-now-facts">
            <div>
              <dt>Step</dt>
              <dd class="ls-mono">{q()!.current_step || "starting the server"}</dd>
            </div>
            <div>
              <dt>Elapsed</dt>
              <dd class="ls-num ls-big" data-field="elapsed">
                {clock(elapsed())}
              </dd>
            </div>
            <div class="ls-now-guard">
              <dt>Memory guard</dt>
              <dd>
                <Show when={q()!.mem_available_gib !== undefined} fallback={<span class="ls-muted">no reading yet</span>}>
                  <span class="ls-num">{q()!.mem_available_gib!.toFixed(1)} GiB available; the step is stopped below {q()!.min_mem_available_gib} GiB</span>
                  <void-progress value={headroom()} max={100} size="sm" color={headroom() < 15 ? "warning" : "success"} aria-label="Memory above the guard's floor" />
                </Show>
              </dd>
            </div>
          </dl>
        </Show>
      </div>

      <div class="ls-now-cell" data-card="queue">
        <div class="ls-label">Queue</div>
        <div class="ls-row">
          <void-badge color={color()} size="lg">
            {state()}
          </void-badge>
          <span class="ls-grow" />
          <label class="ls-inline">
            <span class="ls-muted">Paused</span>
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
        </div>
        <p class="ls-stats" aria-label="Jobs by state">
          <span>
            <b class="ls-num">{counts().pending ?? 0}</b> pending
          </span>
          <span>
            <b class="ls-num">{counts().done ?? 0}</b> done
          </span>
          <span>
            <b class="ls-num">{counts().failed ?? 0}</b> failed
          </span>
          <span>
            <b class="ls-num">{counts().cancelled ?? 0}</b> cancelled
          </span>
        </p>
        <Show when={q()?.paused && !q()?.halted}>
          <p class="ls-muted ls-small">The runner finishes the job it is working on, restores the baseline server and waits.</p>
        </Show>
        <Show when={q()?.halted}>
          <void-alert color="error">
            <div class="ls-stack">
              <span>
                Halted after a fatal error: <span class="ls-mono">{q()?.halted}</span>. No job runs until this is cleared. Look at
                the test machine first.
              </span>
              <void-button data-action="clear-the-halt" color="error" variant="filled" size="sm" on:void-click={() => act("Clear the halt", api.unhalt)}>
                Clear the halt
              </void-button>
            </div>
          </void-alert>
        </Show>
      </div>

      <div class="ls-now-cell" data-card="server">
        <div class="ls-label">Model server</div>
        <div class="ls-row">
          <State state={q()?.installed === "variant" ? "variant" : q()?.installed === "baseline" ? "baseline" : "unknown"} />
          <Show when={q()?.installed_image}>
            <span class="ls-muted">
              image <span class="ls-mono ls-text">{q()?.installed_image}</span>
            </span>
          </Show>
        </div>
        <Show when={q()?.installed === "variant"} fallback={<p class="ls-muted ls-small">The baseline configuration is in place.</p>}>
          <p class="ls-muted ls-small">
            Differs from the baseline, installed for <a href={jobHref(q()?.installed_job ?? "")}>{q()?.installed_job}</a>:
          </p>
          <Config spec={q()?.installed_server} />
        </Show>
      </div>
    </section>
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
          ? `${order().length} ${order().length === 1 ? "job" : "jobs"} in run order · ${restarts()} server ${restarts() === 1 ? "restart" : "restarts"}`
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
                <th>Server configuration</th>
                <th class="ls-right">Steps</th>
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
                      <Show when={job.restart_before}>
                        <tr class="ls-restart" data-restart>
                          <td colspan="7">
                            <span class="ls-restart-label">
                              <Icons.restart />
                              server restart
                            </span>
                          </td>
                        </tr>
                      </Show>
                      <tr
                        ref={row}
                        data-job={job.id}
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
                        <td class="ls-wrap" data-label="Server">
                          <Config spec={job.server_spec} />
                        </td>
                        <td class="ls-right ls-num" data-label="Steps">
                          {job.steps}
                        </td>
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

function Finished() {
  return (
    <Panel card="finished" title="History" flush meta={finished().length > 0 ? `the last ${finished().length} finished, newest first` : undefined}>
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
      </Show>
    </Panel>
  );
}

export function Main() {
  return (
    <>
      <PageHead crumb="Queue" title={location.hostname}>
        <void-button data-action="new-job" variant="filled" size="sm" on:void-click={() => (location.hash = "#/submit")}>
          Submit a job
        </void-button>
      </PageHead>
      <Show when={queue()} fallback={<void-spinner label="Loading the queue" />}>
        <Now />
        <Pending />
        <Finished />
      </Show>
    </>
  );
}
