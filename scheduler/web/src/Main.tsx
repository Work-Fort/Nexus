import { For, Show, createSignal } from "solid-js";
import { api, type JobSummary, type QueueEntry } from "./api";
import { act, finished, now, order, queue, toast } from "./store";
import { duration, edits, stateColor, when } from "./format";

export function Edits(props: { spec: JobSummary["server_spec"] | undefined }) {
  return (
    <Show when={edits(props.spec).length > 0} fallback={<span class="ls-muted">baseline</span>}>
      <span class="ls-tags">
        <For each={edits(props.spec)}>
          {(e) => (
            <void-tag size="sm">
              <span class="ls-mono">{e}</span>
            </void-tag>
          )}
        </For>
      </span>
    </Show>
  );
}

export function StateBadge(props: { state: string | undefined }) {
  return (
    <void-badge color={stateColor(props.state)} variant="outline">
      {props.state}
    </void-badge>
  );
}

function QueueCard() {
  const q = queue;
  const state = () => (q()?.halted ? "halted" : q()?.paused ? "paused" : q()?.current_job ? "running" : "idle");
  const color = () => ({ halted: "error", paused: "warning", running: "info", idle: "success" })[state()];
  const counts = () => q()?.counts ?? {};
  return (
    <void-card heading="Queue">
      <div class="ls-stack">
        <div class="ls-row">
          <void-badge color={color()} size="lg">
            {state()}
          </void-badge>
          <label class="ls-inline">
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
            <span>Paused</span>
          </label>
        </div>
        <Show when={q()?.paused}>
          <p class="ls-muted">The runner finishes the job it is working on, restores the baseline server and waits.</p>
        </Show>
        <Show when={q()?.halted}>
          <void-alert color="error">
            <div class="ls-row">
              <span>
                Halted after a fatal error: <span class="ls-mono">{q()?.halted}</span>. No job runs until this is cleared. Look at
                the test machine first.
              </span>
              <void-button color="error" variant="filled" size="sm" on:void-click={() => act("Clear the halt", api.unhalt)}>
                Clear the halt
              </void-button>
            </div>
          </void-alert>
        </Show>
        <div class="ls-stats">
          <void-stat label="Pending" value={String(counts().pending ?? 0)} size="sm" />
          <void-stat label="Done" value={String(counts().done ?? 0)} size="sm" />
          <void-stat label="Failed" value={String(counts().failed ?? 0)} size="sm" />
          <void-stat label="Cancelled" value={String(counts().cancelled ?? 0)} size="sm" />
        </div>
      </div>
    </void-card>
  );
}

function ServerCard() {
  const q = queue;
  return (
    <void-card heading="Model server">
      <div class="ls-stack">
        <div class="ls-row">
          <void-badge color={q()?.installed === "variant" ? "notice" : "success"} size="lg">
            {q()?.installed ?? "unknown"}
          </void-badge>
          <Show when={q()?.installed_image}>
            <span>
              image <span class="ls-mono">{q()?.installed_image}</span>
            </span>
          </Show>
        </div>
        <Show
          when={q()?.installed === "variant"}
          fallback={<p class="ls-muted">The baseline configuration is in place.</p>}
        >
          <p>
            Differs from the baseline, installed for <a href={"#/job/" + encodeURIComponent(q()?.installed_job ?? "")}>{q()?.installed_job}</a>:
          </p>
          <Edits spec={q()?.installed_server} />
        </Show>
      </div>
    </void-card>
  );
}

function RunningCard() {
  const q = queue;
  // never below zero: this clock and the daemon's can differ by a moment
  const elapsed = () => (q()?.current_since ? Math.max(0, (now() - Date.parse(q()!.current_since!)) / 1000) : undefined);
  return (
    <void-card heading="Running now">
      <div class="ls-stack">
        <Show when={q()?.current_job} fallback={<p class="ls-muted">Nothing is running.</p>}>
          <div class="ls-row">
            <a class="ls-strong" href={"#/job/" + encodeURIComponent(q()!.current_job!)}>
              {q()!.current_job}
            </a>
            <StateBadge state={q()!.current_state} />
            <span class="ls-grow" />
            <void-button color="error" size="sm" on:void-click={() => act("Cancel", () => api.cancel(q()!.current_job!))}>
              Cancel
            </void-button>
          </div>
          <dl class="ls-facts">
            <dt>Step</dt>
            <dd class="ls-mono">{q()!.current_step || "none yet"}</dd>
            <dt>Elapsed</dt>
            <dd>{duration(elapsed())}</dd>
            <dt>Memory guard</dt>
            <dd>
              <Show when={q()!.mem_available_gib !== undefined} fallback={<span class="ls-muted">no reading yet</span>}>
                {q()!.mem_available_gib!.toFixed(1)} GiB available; the step is stopped below {q()!.min_mem_available_gib} GiB
              </Show>
            </dd>
          </dl>
        </Show>
      </div>
    </void-card>
  );
}

function PendingCard() {
  const [editing, setEditing] = createSignal<QueueEntry | null>(null);
  const [priority, setPriority] = createSignal(0);
  // the neighbour within the same priority level, if any
  const neighbour = (i: number, step: number) => {
    const jobs = order();
    const other = jobs[i + step];
    return other && other.priority === jobs[i].priority ? other.id : undefined;
  };
  const move = (id: string, to: string, ref?: string) => act("Move", () => api.move(id, to, ref));
  const save = async () => {
    const job = editing();
    if (!job) return;
    setEditing(null);
    if (await act("Change priority", () => api.priority(job.id, priority()))) toast(`${job.id} now has priority ${priority()}`, "success");
  };
  return (
    <void-card heading="Pending, in the order they will run">
      <div class="ls-stack">
        <Show when={order().length > 0} fallback={<p class="ls-muted">No pending jobs.</p>}>
          <void-table hoverable compact>
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Job</th>
                  <th>Owner</th>
                  <th>Priority</th>
                  <th>Server configuration</th>
                  <th>Steps</th>
                  <th>Move within its priority</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                <For each={order()}>
                  {(job, i) => (
                    <>
                      <Show when={job.restart_before}>
                        <tr class="ls-restart">
                          <td colspan="8">
                            <void-badge color="warning" variant="outline" size="sm">
                              server restart
                            </void-badge>
                          </td>
                        </tr>
                      </Show>
                      <tr>
                        <td>{job.index}</td>
                        <td>
                          <a href={"#/job/" + encodeURIComponent(job.id)}>{job.id}</a>
                          <Show when={job.attempt > 1}>
                            <span class="ls-muted"> attempt {job.attempt}</span>
                          </Show>
                        </td>
                        <td>{job.owner}</td>
                        <td>
                          <void-button
                            size="sm"
                            title="Change priority"
                            on:void-click={() => {
                              setPriority(job.priority);
                              setEditing(job);
                            }}
                          >
                            {job.priority}
                          </void-button>
                        </td>
                        <td class="ls-wrap">
                          <Edits spec={job.server_spec} />
                        </td>
                        <td>{job.steps}</td>
                        <td>
                          <span class="ls-buttons">
                            <void-button size="sm" disabled={!neighbour(i(), -1)} on:void-click={() => move(job.id, "top")}>
                              Top
                            </void-button>
                            <void-button
                              size="sm"
                              disabled={!neighbour(i(), -1)}
                              on:void-click={() => move(job.id, "before", neighbour(i(), -1))}
                            >
                              Up
                            </void-button>
                            <void-button
                              size="sm"
                              disabled={!neighbour(i(), 1)}
                              on:void-click={() => move(job.id, "after", neighbour(i(), 1))}
                            >
                              Down
                            </void-button>
                            <void-button size="sm" disabled={!neighbour(i(), 1)} on:void-click={() => move(job.id, "bottom")}>
                              Bottom
                            </void-button>
                          </span>
                        </td>
                        <td>
                          <void-button size="sm" color="error" on:void-click={() => act("Cancel", () => api.cancel(job.id))}>
                            Cancel
                          </void-button>
                        </td>
                      </tr>
                    </>
                  )}
                </For>
              </tbody>
            </table>
          </void-table>
        </Show>
        {/* A new dialog for every opening: void-dialog 0.6.1 keeps its content only until it is first closed. */}
        <Show when={editing()}>
          <void-dialog
            open
            heading="Change priority"
            size="sm"
            on:void-close={() => setEditing(null)}
          >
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
                <void-button size="sm" on:void-click={() => setEditing(null)}>
                  Keep it
                </void-button>
                <void-button size="sm" variant="filled" color="info" on:void-click={save}>
                  Change priority
                </void-button>
              </div>
            </div>
          </void-dialog>
        </Show>
      </div>
    </void-card>
  );
}

function FinishedCard() {
  return (
    <void-card heading="Finished, newest first (the last 50)">
      <div class="ls-stack">
        <Show when={finished().length > 0} fallback={<p class="ls-muted">No finished jobs yet.</p>}>
          <void-table hoverable compact>
            <table>
              <thead>
                <tr>
                  <th>State</th>
                  <th>Job</th>
                  <th>Owner</th>
                  <th>Finished</th>
                  <th>Took</th>
                  <th>Steps</th>
                  <th>Exit codes</th>
                  <th>Error</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                <For each={finished()}>
                  {(job) => (
                    <tr>
                      <td>
                        <StateBadge state={job.state} />
                      </td>
                      <td>
                        <a href={"#/job/" + encodeURIComponent(job.id)}>{job.id}</a>
                        <Show when={job.attempt > 1}>
                          <span class="ls-muted"> attempt {job.attempt}</span>
                        </Show>
                      </td>
                      <td>{job.owner}</td>
                      <td>{when(job.finished_at)}</td>
                      <td>{job.started_at && job.finished_at ? duration(job.seconds ?? 0) : ""}</td>
                      <td>
                        {job.steps_done}/{job.steps}
                      </td>
                      <td class="ls-mono">{(job.exits ?? []).join(", ")}</td>
                      <td class="ls-mono">{job.error}</td>
                      <td>
                        <Show when={job.state === "failed" || job.state === "cancelled"}>
                          <void-button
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
      </div>
    </void-card>
  );
}

export function Main() {
  return (
    <div class="ls-stack">
      <div class="ls-grid">
        <QueueCard />
        <ServerCard />
        <RunningCard />
      </div>
      <PendingCard />
      <FinishedCard />
    </div>
  );
}
