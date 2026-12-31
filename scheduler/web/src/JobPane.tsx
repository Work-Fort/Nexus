// The job chosen on the Jobs screen: how far it is, its steps, its log as it is written, and what can
// be done with it. Everything else about a job is on its own page (JobView.tsx).
import { For, Show, createEffect, createSignal, flush, onCleanup } from "solid-js";
import { api, type ApiError, type JobDetail, type StepResult } from "./api";
import { clock, duration, relative } from "./format";
import { elapsedOf, queueStop, short, type JobRow } from "./jobs";
import { showFiles } from "./Outputs";
import { resumePaused } from "./Pause";
import { act, navigate, now, order, queue, readOnly, seq, toast } from "./store";
import { ActionDialog, Icons, RowMenu, RowMenuItem, StallBadge, State, listen } from "./ui";

const TAIL = 200;
const KEEP = 256 * 1024; // what the page keeps of a followed log

interface Step {
  name: string;
  state: string;
  result?: StepResult;
}

// stepsOf: the steps that ran, then the planned ones.
function stepsOf(job: JobDetail | null): Step[] {
  const ran = job?.run.steps ?? [];
  const planned = (job?.spec.steps as { tool?: string; name?: string }[] | undefined) ?? [];
  return Array.from({ length: Math.max(ran.length, planned.length) }, (_, i) => ({
    name: ran[i]?.name ?? planned[i]?.name ?? `${String(i + 1).padStart(2, "0")}-${planned[i]?.tool ?? "step"}`,
    state: ran[i]?.outcome || "pending",
    result: ran[i],
  }));
}

function stepTime(s: Step): string {
  if (!s.result?.started_at) return "";
  if (s.state === "running") return clock(elapsedOf(s.result.started_at));
  if (!s.result.finished_at) return "";
  return clock((Date.parse(s.result.finished_at) - Date.parse(s.result.started_at)) / 1000);
}

// A finger does not hover: a tap shows the tooltip until the next touch elsewhere.
function showOnTap(e: PointerEvent) {
  const tip = e.currentTarget as HTMLElement & { open: boolean };
  if (e.pointerType !== "touch") return;
  tip.open = true;
  const away = (next: PointerEvent) => {
    if (tip.contains(next.target as Node)) return;
    tip.open = false;
    document.removeEventListener("pointerdown", away, true);
  };
  document.addEventListener("pointerdown", away, true);
}

export function JobPane(props: { row: JobRow; onBack?: () => void }) {
  const [job, setJob] = createSignal<JobDetail | null>(null);
  const [error, setError] = createSignal("");
  const [editing, setEditing] = createSignal(false);
  createEffect(
    () => [props.row.id, seq(), props.row.state] as const,
    ([id]) => {
      api.job(id).then(
        (j) => {
          setJob(j);
          setError("");
        },
        (e: ApiError) => void setError(e.message),
      );
    },
  );
  const steps = () => stepsOf(job());
  const current = () => steps().findIndex((s) => s.state === "running");
  const progress = () => props.row.progress;
  const stepWords = () => {
    const n = progress()?.step || current() + 1;
    const of = progress()?.steps || steps().length;
    return n > 0 && of > 0 ? `step ${n} of ${of}` : "";
  };

  // The one big fact of the job, and the words after it.
  const headline = (): [string, string] => {
    const r = props.row;
    if (r.tab === "running") {
      const eta = progress()?.eta_seconds;
      const lead = eta !== undefined ? short(eta) : clock(elapsedOf(r.since)) || r.state;
      return [lead, [eta !== undefined ? "left" : r.since ? "elapsed" : "", stepWords() || (r.aside && !r.since ? `on ${r.aside}` : "")].filter(Boolean).join(" · ")];
    }
    if (r.tab === "queued") {
      if (r.paused) return ["Job paused", r.resumeRequested ? "resumes in its turn" : (r.why ?? "")];
      if (queueStop() === "paused") return ["Paused", "— waits for the queue to resume"];
      if (queueStop() === "halted") return ["Halted", ""];
      if (r.startsIn !== undefined && r.startsIn > 0) return [short(r.startsIn), ["until it starts", r.why].filter(Boolean).join(" · ")];
      return [r.startsIn !== undefined && !r.why ? "Next" : "Queued", r.why ?? ""];
    }
    const j = r.ended!;
    const at = steps().findIndex((s) => !["ok", "skipped", "pending"].includes(s.state));
    const where = r.state !== "done" && at >= 0 ? ` at step ${at + 1} of ${steps().length}` : "";
    return [relative(j.finished_at, now()), `${r.state}${where}${j.started_at && j.seconds ? ` · took ${duration(j.seconds)}` : ""}`];
  };
  // how full a step's part of the bar is; undefined: it runs and does not say how far it is
  const fill = (s: Step) => {
    if (s.state === "pending") return 0;
    if (s.state !== "running") return 1;
    const rep = progress()?.report;
    return rep && rep.total > 0 ? rep.done / rep.total : undefined;
  };
  const errorWords = () => [props.row.ended?.error, props.row.ended?.error_detail].filter(Boolean).join(": ");

  // the neighbour in the order with the same priority: only there can a job be moved
  const neighbour = (by: number) => {
    const list = order();
    const i = list.findIndex((j) => j.id === props.row.id);
    const other = list[i + by];
    return i >= 0 && other && other.priority === list[i].priority ? other.id : undefined;
  };
  const move = (to: string, ref?: string) => void act("Move", () => api.move(props.row.id, to, ref));
  const retry = async () => {
    const again = await act("Retry", () => api.requeue(props.row.id));
    if (again) toast(`Queued ${again.id} (attempt ${again.attempt})`, "success");
  };
  const full = () => navigate("#/job/" + encodeURIComponent(props.row.id));

  return (
    <section class="ls-job-pane" data-card="job-pane" data-job={props.row.id} aria-label={props.row.id}>
      <Show when={props.onBack}>
        <div>
          <void-button size="sm" variant="ghost" data-action="jobs-back" ref={listen("void-click", () => props.onBack?.())}>
            <Icons.back />
            Jobs
          </void-button>
        </div>
      </Show>
      <header class="ls-job-bar">
        <h2>{props.row.id}</h2>
        <State state={props.row.state} />
        <StallBadge since={progress()?.stalled_since} nowMs={now()} />
        <span class="ls-job-acts">
          <Show when={!readOnly()}>
            <Show when={props.row.paused && !props.row.resumeRequested}>
              <void-button size="sm" variant="outline" data-action="resume-job" ref={listen("void-click", () => void resumePaused(props.row.id))}>
                Resume
              </void-button>
            </Show>
            <Show when={props.row.tab !== "recent"}>
              <void-button size="sm" variant="outline" data-action="cancel" ref={listen("void-click", () => void act("Cancel", () => api.cancel(props.row.id)))}>
                Cancel
              </void-button>
            </Show>
            {/* the daemon queues only a failed or cancelled job again */}
            <Show when={props.row.state === "failed" || props.row.state === "cancelled"}>
              <void-button size="sm" variant="outline" data-action="retry" ref={listen("void-click", () => void retry())}>
                Retry
              </void-button>
            </Show>
          </Show>
          <RowMenu action="job-menu">
            <RowMenuItem action="open-job" onSelect={full}>
              Open full job details
            </RowMenuItem>
            <Show when={queue()?.outputs_enabled && props.row.tab !== "queued"}>
              <RowMenuItem
                action="output-files"
                onSelect={() => {
                  showFiles();
                  full();
                }}
              >
                Output files
              </RowMenuItem>
            </Show>
            <Show when={props.row.entry && !readOnly()}>
              <RowMenuItem action="top" disabled={!neighbour(-1)} onSelect={() => move("top")}>
                Move to the top
              </RowMenuItem>
              <RowMenuItem action="up" disabled={!neighbour(-1)} onSelect={() => move("before", neighbour(-1))}>
                Move up
              </RowMenuItem>
              <RowMenuItem action="down" disabled={!neighbour(1)} onSelect={() => move("after", neighbour(1))}>
                Move down
              </RowMenuItem>
              <RowMenuItem action="bottom" disabled={!neighbour(1)} onSelect={() => move("bottom")}>
                Move to the bottom
              </RowMenuItem>
              <RowMenuItem action="priority" onSelect={() => setEditing(true)}>
                Change priority
              </RowMenuItem>
            </Show>
          </RowMenu>
        </span>
      </header>
      <p class="ls-job-lead" data-field="job-lead">
        <strong class="ls-num">{headline()[0]}</strong> <span class="ls-muted">{headline()[1]}</span>
      </p>
      <Show when={errorWords()}>
        <p class="ls-small ls-error ls-break" data-field="job-error">
          {errorWords()}
        </p>
      </Show>
      <Show when={error()}>
        <p class="ls-small ls-error">{error()}</p>
      </Show>
      <Show when={props.row.tab === "running" && steps().length > 0}>
        <div
          class="ls-segments"
          role="progressbar"
          aria-label={`Progress of ${props.row.id}`}
          aria-valuemin={progress()?.fraction === undefined ? undefined : 0}
          aria-valuemax={progress()?.fraction === undefined ? undefined : 100}
          aria-valuenow={progress()?.fraction === undefined ? undefined : Math.round(progress()!.fraction! * 100)}
          aria-valuetext={headline().join(" ")}
        >
          <For each={steps()} keyed={false}>
            {(s) => (
              <void-tooltip side="top" ref={listen("pointerup", showOnTap)}>
                <void-tooltip-trigger>
                  <span class="ls-bar" data-determinate={String(fill(s()) !== undefined)}>
                    <i style={fill(s()) === undefined ? undefined : { width: `${Math.round(fill(s())! * 100)}%` }} />
                  </span>
                </void-tooltip-trigger>
                <void-tooltip-content class="ls-num">{[s().name, s().state, stepTime(s())].filter(Boolean).join(" · ")}</void-tooltip-content>
              </void-tooltip>
            )}
          </For>
        </div>
      </Show>
      <ol class="ls-job-steps" data-field="job-steps">
        <For each={steps()} keyed={false}>
          {(s) => (
            <li class="ls-state" data-state={s().state} aria-current={s().state === "running" ? "step" : undefined}>
              <i class="ls-dot" />
              <span class="ls-break">{s().name}</span>
              <span class="ls-sr">{s().state}</span>
              <span class="ls-num ls-job-steptime">{stepTime(s())}</span>
            </li>
          )}
        </For>
      </ol>
      <Show when={queue()?.outputs_enabled && job()?.run.steps?.length ? job() : null}>{(j) => <JobLog job={j()} />}</Show>
      <Show when={editing()}>
        <PriorityDialog id={props.row.id} value={props.row.entry?.priority ?? 0} onClose={() => setEditing(false)} />
      </Show>
    </section>
  );
}

function PriorityDialog(props: { id: string; value: number; onClose: () => void }) {
  const [value, setValue] = createSignal(props.value);
  const save = async () => {
    const n = value();
    if (await act("Change priority", () => api.priority(props.id, n))) toast(`${props.id} now has priority ${n}`, "success");
  };
  return (
    <ActionDialog card="job-priority" title="Change priority" submit="Change priority" onSubmit={() => void save()} onClose={props.onClose}>
      <p>
        Priority of <span class="ls-name">{props.id}</span>, from -100 to 100. Higher runs first. A new priority forgets any move.
      </p>
      <void-field label="Priority">
        <void-number-input
          min={-100}
          max={100}
          step={1}
          value={value()}
          ref={listen("void-change", (e: CustomEvent<{ value: number | null }>) => {
            if (e.detail.value !== null) setValue(Math.round(Number(e.detail.value)));
          })}
        />
      </void-field>
    </ActionDialog>
  );
}

// JobLog shows the log of the step that runs, as it is written, or of the last one that ran.
function JobLog(props: { job: JobDetail }) {
  const [text, setText] = createSignal("");
  const [error, setError] = createSignal("");
  let box: HTMLPreElement | undefined;
  let abort: AbortController | undefined;
  let again: ReturnType<typeof setTimeout> | undefined;
  const shown = () => {
    const ran = (props.job.run.steps ?? []).filter((s) => s.started_at || s.outcome === "running");
    return ran.find((s) => s.outcome === "running") ?? ran[ran.length - 1];
  };
  const stop = () => {
    clearTimeout(again);
    abort?.abort();
  };
  const put = (next: string) => {
    const atEnd = !box || box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    setText(next.slice(-KEEP));
    if (!atEnd) return;
    queueMicrotask(() => {
      flush();
      if (box) box.scrollTop = box.scrollHeight;
    });
  };
  const load = async (id: string, step: string, runs: boolean) => {
    stop();
    const ac = (abort = new AbortController());
    setError("");
    try {
      if (!runs) {
        const r = await api.stepLog(id, step, TAIL);
        if (!ac.signal.aborted) put(r.text);
        return;
      }
      let got = ""; // each stream begins with the tail again
      await api.followLog(id, step, TAIL, (t) => !ac.signal.aborted && put((got = (got + t).slice(-KEEP))), ac.signal);
      // the daemon ends the stream of a log that is quiet for long: go on while the step runs
      if (!ac.signal.aborted) again = setTimeout(() => void load(id, step, true), 3000);
    } catch (e) {
      if (!ac.signal.aborted) setError((e as ApiError).message);
    }
  };
  onCleanup(stop);
  createEffect(
    () => [props.job.id, shown()?.name ?? "", shown()?.outcome === "running"] as const,
    ([id, step, runs]) => void (step && load(id, step, runs)),
  );
  return (
    <Show when={shown()}>
      <div class="ls-job-log" data-card="job-log">
        <h3>Logs</h3>
        <Show when={error()}>
          <p class="ls-small ls-error" data-field="job-log-error">
            {error()}
          </p>
        </Show>
        <pre ref={(el: HTMLPreElement) => (box = el)} tabindex="0" role="region" aria-label="Logs" data-field="job-log">
          {text()}
        </pre>
      </div>
    </Show>
  );
}
