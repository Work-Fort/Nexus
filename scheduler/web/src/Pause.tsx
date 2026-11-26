import { Show } from "solid-js";
import { api } from "./api";
import { act, queue, readOnly, toast } from "./store";

// resumePaused resumes a paused job and says back, in words, where it continues.
export async function resumePaused(id: string) {
  const r = await act("Resume", () => api.resumeJob(id));
  if (!r) return;
  const what = r.restarts_step ? `step ${r.step} starts from the beginning` : r.step ? `step ${r.step} continues from its finished units` : "its next step starts";
  const turn = r.in_turn ? (r.ahead ? `, in its turn: ${r.ahead} ${r.ahead === 1 ? "job runs" : "jobs run"} before it` : ", next") : "";
  toast(`${r.job}: ${what}${turn}${r.queue_paused ? ", when the queue is resumed" : ""}.`);
}

// pauseJob asks for a pause and says back what was asked for.
async function pauseJob(id: string, now: boolean, server: string) {
  const r = await act("Pause the job", () => api.pauseJob(id, now, server));
  if (!r) return;
  const when = r.restarts_step
    ? "Stopped now. Its tool cannot resume: the step starts from the beginning on resume."
    : r.loses_unit
      ? "Stopped now. The unit in flight is lost and is done again on resume."
      : r.wait === "tasks"
        ? "Its tool is asked to finish the tasks that are running and to start no new ones; the job pauses when it exits."
        : r.wait === "unit-or-step"
        ? "Pausing at the next unit boundary if its tool reports progress (none yet), otherwise when this step ends."
        : r.wait === "unit"
        ? "Pausing after the current unit."
        : "Pausing when this step ends: its tool reports no progress.";
  const msg = r.message ? r.message.charAt(0).toUpperCase() + r.message.slice(1) : "";
  toast(`${r.job}: ${when} ${msg}.`);
}

// PauseControls are the pause and resume actions of one job, the same on the queue's page
// and on the job's own: "Pause job" (a menu of how) while it runs, "Keep running" while a
// pause waits for the current unit, "Resume" once it is paused. Nothing for any other job.
export function PauseControls(props: { job: string }) {
  const q = queue;
  const current = () => q()?.current_job === props.job;
  const paused = () => (q()?.paused_jobs ?? []).find((j) => j.id === props.job);
  const pick = (e: Event, fn: () => unknown) => {
    const menu = (e.currentTarget as HTMLElement).closest("void-dropdown-menu") as (HTMLElement & { open: boolean }) | null;
    if (menu) menu.open = false;
    (menu?.firstElementChild as HTMLElement | null)?.focus();
    void fn();
  };
  return (
    <Show when={!readOnly()}>
      <Show when={current() && q()?.pausing}>
        <void-button data-action="keep-running" size="sm" title="Take the pause back" on:void-click={() => act("Keep running", () => api.resumeJob(props.job))}>
          Keep running
        </void-button>
      </Show>
      <Show when={current() && !q()?.pausing && q()?.current_state === "running"}>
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
          <void-dropdown-menu-item data-action="pause-unit-hold" on:void-select={(e: Event) => pick(e, () => pauseJob(props.job, false, "hold"))}>
            After the current unit · keep the variant, nothing else runs
          </void-dropdown-menu-item>
          <void-dropdown-menu-item data-action="pause-unit-yield" on:void-select={(e: Event) => pick(e, () => pauseJob(props.job, false, "yield"))}>
            After the current unit · restore the baseline, other jobs run
          </void-dropdown-menu-item>
          <void-dropdown-menu-item data-action="pause-now-hold" on:void-select={(e: Event) => pick(e, () => pauseJob(props.job, true, "hold"))}>
            Now, losing the unit in flight · keep the variant
          </void-dropdown-menu-item>
          <void-dropdown-menu-item data-action="pause-now-yield" on:void-select={(e: Event) => pick(e, () => pauseJob(props.job, true, "yield"))}>
            Now, losing the unit in flight · restore the baseline
          </void-dropdown-menu-item>
        </void-dropdown-menu>
      </Show>
      <Show when={paused()}>
        {(j) => (
          <Show
            when={!j().resume_requested}
            fallback={
              <span class="ls-muted ls-small" data-field="resuming">
                {q()?.paused ? "resumes when the queue does" : j().server === "yield" ? "resumes in its turn" : "resuming"}
              </span>
            }
          >
            <void-button data-action="resume-job" size="sm" variant="filled" color="info" on:void-click={() => resumePaused(props.job)}>
              Resume
            </void-button>
          </Show>
        )}
      </Show>
    </Show>
  );
}
