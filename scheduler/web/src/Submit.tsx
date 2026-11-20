import { For, Show, createSignal } from "solid-js";
import { api, ApiError, type DryRun } from "./api";
import { refresh, toast } from "./store";

const example = `{
 "owner": "your-name",
 "priority": 0,
 "server": {"flags": {"--cache-ram-bytes": "17179869184"}},
 "steps": [
  {"tool": "compaction_cost", "args": ["exp1", "--cases", "w102-k3wjpm", "--reps", "1"]}
 ]
}`;

export function Submit() {
  const [doc, setDoc] = createSignal("");
  const [problems, setProblems] = createSignal<string[]>([]);
  const [ok, setOk] = createSignal("");
  const [dry, setDry] = createSignal<DryRun | null>(null);
  const [busy, setBusy] = createSignal(false);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setProblems([]);
    setOk("");
    setDry(null);
    try {
      await fn();
    } catch (e) {
      const err = e as ApiError;
      setProblems(err.problems?.length ? err.problems : [err.message]);
    } finally {
      setBusy(false);
    }
  };
  const validate = () =>
    run(async () => {
      await api.validate(doc());
      setOk("The job is valid. Nothing was queued.");
    });
  const dryRun = () =>
    run(async () => {
      setDry(await api.dryRun(doc()));
    });
  const submit = () =>
    run(async () => {
      const job = await api.submit(doc());
      toast(`Queued ${job.id} (priority ${job.priority})`, "success");
      await refresh().catch(() => undefined);
      location.hash = "#/job/" + encodeURIComponent(job.id);
    });

  return (
    <div class="ls-stack">
      <void-card heading="Submit a job" data-card="submit">
        <div class="ls-stack">
          <p class="ls-muted">
            Paste a job document (JSON). Steps may only use the approved tools, and the server variant is a set of edits to the
            baseline unit. The format is described at <a href="/v1/job-format">/v1/job-format</a>.
          </p>
          <void-textarea
            rows={18}
            resize="vertical"
            placeholder={example}
            value={doc()}
            class="ls-mono"
            on:void-input={(e: CustomEvent<{ value: string }>) => setDoc(e.detail.value)}
          />
          <div class="ls-row">
            <void-button data-action="validate" disabled={busy() || !doc().trim()} on:void-click={validate}>
              Validate
            </void-button>
            <void-button data-action="dry-run" disabled={busy() || !doc().trim()} on:void-click={dryRun}>
              Dry run
            </void-button>
            <void-button data-action="submit" variant="filled" color="info" disabled={busy() || !doc().trim()} on:void-click={submit}>
              Submit
            </void-button>
            <Show when={busy()}>
              <void-spinner size="sm" label="Working" />
            </Show>
          </div>
          <Show when={problems().length > 0}>
            <void-alert color="error">
              <div>
                <p>The job was not accepted:</p>
                <ul class="ls-list">
                  <For each={problems()}>{(p) => <li>{p}</li>}</For>
                </ul>
              </div>
            </void-alert>
          </Show>
          <Show when={ok()}>
            <void-alert color="success">
              <span>{ok()}</span>
            </void-alert>
          </Show>
        </div>
      </void-card>

      <Show when={dry()}>
        {(d) => (
          <void-card heading="Dry run: nothing was queued" data-card="dry-run">
            <div class="ls-stack">
              <p>
                The job is valid. It would be number {d().index} of {d().pending + 1} pending jobs
                <Show when={d().after}>
                  , after <span class="ls-mono">{d().after}</span>
                </Show>
                <Show when={d().before}>
                  , before <span class="ls-mono">{d().before}</span>
                </Show>
                . The model server {d().restart_before ? "would be restarted" : "would not be restarted"} for it.
              </p>
              <Show when={d().id_taken}>
                <void-alert color="warning">
                  <span>A job with this id already exists. Ids are never reused, so a real submit would be refused.</span>
                </void-alert>
              </Show>
              <Show
                when={d().render}
                fallback={
                  <p class="ls-muted">
                    The variant could not be rendered now (<span class="ls-mono">{d().render_error}</span>): the installed unit is
                    not the baseline, or the baseline has not been read yet.
                  </p>
                }
              >
                <p class="ls-muted">
                  Variant sha256 <span class="ls-mono ls-break">{d().render!.sha256}</span>
                </p>
                <pre class="ls-pre">{d().render!.diff || "No changes: this job runs on the baseline."}</pre>
              </Show>
            </div>
          </void-card>
        )}
      </Show>
    </div>
  );
}
