import { For, Show, createSignal } from "solid-js";
import { api, ApiError, type DryRun } from "./api";
import { refresh, toast } from "./store";
import { PageHead, Panel } from "./ui";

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
  const [warnings, setWarnings] = createSignal<string[]>([]);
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
      const v = await api.validate(doc());
      setWarnings(v.warnings ?? []);
      setOk("The job is valid. Nothing was queued.");
    });
  const dryRun = () =>
    run(async () => {
      const d = await api.dryRun(doc());
      setWarnings(d.warnings ?? []);
      setDry(d);
    });
  const submit = () =>
    run(async () => {
      const job = await api.submit(doc());
      toast(`Queued ${job.id} (priority ${job.priority})`, "success");
      for (const w of job.warnings ?? []) toast(`${job.id}: ${w}`, "error");
      await refresh().catch(() => undefined);
      location.hash = "#/job/" + encodeURIComponent(job.id);
    });

  const Diff = (p: { text: string }) => (
    <pre class="ls-code" tabindex="0" role="region" aria-label="Text; scrolls">
      <For each={p.text.split("\n").filter((l) => l !== "")}>
        {(l) => (
          <span class="ls-line" classList={{ "ls-add": l.startsWith("+"), "ls-del": l.startsWith("-") }}>
            <span class="ls-sign">{l[0]}</span>
            <span class="ls-lineno">{l.slice(1, l.indexOf(":"))}</span>
            {l.slice(l.indexOf(":") + 1) + "\n"}
          </span>
        )}
      </For>
    </pre>
  );

  return (
    <>
      <PageHead crumb="Queue / Submit" title="Submit a job" />
      <Panel card="submit" title="Job document" meta="JSON">
        <div class="ls-stack">
          <p class="ls-muted">
            Paste a job document. Steps may only use the approved tools, and the Gufo variant is a set of edits to the
            baseline unit. The format is described at <a href="/v1/job-format">/v1/job-format</a>.
          </p>
          <void-textarea
            rows={16}
            resize="vertical"
            placeholder={example}
            value={doc()}
            class="ls-mono"
            aria-label="Job document"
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
                <p class="ls-strong">The job was not accepted:</p>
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
      </Panel>

      <Show when={warnings().length > 0}>
        <void-alert color="warning" data-card="warnings">
          <span>
            <For each={warnings()}>{(w) => <span class="ls-block">{w}</span>}</For>
          </span>
        </void-alert>
      </Show>

      <Show when={dry()}>
        {(d) => (
          <Panel card="dry-run" title="Dry run" meta="nothing was queued">
            <div class="ls-stack">
              <p>
                The job is valid. It would be number {d().index} of {d().pending + 1} pending jobs
                <Show when={d().after}>
                  , after <span class="ls-mono">{d().after}</span>
                </Show>
                <Show when={d().before}>
                  , before <span class="ls-mono">{d().before}</span>
                </Show>
                . Gufo {d().restart_before ? "would be restarted" : "would not be restarted"} for it.
                <Show when={d().image_absent}>
                  {" "}
                  <void-badge color="warning" variant="outline" data-field="image-absent">
                    image not built yet
                  </void-badge>
                </Show>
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
                <p class="ls-muted ls-small">
                  Variant sha256 <span class="ls-mono ls-break">{d().render!.sha256}</span>
                </p>
                <Show when={d().render!.diff} fallback={<p class="ls-nochange">No changes: this job runs on the baseline.</p>}>
                  <Diff text={d().render!.diff} />
                </Show>
              </Show>
            </div>
          </Panel>
        )}
      </Show>
    </>
  );
}
