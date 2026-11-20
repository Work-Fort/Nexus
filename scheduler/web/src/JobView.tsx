import { For, Show, createEffect, createMemo, createSignal, on } from "solid-js";
import { api, ApiError, type JobDetail, type RenderResult } from "./api";
import { act, seq, toast } from "./store";
import { duration, flatten, stateColor, when } from "./format";
import { Edits, StateBadge } from "./Main";

export function JobView(props: { id: string }) {
  const [job, setJob] = createSignal<JobDetail | null>(null);
  const [rendered, setRendered] = createSignal<RenderResult | null>(null);
  const [renderNote, setRenderNote] = createSignal("");
  const [missing, setMissing] = createSignal("");

  // Reload the job whenever the queue changes; render its variant once per job.
  createEffect(
    on([() => props.id, seq], async ([id]) => {
      try {
        setJob(await api.job(id));
        setMissing("");
      } catch (e) {
        setMissing((e as ApiError).message);
      }
    }),
  );
  createEffect(
    on(
      () => props.id,
      async (id) => {
        setRendered(null);
        setRenderNote("");
        try {
          setRendered(await api.renderJob(id));
        } catch (e) {
          setRenderNote((e as ApiError).message);
        }
      },
    ),
  );

  const took = () => {
    const j = job();
    return j?.started_at && j.finished_at ? duration((Date.parse(j.finished_at) - Date.parse(j.started_at)) / 1000) : "";
  };
  const active = () => ["pending", "installing", "running", "collecting"].includes(job()?.state ?? "");
  const again = () => ["failed", "cancelled"].includes(job()?.state ?? "");
  const spanRows = createMemo(() => (job()?.spans ?? []).map((s) => ({ step: s.step, name: s.name, data: flatten(s.data) })));
  const spanColumns = createMemo(() => {
    const seen = new Set<string>();
    for (const row of spanRows()) for (const k of Object.keys(row.data)) seen.add(k);
    return [...seen];
  });
  const journal = () => Object.entries(job()?.run.journal?.counts ?? {}).sort();

  return (
    <div class="ls-stack">
      <Show when={missing()}>
        <void-alert color="error">
          <span>
            {props.id}: {missing()}
          </span>
        </void-alert>
      </Show>
      <Show when={job()}>
        {(j) => (
          <>
            <div class="ls-row">
              <void-button data-action="back-to-the-queue" size="sm" on:void-click={() => (location.hash = "#/")}>
                Back to the queue
              </void-button>
              <h1 class="ls-title ls-mono">{j().id}</h1>
              <StateBadge state={j().state} />
              <Show when={j().cancel_requested && active()}>
                <void-badge color="warning" variant="outline">
                  cancel requested
                </void-badge>
              </Show>
              <span class="ls-grow" />
              <Show when={active()}>
                <void-button data-action="cancel" size="sm" color="error" on:void-click={() => act("Cancel", () => api.cancel(j().id))}>
                  Cancel
                </void-button>
              </Show>
              <Show when={again()}>
                <void-button data-action="requeue"
                  size="sm"
                  on:void-click={async () => {
                    const next = await act("Requeue", () => api.requeue(j().id));
                    if (next) {
                      toast(`Queued ${next.id} (attempt ${next.attempt})`, "success");
                      location.hash = "#/job/" + encodeURIComponent(next.id);
                    }
                  }}
                >
                  Requeue
                </void-button>
              </Show>
            </div>

            <div class="ls-grid">
              <void-card heading="Job" data-card="job">
                <dl class="ls-facts">
                  <dt>Owner</dt>
                  <dd>{j().owner}</dd>
                  <dt>Priority</dt>
                  <dd>{j().priority}</dd>
                  <dt>Attempt</dt>
                  <dd>
                    {j().attempt}
                    <Show when={j().retry_of}>
                      , a retry of <a href={"#/job/" + encodeURIComponent(j().retry_of!)}>{j().retry_of}</a>
                    </Show>
                  </dd>
                  <dt>Submitted</dt>
                  <dd>{when(j().submitted_at)}</dd>
                  <dt>Started</dt>
                  <dd>{when(j().started_at) || "not yet"}</dd>
                  <dt>Finished</dt>
                  <dd>
                    {when(j().finished_at) || "not yet"} {took() && `(took ${took()})`}
                  </dd>
                  <Show when={j().error}>
                    <dt>Error</dt>
                    <dd class="ls-mono">{j().error}</dd>
                  </Show>
                </dl>
              </void-card>
              <void-card heading="Server" data-card="job-server">
                <dl class="ls-facts">
                  <dt>Configuration</dt>
                  <dd>
                    <Edits spec={j().spec.server as any} />
                  </dd>
                  <dt>Restarted for this job</dt>
                  <dd>{j().started_at ? (j().run.restarted ? "yes" : "no") : "not yet"}</dd>
                  <Show when={j().run.server_sha}>
                    <dt>Unit sha256</dt>
                    <dd class="ls-mono ls-break">{j().run.server_sha}</dd>
                  </Show>
                  <Show when={j().run.configured}>
                    <dt>Server reported</dt>
                    <dd class="ls-mono ls-break">{j().run.configured}</dd>
                  </Show>
                  <Show when={j().run.results}>
                    <dt>Results directory</dt>
                    <dd class="ls-mono ls-break">{j().run.results}</dd>
                  </Show>
                </dl>
              </void-card>
            </div>

            <void-card heading="Steps" data-card="steps">
              <div class="ls-stack">
                <Show when={(j().run.steps ?? []).length > 0} fallback={<p class="ls-muted">No step has started.</p>}>
                  <void-table compact>
                    <table>
                      <thead>
                        <tr>
                          <th>Step</th>
                          <th>Outcome</th>
                          <th>Exit code</th>
                          <th>Spans</th>
                          <th>Took</th>
                          <th>Lowest memory seen</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={j().run.steps}>
                          {(s) => (
                            <tr>
                              <td class="ls-mono">{s.name}</td>
                              <td>
                                <void-badge color={stateColor(s.outcome)} variant="outline">
                                  {s.outcome || "waiting"}
                                </void-badge>
                              </td>
                              <td>{s.exit ?? ""}</td>
                              <td>{s.spans}</td>
                              <td>
                                {s.started_at && s.finished_at
                                  ? duration((Date.parse(s.finished_at) - Date.parse(s.started_at)) / 1000)
                                  : ""}
                              </td>
                              <td>{s.min_mem_seen_gib !== undefined ? `${s.min_mem_seen_gib.toFixed(1)} GiB` : ""}</td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </div>
            </void-card>

            <void-card heading="Server log counts while the job ran" data-card="journal">
              <div class="ls-stack">
                <Show when={j().run.journal} fallback={<p class="ls-muted">Counted when the job ends.</p>}>
                  <Show when={j().run.journal!.error}>
                    <p class="ls-muted">
                      The log could not be read: <span class="ls-mono">{j().run.journal!.error}</span>
                    </p>
                  </Show>
                  <void-table compact>
                    <table>
                      <thead>
                        <tr>
                          <th>Event and reason</th>
                          <th>Lines</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={journal()}>
                          {([name, n]) => (
                            <tr>
                              <td class="ls-mono">{name}</td>
                              <td>{n}</td>
                            </tr>
                          )}
                        </For>
                        <tr>
                          <td class="ls-mono">byte_capacity (any line)</td>
                          <td>{j().run.journal!.byte_capacity}</td>
                        </tr>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </div>
            </void-card>

            <void-card heading={`Results: ${spanRows().length} spans`} data-card="results">
              <div class="ls-stack">
                <p class="ls-muted">Numbers, booleans and short ids only. Every other value from the tools' output is left out.</p>
                <Show when={spanRows().length > 0}>
                  <void-table compact striped>
                    <table>
                      <thead>
                        <tr>
                          <th>Span</th>
                          <For each={spanColumns()}>{(c) => <th class="ls-keep">{c}</th>}</For>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={spanRows()}>
                          {(row) => (
                            <tr>
                              <td class="ls-mono ls-keep">{row.name}</td>
                              <For each={spanColumns()}>{(c) => <td class="ls-num">{row.data[c] ?? ""}</td>}</For>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </div>
            </void-card>

            <void-card heading="Document and server variant" data-card="document">
              <div>
                <void-tabs value="document">
                  <void-tab-panel tab="document" label="Job document">
                    <pre class="ls-pre">{JSON.stringify(j().spec, null, 1)}</pre>
                  </void-tab-panel>
                  <void-tab-panel tab="diff" label="Changes to the baseline unit">
                    <div class="ls-stack">
                      <Show when={rendered()} fallback={<p class="ls-muted">{renderNote() || "Rendering..."}</p>}>
                        <p class="ls-muted">
                          Variant sha256 <span class="ls-mono ls-break">{rendered()!.sha256}</span>
                        </p>
                        <pre class="ls-pre">{rendered()!.diff || "No changes: this job runs on the baseline."}</pre>
                      </Show>
                    </div>
                  </void-tab-panel>
                  <void-tab-panel tab="unit" label="Rendered unit">
                    <div>
                      <Show when={rendered()} fallback={<p class="ls-muted">{renderNote() || "Rendering..."}</p>}>
                        <pre class="ls-pre">{rendered()!.unit}</pre>
                      </Show>
                    </div>
                  </void-tab-panel>
                </void-tabs>
              </div>
            </void-card>
          </>
        )}
      </Show>
    </div>
  );
}
