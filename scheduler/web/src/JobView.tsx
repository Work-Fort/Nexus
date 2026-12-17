import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import { api, ApiError, type BuildSpec, type ClusterRun, type EngineConfigFile, type EngineStateRef, type EngineStateView, type JobDetail, type PlacedBy, type PlaceSpec, type RenderResult } from "./api";
import { PauseControls } from "./Pause";
import { memberJobHref } from "./machine";
import { ClusterJobHolds } from "./Main";
import { JobOutputs } from "./Outputs";
import { act, now, pausingWords, queue, seq, toast } from "./store";
import { duration, engineStopWords, exact, flatten, gpuDomains, gpuStat, gpuWords, journalErrorWords, journalWindow, copiedWords, moveVerb, moveWords, pausePendingWords, progressWords, resourceYieldWords, size, startWaitWords, stagingWords, waitingWords, workerWords, yieldWords } from "./format";
import { Config, Diff, Empty, FixedBadge, Icons, KindBadge, PageHead, Panel, Rel, StallBadge, State, copyText, listen } from "./ui";

// Diff shows the changed lines of the unit, added lines and removed lines in their colours.
// Unit shows a systemd unit with light colouring: comments, [sections], keys.
function Unit(props: { text: string }) {
  const lines = () => props.text.replace(/\n$/, "").split("\n");
  return (
    <pre class="ls-code" tabindex="0" role="region" aria-label="Rendered unit">
      <For each={lines()}>
        {(l) => {
          const key = /^([A-Za-z][A-Za-z0-9]*)=(.*)$/.exec(l);
          return (
            <span class="ls-line">
              {l.startsWith("#") ? (
                <span class="ls-comment">{l}</span>
              ) : /^\[.+\]$/.test(l) ? (
                <span class="ls-section">{l}</span>
              ) : key ? (
                <>
                  <span class="ls-key">{key[1]}</span>
                  <span class="ls-comment">=</span>
                  {key[2]}
                </>
              ) : (
                l
              )}
              {"\n"}
            </span>
          );
        }}
      </For>
    </pre>
  );
}

function Copy(props: { text: () => string; what: string }) {
  return (
    <void-button
      data-action="copy"
      size="sm"
      aria-label={`Copy ${props.what}`}
      title={`Copy ${props.what}`}
      ref={listen("void-click", async () => toast((await copyText(props.text())) ? `Copied ${props.what}` : "Copying is not allowed here; select the text instead", "info"))}
    >
      <Icons.copy />
      Copy
    </void-button>
  );
}

// Yaml shows a rendered config file with its keys in colour.
function Yaml(props: { text: string }) {
  const lines = () => props.text.replace(/\n$/, "").split("\n");
  return (
    <pre class="ls-code" tabindex="0" role="region" aria-label="Rendered config file" data-field="config-file-text">
      <For each={lines()}>
        {(l) => {
          const m = /^(\s*(?:- )?)([^:\s"][^:]*|"[^"]*"):(.*)$/.exec(l);
          return (
            <span class="ls-line">
              {m ? (
                <>
                  {m[1]}
                  <span class="ls-key">{m[2]}</span>
                  <span class="ls-comment">:</span>
                  {m[3]}
                </>
              ) : (
                l
              )}
            </span>
          );
        }}
      </For>
    </pre>
  );
}

export function JobView(props: { id: string }) {
  const [job, setJob] = createSignal<JobDetail | null>(null);
  const [rendered, setRendered] = createSignal<RenderResult | null>(null);
  const [renderNote, setRenderNote] = createSignal("");
  const [missing, setMissing] = createSignal("");

  // Reload the job whenever the queue changes; render its variant once per job.
  createEffect(
    () => [props.id, seq()] as const,
    ([id]) => {
      void (async () => {
        try {
          const j = await api.job(id);
          if (id === props.id) setJob(j);
          setMissing("");
        } catch (e) {
          setMissing((e as ApiError).message);
        }
      })();
    },
  );
  createEffect(
    () => props.id,
    (id) => {
      void (async () => {
        setJob(null);
        setRendered(null);
        setRenderNote("");
        try {
          setRendered(await api.renderJob(id));
        } catch (e) {
          setRenderNote((e as ApiError).message);
        }
      })();
    },
  );

  // a job that runs on an engine (a server other than Gufo): its name, from the record once it ran
  const build = () => (job()?.spec as { build?: BuildSpec } | undefined)?.build;
  // on a cluster head, a job it places on a member; on a member, the head that placed it
  const place = () => (job()?.spec as { place?: PlaceSpec } | undefined)?.place;
  const placedBy = () => (job()?.spec as { placed_by?: PlacedBy } | undefined)?.placed_by;
  const clusterJob = () => !!(job()?.spec as { cluster_job?: boolean } | undefined)?.cluster_job;
  const clusterMachines = () => (job()?.spec as { cluster_machines?: number } | undefined)?.cluster_machines ?? 0;
  // a job with no model server here: a build, or a head's job that runs on a member
  const serverless = () => !!build() || !!place();
  const engine = () => job()?.run.engine || ((job()?.spec.server as { engine?: string } | undefined)?.engine ?? "");
  // the engine state the job's server block was made from, with what the job overrode, and (for a job
  // that has not run) whether the state is as it was when the job was queued
  const engineState = () => job()?.spec.engine_state as EngineStateRef | undefined;
  const [currentStates, setCurrentStates] = createSignal<EngineStateView[] | null>(null);
  createEffect(
    () => [engineState()?.name, seq()] as const,
    ([name]) => {
      if (!name) return void setCurrentStates(null);
      api.engineStates(500, 0).then((r) => setCurrentStates(r.states), () => undefined);
    },
  );
  const stateNote = () => {
    const ref = engineState();
    const list = currentStates();
    if (!ref || !list || !["pending", "paused"].includes(job()?.state ?? "")) return "";
    const now = list.find((s) => s.name === ref.name);
    if (!now) return `The engine state ${ref.name} was removed after this job was queued. The job keeps the settings it was given.`;
    if (now.hash !== ref.hash)
      return `The engine state ${ref.name} changed after this job was queued (it is version ${now.hash.slice(0, 12)} now). The job keeps the settings it was given, from version ${ref.hash.slice(0, 12)}.`;
    return "";
  };
  // the config file of a job on an engine that reads one: what the engine ran with once it ran,
  // else what the job would be given
  const configFile = (): EngineConfigFile | undefined => job()?.run.engine_config ?? rendered()?.config_file;
  const envEngine = () => !!(job()?.spec.server as { env?: unknown } | undefined)?.env;
  const took = () => {
    const j = job();
    return j?.started_at && j.finished_at ? duration((Date.parse(j.finished_at) - Date.parse(j.started_at)) / 1000) : "";
  };
  const active = () => ["pending", "installing", "running", "collecting", "paused"].includes(job()?.state ?? "");
  // a pause that waits for the current unit, in words
  const pausing = () => {
    const q = queue();
    if (!q?.pausing || q.current_job !== job()?.id) return "";
    return pausingWords(q);
  };
  const again = () => ["failed", "cancelled"].includes(job()?.state ?? "");
  const spanRows = createMemo(() => (job()?.spans ?? []).map((s) => ({ step: s.step, name: s.name, data: flatten(s.data) })));
  const spanColumns = createMemo(() => {
    const seen = new Set<string>();
    for (const row of spanRows()) for (const k of Object.keys(row.data)) seen.add(k);
    return [...seen];
  });
  // the steps that have GPU clock data: the setting they ran with, and what was read back
  // the job's CEL gates: its start_when and each step's skip_when and pass_when, with what each gave
  const gates = () => {
    const spec = (job()?.spec ?? {}) as { start_when?: string; steps?: { tool?: string; args?: string[]; skip_when?: string; pass_when?: string }[] };
    const steps: { step: string; kind: "skip_when" | "pass_when"; expr: string; result?: string }[] = [];
    (spec.steps ?? []).forEach((st, i) => {
      const rec = job()?.run.steps?.[i];
      const name = rec?.name ?? `step ${i + 1} (${st.tool ?? ""})`;
      if (st.skip_when) steps.push({ step: name, kind: "skip_when", expr: st.skip_when, result: rec?.skip_result });
      if (st.pass_when) steps.push({ step: name, kind: "pass_when", expr: st.pass_when, result: rec?.pass_result });
    });
    return { start: spec.start_when ?? "", steps, hasAny: !!spec.start_when || steps.length > 0 };
  };
  const gpuSteps = () => (job()?.run.steps ?? []).filter((s) => s.gpu_clocks);
  // the clock columns: the device's own names and order, and any others the summaries have
  const gpuColumns = () => gpuDomains(queue()?.gpu_clocks?.domains, gpuSteps().flatMap((s) => Object.keys(s.gpu_clocks?.summary?.clocks ?? {})));
  const journal = () => Object.entries(job()?.run.journal?.counts ?? {}).sort();
  const isNumber = (v: string | undefined) => v !== undefined && v !== "" && !isNaN(Number(v));

  return (
    <>
      <Show when={missing()}>
        <PageHead crumb="Queue / Job" title={<span class="ls-mono">{props.id}</span>}>
          <void-button data-action="back-to-the-queue" size="sm" ref={listen("void-click", () => (location.hash = "#/"))}>
            Back to the queue
          </void-button>
        </PageHead>
        <void-alert color="error">
          <span>
            {props.id}: {missing()}
          </span>
        </void-alert>
      </Show>
      <Show when={!missing() && !job()}>
        <void-spinner label="Loading the job" />
      </Show>
      <Show when={!missing() && job()}>
        {(j) => (
          <>
            <PageHead
              crumb="Queue / Job"
              title={
                <span class="ls-row">
                  <span class="ls-mono">{j().id}</span>
                  <State state={j().state} />
                  <Show when={j().state === "paused" && j().run.pause?.yield_reason}>
                    <void-badge color="info" variant="outline" data-field="yielded">
                      yielded
                    </void-badge>
                  </Show>
                  <Show when={pausing()}>
                    <void-badge color="info" variant="outline" data-field="pausing">
                      {pausing()}
                    </void-badge>
                  </Show>
                  <Show when={j().cancel_requested && active()}>
                    <void-badge color="warning" variant="outline">
                      cancel requested
                    </void-badge>
                  </Show>
                </span>
              }
            >
              <void-button data-action="back-to-the-queue" size="sm" ref={listen("void-click", () => (location.hash = "#/"))}>
                Back to the queue
              </void-button>
              <Show when={!j().run.worker && !(j().spec as { lease?: unknown }).lease}>
                <PauseControls job={j().id} />
              </Show>
              <Show when={active()}>
                <void-button data-action="cancel" size="sm" color="error" ref={listen("void-click", () => act("Cancel", () => api.cancel(j().id)))}>
                  Cancel
                </void-button>
              </Show>
              <Show when={again()}>
                <void-button
                  data-action="requeue"
                  size="sm"
                  variant="filled"
                  ref={listen("void-click", async () => {
                    const next = await act("Requeue", () => api.requeue(j().id));
                    if (next) {
                      toast(`Queued ${next.id} (attempt ${next.attempt})`, "success");
                      location.hash = "#/job/" + encodeURIComponent(next.id);
                    }
                  })}
                >
                  Requeue
                </void-button>
              </Show>
            </PageHead>

            <Show when={j().pause_pending}>
              {(p) => (
                <void-alert color="info" data-field="pause-wait">
                  <span>{pausePendingWords(p(), now())}</span>
                </void-alert>
              )}
            </Show>
            <Show when={j().state === "paused" && j().run.pause?.yield_reason}>
              <void-alert color="info" data-field="yielded-note">
                <span>
                  {j().run.pause?.waiting_for
                    ? resourceYieldWords(j().run.pause!.waiting_for!, j().run.pause?.step, j().run.pause?.yield_exit)
                    : yieldWords(j().run.pause?.step, j().run.pause?.yield_exit)}
                </span>
              </void-alert>
            </Show>
            <Show when={j().state === "pending" && j().run.worker && j().run.worker!.state === "waiting"}>
              <void-alert color="info" data-field="worker-waiting-note">
                <span>
                  {workerWords(j().run.worker)}. This machine's lane stays free for other jobs; the job starts once the worker is up.
                </span>
              </void-alert>
            </Show>
            <Show when={(j().spec as { lease?: { holder: string } }).lease}>
              {(l) => (
                <void-alert color="info" data-field="lease-note">
                  <span>
                    A lease: this job holds the machine's main lane for the worker of <span class="ls-mono">{l().holder}</span>. It ends when that job releases it, when its heartbeat stops
                    for the lease's time-to-live, or when the worker dies.
                  </span>
                </void-alert>
              )}
            </Show>
            <Show when={j().waiting_for}>
              <void-alert color="info" data-field="waiting-note">
                <span>{waitingWords(j().waiting_for, j().waiting_since, now())}: the wait is install time, not running time.</span>
              </void-alert>
            </Show>
            <Show when={j().state === "pending" && j().dependency_wait}>
              <void-alert color="info" data-field="dependency-wait-note">
                <span>
                  {j().dependency_wait}. The queue passes this job over until every job it waits for is done, and cancels it (dependency_failed) if one fails or is cancelled.
                </span>
              </void-alert>
            </Show>
            <Show when={j().run.staging}>
              {(s) => (
                <void-alert color="info" data-field="staging-note" data-phase={s().phase}>
                  <span>
                    Preparing the models before the server starts: <span data-field="staging-words">{stagingWords(s())}</span>. This time is not the job's running time.
                  </span>
                </void-alert>
              )}
            </Show>
            <Show when={j().state === "pending" && j().start_wait}>
              <void-alert color={j().start_wait!.error ? "warning" : "info"} data-field="start-wait-note">
                <span>
                  {startWaitWords(j().start_wait, now())}. The queue looks at it each time it chooses the next job, and passes this job over until it is true.
                </span>
              </void-alert>
            </Show>
            <Show when={placedBy()}>
              {(pb) => (
                <void-alert color="info" data-field="placed-by">
                  <span>
                    Placed by{" "}
                    <span class="ls-mono" data-field="placed-by-job">
                      {pb().head}/{pb().job}
                    </span>
                    : the cluster head chose this machine and follows the job from there.
                  </span>
                </void-alert>
              )}
            </Show>
            <Show when={place()}>
              {(p) => <ClusterPanel place={p()} run={j().run.cluster} state={j().state} />}
            </Show>
            <Show when={clusterJob()}>
              <Panel
                card="cluster-hold"
                title="Cluster job"
                flush
                meta={
                  clusterMachines()
                    ? `needs ${clusterMachines()} machines: the head holds the members best linked to it, then runs it`
                    : "needs every member: the head drains them, holds them all, then runs it"
                }
              >
                <ClusterJobHolds id={j().id} state={j().state} hold={j().run.hold} link={false} />
              </Panel>
            </Show>
            <Show when={j().state === "pending" && j().hold && !place()}>
              <void-alert color="info" data-field="hold-note">
                <span>{j().hold}. The queue looks again as soon as a job ends or memory is freed.</span>
              </void-alert>
            </Show>
            <Show when={j().state === "paused" && j().run.pause?.wait_failed}>
              <void-alert color="warning" data-field="wait-failed-note">
                <span>
                  {j().run.pause?.waiting_for} was not ready in time, so the job stays paused: resume-job once it is back.
                </span>
              </void-alert>
            </Show>

            <section class="ls-summary" aria-label="Summary">
              <dl class="ls-facts" data-card="job">
                <dt>Owner</dt>
                <dd>{j().owner}</dd>
                <Show when={(j().spec as { kind?: string }).kind}>
                  <dt>Kind</dt>
                  <dd data-field="job-kind-fact" title="All of this job's machine time counts under this kind in the Usage report">
                    <KindBadge kind={(j().spec as { kind?: string }).kind} />
                  </dd>
                </Show>
                <Show when={(j().spec as { quiet?: boolean }).quiet}>
                  <dt>Quiet</dt>
                  <dd data-field="quiet" title="No build runs while this job runs; it waits for running builds to end">
                    no build runs beside it
                  </dd>
                </Show>
                <dt>Priority</dt>
                <dd class="ls-num">{j().priority}</dd>
                <dt>Attempt</dt>
                <dd>
                  <span class="ls-num">{j().attempt}</span>
                  <Show when={j().retry_of}>
                    , a retry of <a href={"#/job/" + encodeURIComponent(j().retry_of!)}>{j().retry_of}</a>
                  </Show>
                </dd>
                <dt>Submitted</dt>
                <dd title={exact(j().submitted_at)}>
                  <Rel iso={j().submitted_at} />
                </dd>
                <dt>Started</dt>
                <dd>
                  <Show when={j().started_at} fallback={<span class="ls-muted">not yet</span>}>
                    <Rel iso={j().started_at} />
                  </Show>
                </dd>
                <dt>Finished</dt>
                <dd>
                  <Show when={j().finished_at} fallback={<span class="ls-muted">not yet</span>}>
                    <Rel iso={j().finished_at} /> <span class="ls-muted ls-num">{took() && `(took ${took()})`}</span>
                  </Show>
                </dd>
                <Show when={(j().dependencies ?? []).length > 0}>
                  <dt>Waits for</dt>
                  <dd data-field="dependencies">
                    <For each={j().dependencies}>
                      {(d) => (
                        <span class="ls-block ls-small" data-dependency={d.id} data-state={d.state}>
                          <a class="ls-mono" href={"#/job/" + encodeURIComponent(d.latest ?? d.id)}>
                            {d.latest ?? d.id}
                          </a>{" "}
                          <span class={d.state === "failed" || d.state === "cancelled" ? "ls-error" : "ls-muted"}>{d.state}</span>
                          <Show when={d.latest}>
                            <span class="ls-muted"> (a retry of {d.id})</span>
                          </Show>
                        </span>
                      )}
                    </For>
                  </dd>
                </Show>
                <Show when={j().error}>
                  <dt>Error</dt>
                  <dd>
                    <span class="ls-mono ls-error">{j().error}</span>
                    <Show when={j().run.error_detail}>
                      <span class="ls-small ls-muted ls-block" data-field="error-detail">
                        {j().run.error_detail}
                      </span>
                    </Show>
                  </dd>
                </Show>
                <Show when={(j().run.resource_waits ?? []).length > 0}>
                  <dt>Resource waits</dt>
                  <dd data-field="resource-waits">
                    <For each={j().run.resource_waits}>
                      {(w) => (
                        <span class="ls-block ls-small" data-resource={w.resource} data-outcome={w.outcome}>
                          <span class="ls-mono">{w.resource}</span>{" "}
                          <span class="ls-num">
                            {w.outcome === "ready" ? "ready after" : w.outcome === "timeout" ? "not ready after" : `${w.outcome} after`} {duration(w.seconds)}
                          </span>
                          <span class="ls-muted">
                            {" "}
                            · {w.checks} {w.checks === 1 ? "check" : "checks"}, {w.wakes} {w.wakes === 1 ? "wake" : "wakes"}
                            {w.why === "yield" ? " · after a yield" : ""}
                          </span>
                        </span>
                      )}
                    </For>
                  </dd>
                </Show>
                <Show when={j().run.ran_seconds}>
                  <dt>Running time</dt>
                  <dd class="ls-num" data-field="ran-seconds">
                    {duration(j().run.ran_seconds)}
                  </dd>
                </Show>
              </dl>
              <dl class="ls-facts" data-card="job-server">
                <Show
                  when={!serverless()}
                  fallback={
                    <>
                      <dt>Lane</dt>
                      <Show when={!place()} fallback={<dd data-field="cluster-lane">cluster: placed on a member, where it runs in the {place()!.lane} lane</dd>}>
                        <dd data-field="build-lane">build: beside the main job, at low priority, without the model server</dd>
                      </Show>
                    </>
                  }
                >
                  <dt>{engine() ? "Engine" : "Gufo"}</dt>
                  <dd data-field="server-config">
                    <Config spec={j().spec.server as any} />
                  </dd>
                </Show>
                <Show when={engineState()}>
                  <dt>Engine state</dt>
                  <dd data-field="engine-state" data-state-name={engineState()!.name}>
                    <span class="ls-mono">{engineState()!.name}</span> · version <span class="ls-mono" data-field="engine-state-version">{engineState()!.hash.slice(0, 12)}</span>
                    <Show
                      when={engineState()!.overrides && Object.keys(engineState()!.overrides!).length > 0}
                      fallback={<span class="ls-sub ls-muted" data-field="engine-state-overrides">no overrides: the state's settings as they were</span>}
                    >
                      <span class="ls-sub" data-field="engine-state-overrides">
                        overrides: <Config spec={engineState()!.overrides as never} />
                      </span>
                    </Show>
                    <Show when={stateNote()}>
                      <span class="ls-sub ls-muted" data-field="engine-state-stale">
                        {stateNote()}
                      </span>
                    </Show>
                  </dd>
                </Show>
                <dt hidden={serverless()}>Restarted for it</dt>
                <dd data-field="restarted" hidden={serverless()}>
                  {j().started_at ? (
                    j().run.server_stopped ? (
                      engine() ? (
                        `no: Gufo was stopped for this job, and ${engine()} ran in its place`
                      ) : (
                        "no: Gufo was stopped for this job"
                      )
                    ) : j().run.restarted ? (
                      j().run.image_rebuilt ? (
                        "yes: the image tag was rebuilt since Gufo was last started"
                      ) : (
                        "yes"
                      )
                    ) : (
                      "no"
                    )
                  ) : (
                    <span class="ls-muted">not yet</span>
                  )}
                </dd>
                <Show when={j().run.worker}>
                  {(w) => (
                    <>
                      <dt>Worker</dt>
                      <dd data-field="worker" data-state={w().state}>
                        <div>
                          on <span class="ls-mono">{w().peer}</span>{" "}
                          <void-badge color={w().state === "failed" ? "error" : w().state === "granted" ? "success" : "info"} variant="outline" data-field="worker-state">
                            {w().state}
                          </void-badge>
                          <Show when={w().lease}>
                            {" "}
                            <a href={`?machine=${encodeURIComponent(w().peer)}#/job/${encodeURIComponent(w().lease!)}`} data-field="worker-lease-link" title="The lease job on the other machine">
                              <span class="ls-mono ls-small">{w().lease}</span>
                            </a>
                          </Show>
                        </div>
                        <Show when={w().state === "waiting"}>
                          <div class="ls-small" data-field="worker-position">
                            {workerWords(w())}
                          </div>
                        </Show>
                        <Show when={w().state === "granted" && w().position}>
                          <div class="ls-small" data-field="worker-own-lane">
                            {w().position}
                          </div>
                        </Show>
                        <Show when={w().unreachable}>
                          <div class="ls-small ls-error" data-field="worker-unreachable">
                            the peer's daemon has not answered since <Rel iso={w().unreachable} />
                          </div>
                        </Show>
                        <Show when={w().holder}>
                          <div class="ls-small ls-muted" data-field="worker-holder" title="The head's machine and job that hold the lease">
                            holder <span class="ls-mono">{w().holder}</span>
                          </div>
                        </Show>
                        <div class="ls-small ls-muted">
                          <Show when={w().acquired_at}>
                            <span data-field="worker-acquired">
                              acquired <Rel iso={w().acquired_at} />
                            </span>
                          </Show>
                          <Show when={w().renewed_at && w().state === "granted"}>
                            {" · "}
                            <span data-field="worker-renewed">
                              renewed <Rel iso={w().renewed_at} />
                            </span>
                          </Show>
                          <Show when={w().duration_s}>
                            {" · "}
                            <span data-field="worker-duration" title="The peer ends the lease after this long without a heartbeat">
                              ttl {w().duration_s} s
                            </span>
                          </Show>
                          <Show when={w().transitions}>
                            {" · "}
                            <span data-field="worker-transitions" title="Leases this job held before this one">
                              transitions {w().transitions}
                            </span>
                          </Show>
                          <Show when={w().address}>
                            {" · reached at "}
                            <span class="ls-mono" data-field="worker-address">
                              {w().address}
                            </span>
                          </Show>
                        </div>
                        <Show when={w().error}>
                          <div class="ls-small" data-field="worker-error">
                            <span class="ls-mono ls-error">{w().error}</span>
                            <Show when={w().detail}>
                              <span class="ls-muted ls-block">{w().detail}</span>
                            </Show>
                          </div>
                        </Show>
                        <Show when={w().final}>
                          {(f) => (
                            <div class="ls-small" data-field="worker-final">
                              <span data-field="worker-stop" data-how={f().engine_stop}>
                                {f().engine_stop ? engineStopWords(f().engine_stop) : "ended"}
                              </span>
                              <Show when={f().held_seconds}>
                                {" · held the peer's lane for "}
                                <span class="ls-num" data-field="worker-held">
                                  {duration(f().held_seconds)}
                                </span>
                              </Show>
                              <Show when={f().energy_wh !== undefined}>
                                {" · "}
                                <span class="ls-num" data-field="worker-energy">
                                  {f().energy_wh!.toFixed(2)} Wh
                                </span>
                                {" on the peer"}
                                <Show when={f().energy_note}> ({f().energy_note})</Show>
                              </Show>
                              <Show when={f().journal_saved}>
                                <div data-field="worker-journal">
                                  worker journal saved · <span class="ls-num">{f().journal_lines ?? 0} lines</span> · <span class="ls-mono">{j().id}/worker-journal.log</span>
                                </div>
                              </Show>
                            </div>
                          )}
                        </Show>
                      </dd>
                    </>
                  )}
                </Show>
                <Show when={j().run.engine_image}>
                  <dt>Engine image</dt>
                  <dd class="ls-mono ls-break ls-small" data-field="engine-image">
                    {j().run.engine_image}
                  </dd>
                </Show>
                <Show when={j().run.engine_stop}>
                  <dt>Engine stop</dt>
                  <dd class="ls-small" data-field="engine-stop" data-how={j().run.engine_stop}>
                    <span class={{ "ls-error": j().run.engine_stop === "failed" }}>{engineStopWords(j().run.engine_stop)}</span>
                    <Show when={j().run.engine_container}>
                      <div>
                        container <span class="ls-mono ls-break">{j().run.engine_container}</span>
                      </div>
                    </Show>
                  </dd>
                </Show>
                <Show when={(j().run.engine_mounts ?? []).length > 0}>
                  <dt>Mounts</dt>
                  <dd class="ls-small" data-field="engine-mounts">
                    <For each={j().run.engine_mounts}>
                      {(m) => (
                        <div data-mount={m.target}>
                          <span class="ls-mono ls-break">{m.source || "the models root"}</span> at <span class="ls-mono">{m.target}</span>
                          <span class="ls-muted"> · read-only</span>
                        </div>
                      )}
                    </For>
                  </dd>
                </Show>
                <Show when={engine() && j().run.engine}>
                  <dt>Served model</dt>
                  <dd class="ls-small" data-field="served-models">
                    <Show
                      when={(j().run.served_models ?? []).length > 0}
                      fallback={
                        <span class="ls-muted" data-field="served-models-note">
                          {j().run.served_models_note || "not read yet"}
                        </span>
                      }
                    >
                      <span class="ls-mono ls-break">{j().run.served_models!.join(", ")}</span>
                    </Show>
                  </dd>
                </Show>
                <Show when={j().run.image_id}>
                  <dt>Image id</dt>
                  <dd class="ls-mono ls-break ls-small" data-field="image-id">
                    sha256:{j().run.image_id}
                  </dd>
                </Show>
                <Show when={j().run.server_sha}>
                  <dt>Unit sha256</dt>
                  <dd class="ls-mono ls-break ls-small">{j().run.server_sha}</dd>
                </Show>
                <Show when={j().run.configured}>
                  <dt>Gufo reported</dt>
                  <dd class="ls-mono ls-break ls-small">{j().run.configured}</dd>
                </Show>
                <Show when={j().run.server_journal}>
                  {(sj) => (
                    <>
                      <dt>Server journal</dt>
                      <dd data-field="server-journal">
                        <div class="ls-sj-line">
                          <span class="ls-num" data-field="server-journal-window" title="the machine's clock">
                            {journalWindow(sj().since, sj().until)}
                          </span>
                        </div>
                        <div class="ls-sj-line">
                          <span data-field="server-journal-load">{sj().load_in_window ? "includes model load" : "no load in window"}</span>
                          <Show when={sj().path}>
                            <span class="ls-muted">
                              {" · "}
                              <span class="ls-num" data-field="server-journal-size">
                                {size(sj().bytes)}
                              </span>{" "}
                              compressed
                            </span>
                          </Show>
                          <Show when={sj().truncated}>
                            {" "}
                            <void-badge color="warning" variant="outline" data-field="server-journal-truncated">
                              truncated at the size cap
                            </void-badge>
                          </Show>
                        </div>
                        <Show when={sj().error}>
                          <div class="ls-sj-line ls-error" data-field="server-journal-error">
                            not saved: <span class="ls-mono">{sj().error}</span>
                            <span class="ls-muted"> ({journalErrorWords(sj().error!)})</span>
                          </div>
                        </Show>
                        <Show when={sj().path}>
                          <div class="ls-sj-path">
                            <code class="ls-mono ls-break ls-small" data-field="server-journal-path">
                              {j().id}/{sj().path}
                            </code>
                            <Copy text={() => `${j().id}/${sj().path}`} what="the journal path" />
                          </div>
                          <div class="ls-muted ls-small">On the test machine, in the results directory. Not served by the API.</div>
                        </Show>
                      </dd>
                    </>
                  )}
                </Show>
                <Show when={j().run.results}>
                  <dt>Results directory</dt>
                  <dd class="ls-mono ls-break ls-small">{j().run.results}</dd>
                </Show>
              </dl>
            </section>

            <Show when={build()}>
              {(b) => (
                <Panel card="build" title="Build" flush meta={`claims ${b().memory_gib} GiB · at most ${b().timeout_min} min`}>
                  <dl class="ls-facts ls-pad" data-card="build-facts">
                    <dt>Profile</dt>
                    <dd class="ls-mono" data-field="build-profile">{b().profile}</dd>
                    <dt>Repository</dt>
                    <dd class="ls-mono ls-break" data-field="build-repo">{b().repo ?? b().url}</dd>
                    <dt>Ref</dt>
                    <dd class="ls-mono ls-break" data-field="build-ref">{b().ref}</dd>
                    <Show when={j().run.build?.commit}>
                      <dt>Commit</dt>
                      <dd class="ls-mono ls-break" data-field="build-commit">{j().run.build!.commit}</dd>
                    </Show>
                    <Show when={Object.keys(b().params ?? {}).length > 0}>
                      <dt>Parameters</dt>
                      <dd class="ls-mono ls-small" data-field="build-params">
                        <For each={Object.entries(b().params ?? {})}>
                          {([k, v]) => (
                            <span class="ls-block">
                              {k} = {v === "" ? <span class="ls-muted">(empty)</span> : v}
                            </span>
                          )}
                        </For>
                      </dd>
                    </Show>
                    <Show when={j().run.build?.workspace}>
                      <dt>Workspace</dt>
                      <dd data-field="build-workspace">
                        <span class="ls-mono">{j().run.build!.workspace}</span>{" "}
                        <span class="ls-muted ls-small">{j().run.build!.reused ? "kept from an earlier build: incremental" : "new"}</span>
                      </dd>
                    </Show>
                  </dl>
                  <Show
                    when={(j().run.build?.artifacts ?? []).length > 0}
                    fallback={<Empty icon={<Icons.idle />} title={j().state === "done" || j().state === "failed" || j().state === "cancelled" ? "No artifacts were kept." : "The artifacts are kept when the build ends."} />}
                  >
                    <Show when={j().run.build?.artifacts_removed}>
                      <p class="ls-muted ls-small ls-pad" data-field="artifacts-removed">The retention removed these files; the list is what the build kept.</p>
                    </Show>
                    <Show when={!queue()?.artifacts_enabled && !j().run.build?.artifacts_removed}>
                      <p class="ls-muted ls-small ls-pad" data-field="artifacts-not-served">
                        Downloads are off on this daemon (builds.serve_artifacts). nexus artifacts {j().id} -o DIR on a machine that can reach it fetches them once the operator turns them on.
                      </p>
                    </Show>
                    <void-table class="ls-table ls-cards">
                      <table>
                        <thead>
                          <tr>
                            <th>Artifact</th>
                            <th class="ls-right">Size</th>
                            <th>sha256</th>
                          </tr>
                        </thead>
                        <tbody>
                          <For each={j().run.build?.artifacts}>
                            {(a) => (
                              <tr data-artifact={a.name}>
                                <td data-label="Artifact" class="ls-mono ls-break">
                                  <Show when={queue()?.artifacts_enabled && !j().run.build?.artifacts_removed} fallback={a.name}>
                                    <a href={api.artifactUrl(j().id, a.name)} download="" data-action="download-artifact">
                                      {a.name}
                                    </a>
                                  </Show>
                                </td>
                                <td data-label="Size" class="ls-right ls-num">{size(a.bytes)}</td>
                                <td data-label="sha256" class="ls-mono ls-small ls-break" title={a.sha256}>
                                  {a.sha256.slice(0, 16)}…
                                </td>
                              </tr>
                            )}
                          </For>
                        </tbody>
                      </table>
                    </void-table>
                  </Show>
                </Panel>
              )}
            </Show>

            <Show when={!serverless()}>
              <Panel card="document" title={engine() ? "Engine and document" : "Gufo variant and document"} flush>
                <void-tabs value="diff">
                  <void-tabs-list>
                    <void-tabs-trigger value="diff">{engine() ? "Engine" : "Changes"}</void-tabs-trigger>
                    <Show when={!engine()}>
                      <void-tabs-trigger value="unit">Rendered unit</void-tabs-trigger>
                    </Show>
                    <Show when={configFile()}>
                      <void-tabs-trigger value="config">Config file</void-tabs-trigger>
                    </Show>
                    <void-tabs-trigger value="document">Document</void-tabs-trigger>
                  </void-tabs-list>
                  <void-tabs-content value="diff">
                    <div class="ls-tab">
                      <Show when={rendered()} fallback={<p class="ls-muted">{renderNote() || "Rendering..."}</p>}>
                        <Show when={rendered()!.engine}>
                          <div class="ls-stack" data-field="engine-command">
                            <span class="ls-muted ls-small">
                              Gufo is stopped while this job runs; {rendered()!.engine} runs from the image{" "}
                              <span class="ls-mono ls-break">{rendered()!.image}</span>{" "}
                              {envEngine() ? "with these variables (a path as the container sees it)" : "with this command line (the models are read from the models mount)"}:
                            </span>
                            <pre class="ls-code ls-wrap" tabindex="0" role="region" aria-label={envEngine() ? "The engine's variables" : "The engine's command line"}>
                              {(rendered()!.command ?? []).join(envEngine() ? "\n" : " ")}
                            </pre>
                            <Copy what={envEngine() ? "the variables" : "the command line"} text={() => (rendered()!.command ?? []).join(envEngine() ? "\n" : " ")} />
                          </div>
                        </Show>
                        <Show when={!rendered()!.engine}>
                        <div class="ls-row">
                          <span class="ls-muted ls-small">
                            Variant sha256 <span class="ls-mono ls-break">{rendered()!.sha256}</span>
                            <Show when={rendered()!.stopped_companions?.length}>
                              <span data-field="companions">
                                {" · stopped while it is installed: "}
                                <span class="ls-mono">{rendered()!.stopped_companions!.join(", ")}</span>
                              </span>
                            </Show>
                          </span>
                          <span class="ls-grow" />
                          <Show when={rendered()!.diff}>
                            <Copy what="the changes" text={() => rendered()!.diff} />
                          </Show>
                        </div>
                        </Show>
                        <Show when={!rendered()!.engine}>
                          <Show when={rendered()!.diff} fallback={<p class="ls-nochange">No changes: this job runs on the baseline.</p>}>
                            <Diff text={rendered()!.diff} />
                          </Show>
                        </Show>
                      </Show>
                    </div>
                  </void-tabs-content>
                  <Show when={!engine()}>
                  <void-tabs-content value="unit">
                    <div class="ls-tab">
                      <Show when={rendered()} fallback={<p class="ls-muted">{renderNote() || "Rendering..."}</p>}>
                        <div class="ls-row">
                          <span class="ls-muted ls-small">{rendered()!.engine ? "A job on an engine installs no unit file: Gufo's unit stays as it is." : "The whole unit file this job installs."}</span>
                          <span class="ls-grow" />
                          <Show when={!rendered()!.engine}>
                            <Copy what="the unit" text={() => rendered()!.unit} />
                          </Show>
                        </div>
                        <Show when={!rendered()!.engine}>
                          <Unit text={rendered()!.unit} />
                        </Show>
                      </Show>
                    </div>
                  </void-tabs-content>
                  </Show>
                  <Show when={configFile()}>
                    <void-tabs-content value="config">
                      <div class="ls-tab" data-field="engine-config">
                        <div class="ls-row">
                          <span class="ls-muted ls-small">
                            Mounted read-only at <span class="ls-mono ls-break">{configFile()!.path}</span> ({configFile()!.format}). The settings of the job merged over the operator's defaults;
                            sha256 <span class="ls-mono ls-break" data-field="config-file-sha">{configFile()!.sha256}</span>, part of the variant.
                          </span>
                          <span class="ls-grow" />
                          <Copy what="the config file" text={() => configFile()!.text} />
                        </div>
                        <Yaml text={configFile()!.text} />
                      </div>
                    </void-tabs-content>
                  </Show>
                  <void-tabs-content value="document">
                    <div class="ls-tab">
                      <div class="ls-row">
                        <span class="ls-muted ls-small">As stored, with defaults filled in.</span>
                        <span class="ls-grow" />
                        <Copy what="the document" text={() => JSON.stringify(j().spec, null, 1)} />
                      </div>
                      <pre class="ls-code" tabindex="0" role="region" aria-label="Text; scrolls">{JSON.stringify(j().spec, null, 1)}</pre>
                    </div>
                  </void-tabs-content>
                </void-tabs>
              </Panel>
            </Show>

            <Show when={(j().run.moves ?? []).length > 0}>
              <Panel card="model-moves" count={(j().run.moves ?? []).length} title="Models moved" flush meta="between the fast disk and cold storage">
                <void-table class="ls-table ls-cards">
                  <table>
                    <thead>
                      <tr>
                        <th>Model</th>
                        <th>Move</th>
                        <th class="ls-right">Size</th>
                        <th class="ls-right">Time</th>
                        <th>Why</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={j().run.moves}>
                        {(m) => (
                          <tr data-move={m.unit} data-direction={m.direction} data-skipped={m.skipped ? "true" : "false"} data-copied={m.copied_bytes ?? ""}>
                            <td data-label="Model" class="ls-mono ls-break">{m.unit}</td>
                            <td data-label="Move" class="ls-small" title={m.skipped}>
                              <span class={{ "ls-low": !!m.skipped }}>{m.skipped ? "not moved" : moveVerb(m)}</span>
                              <Show when={m.skipped}>
                                <div class="ls-muted" data-field="move-skipped">{m.skipped}</div>
                              </Show>
                              <Show when={copiedWords(m)}>
                                <div class="ls-muted" data-field="move-copied">{copiedWords(m)}</div>
                              </Show>
                            </td>
                            <td data-label="Size" class="ls-right ls-num">{size(m.bytes)}</td>
                            <td data-label="Time" class="ls-right ls-num">{m.skipped ? "" : duration(m.seconds)}</td>
                            <td data-label="Why" class="ls-small ls-muted">{m.why}</td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </void-table>
              </Panel>
            </Show>

            <Show when={!place()}>
            <Panel card="steps" title="Steps" flush meta={(j().run.steps ?? []).length > 0 ? `${(j().run.steps ?? []).length} of ${(j().spec.steps as unknown[]).length} started` : undefined}>
              <Show when={(j().run.steps ?? []).length > 0} fallback={<Empty icon={<Icons.idle />} title="No step has started." />}>
                <void-table class="ls-table ls-cards">
                  <table>
                    <thead>
                      <tr>
                        <th>Step</th>
                        <th>Outcome</th>
                        <th class="ls-right">Exit code</th>
                        <th class="ls-right">Spans</th>
                        <th class="ls-right">Progress</th>
                        <th class="ls-right">Took</th>
                        <th class="ls-right">Lowest memory seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={j().run.steps}>
                        {(s) => (
                          <tr>
                            <td class="ls-mono" data-label="Step">
                              {s.name}
                            </td>
                            <td data-label="Outcome" data-field="outcome">
                              <State state={s.outcome} fallback="waiting" />
                              <Show when={s.outcome === "yielded"}>
                                <void-badge color="info" variant="outline" data-field="yielded" title="The tool exited with a status of its yield_exits: a temporary failure, not a failed step. resume-job runs it again.">
                                  temporary failure
                                </void-badge>
                              </Show>
                              <Show when={s.error}>
                                <span class="ls-mono ls-small ls-error" data-field="step-error" title="Why the step did not run or end as asked: the GPU clocks could not be set, a gate (pass_when, skip_when) failed, or the disk guard refused it.">
                                  {s.error}
                                </span>
                              </Show>
                            </td>
                            <td class="ls-right ls-num" data-label="Exit code" data-field="exit">
                              {s.exit ?? ""}
                            </td>
                            <td class="ls-right ls-num" data-label="Spans">
                              {s.spans}
                            </td>
                            <td class="ls-right ls-num" data-label="Progress" data-field="progress">
                              {s.progress ? progressWords(s.progress) : ""}
                              <StallBadge since={s.outcome === "running" ? s.stalled_since : undefined} nowMs={now()} />
                            </td>
                            <td class="ls-right ls-num" data-label="Took">
                              {s.started_at && s.finished_at ? duration((Date.parse(s.finished_at) - Date.parse(s.started_at)) / 1000) : ""}
                            </td>
                            <td class="ls-right ls-num" data-label="Lowest memory">
                              {s.min_mem_seen_gib !== undefined ? `${s.min_mem_seen_gib.toFixed(1)} GiB` : ""}
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </void-table>
              </Show>
            </Panel>
            </Show>

            <Show when={gates().hasAny}>
              <Panel card="gates" title="Gates" flush meta="CEL expressions">
                <void-table class="ls-table ls-cards">
                  <table>
                    <thead>
                      <tr>
                        <th>Gate</th>
                        <th>Expression</th>
                        <th>Result</th>
                      </tr>
                    </thead>
                    <tbody>
                      <Show when={gates().start}>
                        <tr data-gate="start_when">
                          <td class="ls-mono" data-label="Gate">
                            start_when
                          </td>
                          <td class="ls-mono ls-expr ls-break" data-label="Expression" data-field="gate-expr">
                            {gates().start}
                          </td>
                          <td data-label="Result" data-field="gate-result">
                            <Show when={j().state === "pending"} fallback={<span class="ls-muted">true when the job started</span>}>
                              <Show when={j().start_wait} fallback={<span class="ls-muted">not looked at yet</span>}>
                                <span class={j().start_wait!.error ? "ls-error" : ""}>{j().start_wait!.error ? "error: " + j().start_wait!.error : "false: waiting"}</span>
                              </Show>
                            </Show>
                          </td>
                        </tr>
                      </Show>
                      <For each={gates().steps}>
                        {(g) => (
                          <tr data-gate={g.kind} data-step={g.step}>
                            <td class="ls-mono" data-label="Gate">
                              {g.step} {g.kind}
                            </td>
                            <td class="ls-mono ls-expr ls-break" data-label="Expression" data-field="gate-expr">
                              {g.expr}
                            </td>
                            <td data-label="Result" data-field="gate-result">
                              <Show when={g.result} fallback={<span class="ls-muted">not evaluated</span>}>
                                <span class={g.result!.startsWith("error:") ? "ls-error" : ""}>{g.result}</span>
                              </Show>
                              <Show when={g.kind === "pass_when" && g.result === "false"}>
                                <span class="ls-mono ls-small ls-error"> pass_when_false</span>
                              </Show>
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </void-table>
              </Panel>
            </Show>

            <JobOutputs job={j()} />

            <Show when={gpuSteps().length > 0}>
              <Panel card="gpu-clocks" count={gpuSteps().length} title="GPU clocks" flush meta="MHz read at 1 Hz">
                <void-table class="ls-table ls-cards">
                  <table>
                    <thead>
                      <tr>
                        <th>Step</th>
                        <th>Asked</th>
                        <For each={gpuColumns()}>
                          {(d) => (
                            <th class="ls-right">
                              {d}
                              <Show when={queue()?.gpu_clocks?.fixed?.includes(d)}>
                                {" "}
                                <FixedBadge />
                              </Show>
                            </th>
                          )}
                        </For>
                        <th class="ls-right">Samples</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={gpuSteps()}>
                        {(s) => (
                          <tr data-step={s.name}>
                            <td class="ls-mono" data-label="Step">
                              {s.name}
                            </td>
                            <td data-label="Asked" data-field="gpu-requested">
                              {gpuWords(s.gpu_clocks?.requested, queue()?.gpu_clocks?.domains) || <span class="ls-muted">as it was</span>}
                            </td>
                            <For each={gpuColumns()}>
                              {(d) => (
                                <td class="ls-right ls-num" data-label={d} data-field={"gpu-" + d}>
                                  <span>
                                    {gpuStat(s.gpu_clocks?.summary?.clocks?.[d])}
                                    <Show when={queue()?.gpu_clocks?.fixed?.includes(d) && s.gpu_clocks?.summary?.clocks?.[d]}>
                                      <span class="ls-cards-only"> <FixedBadge /></span>
                                    </Show>
                                  </span>
                                </td>
                              )}
                            </For>
                            <td class="ls-right ls-num" data-label="Samples" data-field="gpu-samples">
                              {s.gpu_clocks?.samples ?? ""}
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </void-table>
              </Panel>
            </Show>

            <Show when={!serverless()}>
              <Panel card="results" count={spanRows().length} title="Results" flush meta={`${spanRows().length} spans · numbers, booleans and short ids only`}>
                <Show
                  when={spanRows().length > 0}
                  fallback={<Empty icon={<Icons.queue />} title="No results yet.">Each finished measurement appears here as a row.</Empty>}
                >
                  <void-table hoverable class="ls-table ls-scroll" tabindex="0" role="region" aria-label="Results table; scrolls sideways">
                    <table>
                      <thead>
                        <tr>
                          <th>Span</th>
                          <For each={spanColumns()}>{(c) => <th class="ls-right">{c}</th>}</For>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={spanRows()}>
                          {(row) => (
                            <tr>
                              <td class="ls-mono">{row.name}</td>
                              <For each={spanColumns()}>{(c) => <td class={["ls-num", { "ls-right": true, "ls-mono": !isNumber(row.data[c]) }]}>{row.data[c] ?? ""}</td>}</For>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </Panel>
            </Show>

            <Show when={!serverless()}>
              <Panel card="journal" title="Gufo log counts" flush meta={engine() ? "Gufo was stopped for this job" : "while the job ran"}>
                <Show when={j().run.journal} fallback={<Empty icon={<Icons.history />} title="Counted when the job ends." />}>
                  <Show when={j().run.journal!.error}>
                    <p class="ls-muted ls-pad">
                      The log could not be read: <span class="ls-mono">{j().run.journal!.error}</span>
                    </p>
                  </Show>
                  <void-table class="ls-table">
                    <table>
                      <thead>
                        <tr>
                          <th>Event and reason</th>
                          <th class="ls-right">Lines</th>
                        </tr>
                      </thead>
                      <tbody>
                        <For each={journal()}>
                          {([name, n]) => (
                            <tr>
                              <td class="ls-mono">{name}</td>
                              <td class="ls-right ls-num">{n}</td>
                            </tr>
                          )}
                        </For>
                        <tr>
                          <td class="ls-mono">byte_capacity (any line)</td>
                          <td class="ls-right ls-num">{j().run.journal!.byte_capacity}</td>
                        </tr>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </Panel>
            </Show>
          </>
        )}
      </Show>
    </>
  );
}

// ClusterPanel: on a cluster head, where a job it places runs (its member, the member's job and
// its state there) or why no member has it yet, and its earlier placements.
function ClusterPanel(props: { place: PlaceSpec; run?: ClusterRun; state: string }) {
  const r = () => props.run;
  return (
    <Panel card="cluster-job" title="Cluster" flush meta={`${props.place.lane} lane on a member${props.place.selector ? ` · for ${props.place.selector}` : ""}`}>
      <dl class="ls-facts ls-pad">
        <Show
          when={r()?.member}
          fallback={
            <>
              <dt>Member</dt>
              <dd data-field="cluster-waiting" class="ls-break">
                {props.state === "pending" ? r()?.waiting || "not placed yet: the head offers it to its members at its next look" : "not placed"}
              </dd>
            </>
          }
        >
          <dt>Member</dt>
          <dd data-field="cluster-member">
            <span class="ls-mono">{r()!.member}</span>{" "}
            <a class="ls-mono ls-small" href={memberJobHref(r()!.member!, r()!.member_job!)} data-field="member-job">
              {r()!.member_job}
            </a>
          </dd>
          <dt>On the member</dt>
          <dd data-field="cluster-member-state">
            <State state={r()!.unknown ? "unknown" : (r()!.member_state ?? "pending")} />
            <Show when={r()!.unknown}>
              <span class="ls-sub ls-muted ls-small">the member has not answered the last polls; the head adopts its state when it does</span>
            </Show>
            <Show when={r()!.member_error}>
              <span class="ls-sub ls-mono ls-small">{r()!.member_error}</span>
            </Show>
            <Show when={(r()!.steps ?? 0) > 0}>
              <span class="ls-sub ls-small ls-num">
                {r()!.steps_done ?? 0} of {r()!.steps} steps{r()!.member_step ? ` · ${r()!.member_step}` : ""}
              </span>
            </Show>
          </dd>
          <Show when={r()!.reason}>
            <dt>Why there</dt>
            <dd class="ls-small ls-break" data-field="cluster-reason">
              {r()!.reason}
            </dd>
          </Show>
        </Show>
        <Show when={(r()?.history ?? []).length > 0}>
          <dt>Placed before</dt>
          <dd data-field="cluster-history">
            <For each={r()!.history}>
              {(h) => (
                <span class="ls-block ls-small">
                  <span class="ls-mono">{h.member}</span> as <span class="ls-mono">{h.member_job}</span>: {h.state}
                  {h.error ? <span class="ls-mono"> ({h.error})</span> : ""}
                </span>
              )}
            </For>
          </dd>
        </Show>
      </dl>
    </Panel>
  );
}
