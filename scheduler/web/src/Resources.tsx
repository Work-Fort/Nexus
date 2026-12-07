import { For, Show } from "solid-js";
import { type ResourceStatus } from "./api";
import { now, queue } from "./store";
import { resourceStateWords, runWords, waitedFor } from "./format";
import { Panel } from "./ui";

const jobHref = (id: string) => "#/job/" + encodeURIComponent(id);

// What a waiting job waits for, in words.
const whyWords: Record<string, string> = { starting: "before a step", yielded: "yielded; goes on by itself", paused: "queue paused; goes on by itself" };

// One resource: its state, the last check, wake and keepalive, and the jobs that wait for it.
function Resource(props: { r: ResourceStatus }) {
  const r = () => props.r;
  return (
    <section class="ls-resource" data-card="resource" data-resource={r().name} data-status={r().state} aria-label={`Resource ${r().name}`}>
      <header class="ls-resource-head">
        <h3 class="ls-mono">{r().name}</h3>
        <span class="ls-grow" />
        <span class="ls-state" data-state={r().state} data-field="resource-state">
          <i class="ls-dot" />
          {resourceStateWords(r().state)}
        </span>
      </header>
      <dl class="ls-resource-facts">
        <dt>Last check</dt>
        <dd data-field="resource-check">{runWords(r().last_check, now())}</dd>
        <dt>Last wake</dt>
        <dd data-field="resource-wake">
          <Show when={r().has_wake} fallback={<span class="ls-muted">no wake command: it is only polled</span>}>
            {runWords(r().last_wake, now())}
            <Show when={r().wakes > 0}>
              <span class="ls-muted"> · {r().wakes} since start</span>
            </Show>
          </Show>
        </dd>
        <Show when={r().keepalive}>
          <dt>Keepalive</dt>
          <dd data-field="resource-keepalive">
            {runWords(r().last_keepalive, now())}
            <span class="ls-muted"> · {r().keepalive_active ? "running: a job needs it" : "idle: no job needs it"}</span>
          </dd>
        </Show>
        <Show when={r().tools?.length}>
          <dt>Tools</dt>
          <dd class="ls-mono ls-small" data-field="resource-tools">
            {r().tools!.join(", ")}
          </dd>
        </Show>
      </dl>
      <Show
        when={r().waiting.length > 0}
        fallback={
          <p class="ls-muted ls-small" data-field="resource-idle">
            No job waits for it. A wait lasts up to {r().ready_timeout_min} min.
          </p>
        }
      >
        <ul class="ls-resource-waiting" data-field="resource-waiting" aria-label={`Jobs waiting for ${r().name}`}>
          <For each={r().waiting}>
            {(w) => (
              <li data-job={w.job} data-why={w.why}>
                <a class="ls-mono" href={jobHref(w.job)}>
                  {w.job}
                </a>{" "}
                <span class="ls-num">waiting {waitedFor(w.since, now())}</span>
                <span class="ls-muted ls-small"> · {whyWords[w.why] ?? w.why}</span>
              </li>
            )}
          </For>
        </ul>
      </Show>
    </section>
  );
}

// The Resources panel on the queue page: shown only when the daemon has resources configured.
export function Resources() {
  const list = () => queue()?.resources ?? [];
  const waiting = () => list().reduce((n, r) => n + r.waiting.length, 0);
  return (
    <Show when={list().length > 0}>
      <Panel card="resources" title="Resources" count={list().length} meta={waiting() > 0 ? `${waiting()} ${waiting() === 1 ? "job waits" : "jobs wait"}` : "external hosts that tools require"}>
        <div class="ls-resources">
          <For each={list()}>{(r) => <Resource r={r} />}</For>
        </div>
      </Panel>
    </Show>
  );
}
