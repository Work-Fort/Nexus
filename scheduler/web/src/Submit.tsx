import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import { api, ApiError, type DryRun, type EngineInfo, type EngineStateResolved, type EngineStateView } from "./api";
import { navigate, queue, refresh, seq, toast } from "./store";
import { apiHref } from "./machine";
import { Config, PageHead, Panel, listen } from "./ui";

const example = `{
 "owner": "your-name",
 "priority": 0,
 "server": {"flags": {"--cache-ram-bytes": "17179869184"}},
 "steps": [
  {"tool": "compaction_cost", "args": ["exp1", "--cases", "w102-k3wjpm", "--reps", "1"]}
 ]
}`;

// sample gives an example value for an env variable from its rule in words, or undefined when
// no value can be derived from the rule (a pattern): such a variable is left out of the example.
function sample(rule: string): string | undefined {
  const range = /^an integer from (\d+) to \d+$/.exec(rule);
  if (range) return range[1];
  if (rule === "a positive number") return "1";
  return undefined;
}

// engineExampleFor writes a job on an engine from what the daemon says of it (the job
// format): only what the engine takes, with placeholders where a value is the job's own.
// The example validates as given: the tool is the first one the daemon lists (a placeholder when it lists none).
export function engineExampleFor(e: EngineInfo, tool = "TOOL"): string {
  const server: Record<string, unknown> = { engine: e.name, image_tag: "TAG" };
  if (e.models_mount === "job_dir") server.models_dir = "family/variant";
  if (e.params === "config_file") {
    // one setting per allowed pattern (a * becomes "name"), nested by its dotted path
    const config: Record<string, unknown> = {};
    const put = (path: string, value: string) => {
      // the file is typed: a number the rule takes is written as a number
      const typed: unknown = /^\d+(\.\d+)?$/.test(value) ? Number(value) : value;
      const keys = path.split(".").map((k) => (k === "*" ? "name" : k));
      let at = config;
      for (const k of keys.slice(0, -1)) at = (at[k] ??= {}) as Record<string, unknown>;
      at[keys[keys.length - 1]] = typed;
    };
    let n = 0;
    for (const [pattern, rule] of Object.entries(e.config_file?.allowed_config ?? {})) {
      if (n >= 3) break;
      const value = sample(rule);
      if (value !== undefined) {
        put(pattern, value);
        n++;
      }
    }
    for (const pattern of (e.config_file?.config_path_keys ?? []).slice(0, 1)) put(pattern, "path/in/models_dir");
    server.config = config;
  } else if (e.params === "env") {
    const env: Record<string, string> = {};
    for (const [name, rule] of Object.entries(e.allowed_env ?? {})) {
      if (Object.keys(env).length >= 3) break;
      const value = sample(rule);
      if (value !== undefined) env[name] = value;
    }
    for (const name of (e.env_path_vars ?? []).slice(0, 1)) env[name] = "path/in/models_dir";
    server.env = env;
  } else {
    const flags: Record<string, string> = {};
    if (e.model_flags?.[0]) flags[e.model_flags[0]] = "family/model-Q4_K_M.gguf";
    if (e.allowed_flags?.includes("--ctx-size")) flags["--ctx-size"] = "32768";
    for (const [flag, [lo]] of Object.entries(e.flag_ranges ?? {}).slice(0, 1)) flags[flag] = String(lo);
    server.flags = flags;
  }
  server.memory_gib = 64;
  return JSON.stringify({ owner: "your-name", server, steps: [{ tool, args: ["exp1"] }] }, null, 1);
}

export function Submit() {
  // what each configured engine takes, from the job format (asked once the queue says there are engines)
  const [engines, setEngines] = createSignal<EngineInfo[]>([]);
  const [tool, setTool] = createSignal("");
  // the resources tools require, from the job format
  const [needs, setNeeds] = createSignal<{ tool: string; requires: string[] }[]>([]);
  createEffect(
    () => !!queue()?.resources?.length && needs().length === 0,
    (need) => {
    if (need)
      api.format().then((f) => {
        const t = (f.tools ?? {}) as Record<string, { requires?: string[] }>;
        setNeeds(
          Object.keys(t)
            .sort()
            .filter((k) => (t[k]?.requires ?? []).length > 0)
            .map((k) => ({ tool: k, requires: t[k].requires! })),
        );
      }, () => undefined);
    },
  );
  createEffect(
    () => !!queue()?.engines?.length && engines().length === 0,
    (need) => {
      if (need)
        api.format().then((f) => {
          setEngines(f.engines ?? []);
          setTool(Object.keys(f.tools ?? {}).sort()[0] ?? "");
        }, () => undefined);
    },
  );
  // the kinds a job may name for its time in the Usage report (usage.kinds, plus other and verify)
  const [kinds, setKinds] = createSignal<string[]>([]);
  createEffect(
    () => kinds().length === 0,
    (need) => {
      if (need) api.format().then((f) => setKinds(f.kinds ?? []), () => undefined);
    },
  );
  const [doc, setDoc] = createSignal("");
  // the document's own "kind", read when it parses: the select shows it and edits it
  const docKind = () => {
    try {
      const v = JSON.parse(doc());
      return typeof v?.kind === "string" ? v.kind : "";
    } catch {
      return "";
    }
  };
  const docParses = () => {
    try {
      const v = JSON.parse(doc());
      return v !== null && typeof v === "object" && !Array.isArray(v);
    } catch {
      return false;
    }
  };
  // the document's own "start_when", read when it parses: the field shows it and edits it
  const docStartWhen = () => {
    try {
      const v = JSON.parse(doc());
      return typeof v?.start_when === "string" ? v.start_when : "";
    } catch {
      return "";
    }
  };
  const setDocStartWhen = (expr: string) => {
    try {
      const v = JSON.parse(doc());
      if (expr.trim()) v.start_when = expr;
      else delete v.start_when;
      setDoc(JSON.stringify(v, null, 1));
    } catch {
      /* the field is disabled while the document does not parse */
    }
  };
  // the document's own "start_after" (job ids), shown and edited as a comma-separated list
  const docStartAfter = () => {
    try {
      const v = JSON.parse(doc());
      return Array.isArray(v?.start_after) ? v.start_after.join(", ") : "";
    } catch {
      return "";
    }
  };
  const setDocStartAfter = (text: string) => {
    try {
      const v = JSON.parse(doc());
      const ids = text.split(/[\s,]+/).filter(Boolean);
      if (ids.length > 0) v.start_after = ids;
      else delete v.start_after;
      setDoc(JSON.stringify(v, null, 1));
    } catch {
      /* the field is disabled while the document does not parse */
    }
  };
  // the variables of each kind of expression, from the job format
  const [exprVars, setExprVars] = createSignal<Record<string, { name: string; doc: string }[]>>({});
  createEffect(
    () => Object.keys(exprVars()).length === 0,
    (need) => {
      if (need) api.format().then((f) => setExprVars(f.expressions ?? {}), () => undefined);
    },
  );
  const setDocKind = (kind: string) => {
    try {
      const v = JSON.parse(doc());
      if (kind) v.kind = kind;
      else delete v.kind;
      setDoc(JSON.stringify(v, null, 1));
    } catch {
      /* the select is disabled while the document does not parse */
    }
  };
  // the engine states a job may name, and the one the document names now with what it would get
  const [engineStates, setEngineStates] = createSignal<EngineStateView[]>([]);
  createEffect(seq, () => {
    api.engineStates(500, 0).then((r) => setEngineStates(r.states), () => undefined);
  });
  const docServer = (): Record<string, unknown> | null => {
    try {
      const v = JSON.parse(doc())?.server;
      return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  };
  const docEngineState = () => {
    const n = docServer()?.engine_state;
    return typeof n === "string" ? n : "";
  };
  // the keys of the server block that override the state's settings
  const docOverrides = () => {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(docServer() ?? {})) if (k !== "engine_state") out[k] = v;
    return out;
  };
  const setDocEngineState = (name: string) => {
    let v: Record<string, unknown> | null = null;
    try {
      v = JSON.parse(doc());
    } catch {
      /* a document that does not parse is replaced */
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) v = { owner: "your-name", steps: [{ tool: tool() || "TOOL", args: ["exp1"] }] };
    if (name) v.server = { engine_state: name, ...(docEngineState() ? docOverrides() : {}) };
    else v.server = "baseline";
    setDoc(JSON.stringify(v, null, 1));
  };
  const [resolved, setResolved] = createSignal<EngineStateResolved | null>(null);
  const [resolveNote, setResolveNote] = createSignal("");
  createEffect(
    () => [docEngineState(), JSON.stringify(docOverrides())] as const,
    ([name, overrides]) => {
    if (!name) {
      setResolved(null);
      setResolveNote("");
      return;
    }
    const timer = setTimeout(() => {
      api.resolveEngineState(name, JSON.parse(overrides)).then(
        (r) => {
          setResolved(r);
          setResolveNote("");
        },
        (e) => {
          setResolved(null);
          setResolveNote((e as ApiError).problems?.[0] ?? (e as ApiError).message);
        },
      );
    }, 250);
    return () => clearTimeout(timer);
    },
  );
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
      navigate("#/job/" + encodeURIComponent(job.id));
    });

  const Diff = (p: { text: string }) => (
    <pre class="ls-code" tabindex="0" role="region" aria-label="Text; scrolls">
      <For each={p.text.split("\n").filter((l) => l !== "")}>
        {(l) => (
          <span class={["ls-line", { "ls-add": l.startsWith("+"), "ls-del": l.startsWith("-") }]}>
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
            baseline unit. The format is described at <a href={apiHref("/v1/job-format")}>/v1/job-format</a>.
          </p>
          <Show when={queue()?.no_model_server}>
            <void-alert color="info" data-field="no-model-server">
              <void-alert-description>This machine runs no model server (baseline.manage is false and no engine is configured): it takes builds and leases; a job with steps needs a tool in its allowlist.</void-alert-description>
            </void-alert>
          </Show>
          <Show when={needs().length > 0}>
            <p class="ls-muted" data-field="resource-help">
              Some tools need an external host: Compute checks that it is ready before the job's first step that uses it, wakes it if it is not, and the wait is not counted as running time.{" "}
              <For each={needs()}>
                {(n, i) => (
                  <span data-tool={n.tool}>
                    <span class="ls-mono">{n.tool}</span> requires <span class="ls-mono">{n.requires.join(", ")}</span>
                    {i() < needs().length - 1 ? "; " : "."}
                  </span>
                )}
              </For>
            </p>
          </Show>
          <For each={engines()}>
            {(e) => (
              <p class="ls-muted" data-field="engine-help" data-engine={e.name}>
                This daemon can also run a job on <span class="ls-mono">{e.name}</span>: write the server as an object with <span class="ls-mono">"engine": "{e.name}"</span>,{" "}
                <span class="ls-mono">"image_tag"</span> (the tag of an image on the test machine),{" "}
                <Show
                  when={e.params !== "config_file"}
                  fallback={
                    <>
                      <span class="ls-mono">"config"</span> (a nested object of settings, merged over the operator's defaults and written to the file the server reads; only the paths{" "}
                      {Object.keys(e.config_file?.allowed_config ?? {}).concat(e.config_file?.config_path_keys ?? []).join(", ")}, a <span class="ls-mono">*</span> being one name; a setting is a string,
                      a number or true/false)
                    </>
                  }
                >
                <Show
                  when={e.params === "env"}
                  fallback={
                    <>
                      <span class="ls-mono">"flags"</span> (only its allowed flags: {(e.allowed_flags ?? []).slice(0, 6).join(", ")}
                      {(e.allowed_flags?.length ?? 0) > 6 ? ", …" : ""}; a model flag takes a path relative to the models root; <span class="ls-mono">true</span> is a flag without a value)
                    </>
                  }
                >
                  <span class="ls-mono">"env"</span> (only its variables: {Object.keys(e.allowed_env ?? {}).concat(e.env_path_vars ?? []).join(", ")}
                  {(e.forbidden_env?.length ?? 0) > 0 ? `; never ${e.forbidden_env!.join(", ")}` : ""})
                </Show>
                </Show>
                <Show when={e.models_mount === "job_dir"}>
                  {" "}
                  and <span class="ls-mono">"models_dir"</span> (the one directory under the models root that is mounted read-only
                  {(e.extra_mounts?.length ?? 0) > 0 ? `, with ${e.extra_mounts!.map((m) => m.target).join(", ")}` : ""}; it must exist)
                </Show>
                , and optionally <span class="ls-mono">"memory_gib"</span>. Gufo is stopped while that job runs and started again afterwards.{" "}
                <void-button data-action="engine-example" data-engine={e.name} size="sm" ref={listen("void-click", () => setDoc(engineExampleFor(e, tool() || undefined)))}>
                  Use an example for {e.name}
                </void-button>
              </p>
            )}
          </For>
          <void-textarea
            rows={16}
            resize="vertical"
            placeholder={example}
            value={doc()}
            class="ls-mono"
            aria-label="Job document"
            ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setDoc(e.detail.value))}
          />
          <Show when={kinds().length > 0}>
            <label class="ls-usage-date ls-kind-field" data-field="kind-field">
              <span class="ls-label">Kind (optional)</span>
              <select
                data-field="kind-select"
                aria-label="Kind of the job"
                disabled={!docParses()}
                onChange={(e) => setDocKind(e.currentTarget.value)}
              >
                <option value="" selected={docKind() === ""}>
                  none: each tool's own kind
                </option>
                <For each={kinds()}>
                  {(k) => (
                    <option value={k} selected={docKind() === k}>
                      {k}
                    </option>
                  )}
                </For>
              </select>
              <span class="ls-muted ls-small">
                All of the job's machine time is counted under this kind in the Usage report, instead of its tools' own kinds. The
                kinds are the ones in the daemon's <span class="ls-mono">usage.kinds</span>, and <span class="ls-mono">other</span>{" "}
                and <span class="ls-mono">verify</span>.
              </span>
            </label>
          </Show>
          <label class="ls-usage-date ls-kind-field" data-field="start-after-field">
            <span class="ls-label">Start after (optional)</span>
            <input
              type="text"
              class="ls-mono"
              data-field="start-after-input"
              aria-label="Start after: ids of the jobs this one waits for"
              placeholder="fetch-model, build-image"
              disabled={!docParses()}
              value={docStartAfter()}
              onChange={(e) => setDocStartAfter(e.currentTarget.value)}
            />
            <span class="ls-muted ls-small">
              Job ids, separated by commas. The job runs only after every one is done; if one fails or is cancelled, this job is cancelled (dependency_failed).
            </span>
          </label>
          <label class="ls-usage-date ls-kind-field" data-field="start-when-field">
            <span class="ls-label">Start when (optional)</span>
            <input
              type="text"
              class="ls-mono ls-expr"
              data-field="start-when-input"
              aria-label="Start when: a CEL expression"
              placeholder="machine.memory_available_gib > 20.0 && peers['name'].up"
              disabled={!docParses()}
              value={docStartWhen()}
              onChange={(e) => setDocStartWhen(e.currentTarget.value)}
            />
            <span class="ls-muted ls-small">
              A CEL expression the queue checks each time it chooses the next job: the job is passed over until it is true. Its variables:{" "}
              <For each={exprVars().start_when ?? []}>
                {(v, i) => (
                  <span title={v.doc}>
                    <span class="ls-mono">{v.name}</span>
                    {i() < (exprVars().start_when ?? []).length - 1 ? ", " : "."}
                  </span>
                )}
              </For>{" "}
              A step may also have <span class="ls-mono">skip_when</span> (true skips it) and <span class="ls-mono">pass_when</span> (false fails it after exit 0): write them in the step's object.
            </span>
          </label>
          <Show when={engineStates().length > 0}>
            <label class="ls-usage-date ls-kind-field" data-field="engine-state-field">
              <span class="ls-label">Engine state (optional)</span>
              <select data-field="engine-state-select" aria-label="Engine state of the job" disabled={!docParses() && doc().trim() !== ""} onChange={(e) => setDocEngineState(e.currentTarget.value)}>
                <option value="" selected={docEngineState() === ""}>
                  none: the server block as written
                </option>
                <For each={engineStates()}>
                  {(st) => (
                    <option value={st.name} selected={docEngineState() === st.name}>
                      {st.name}
                      {st.description ? `: ${st.description}` : ""}
                    </option>
                  )}
                </For>
              </select>
              <span class="ls-muted ls-small">
                The job's server block becomes <span class="ls-mono">{'{"engine_state": NAME}'}</span>: the daemon fills in the engine, image tag and settings of the state.
                Add <span class="ls-mono">image_tag</span>, <span class="ls-mono">flags</span>, <span class="ls-mono">env</span>, <span class="ls-mono">config</span>, <span class="ls-mono">models_dir</span> or{" "}
                <span class="ls-mono">memory_gib</span> next to it to override them for this job only.
              </span>
            </label>
          </Show>
          <div class="ls-row">
            <void-button data-action="validate" disabled={busy() || !doc().trim()} ref={listen("void-click", validate)}>
              Validate
            </void-button>
            <void-button data-action="dry-run" disabled={busy() || !doc().trim()} ref={listen("void-click", dryRun)}>
              Dry run
            </void-button>
            <void-button data-action="submit" variant="filled" color="info" disabled={busy() || !doc().trim()} ref={listen("void-click", submit)}>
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

      <Show when={docEngineState() !== ""}>
        <Panel card="engine-state-resolved" title="Resolved settings" meta={resolved() ? `from ${docEngineState()}, version ${resolved()!.hash.slice(0, 12)}` : docEngineState()}>
          <div class="ls-stack">
            <Show when={resolveNote()}>
              <void-alert color="error" data-field="resolve-note">
                <span>{resolveNote()}</span>
              </void-alert>
            </Show>
            <Show when={(resolved()?.problems ?? []).length > 0}>
              <void-alert color="error" data-field="resolve-problems">
                <div>
                  <p class="ls-strong">The job would not be accepted:</p>
                  <ul class="ls-list">
                    <For each={resolved()!.problems}>{(p) => <li>{p}</li>}</For>
                  </ul>
                </div>
              </void-alert>
            </Show>
            <Show when={resolved()?.server}>
              <p class="ls-muted ls-small">
                What the job runs with, as stored in it. It keeps these settings, the state's name and its version, even if the state changes later.
                <Show when={Object.keys(docOverrides()).length > 0}>
                  {" "}Overridden here: <span class="ls-mono" data-field="overridden">{Object.keys(docOverrides()).join(", ")}</span>.
                </Show>
              </p>
              <div data-field="resolved-settings">
                <Config spec={resolved()!.server} />
              </div>
              <div class="ls-stack" data-field="resolved-command">
                <span class="ls-label">Image and command line</span>
                <p class="ls-small" data-field="resolved-image">
                  image <span class="ls-mono ls-break">{resolved()!.render?.image}</span>
                </p>
                <pre class="ls-code ls-wrap" tabindex="0" role="region" aria-label="The engine's command line">
                  {(resolved()!.render?.command ?? []).join(" ")}
                </pre>
              </div>
            </Show>
            <Show when={(resolved()?.warnings ?? []).length > 0}>
              <void-alert color="warning" data-field="resolve-warnings">
                <span>
                  <For each={resolved()!.warnings}>{(w) => <span class="ls-block">{w}</span>}</For>
                </span>
              </void-alert>
            </Show>
          </div>
        </Panel>
      </Show>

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
                .{" "}
                <Show when={d().render?.engine} fallback={<>Gufo {d().restart_before ? "would be restarted" : "would not be restarted"} for it.</>}>
                  Gufo would be stopped for it and started again afterwards; {d().render!.engine} would run in its place.
                </Show>
                <Show when={d().image_absent}>
                  {" "}
                  <void-badge color="warning" variant="outline" data-field="image-absent">
                    image not built yet
                  </void-badge>
                </Show>
              </p>
              <Show when={d().id_taken}>
                <void-alert color="warning">
                  <void-alert-description>A job with this id already exists. Ids are never reused, so a real submit would be refused.</void-alert-description>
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
                <Show
                  when={!d().render!.engine}
                  fallback={
                    <div class="ls-stack" data-field="engine-command">
                      <p class="ls-muted ls-small">
                        Image <span class="ls-mono ls-break">{d().render!.image}</span>, command line:
                      </p>
                      <pre class="ls-code ls-wrap" tabindex="0" role="region" aria-label="The engine's command line">
                        {(d().render!.command ?? []).join(" ")}
                      </pre>
                      <For each={d().render!.mounts ?? []}>
                        {(m) => (
                          <p class="ls-muted ls-small" data-mount={m.target}>
                            Mount (read-only): <span class="ls-mono">{m.source || "the models root"}</span> at <span class="ls-mono">{m.target}</span>
                          </p>
                        )}
                      </For>
                    </div>
                  }
                >
                  <p class="ls-muted ls-small">
                    Variant sha256 <span class="ls-mono ls-break">{d().render!.sha256}</span>
                  </p>
                  <Show when={d().render!.diff} fallback={<p class="ls-nochange">No changes: this job runs on the baseline.</p>}>
                    <Diff text={d().render!.diff} />
                  </Show>
                </Show>
              </Show>
            </div>
          </Panel>
        )}
      </Show>
    </>
  );
}
