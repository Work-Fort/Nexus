import { For, Show, createEffect, createSignal, createStore, reconcile } from "solid-js";
import { api, type EngineInfo, type EngineStateView } from "./api";
import { act, queue, seq, toast } from "./store";
import { Config, Empty, Icons, Panel, Rel, listen } from "./ui";

const PAGE = 50;

// markOf is the check's result as a mark: verified, problem, or not checked since the state changed.
// While the state's check is being asked for (checking), the last result is not shown: it is not verified until the new one comes.
export function markOf(s: EngineStateView, checking = false): { state: string; text: string } {
  if (checking) return { state: "unknown", text: "not verified" };
  if (!s.engine_configured) return { state: "failed", text: "problem" };
  if (!s.verify) return { state: "unknown", text: "not verified" };
  return s.verify.ok ? { state: "ok", text: "verified" } : { state: "failed", text: "problem" };
}

// problemsOf lists what is wrong with a state, in words.
export function problemsOf(s: EngineStateView): string[] {
  const out: string[] = [];
  if (!s.engine_configured) out.push(`the engine ${(s.server as { engine?: string }).engine ?? ""} is not configured on this daemon`);
  for (const p of s.verify?.problems ?? []) if (!out.some((o) => p.includes("not configured") && o.includes("not configured"))) out.push(p);
  return out;
}

// templateFor writes a starting document for an engine from what the daemon says of it.
function templateFor(e: EngineInfo | undefined): string {
  const server: Record<string, unknown> = { engine: e?.name ?? "ENGINE", image_tag: "TAG" };
  if (e?.models_mount === "job_dir") server.models_dir = "family/variant";
  if (e?.params === "env") server.env = {};
  else server.flags = e?.model_flags?.[0] ? { [e.model_flags[0]]: "family/model.gguf" } : {};
  return JSON.stringify(server, null, 1);
}

// editable is the state's settings as the editor shows them: image_name is the daemon's own, from the engine's configuration.
function editable(s: EngineStateView): string {
  const { image_name: _image, ...rest } = s.server as Record<string, unknown>;
  return JSON.stringify(rest, null, 1);
}

type Form = { name: string; description: string; server: string; fresh: boolean };

// EngineStates lists the engine states beside the model server's states. An engine state is
// not something the machine runs: it fills in a job's server block.
export function EngineStates() {
  // The rows are reconciled by name, so a reload (the queue changes often) keeps each row's
  // element: a row that is replaced under a click or a scroll is a row the user loses.
  const [rows, setRows] = createStore<{ states: EngineStateView[] }>({ states: [] });
  const [total, setTotal] = createSignal<number | null>(null);
  const list = () => (total() === null ? null : { states: rows.states, total: total() as number });
  const [shown, setShown] = createSignal(PAGE);
  const [open, setOpen] = createSignal<string | null>(null);
  const [ask, setAsk] = createSignal<EngineStateView | null>(null);
  const [form, setForm] = createSignal<Form | null>(null);
  const [checking, setChecking] = createSignal<string | null>(null);
  const [engines, setEngines] = createSignal<EngineInfo[]>([]);

  const load = async () => {
    try {
      const r = await api.engineStates(shown(), 0);
      setRows((d) => void reconcile(r.states, "name")(d.states));
      setTotal(r.total);
    } catch {
      /* the banner at the top says when the daemon cannot be reached */
    }
  };
  createEffect(() => [seq(), shown()], () => void load());
  const configured = () => (queue()?.engines?.length ?? 0) > 0;
  createEffect(
    () => configured() && engines().length === 0,
    (need) => {
      if (need) api.format().then((f) => setEngines(f.engines ?? []), () => undefined);
    },
  );

  const verify = async (s: EngineStateView) => {
    setChecking(s.name);
    const r = await act("Verify", () => api.verifyEngineState(s.name));
    if (r) toast(r.verify?.ok ? `${s.name} is verified.` : `${s.name} has ${r.verify?.problems?.length ?? 1} problem(s).`, r.verify?.ok ? "success" : "error");
    await load();
    setChecking(null);
  };

  const save = async () => {
    const f = form();
    if (!f) return;
    let server: unknown;
    try {
      server = JSON.parse(f.server);
    } catch {
      return toast("The settings are not JSON.", "error");
    }
    const r = await act("Save the engine state", () => api.setEngineState(f.name.trim(), JSON.stringify({ description: f.description, server })));
    if (!r) return;
    setForm(null);
    toast(`${r.state.name} ${r.created ? "created" : "changed"}. It is being verified.`);
    await load();
  };

  const remove = async () => {
    const s = ask();
    setAsk(null);
    if (!s) return;
    if ((await act("Remove", () => api.removeEngineState(s.name))) && open() === s.name) setOpen(null);
    await load();
  };

  const consequence = (s: EngineStateView) =>
    `${s.name} is removed from the database. Nothing restarts and no job is touched: ` +
    (s.pending_jobs > 0
      ? `${s.pending_jobs} queued ${s.pending_jobs === 1 ? "job was made from it and keeps the settings it was given; it still runs" : "jobs were made from it and keep the settings they were given; they still run"}. `
      : "no queued job was made from it. ") +
    "Jobs that already ran keep the state's name and version in their record. New jobs can no longer name it.";

  return (
    <Panel
      card="engine-states"
      title="Engine states"
      flush
      count={list()?.total ?? 0}
      meta={list() ? `${list()!.total} ${list()!.total === 1 ? "engine state" : "engine states"}` : undefined}
      actions={
        <void-button
          data-action="new-engine-state"
          size="sm"
          variant="filled"
          disabled={!configured()}
          ref={listen("void-click", () => setForm({ name: "", description: "", server: templateFor(engines()[0]), fresh: true }))}
        >
          New engine state
        </void-button>
      }
    >
      <p class="ls-muted ls-pad" data-field="engine-states-note">
        Engine states are for jobs. An engine state holds the settings of one configured engine (its image tag, flags or variables, models directory) under a name. A job
        names it in its server block and may override settings. The machine never runs an engine state while the queue is idle: when the queue's work ends it returns to
        the Gufo default above, never to an engine.
      </p>
      <Show
        when={(list()?.total ?? 0) > 0}
        fallback={
          <Empty icon={<Icons.idle />} title="No engine states.">
            <Show
              when={configured()}
              fallback="No engine is configured on this daemon, so there is nothing to make a state of. Engines are set in the configuration's engines block."
            >
              Make one here, or with <span class="ls-mono">nexus engine-state set NAME FILE</span>.
            </Show>
          </Empty>
        }
      >
        <void-table class="ls-table ls-cards ls-states-table">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Description</th>
                <th>Engine</th>
                <th>Check</th>
                <th class="ls-right">Queued jobs</th>
                <th>
                  <span class="ls-sr">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <For each={list()?.states ?? []}>
                {(s) => (
                  <>
                    <tr data-engine-state={s.name} data-check={markOf(s, checking() === s.name).state}>
                      <td data-label="Name">
                        <button class="ls-linkbutton ls-mono" data-action="show-engine-state" aria-expanded={open() === s.name ? "true" : "false"} onClick={() => setOpen(open() === s.name ? null : s.name)}>
                          {s.name}
                        </button>
                      </td>
                      <td data-label="Description">{s.description || <span class="ls-muted">–</span>}</td>
                      <td data-label="Engine">
                        <span class="ls-mono" data-field="engine-line">
                          {(s.server as { engine?: string }).engine} {(s.server as { image_tag?: string }).image_tag}
                        </span>
                      </td>
                      <td data-label="Check">
                        <span class="ls-state" data-state={markOf(s, checking() === s.name).state} data-field="check-mark" title={problemsOf(s).join("; ") || undefined}>
                          <i class="ls-dot" />
                          {markOf(s, checking() === s.name).text}
                        </span>
                        <Show when={s.verify && checking() !== s.name}>
                          <span class="ls-sub ls-muted">
                            <Rel iso={s.verify!.at} />
                          </span>
                        </Show>
                      </td>
                      <td data-label="Queued jobs" class="ls-right ls-num">
                        {s.pending_jobs || "–"}
                      </td>
                      <td class="ls-right">
                        <span class="ls-inline">
                          <void-button data-action="verify-engine-state" size="sm" disabled={checking() === s.name} ref={listen("void-click", () => verify(s))}>
                            Verify
                          </void-button>
                          <void-button
                            data-action="edit-engine-state"
                            size="sm"
                            ref={listen("void-click", () => setForm({ name: s.name, description: s.description, server: editable(s), fresh: false }))}
                          >
                            Edit
                          </void-button>
                          <void-button data-action="remove-engine-state" size="sm" color="error" ref={listen("void-click", () => setAsk(s))}>
                            Remove
                          </void-button>
                        </span>
                      </td>
                    </tr>
                    <Show when={open() === s.name}>
                      <tr class="ls-state-detail" data-detail-engine-state={s.name}>
                        <td colspan={6}>
                          <p class="ls-muted ls-small">
                            Version <span class="ls-mono" data-field="engine-state-hash">{s.hash.slice(0, 12)}</span> · changed <Rel iso={s.updated_at} />
                            <Show when={s.image}>
                              {" "}· image <span class="ls-mono">{s.image}</span>
                            </Show>
                          </p>
                          <Show when={problemsOf(s).length > 0}>
                            <ul class="ls-list ls-error" data-field="engine-state-problems">
                              <For each={problemsOf(s)}>{(p) => <li>{p}</li>}</For>
                            </ul>
                          </Show>
                          <div class="ls-state-edits" data-field="engine-state-settings">
                            <span class="ls-label">Settings a job gets</span>
                            <Config spec={s.server} />
                          </div>
                        </td>
                      </tr>
                    </Show>
                  </>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
        <Show when={(list()?.total ?? 0) > (list()?.states.length ?? 0)}>
          <p class="ls-more">
            <void-button data-action="more-engine-states" size="sm" ref={listen("void-click", () => setShown(shown() + PAGE))}>
              Show more
            </void-button>
          </p>
        </Show>
      </Show>

      <Show when={ask()}>
        <void-dialog open size="sm" data-card="engine-state-confirm" ref={listen("void-close", () => setAsk(null))}>
          <void-dialog-title>Remove the engine state</void-dialog-title>
          <void-dialog-body>
            <div class="ls-stack">
              <div class="ls-state-about">
                <span class="ls-mono ls-state-about-name">{ask()!.name}</span>
                <p class="ls-state-about-desc">{ask()!.description || <span class="ls-muted">No description.</span>}</p>
              </div>
              <p data-field="consequence">{consequence(ask()!)}</p>
            </div>
          </void-dialog-body>
          <void-dialog-actions>
            <void-button data-action="keep-it" size="sm" ref={listen("void-click", () => setAsk(null))}>
              Keep it
            </void-button>
            <void-button data-action="confirm" size="sm" variant="filled" color="error" ref={listen("void-click", remove)}>
              Remove
            </void-button>
          </void-dialog-actions>
        </void-dialog>
      </Show>
      <Show when={form()}>
        <void-dialog open size="md" data-card="engine-state-form" ref={listen("void-close", () => setForm(null))}>
          <void-dialog-title>{form()!.fresh ? "New engine state" : `Edit ${form()!.name}`}</void-dialog-title>
          <void-dialog-body>
            <div class="ls-stack">
              <Show when={form()!.fresh}>
                <void-field label="Name">
                  <void-input
                    aria-label="Name"
                    data-field="name"
                    placeholder="letters, digits, dot, dash, underscore"
                    value={form()!.name}
                    ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setForm({ ...form()!, name: e.detail.value }))}
                  />
                </void-field>
              </Show>
              <void-field label="Description">
                <void-input
                  aria-label="Description"
                  data-field="description"
                  placeholder="one line: what the state is for"
                  value={form()!.description}
                  ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setForm({ ...form()!, description: e.detail.value }))}
                />
              </void-field>
              <void-field label="Settings (JSON: engine, image_tag, and the flags or env, models_dir and memory_gib that engine takes)">
                <void-textarea
                  rows={9}
                  resize="vertical"
                  class="ls-mono"
                  data-field="server"
                  aria-label="Engine settings"
                  value={form()!.server}
                  ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setForm({ ...form()!, server: e.detail.value }))}
                />
              </void-field>
              <p class="ls-muted ls-small">
                The settings are checked by the rules of a job's engine block. Saving starts a check against the test machine (the image, the directories); nothing
                restarts. Jobs already made from this state keep the settings they were given.
              </p>
            </div>
          </void-dialog-body>
          <void-dialog-actions>
            <void-button data-action="keep-it" size="sm" ref={listen("void-click", () => setForm(null))}>
              Keep it
            </void-button>
            <void-button data-action="save-engine-state" size="sm" variant="filled" color="info" ref={listen("void-click", save)}>
              Save
            </void-button>
          </void-dialog-actions>
        </void-dialog>
      </Show>
    </Panel>
  );
}
