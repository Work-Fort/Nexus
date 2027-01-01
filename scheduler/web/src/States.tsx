import { For, Show, createEffect, createSignal, createStore, flush, reconcile } from "solid-js";
import { api, type StateChange, type StateDetail, type StateList, type StateView } from "./api";
import { act, queue, seq, toast } from "./store";
import { EngineStates } from "./EngineStates";
import { Config, Diff, configItems, Empty, Icons, PageHead, Panel, Rel, RowMenu, RowMenuItem, State, listen } from "./ui";

const PAGE = 50;

// unitName says what a state pointer means; "-" stands for the baseline unit.
const unitName = (name: string | undefined) => (name === "-" || !name ? "the baseline unit" : name);

type Ask =
  | { kind: "apply"; state?: StateView } // without a state: the baseline unit
  | { kind: "default"; state?: StateView } // without a state: no default
  | { kind: "remove"; state: StateView };

// States lists the model server's named states: what the machine runs while the queue has
// no experiment. A state has no end, so nothing here looks like a job: no bar, no clock.
export function States() {
  const [list, setList] = createSignal<StateList | null>(null);
  // The rows are reconciled by name, so a reload (the queue changes often) keeps each row's element.
  const [rows, setRows] = createStore<{ states: StateView[] }>({ states: [] });
  const [shown, setShown] = createSignal(PAGE);
  const [changes, setChanges] = createSignal<StateChange[]>([]);
  const [open, setOpen] = createSignal<string | null>(null);
  const [detail, setDetail] = createSignal<StateDetail | null>(null);
  const [ask, setAsk] = createSignal<Ask | null>(null);
  const [form, setForm] = createSignal<{ name: string; description: string; server: string; fresh: boolean; installed?: boolean; sure?: boolean } | null>(null);

  const load = async () => {
    try {
      const r = await api.states(shown(), 0);
      setRows((d) => void reconcile(r.states, "name")(d.states));
      flush(); // the list below shows the reconciled rows, which a write only shows after a flush
      setList({ ...r, states: rows.states });
      setChanges((await api.stateChanges(20)).changes);
      const name = open();
      if (name) setDetail(await api.state(name).catch(() => null));
    } catch {
      /* the banner at the top says when the daemon cannot be reached */
    }
  };
  createEffect(() => [seq(), shown()], () => void load());

  const q = queue;
  const busy = () => !!q()?.current_job || (!q()?.paused && (q()?.counts?.pending ?? 0) + (q()?.resuming ?? 0) > 0) || !!q()?.held_by;
  const installedNow = () =>
    q()?.installed === "state"
      ? q()!.installed_state!
      : q()?.installed === "variant"
        ? `a job's variant (${q()?.installed_job ?? "?"})`
        : q()?.installed === "foreign"
          ? "a unit changed outside Compute"
          : "the baseline unit";

  // A restart of the model server is not free: say what is being served and what it costs.
  const cutOff = () => `Gufo is serving ${installedNow()} now: every client of the model server is cut off, and requests in flight are lost, until it is up again.`;

  const toggle = async (name: string) => {
    if (open() === name) return setOpen(null);
    setDetail(null);
    setOpen(name);
    setDetail(await api.state(name).catch(() => null));
  };

  // what a request will do, said before it is made
  const consequence = () => {
    const a = ask();
    if (!a) return "";
    const s = a.state;
    if (a.kind === "remove") return `${s!.name} is removed from the database. Nothing restarts. A seed does not bring it back.`;
    if (a.kind === "apply") {
      const what = s ? `${s.name} (${s.slots} ${s.slots === 1 ? "slot" : "slots"}, context ${s.context})` : "the baseline unit";
      if (busy()) return `The queue is working, so nothing changes now. ${s ? s.name : "The baseline unit"} is installed once, when the queue next empties.`;
      if (s ? s.installed : q()?.installed === "baseline") return `${s ? s.name : "The baseline unit"} is installed already. Nothing restarts.`;
      return `Gufo restarts now with ${what}. ${cutOff()} It stays until the next job; after the queue's work the machine returns to ${unitName(list()?.default)}.`;
    }
    const idle = !busy() && !q()?.halted;
    const applied = list()?.wanted;
    const target = s ? s.name : "the baseline unit";
    if (applied && applied !== (s?.name ?? "-")) return `Nothing restarts now: ${unitName(applied)} was applied by hand and stays until the next job. After that, the machine returns to ${target} when the queue's work ends.`;
    if (idle && (s ? !s.installed : q()?.installed !== "baseline")) return `The queue is idle: Gufo restarts now with ${target}. ${cutOff()} From then on the machine returns to it whenever the queue's work ends.`;
    return `Nothing restarts now. The machine returns to ${target} when the queue's work ends.`;
  };

  const confirm = async () => {
    const a = ask();
    setAsk(null);
    if (!a) return;
    if (a.kind === "remove") {
      if ((await act("Remove", () => api.removeState(a.state.name))) && open() === a.state.name) setOpen(null);
    } else if (a.kind === "apply") {
      const r = await act("Apply", () => api.applyState(a.state?.name ?? "", busy()));
      if (r) toast(r.when_idle ? `${unitName(r.state || "-")} is installed when the queue next empties.` : r.restarts ? `Gufo restarts with ${unitName(r.state || "-")}.` : "Installed already: nothing restarts.");
    } else {
      const r = await act("Make default", () => api.defaultState(a.state?.name ?? ""));
      if (r) toast(r.restarts_now ? `Gufo restarts with ${unitName(r.default || "-")}.` : "The default is changed. Nothing restarts now.");
    }
    await load();
  };

  const save = async () => {
    const f = form();
    if (!f) return;
    let server: unknown;
    try {
      server = JSON.parse(f.server);
    } catch {
      return toast("The edits are not JSON.", "error");
    }
    // the installed state: the save restarts the model server, so it is asked for twice
    if (f.installed && !f.sure) return setForm({ ...f, sure: true });
    const r = await act("Save the state", () => api.setState(f.name.trim(), JSON.stringify({ description: f.description, server })));
    if (!r) return;
    setForm(null);
    toast(r.restarts_now ? `${r.state.name} is installed: Gufo restarts with the changed unit now.` : `${r.state.name} ${r.created ? "created" : "changed"}.`);
    await load();
  };

  const edit = async (s: StateView) => setForm({ name: s.name, description: s.description, server: JSON.stringify(s.server, null, 1), fresh: false, installed: s.installed });
  const what: Record<string, string> = {
    installed: "installed",
    failed: "could not be installed",
    baseline: "baseline unit restored",
    job: "the queue took the machine",
    default: "default designated",
    created: "created",
    changed: "changed",
    removed: "removed",
    queued: "to install when the queue empties",
  };

  return (
    <>
      <PageHead crumb="States" title="When the queue is empty">
        <void-button data-action="new-state" variant="filled" size="sm" ref={listen("void-click", () => setForm({ name: "", description: "", server: '{\n "flags": {}\n}', fresh: true }))}>
          New state
        </void-button>
      </PageHead>

      <section class="ls-status" aria-label="What the machine runs outside the queue" data-card="states-now">
        <p class="ls-headline" data-field="default">
          <span class="ls-headline-sub">Returns to </span>
          {unitName(list()?.default)}
        </p>
        <p class="ls-muted">
          A state is a managed Gufo configuration for the time the queue runs no experiment. It has no end: it stays until a job takes the machine or another
          state is applied. Jobs do not use these states; a job's edits always apply to the baseline unit. Engine states, below, are the other kind: they are for jobs.
        </p>
        <dl class="ls-facts ls-states-facts">
          <div>
            <dt>Installed now</dt>
            <dd data-field="installed">
              {installedNow()}
              <Show when={q()?.installed === "state" && q()?.installed_state_since}>
                {" · since "}
                <Rel iso={q()?.installed_state_since} />
              </Show>
            </dd>
          </div>
          <Show when={list()?.wanted && q()?.installed === "state" && list()?.wanted !== (list()?.default || "-")}>
            <div>
              <dt>Applied by hand</dt>
              <dd data-field="wanted">{unitName(list()?.wanted)} · stays until the next job</dd>
            </div>
          </Show>
          <Show when={list()?.when_idle}>
            <div>
              <dt>When the queue next empties</dt>
              <dd data-field="when-idle">{unitName(list()?.when_idle)} · once</dd>
            </div>
          </Show>
          <Show when={q()?.state_failed}>
            <div>
              <dt>Could not be installed</dt>
              <dd data-field="failed">
                <State state="failed" /> <span class="ls-mono">{q()?.state_failed}</span> · <span class="ls-mono">{q()?.state_failed_code}</span> · passed over until it
                is changed or applied again
              </dd>
            </div>
          </Show>
        </dl>
        <div class="ls-row">
          <void-button data-action="apply-baseline" size="sm" disabled={q()?.installed === "baseline" && !busy()} ref={listen("void-click", () => setAsk({ kind: "apply" }))}>
            Apply the baseline unit
          </void-button>
          <void-button data-action="no-default" size="sm" disabled={!list()?.default} ref={listen("void-click", () => setAsk({ kind: "default" }))}>
            No default
          </void-button>
        </div>
      </section>

      <Panel
        card="states"
        title="States"
        flush
        count={list()?.total ?? 0}
        meta={list() ? `${list()!.total} ${list()!.total === 1 ? "state" : "states"}${list()!.total > list()!.states.length ? ` · ${list()!.states.length} shown` : ""}` : undefined}
      >
        <Show
          when={(list()?.total ?? 0) > 0}
          fallback={
            <Empty icon={<Icons.idle />} title="No states.">
              When the queue's work ends, the baseline unit is restored. Make a state here, with <span class="ls-mono">nexus state set NAME FILE</span>, or from a
              seed file.
            </Empty>
          }
        >
          <void-table class="ls-table ls-cards ls-states-table">
            <table>
              <thead>
                <tr>
                  <th>State</th>
                  <th>Description</th>
                  <th>Edits to the baseline unit</th>
                  <th class="ls-right">Slots</th>
                  <th class="ls-right">Context</th>
                  <th>
                    <span class="ls-sr">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                <For each={list()?.states ?? []}>
                  {(s) => (
                    <>
                      <tr data-state-name={s.name} data-default={String(s.default)} data-installed={String(s.installed)}>
                        <td data-label="State">
                          <button class="ls-linkbutton ls-name" data-action="show" aria-expanded={open() === s.name ? "true" : "false"} onClick={() => toggle(s.name)}>
                            {s.name}
                          </button>
                          <span class="ls-marks ls-small">
                            <Show when={s.default}>
                              <span class="ls-state" data-state="baseline" data-field="default-mark">
                                <i class="ls-dot" />
                                default
                              </span>
                            </Show>
                            <Show when={s.installed}>
                              <span class="ls-state" data-state="running" data-field="installed-mark">
                                <i class="ls-dot" />
                                installed
                              </span>
                            </Show>
                            <Show when={s.failed_code}>
                              <span class="ls-state" data-state="failed">
                                <i class="ls-dot" />
                                <span class="ls-mono">{s.failed_code}</span>
                              </span>
                            </Show>
                            <Show when={s.from_seed}>
                              <span class="ls-muted">from a seed</span>
                            </Show>
                          </span>
                        </td>
                        <td data-label="Description">{s.description || <span class="ls-muted">–</span>}</td>
                        <td data-label="Edits">
                          <Show when={configItems(s.server).length > 0} fallback={<span class="ls-muted">none: the baseline unit</span>}>
                            <span data-field="edit-count">{configItems(s.server).length} {configItems(s.server).length === 1 ? "edit" : "edits"}</span>
                          </Show>
                        </td>
                        <td data-label="Slots" class="ls-right ls-num">
                          {s.slots || "–"}
                        </td>
                        <td data-label="Context" class="ls-right ls-num">
                          {s.context ? s.context.toLocaleString("en-CA") : "–"}
                        </td>
                        <td class="ls-right">
                          <span class="ls-inline">
                            <void-button data-action="apply" size="sm" ref={listen("void-click", () => setAsk({ kind: "apply", state: s }))}>
                              Apply
                            </void-button>
                            <RowMenu action="state-menu">
                              <RowMenuItem action="make-default" disabled={s.default} onSelect={() => setAsk({ kind: "default", state: s })}>
                                Make default
                              </RowMenuItem>
                              <RowMenuItem action="edit" onSelect={() => edit(s)}>
                                Edit
                              </RowMenuItem>
                              <void-dropdown-menu-separator />
                              <RowMenuItem action="remove" destructive onSelect={() => setAsk({ kind: "remove", state: s })}>
                                Remove
                              </RowMenuItem>
                            </RowMenu>
                          </span>
                        </td>
                      </tr>
                      <Show when={open() === s.name}>
                        <tr class="ls-state-detail" data-detail={s.name}>
                          <td colspan={6}>
                            <Show when={detail()} fallback={<void-spinner label="Rendering the state" />}>
                              <Show
                                when={!detail()!.render_error}
                                fallback={<p class="ls-muted">The unit cannot be rendered yet: the baseline unit text is not known ({detail()!.render_error}).</p>}
                              >
                                <p class="ls-muted ls-small">
                                  Unit sha256 <span class="ls-mono">{detail()!.sha256}</span> · image <span class="ls-mono">{detail()!.image}</span> · changed{" "}
                                  <Rel iso={detail()!.updated_at} /> · {detail()!.from_seed ? "from a seed, unchanged since" : "made or changed through the API"}
                                </p>
                                <Show when={configItems(s.server).length > 0}>
                                  <div class="ls-state-edits" data-field="edits">
                                    <span class="ls-label">Edits to the baseline unit</span>
                                    <Config spec={s.server} />
                                  </div>
                                </Show>
                                <Show when={detail()!.diff} fallback={<p class="ls-muted">No edits: this state is the baseline unit.</p>}>
                                  <Diff text={detail()!.diff!} />
                                </Show>
                              </Show>
                            </Show>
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
              <void-button data-action="more-states" size="sm" ref={listen("void-click", () => setShown(shown() + PAGE))}>
                Show more
              </void-button>
            </p>
          </Show>
        </Show>
      </Panel>

      <EngineStates />

      <Panel card="state-changes" title="State changes" flush meta="newest first; states have no history of their own">
        <Show when={changes().length > 0} fallback={<p class="ls-muted ls-pad">Nothing has been switched yet.</p>}>
          <void-table class="ls-table ls-cards">
            <table>
              <thead>
                <tr>
                  <th>When</th>
                  <th>What</th>
                  <th>From</th>
                  <th>To</th>
                  <th>By</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                <For each={changes()}>
                  {(c) => (
                    <tr data-kind={c.kind}>
                      <td data-label="When">
                        <Rel iso={c.at} />
                      </td>
                      <td data-label="What">{what[c.kind] ?? c.kind}</td>
                      <td data-label="From" class="ls-mono">
                        {c.from || "–"}
                      </td>
                      <td data-label="To" class="ls-mono">
                        {c.to || (c.kind === "default" ? "none" : "–")}
                      </td>
                      <td data-label="By" class="ls-mono">
                        {c.by || "–"}
                      </td>
                      <td data-label="Note" class="ls-mono">
                        {c.job ? `job ${c.job}` : c.code || "–"}
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </void-table>
        </Show>
      </Panel>

      {/* A new dialog for every opening: void-dialog keeps its content only until it is first closed. */}
      <Show when={ask()}>
        <void-dialog open size="sm" data-card="state-confirm" ref={listen("void-close", () => setAsk(null))}>
          <void-dialog-title>
            {ask()!.kind === "apply" ? "Apply" : ask()!.kind === "default" ? "Change the default" : "Remove the state"}
          </void-dialog-title>
          <void-dialog-body>
            <div class="ls-stack">
              <Show when={ask()!.state}>
                {(st) => (
                  <div class="ls-state-about" data-field="state-about">
                    <span class="ls-name ls-state-about-name">{st().name}</span>
                    <p class="ls-state-about-desc" data-field="state-description">
                      {st().description || <span class="ls-muted">No description.</span>}
                    </p>
                    <p class="ls-muted ls-small" data-field="state-sizes">
                      {st().slots ? `${st().slots} ${st().slots === 1 ? "slot" : "slots"}` : "slots not set"} · {st().context ? `context ${st().context!.toLocaleString("en-CA")}` : "context not set"}
                    </p>
                  </div>
                )}
              </Show>
              <p data-field="consequence">{consequence()}</p>
            </div>
          </void-dialog-body>
          <void-dialog-actions>
            <void-button data-action="keep-it" size="sm" ref={listen("void-click", () => setAsk(null))}>
              Keep it
            </void-button>
            <void-button data-action="confirm" size="sm" variant="filled" color={ask()!.kind === "remove" ? "error" : "info"} ref={listen("void-click", confirm)}>
              {ask()!.kind === "apply" ? (busy() ? "Apply when idle" : "Apply") : ask()!.kind === "default" ? "Change the default" : "Remove"}
            </void-button>
          </void-dialog-actions>
        </void-dialog>
      </Show>
      <Show when={form()}>
        <void-dialog open size="md" data-card="state-form" ref={listen("void-close", () => setForm(null))}>
          <void-dialog-title>{form()!.fresh ? "New state" : `Edit ${form()!.name}`}</void-dialog-title>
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
              <void-field label="Edits to the baseline unit (JSON: image_tag, flags, volumes, service, companions)">
                <void-textarea
                  rows={8}
                  resize="vertical"
                  class="ls-mono"
                  data-field="server"
                  placeholder='{"flags": {"--sessions": "8"}}'
                  aria-label="Edits to the baseline unit"
                  value={form()!.server}
                  ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setForm({ ...form()!, server: e.detail.value }))}
                />
              </void-field>
              <p class="ls-muted ls-small">
                The edits are checked by the rules of a job's <span class="ls-mono">server</span> block. Changing the installed state restarts Gufo with the new unit.
              </p>
              <Show when={form()!.sure}>
                <void-alert color="warning" data-field="restart-warning">
                  <void-alert-description>
                    {form()!.name} is installed: if the edits change its unit, Gufo restarts now with the changed unit. {cutOff()}
                  </void-alert-description>
                </void-alert>
              </Show>
            </div>
          </void-dialog-body>
          <void-dialog-actions>
            <void-button data-action="keep-it" size="sm" ref={listen("void-click", () => setForm(null))}>
              Keep it
            </void-button>
            <void-button data-action="save-state" size="sm" variant="filled" color={form()!.sure ? "error" : "info"} ref={listen("void-click", save)}>
              {form()!.sure ? "Save and restart Gufo" : "Save"}
            </void-button>
          </void-dialog-actions>
        </void-dialog>
      </Show>
    </>
  );
}
