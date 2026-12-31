import { For, Show, createEffect, createSignal, createStore, reconcile } from "solid-js";
import { api, ApiError, type DiskModel, type DiskTiering, type DiskRoot, type DiskStatus, type DiskVolume } from "./api";
import { queue, seq, toast } from "./store";
import { coldName, intakeWords, moveWords, size } from "./format";
import { StorageUsagePanel } from "./StorageUsage";
import { Empty, Icons, PageHead, Panel, Rel, listen } from "./ui";

const GiB = 1024 ** 3;
// Partials above this are highlighted: a download that was abandoned and forgotten.
const PARTIALS_WARN = 1 * GiB;

// The status is reconciled by name, so a reload keeps each volume's, root's and model's element:
// a click or a scroll on a row is not lost to the poll that replaces it.
const [held, setHeld] = createStore<{ s: DiskStatus | null }>({ s: null });
const status = () => held.s;
const setStatus = (next: DiskStatus) =>
  setHeld((h) => {
    if (h.s) reconcile(next, "name")(h.s);
    else h.s = next;
  });

// DiskLine is the compact line on the queue page: each volume's free space, in the warning
// colour when it is below its minimum, linking to the Disk tab.
export function DiskLine() {
  const lines = () => queue()?.disk ?? [];
  const anyLow = () => lines().some((l) => l.status === "low");
  return (
    <Show when={lines().length > 0}>
      <a class="ls-diskline" href="#/disk" data-card="disk-line" data-low={String(anyLow())} aria-label="Free disk space; opens the Disk tab">
        <span class="ls-label">Disk</span>
        <For each={lines()}>
          {(l) => (
            <span class="ls-diskline-volume" data-volume={l.name} data-status={l.status} title={l.status === "low" ? `Below the minimum of ${size(l.min_free_bytes)}` : undefined}>
              <span class="ls-mono">{l.name}</span>{l.status === "not_mounted" ? ":" : ""}{" "}
              <span class={l.status === "not_mounted" ? "ls-muted" : "ls-num"} data-field="disk-free">
                {l.status === "unknown" ? "unknown" : l.status === "not_mounted" ? "not mounted" : `${size(l.free_bytes)} free`}
              </span>
              <Show when={l.status === "low"}>
                <span class="ls-diskline-low" data-field="disk-low">
                  low · minimum {size(l.min_free_bytes)}
                </span>
              </Show>
            </span>
          )}
        </For>
      </a>
    </Show>
  );
}

// Volume is one filesystem: a usage bar with the minimum marked, and the numbers.
function Volume(props: { v: DiskVolume }) {
  const v = () => props.v;
  const known = () => v().status !== "unknown" && v().status !== "not_mounted" && v().size_bytes > 0;
  const used = () => (known() ? Math.min(100, (v().used_bytes / v().size_bytes) * 100) : 0);
  // the minimum is marked where the free space reaches it: used past the mark means low
  const mark = () => (known() ? Math.max(0, Math.min(100, 100 - (v().min_free_bytes / v().size_bytes) * 100)) : 0);
  return (
    <section class="ls-volume" data-card="disk-volume" data-volume={v().name} data-status={v().status} aria-label={`Volume ${v().name}`}>
      <header class="ls-volume-head">
        <h3 class="ls-mono">{v().name}</h3>
        <span class="ls-muted ls-mono ls-small ls-volume-path">{v().path}</span>
        <span class="ls-grow" />
        <span class="ls-state" data-state={v().status === "low" ? "failed" : v().status === "ok" ? "ok" : "unknown"} data-field="volume-status">
          <i class="ls-dot" />
          {v().status === "not_mounted" ? "not mounted" : v().status}
        </span>
      </header>
      <Show when={known()} fallback={
          <p class="ls-muted ls-small" data-field="volume-unmounted">
            {v().status === "not_mounted" ? `Not mounted: ${v().path} is not a mount point, so no free space is shown.` : `The free space could not be read${v().error ? ` (${v().error})` : ""}.`}
          </p>
        }>
        <div
          class="ls-usage"
          role="img"
          aria-label={`${size(v().used_bytes)} used of ${size(v().size_bytes)}; ${size(v().free_bytes)} free; minimum free ${size(v().min_free_bytes)}`}
        >
          <i class="ls-usage-fill" style={{ width: `${used()}%` }} />
          <Show when={v().min_free_bytes > 0}>
            <i class="ls-usage-min" style={{ left: `${mark()}%` }} title={`Minimum free space: ${size(v().min_free_bytes)}`} />
          </Show>
        </div>
        <p class="ls-volume-free">
          <span class="ls-value ls-num" data-field="volume-free">
            {size(v().free_bytes)}
          </span>{" "}
          <span class="ls-muted">free of {size(v().size_bytes)}</span>
        </p>
        <p class="ls-muted ls-small ls-num" data-field="volume-min">
          {size(v().used_bytes)} used · minimum free {size(v().min_free_bytes)}
          <Show when={v().status === "low"}>
            {" · "}
            <strong class="ls-low" data-field="volume-short">
              {size(v().min_free_bytes - v().free_bytes)} below it
            </strong>
          </Show>
        </p>
      </Show>
    </section>
  );
}

// Models is the table of one root: a row per model, each opening to its variants.
function Models(props: { models: DiskModel[] }) {
  const [open, setOpen] = createSignal<Record<string, boolean>>({});
  return (
    <void-table class="ls-table ls-disk-table">
      <table>
        <thead>
          <tr>
            <th>Model</th>
            <th class="ls-right">Size</th>
            <th class="ls-right">Last change</th>
          </tr>
        </thead>
        <tbody>
          <For each={props.models}>
            {(m) => (
              <>
                <tr data-model={m.name}>
                  <td class="ls-wrap">
                    <Show when={m.variants.length > 0} fallback={<span class="ls-mono ls-disk-name">{m.name}</span>}>
                      <button
                        class="ls-linkbutton ls-mono ls-disk-name"
                        data-action="show-variants"
                        aria-expanded={!!open()[m.name] ? "true" : "false"}
                        onClick={() => setOpen({ ...open(), [m.name]: !open()[m.name] })}
                      >
                        {m.name}
                      </button>
                      <span class="ls-muted ls-small"> · {m.variants.length} {m.variants.length === 1 ? "variant" : "variants"}</span>
                    </Show>
                  </td>
                  <td class="ls-right ls-num" data-field="model-size">
                    {size(m.bytes)}
                  </td>
                  <td class="ls-right ls-muted">{m.newest ? <Rel iso={m.newest} /> : "–"}</td>
                </tr>
                <Show when={open()[m.name]}>
                  <For each={m.variants}>
                    {(v) => (
                      <tr class="ls-disk-variant" data-variant={v.name}>
                        <td class="ls-wrap">
                          <span class="ls-mono ls-disk-name">{v.name}</span>
                        </td>
                        <td class="ls-right ls-num" data-field="variant-size">
                          {size(v.bytes)}
                        </td>
                        <td class="ls-right ls-muted">{v.newest ? <Rel iso={v.newest} /> : "–"}</td>
                      </tr>
                    )}
                  </For>
                </Show>
              </>
            )}
          </For>
        </tbody>
      </table>
    </void-table>
  );
}

// Partials is the line that makes unfinished downloads visible: a count and the bytes they
// hold, and the largest files on demand. It is highlighted when they add up to more than 1 GiB.
function Partials(props: { root: DiskRoot }) {
  const [open, setOpen] = createSignal(false);
  const p = () => props.root.partials;
  const heavy = () => p().bytes > PARTIALS_WARN;
  return (
    <div class="ls-partials" data-card="disk-partials" data-root={props.root.name} data-heavy={String(heavy())}>
      <div class="ls-partials-line">
        <span class="ls-label">Partials</span>
        <span class="ls-num" data-field="partials-summary">
          <strong data-field="partials-count">{p().count} {p().count === 1 ? "file" : "files"}</strong>
          {" · "}
          <strong data-field="partials-bytes">{size(p().bytes)}</strong>
          <span class="ls-muted"> in unfinished downloads · .cache directories hold </span>
          <span data-field="partials-cache">{size(p().cache_bytes)}</span>
        </span>
        <span class="ls-grow" />
        <Show when={p().largest.length > 0}>
          <void-button data-action="show-partials" size="sm" aria-expanded={open() ? "true" : "false"} ref={listen("void-click", () => setOpen(!open()))}>
            {open() ? "Hide the largest" : `Show the ${p().largest.length === 1 ? "file" : `${p().largest.length} largest`}`}
          </void-button>
        </Show>
      </div>
      <Show when={heavy()}>
        <p class="ls-small ls-low" data-field="partials-warning">
          Abandoned downloads can sit here for months. Nothing on this page deletes them.
        </p>
      </Show>
      <Show when={open()}>
        <void-table class="ls-table ls-disk-table" data-field="partials-list">
          <table>
            <thead>
              <tr>
                <th title={`Relative to ${props.root.path}`}>File</th>
                <th class="ls-right">Size</th>
                <th class="ls-right">Last written</th>
              </tr>
            </thead>
            <tbody>
              <For each={p().largest}>
                {(f) => (
                  <tr data-partial={f.path}>
                    <td class="ls-wrap">
                      <span class="ls-mono ls-disk-name">{f.path}</span>
                    </td>
                    <td class="ls-right ls-num">{size(f.bytes)}</td>
                    <td class="ls-right ls-muted">
                      <Rel iso={f.mtime} />
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
    </div>
  );
}

// ordinal writes 1 as "1st", 2 as "2nd", 11 as "11th".
function ordinal(n: number): string {
  const r = n % 100;
  const suffix = r >= 11 && r <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" } as Record<number, string>)[n % 10] ?? "th";
  return `${n}${suffix}`;
}

// Tiering says what the daemon does by itself with the models and lists its last moves.
function Tiering(props: { t: DiskTiering }) {
  const t = () => props.t;
  return (
    <Panel card="disk-tiering" title="Tiering" meta={<span class="ls-mono ls-break">{t().fast_root} → {coldName(t())}</span>} flush>
      <Show when={t().warnings.length > 0}>
        <ul class="ls-pad" data-field="tiering-warnings">
          <For each={t().warnings}>{(w) => <li class="ls-low ls-break" data-field="tiering-warning">{w}</li>}</For>
        </ul>
      </Show>
      <Show when={t().preview}>
        <p class="ls-muted ls-small ls-pad" data-field="tiering-preview-words">
          Tiering is off (<span class="ls-mono">disk.tiering.enabled</span> is false), so nothing moves. This is what it would do: the units on <span class="ls-mono">{t().fast_root}</span> in the order they would be retired to <span class="ls-mono">{coldName(t())}</span>, then the ones it keeps and why.
        </p>
      </Show>
      <Show when={!t().preview && (t().units ?? []).length > 0}>
        <p class="ls-muted ls-small ls-pad" data-field="tiering-units-words">
          The units on <span class="ls-mono">{t().fast_root}</span> in the order they would be retired (a unit is retired only when a step's disk check on the fast volume would fail), then the ones kept and why.
        </p>
      </Show>
      <Show when={t().preview_error}>
        <p class="ls-low ls-pad" data-field="tiering-preview-error">{t().preview_error}</p>
      </Show>
      <Show when={(t().units ?? []).length > 0}>
        <void-table class="ls-table ls-disk-table" data-field="tiering-preview">
          <table>
            <thead>
              <tr>
                <th>Unit</th>
                <th class="ls-right">Size</th>
                <th class="ls-right">Last use</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              <For each={t().units}>
                {(u) => (
                  <tr data-unit={u.rel} data-order={u.retire_order}>
                    <td class="ls-wrap ls-mono ls-break">{u.rel}</td>
                    <td class="ls-right">{size(u.bytes)}</td>
                    <td class="ls-right ls-muted">
                      <Rel iso={u.last_use} /> <span class="ls-small">({u.last_use_from === "job" ? "job" : "file"})</span>
                    </td>
                    <td class="ls-wrap" style={{ "overflow-wrap": "anywhere" }}>
                      {u.retire_order > 0 ? `retire ${ordinal(u.retire_order)}${u.on_cold ? " (already in cold storage)" : u.on_cold === null ? " (whether cold storage holds it is unknown)" : ""}` : <span class="ls-muted">kept: {u.pin}</span>}
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
      <p class="ls-muted ls-small ls-pad" data-field="tiering-words">
        When a step's disk check would fail, the least recently used models that no job needs move from <span class="ls-mono">{t().fast_root}</span> to{" "}
        <span class="ls-mono">{coldName(t())}</span>; before a job starts, the models its engine needs are copied back. What moves is a file under a root, a variant directory in a model directory, a model directory of files only, or a split GGUF set; a unit with a file changed in the last {t().settle_min} minutes stays. Every copy is checked by the sha256 of its files, against the manifest beside the model in cold storage, before the original is removed.
        {t().cold_peer
          ? ` Cold storage is on ${t().cold_peer}: it copies a unit from this machine's fast root with its own command and checks it against the sums this machine sends; when ${t().cold_peer} cannot be asked nothing is moved and the step fails with disk_unavailable.`
          : t().mount_command
            ? " Cold storage is mounted by a command when it is not mounted."
            : " When cold storage is not mounted nothing is moved and the step fails with disk_unavailable."}
      </p>
      <Show when={(t().intakes ?? []).length > 0}>
        <ul class="ls-pad" data-field="tiering-intakes">
          <For each={t().intakes}>
            {(i) => (
              <li data-field="tiering-intake" data-state={i.state} class={["ls-break", { "ls-low": i.state === "failed" || i.state === "refused" || i.state === "cancelled" }]}>
                {intakeWords(i)}
              </li>
            )}
          </For>
        </ul>
      </Show>
      <Show when={t().sources.length > 0}>
        <p class="ls-muted ls-small ls-pad" data-field="tiering-sources">
          A model that is not in cold storage here is staged from a peer: <span class="ls-mono">{t().sources.join(", ")}</span>, by the configured copy command into a staging directory; this machine checks every file before it is used.
        </p>
      </Show>
      <Show when={t().serves.length > 0}>
        <p class="ls-muted ls-small ls-pad" data-field="tiering-serves">
          Peers may read this machine's <span class="ls-mono">{t().serves.join(", ")}</span> root (read only).
        </p>
      </Show>
      <Show when={t().holds.length > 0}>
        <ul class="ls-pad" data-field="tiering-holds">
          <For each={t().holds}>
            {(h) => (
              <li data-field="tiering-hold">
                <span class="ls-mono ls-break">{h.unit}</span> held by <span class="ls-mono">{h.peer}</span> for staging (not retired while the copy runs)
              </li>
            )}
          </For>
        </ul>
      </Show>
      <Show when={t().recent_moves.length > 0} fallback={<Show when={!t().preview}><p class="ls-muted ls-pad" data-field="tiering-none">Nothing has been moved yet.</p></Show>}>
        <void-table class="ls-table ls-disk-table" data-field="tiering-moves">
          <table>
            <thead>
              <tr>
                <th>Move</th>
                <th class="ls-right">When</th>
              </tr>
            </thead>
            <tbody>
              <For each={[...t().recent_moves].reverse()}>
                {(m) => (
                  <tr data-move={m.unit} data-direction={m.direction} data-skipped={m.skipped ? "true" : "false"} data-copied={m.copied_bytes ?? ""}>
                    <td class="ls-wrap">
                      <span class={{ "ls-low": !!m.skipped }}>{moveWords(m)}</span>
                      <Show when={m.why}>
                        <span class="ls-muted ls-small"> · {m.why}</span>
                      </Show>
                    </td>
                    <td class="ls-right ls-muted">
                      <Rel iso={m.at} />
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </void-table>
      </Show>
    </Panel>
  );
}

function Root(props: { root: DiskRoot; scanned: boolean }) {
  const r = () => props.root;
  return (
    <Panel
      card="disk-root"
      title={
        <>
          Models: <span class="ls-mono">{r().name}</span>
        </>
      }
      meta={
        <span class="ls-mono ls-break" data-field="root-path">
          {r().path}
          {props.scanned && !r().error && !r().not_mounted ? ` · ${size(r().total_bytes)} · ${r().models.length} ${r().models.length === 1 ? "model" : "models"}` : ""}
        </span>
      }
      flush
    >
      <div data-root={r().name}>
        <Show
          when={!r().not_mounted}
          fallback={
            <p class="ls-muted ls-pad" data-field="root-unmounted">
              not mounted (volume {r().volume})
            </p>
          }
        >
        <Show
          when={props.scanned}
          fallback={<p class="ls-muted ls-pad" data-field="root-unscanned">Not scanned yet. The first scan runs when the daemon starts; Rescan runs one now.</p>}
        >
          <Show when={!r().error} fallback={<p class="ls-pad ls-low" data-field="root-error">This directory could not be scanned: {r().error}.</p>}>
            <Partials root={r()} />
            <Show when={r().models.length > 0} fallback={<p class="ls-muted ls-pad">No model directories here.</p>}>
              <Models models={r().models} />
            </Show>
          </Show>
        </Show>
        </Show>
      </div>
    </Panel>
  );
}

// Disk shows the watched volumes and the models on disk. It only shows: nothing here deletes (the daemon's tiering moves models by itself).
export function Disk() {
  const [busy, setBusy] = createSignal(false);
  const load = async () => {
    try {
      setStatus(await api.disk());
    } catch {
      /* the banner at the top says when the daemon cannot be reached */
    }
  };
  createEffect(seq, () => void load());

  const rescan = async () => {
    setBusy(true);
    try {
      setStatus(await api.rescanDisk());
    } catch (e) {
      const err = e as ApiError;
      toast(`Rescan: ${err.message}`, err.message === "already scanning" ? "info" : "error");
      await load();
    } finally {
      setBusy(false);
    }
  };

  const st = () => status();
  const scanning = () => !!st()?.scan.scanning;
  const scanned = () => !!st()?.scan.at;
  return (
    <>
      <PageHead crumb="Disk" title="Disks and models">
        <span class="ls-muted ls-small ls-num" data-field="scan-time">
          <Show when={scanning()} fallback={<Show when={st()?.scan.at}>last scan <Rel iso={st()?.scan.at} /> · took {Math.round(st()?.scan.seconds ?? 0)} s</Show>}>
            scanning…
          </Show>
        </span>
        <Show when={(st()?.model_roots.length ?? 0) > 0}>
          <void-button data-action="rescan" variant="filled" size="sm" disabled={busy() || scanning()} ref={listen("void-click", rescan)}>
            {scanning() ? "Scanning…" : "Rescan"}
          </void-button>
        </Show>
      </PageHead>

      <Show when={st()?.scan.error}>
        <void-alert color="warning" data-field="scan-error">
          <span>The last scan failed ({st()?.scan.error}). What is shown is from the scan before it.</span>
        </void-alert>
      </Show>

      <Show when={st()?.enabled && st()!.volumes.length > 0}>
        <section class="ls-volumes" aria-label="Volumes">
          <For each={st()?.volumes ?? []}>{(v) => <Volume v={v} />}</For>
        </section>
        <p class="ls-muted ls-small ls-num" data-field="read-time">
          Free space read <Rel iso={st()?.read_at} />, on every poll. Model sizes are from the last scan, which runs every {st()?.scan_minutes} min at the lowest priority.
        </p>
      </Show>

      <StorageUsagePanel />

      <Show
        when={st()?.enabled}
        fallback={
          <Show when={st()}>
            <Empty icon={<Icons.idle />} title="No disk is watched.">
              Name the filesystems to watch and the directories that hold models in <span class="ls-mono">disk.volumes</span> and{" "}
              <span class="ls-mono">disk.model_roots</span> of the daemon's configuration.
            </Empty>
          </Show>
        }
      >
        <Show when={st()?.tiering}>{(t) => <Tiering t={t()} />}</Show>
        <For each={st()?.model_roots ?? []}>{(r) => <Root root={r} scanned={scanned()} />}</For>
      </Show>
    </>
  );
}
