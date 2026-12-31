// A drive's snapshots and the schedules that cover it. The pieces (SnapshotTable,
// ScheduleTable, ScheduleForm, ConfirmButton) know nothing about the page around them: they get
// their rows and callbacks as props, so they serve any page that shows drive snapshots.
// Changes an agent may make (take, restore, roll back) are offered to everyone who may write;
// deleting snapshots, changing their expiry, schedules and snapshot space only to
// drive:snapshot-admin holders. The daemon checks every action again.
import { For, Show, createEffect, createMemo, createSignal, onSettled } from "solid-js";
import type { JSX } from "@solidjs/web";
import {
  api,
  scheduleCoversDrive,
  type DriveItem,
  type DriveScheduleItem,
  type DriveScheduleRequest,
  type DriveSnapshotItem,
} from "./api";
import { exact, when } from "./format";
import { ActionDialog, Panel, RowMenu, RowMenuItem, listen } from "./ui";

/** formatBytes renders a byte count in binary units. */
export function formatBytes(bytes: number | undefined): string {
  const b = bytes ?? 0;
  if (b <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 10 || Number.isInteger(v) ? 0 : 1)} ${units[i]}`;
}

/** shortDuration drops a Go duration's zero parts: 24h0m0s is 24h, 1h30m0s is 1h30m. */
export function shortDuration(d: string | undefined): string {
  if (!d) return "";
  const out = d.replace(/(\d)h0m0s$/, "$1h").replace(/(\d)m0s$/, "$1m").replace(/^0s$/, "0");
  return out;
}

/** parseSize reads 10Gi, 512Mi, 20G or a byte count; "0" is allowed. undefined when invalid. */
export function parseSize(s: string): number | undefined {
  const m = /^\s*(\d+(?:\.\d+)?)\s*(Ki|Mi|Gi|Ti|K|M|G|T)?\s*$/.exec(s);
  if (!m) return undefined;
  const mult: Record<string, number> = { "": 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12, Ki: 2 ** 10, Mi: 2 ** 20, Gi: 2 ** 30, Ti: 2 ** 40 };
  return Math.round(Number(m[1]) * mult[m[2] ?? ""]);
}

/**
 * parseExpiry reads "never", an RFC 3339 time, or a span from now (12h, 30d) into what the API
 * takes for expires_at; undefined when invalid.
 */
export function parseExpiry(s: string, nowMs = Date.now()): string | undefined {
  const v = s.trim();
  if (v.toLowerCase() === "never") return "never";
  const span = /^(\d+)\s*(h|d)$/.exec(v);
  if (span) return new Date(nowMs + Number(span[1]) * (span[2] === "d" ? 86400e3 : 3600e3)).toISOString();
  if (/^\d{4}-\d{2}-\d{2}T/.test(v) && !Number.isNaN(Date.parse(v))) return new Date(v).toISOString();
  return undefined;
}

function Time(props: { iso: string | undefined; fallback?: string }) {
  return (
    <Show when={props.iso} fallback={<span class="ls-muted">{props.fallback ?? "—"}</span>}>
      <time class="ls-num" datetime={props.iso} title={exact(props.iso)}>
        {when(props.iso)}
      </time>
    </Show>
  );
}

/** ConfirmButton asks once more before it acts: the first click shows Confirm and Cancel. */
export function ConfirmButton(props: { label: string; confirm: string; disabled?: boolean; onConfirm: () => void; title?: string }) {
  const [asking, setAsking] = createSignal(false);
  return (
    <Show
      when={asking()}
      fallback={
        <void-button size="sm" title={props.title} disabled={props.disabled} ref={listen("void-click", () => setAsking(true))}>
          {props.label}
        </void-button>
      }
    >
      <void-button
        size="sm"
        variant="filled"
        color="error"
        disabled={props.disabled}
        ref={listen("void-click", () => {
          setAsking(false);
          props.onConfirm();
        })}
      >
        {props.confirm}
      </void-button>
      <void-button size="sm" variant="ghost" ref={listen("void-click", () => setAsking(false))}>
        Cancel
      </void-button>
    </Show>
  );
}

type BadgeColor = "default" | "info" | "warning";
const kindColor: Record<string, BadgeColor> = { scheduled: "info", manual: "default", "pre-delete": "warning", "pre-rollback": "default", "pre-offload": "default" };

/** SnapshotTable lists snapshots with the actions the caller may take. */
export function SnapshotTable(props: {
  snapshots: DriveSnapshotItem[];
  canAdmin: boolean;
  disabled: boolean;
  scheduleName?: (id: string) => string;
  onRestore: (s: DriveSnapshotItem, name: string) => void;
  onRollback: (s: DriveSnapshotItem) => void;
  onExpire: (s: DriveSnapshotItem, expiresAt: string) => void;
  onDelete: (s: DriveSnapshotItem) => void;
}) {
  // the snapshot whose button or menu opened a dialog, and which one
  const [ask, setAsk] = createSignal<{ kind: "restore" | "rollback" | "expiry" | "delete"; s: DriveSnapshotItem } | null>(null);
  const [draft, setDraft] = createSignal("");
  const open = (kind: "restore" | "rollback" | "expiry" | "delete", s: DriveSnapshotItem, value = "") => {
    setDraft(value);
    setAsk({ kind, s });
  };
  const asked = (kind: string) => (ask()?.kind === kind ? ask()!.s : null);
  const close = () => setAsk(null);
  return (
    <>
    <void-table class="ls-table ls-scroll" data-field="drive-snapshots-table">
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Kind</th>
            <th>Taken</th>
            <th>Expires</th>
            <th title="Measured bytes only this snapshot holds">Exclusive</th>
            <th class="ls-write">Actions</th>
          </tr>
        </thead>
        <tbody>
          <For each={props.snapshots} keyed={(s) => s.id}>
            {(s) => (
              <tr data-snapshot={s().name}>
                <td class="ls-mono">
                  {s().name}
                  <div class="ls-muted ls-small">by {s().created_by}</div>
                </td>
                <td>
                  <void-badge size="sm" variant="outline" color={kindColor[s().kind] ?? "default"}>
                    {s().kind}
                  </void-badge>
                  <Show when={s().schedule_id}>
                    <div class="ls-muted ls-small">{props.scheduleName?.(s().schedule_id!) ?? s().schedule_id}</div>
                  </Show>
                </td>
                <td class="ls-small">
                  <Time iso={s().created_at} />
                </td>
                <td class="ls-small">
                  <Time iso={s().expires_at} fallback="never" />
                </td>
                <td class="ls-mono ls-small">{formatBytes(s().exclusive_bytes)}</td>
                <td class="ls-write">
                  <div class="ls-actions-inline ls-rowbar">
                    <void-button
                      size="sm"
                      data-action="restore-snapshot"
                      disabled={props.disabled}
                      ref={listen("void-click", () => open("restore", s(), `${s().drive_name}-restored`))}
                    >
                      Restore…
                    </void-button>
                    <Show when={!s().drive_deleted || props.canAdmin}>
                      <RowMenu action="snapshot-menu">
                        <Show when={!s().drive_deleted}>
                          <RowMenuItem action="rollback-snapshot" disabled={props.disabled} onSelect={() => open("rollback", s())}>
                            Roll back
                          </RowMenuItem>
                        </Show>
                        <Show when={props.canAdmin}>
                          <RowMenuItem action="snapshot-expiry" disabled={props.disabled} onSelect={() => open("expiry", s(), s().expires_at ?? "never")}>
                            Set expiry…
                          </RowMenuItem>
                          <void-dropdown-menu-separator />
                          <RowMenuItem action="delete-snapshot" destructive disabled={props.disabled} onSelect={() => open("delete", s())}>
                            Delete
                          </RowMenuItem>
                        </Show>
                      </RowMenu>
                    </Show>
                  </div>
                </td>
              </tr>
            )}
          </For>
        </tbody>
      </table>
    </void-table>
    <Show when={asked("restore")}>
      {(s) => (
        <ActionDialog card="snapshot-restore" title="Restore snapshot" submit="Restore" disabled={props.disabled || !draft().trim()} onClose={close} onSubmit={() => props.onRestore(s(), draft().trim())}>
          <label class="ls-form-field">
            <span class="ls-label">New drive name</span>
            <input type="text" autofocus data-field="restore-name" value={draft()} onInput={(e) => setDraft(e.currentTarget.value)} />
          </label>
        </ActionDialog>
      )}
    </Show>
    <Show when={asked("rollback")}>
      {(s) => (
        <ActionDialog card="snapshot-rollback-confirm" title="Roll back drive" submit="Roll back" color="error" disabled={props.disabled} onClose={close} onSubmit={() => props.onRollback(s())}>
          <p>
            Replace {s().drive_name} with snapshot {s().name}? A backup snapshot of the current data will be saved first.
          </p>
        </ActionDialog>
      )}
    </Show>
    <Show when={asked("expiry")}>
      {(s) => (
        <ActionDialog
          card="snapshot-expiry"
          title="Set snapshot expiry"
          submit="Save"
          disabled={props.disabled || parseExpiry(draft()) === undefined}
          onClose={close}
          onSubmit={() => props.onExpire(s(), parseExpiry(draft())!)}
        >
          <label class="ls-form-field">
            <span class="ls-label">Expires</span>
            <input type="text" autofocus data-field="snapshot-expires" aria-describedby="snapshot-expiry-help" value={draft()} onInput={(e) => setDraft(e.currentTarget.value)} />
          </label>
          <p id="snapshot-expiry-help" class="ls-muted ls-small">
            Enter never, a duration like 30d or 12h, or an ISO timestamp.
          </p>
        </ActionDialog>
      )}
    </Show>
    <Show when={asked("delete")}>
      {(s) => (
        <ActionDialog card="snapshot-delete-confirm" title="Delete snapshot" submit="Delete" color="error" disabled={props.disabled} onClose={close} onSubmit={() => props.onDelete(s())}>
          <p>Delete snapshot {s().name}? This cannot be undone.</p>
        </ActionDialog>
      )}
    </Show>
    </>
  );
}

/** scheduleSelector says what a schedule's selector covers. */
export function scheduleSelector(sc: DriveScheduleItem, driveName?: (id: string) => string): string {
  if (sc.all) return "every drive";
  if (sc.drive_id) return `drive ${driveName?.(sc.drive_id) ?? sc.drive_id}`;
  const parts: string[] = [];
  if (sc.owner) parts.push(`owner ${sc.owner}`);
  if (sc.tags?.length) parts.push(`tag ${sc.tags.join(", ")}`);
  return parts.join(" or ");
}

/** ScheduleTable lists schedules; snapshot admins may pause, resume and delete them. */
export function ScheduleTable(props: {
  schedules: DriveScheduleItem[];
  canAdmin: boolean;
  disabled: boolean;
  driveName?: (id: string) => string;
  onEnable: (sc: DriveScheduleItem, enabled: boolean) => void;
  onDelete: (sc: DriveScheduleItem, deleteSnapshots: boolean) => void;
}) {
  return (
    <void-table class="ls-table ls-scroll" data-field="drive-schedules-table">
      <table>
        <thead>
          <tr>
            <th>Schedule</th>
            <th>Runs</th>
            <th>Retention</th>
            <th>Space</th>
            <th>Next run</th>
            <Show when={props.canAdmin}>
              <th class="ls-write">Actions</th>
            </Show>
          </tr>
        </thead>
        <tbody>
          <For each={props.schedules}>
            {(sc) => (
              <tr data-schedule={sc.name}>
                <td>
                  <span class="ls-mono">{sc.name}</span>{" "}
                  <Show when={!sc.enabled}>
                    <void-badge size="sm" variant="outline" color="warning">
                      paused
                    </void-badge>
                  </Show>
                  <div class="ls-muted ls-small">{scheduleSelector(sc, props.driveName)}</div>
                  <Show when={sc.last_error}>
                    <div class="ls-small ls-low" data-field="schedule-last-error">
                      {sc.last_error}
                    </div>
                  </Show>
                </td>
                <td class="ls-mono ls-small">
                  every {shortDuration(sc.interval)}
                  <Show when={sc.offset && sc.offset !== "0s"}>
                    <div class="ls-muted">at +{shortDuration(sc.offset)} UTC</div>
                  </Show>
                </td>
                <td class="ls-small">
                  keep {sc.keep}
                  <Show when={sc.max_age}>
                    <div class="ls-muted">max age {shortDuration(sc.max_age)}</div>
                  </Show>
                </td>
                <td class="ls-mono ls-small">{sc.snapshot_space_bytes ? formatBytes(sc.snapshot_space_bytes) : "drive size"}</td>
                <td class="ls-small">
                  <Time iso={sc.next_run_at} fallback={sc.enabled ? "—" : "paused"} />
                </td>
                <Show when={props.canAdmin}>
                  <td class="ls-write" data-busy-ignore>
                    <div class="ls-actions-inline">
                      <void-button size="sm" disabled={props.disabled} ref={listen("void-click", () => props.onEnable(sc, !sc.enabled))}>
                        {sc.enabled ? "Pause" : "Resume"}
                      </void-button>
                      <ConfirmButton
                        label="Delete"
                        confirm="Delete, keep snapshots"
                        title="Its snapshots are kept as manual snapshots"
                        disabled={props.disabled}
                        onConfirm={() => props.onDelete(sc, false)}
                      />
                    </div>
                  </td>
                </Show>
              </tr>
            )}
          </For>
        </tbody>
      </table>
    </void-table>
  );
}

/** ScheduleForm creates a schedule; the selector comes from the caller (fixed). */
export function ScheduleForm(props: { selector: DriveScheduleRequest; defaultName: string; disabled: boolean; onSubmit: (req: DriveScheduleRequest) => void }) {
  const [name, setName] = createSignal(props.defaultName);
  const [interval, setInterval] = createSignal("24h");
  const [offset, setOffset] = createSignal("3h");
  const [keep, setKeep] = createSignal("7");
  const [maxAge, setMaxAge] = createSignal("");
  const [space, setSpace] = createSignal("0");
  const valid = () => name().trim() !== "" && Number(keep()) >= 1 && Number(keep()) <= 1000 && parseSize(space()) !== undefined;
  return (
    <form
      class="ls-form-grid ls-subpanel ls-write"
      data-field="schedule-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!valid()) return;
        props.onSubmit({
          ...props.selector,
          name: name().trim(),
          interval: interval().trim(),
          offset: offset().trim(),
          keep: Number(keep()),
          max_age: maxAge().trim(),
          snapshot_space_bytes: parseSize(space()),
        });
      }}
    >
      <label class="ls-form-field">
        <span class="ls-label">Name</span>
        <input type="text" required value={name()} onInput={(e) => setName(e.currentTarget.value)} />
      </label>
      <label class="ls-form-field">
        <span class="ls-label">Every (min 15m)</span>
        <input type="text" required placeholder="24h" value={interval()} onInput={(e) => setInterval(e.currentTarget.value)} />
      </label>
      <label class="ls-form-field">
        <span class="ls-label">Offset (UTC)</span>
        <input type="text" placeholder="3h" value={offset()} onInput={(e) => setOffset(e.currentTarget.value)} />
      </label>
      <label class="ls-form-field">
        <span class="ls-label">Keep newest</span>
        <input type="number" min="1" max="1000" required value={keep()} onInput={(e) => setKeep(e.currentTarget.value)} />
      </label>
      <label class="ls-form-field">
        <span class="ls-label">Max age</span>
        <input type="text" placeholder="720h (optional)" value={maxAge()} onInput={(e) => setMaxAge(e.currentTarget.value)} />
      </label>
      <label class="ls-form-field">
        <span class="ls-label">Snapshot space (0 = drive size)</span>
        <input type="text" placeholder="10Gi" value={space()} onInput={(e) => setSpace(e.currentTarget.value)} />
      </label>
      <div class="ls-actions-inline">
        <void-button type="submit" size="sm" variant="filled" disabled={props.disabled || !valid()}>
          Create schedule
        </void-button>
      </div>
    </form>
  );
}

/**
 * DriveSnapshotsPanel shows one drive's snapshots and the schedules that cover it. run wraps
 * an action (busy state, notices, reloading the page's lists); the panel reloads its own lists
 * after each action and every few seconds.
 */
export function DriveSnapshotsPanel(props: {
  drive: DriveItem;
  canWrite: boolean;
  canAdmin: boolean;
  busy: boolean;
  driveName?: (id: string) => string;
  run: (label: string, fn: () => Promise<unknown>) => Promise<void>;
  onClose: () => void;
}): JSX.Element {
  const [snapshots, setSnapshots] = createSignal<DriveSnapshotItem[] | null>(null);
  const [schedules, setSchedules] = createSignal<DriveScheduleItem[]>([]);
  const [error, setError] = createSignal<string | null>(null);
  const [newName, setNewName] = createSignal("");
  const [newExpiry, setNewExpiry] = createSignal("");
  const [showScheduleForm, setShowScheduleForm] = createSignal(false);
  const [spaceDraft, setSpaceDraft] = createSignal<string | null>(null);

  const load = async () => {
    const [snapRes, schedRes] = await Promise.allSettled([api.driveSnapshots(props.drive.id), api.driveSchedules()]);
    if (snapRes.status === "fulfilled") {
      setSnapshots(snapRes.value ?? []);
      setError(null);
    } else {
      setError(snapRes.reason instanceof Error ? snapRes.reason.message : "Failed to load the drive's snapshots.");
    }
    if (schedRes.status === "fulfilled") setSchedules((schedRes.value ?? []).filter((sc) => scheduleCoversDrive(sc, props.drive)));
  };
  // Another drive picked: start over with its lists (on mount too). The page's poll brings a new
  // object for the same drive; the memo keeps that from starting over, which would close an open
  // dialog, menu or form.
  const driveID = createMemo(() => props.drive.id);
  createEffect(
    driveID,
    () => {
      setSnapshots(null);
      setShowScheduleForm(false);
      setSpaceDraft(null);
      void load();
    },
  );
  onSettled(() => {
    const timer = setInterval(() => void load(), 5000);
    return () => clearInterval(timer);
  });
  const act = async (label: string, fn: () => Promise<unknown>) => {
    await props.run(label, fn);
    await load();
  };
  const scheduleName = (id: string) => schedules().find((sc) => sc.id === id)?.name ?? id;
  const expiryValid = () => newExpiry().trim() === "" || /^\d+(h|m|s)$/.test(newExpiry().trim());
  const d = () => props.drive;

  return (
    <Panel
      card="drive-snapshots"
      title={`Snapshots · ${d().name}`}
      count={snapshots()?.length ?? 0}
      meta={
        <span data-field="drive-snapshot-space">
          snapshot space {formatBytes(d().snapshot_space_bytes)} · drive {formatBytes(d().size_bytes)}
        </span>
      }
      actions={
        <void-button size="sm" ref={listen("void-click", () => props.onClose())}>
          Close
        </void-button>
      }
    >
      <div class="ls-pad ls-stack">
        <Show when={d().snapshot_space_full}>
          <void-alert color="error" data-field="snapshot-space-full">
            <void-alert-description>
              Snapshot space is full: writes to this drive fail until a snapshot admin raises the space or deletes snapshots. No
              snapshot is deleted to make room.
            </void-alert-description>
          </void-alert>
        </Show>
        <Show when={error()}>
          <p class="ls-low">{error()}</p>
        </Show>

        <Show when={props.canWrite}>
          <form
            class="ls-actions-inline ls-write"
            data-field="take-drive-snapshot"
            onSubmit={(e) => {
              e.preventDefault();
              if (!expiryValid()) return;
              void act(`Snapshot ${d().name}`, async () => {
                await api.createDriveSnapshot({
                  drive: d().id,
                  name: newName().trim() || undefined,
                  expires_in: newExpiry().trim() || undefined,
                });
                setNewName("");
                setNewExpiry("");
              });
            }}
          >
            <input type="text" aria-label="Snapshot name" placeholder="name (optional)" value={newName()} onInput={(e) => setNewName(e.currentTarget.value)} />
            <input
              type="text"
              aria-label="Expires in"
              placeholder="expires in, e.g. 72h (optional)"
              value={newExpiry()}
              onInput={(e) => setNewExpiry(e.currentTarget.value)}
            />
            <void-button type="submit" size="sm" variant="filled" disabled={props.busy || !expiryValid()}>
              Take snapshot
            </void-button>
          </form>
        </Show>

        <Show when={(snapshots() ?? []).length > 0} fallback={<p class="ls-muted">{snapshots() === null ? "Loading snapshots…" : `No snapshots of ${d().name} yet.`}</p>}>
          <SnapshotTable
            snapshots={snapshots() ?? []}
            canAdmin={props.canAdmin}
            disabled={props.busy || !props.canWrite}
            scheduleName={scheduleName}
            onRestore={(s, name) => void act(`Restore ${s.name} as ${name}`, () => api.restoreDriveSnapshot(s.id, { name }))}
            onRollback={(s) => void act(`Roll back ${d().name} to ${s.name}`, () => api.rollbackDriveSnapshot(s.id))}
            onExpire={(s, at) => void act(`Set expiry of ${s.name}`, () => api.setDriveSnapshotExpiry(s.id, at))}
            onDelete={(s) => void act(`Delete snapshot ${s.name}`, () => api.deleteDriveSnapshot(s.id))}
          />
        </Show>

        <div class="ls-actions-inline">
          <h3 class="ls-label">Schedules covering {d().name}</h3>
          <span class="ls-grow" />
          <Show when={props.canAdmin && props.canWrite}>
            <Show
              when={spaceDraft() !== null}
              fallback={
                <void-button size="sm" class="ls-write" disabled={props.busy} ref={listen("void-click", () => setSpaceDraft("0"))}>
                  Snapshot space…
                </void-button>
              }
            >
              <span class="ls-actions-inline ls-write" data-unsaved="true">
                <input
                  type="text"
                  aria-label={`Snapshot space of ${d().name}`}
                  placeholder="10Gi (0 = drive size)"
                  value={spaceDraft() ?? ""}
                  onInput={(e) => setSpaceDraft(e.currentTarget.value)}
                />
                <void-button
                  size="sm"
                  variant="filled"
                  disabled={props.busy || parseSize(spaceDraft() ?? "") === undefined}
                  ref={listen("void-click", () => {
                    const bytes = parseSize(spaceDraft() ?? "")!;
                    setSpaceDraft(null);
                    void act(`Set snapshot space of ${d().name}`, () => api.setDriveSnapshotSpace(d().id, bytes));
                  })}
                >
                  Set space
                </void-button>
                <void-button size="sm" variant="ghost" ref={listen("void-click", () => setSpaceDraft(null))}>
                  Cancel
                </void-button>
              </span>
            </Show>
            <void-button size="sm" class="ls-write" disabled={props.busy} ref={listen("void-click", () => setShowScheduleForm((v) => !v))}>
              {showScheduleForm() ? "Close form" : "New schedule"}
            </void-button>
          </Show>
        </div>
        <Show when={showScheduleForm() && props.canAdmin}>
          <ScheduleForm
            selector={{ drive: d().id }}
            defaultName={`${d().name}-daily`.slice(0, 63)}
            disabled={props.busy}
            onSubmit={(req) =>
              void act(`Create schedule ${req.name}`, async () => {
                await api.createDriveSchedule(req);
                setShowScheduleForm(false);
              })
            }
          />
        </Show>
        <Show when={schedules().length > 0} fallback={<p class="ls-muted">No schedule covers {d().name}.</p>}>
          <ScheduleTable
            schedules={schedules()}
            canAdmin={props.canAdmin && props.canWrite}
            disabled={props.busy}
            driveName={props.driveName}
            onEnable={(sc, enabled) => void act(`${enabled ? "Resume" : "Pause"} schedule ${sc.name}`, () => api.updateDriveSchedule(sc.id, { enabled }))}
            onDelete={(sc, del) => void act(`Delete schedule ${sc.name}`, () => api.deleteDriveSchedule(sc.id, del))}
          />
        </Show>
      </div>
    </Panel>
  );
}
