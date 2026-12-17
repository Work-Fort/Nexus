import { Show, createSignal } from "solid-js";
import { listen } from "./ui";
import { api } from "./api";
import { clock } from "./format";
import { act, now, queue, toast } from "./store";

// hhmm shows a time as the browser's HH:MM.
export const hhmm = (iso: string) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });

// leftWords: the time left to a deadline, in whole minutes (hours and minutes from an hour).
function leftWords(seconds: number): string {
  if (seconds < 60) return `${Math.ceil(seconds)} s left`;
  const min = Math.ceil(seconds / 60);
  return min < 60 ? `${min} min left` : `${Math.floor(min / 60)} h ${min % 60} min left`;
}

// The owner a pending main-lane job waits for because of the reservation, or "".
export function reservedFor(owner: string, lane: "main" | "background"): string {
  const r = queue()?.reservation;
  if (!r || r.owner === owner) return "";
  return lane === "main" || r.hold_background ? r.owner : "";
}

// ReserveButton opens the form that reserves the main lane; it is not shown while one is in force.
export const [reserveOpen, setReserveOpen] = createSignal(false);

export function ReserveButton() {
  return (
    <Show when={!queue()?.reservation}>
      <void-button
        data-action="reserve"
        size="sm"
        aria-expanded={reserveOpen() ? "true" : "false"}
        title="Keep the main lane for one owner for a while"
        ref={listen("void-click", () => setReserveOpen(!reserveOpen()))}
      >
        Reserve the main lane
      </void-button>
    </Show>
  );
}

// ReserveForm: owner, minutes, grace, hold background, note.
export function ReserveForm() {
  const [owner, setOwner] = createSignal("");
  const [minutes, setMinutes] = createSignal(60);
  const [grace, setGrace] = createSignal(5);
  const [hold, setHold] = createSignal(false);
  const [note, setNote] = createSignal("");
  const submit = async () => {
    const res = await act("Reserve the main lane", () =>
      api.reserve({ owner: owner().trim(), minutes: minutes(), grace_minutes: grace(), hold_background: hold(), note: note().trim() || undefined }),
    );
    if (!res) return;
    setReserveOpen(false);
    setOwner("");
    setNote("");
    toast(`Main lane reserved for ${res.reservation.owner} until ${hhmm(res.reservation.ends_at)}`, "success");
  };
  return (
    <Show when={reserveOpen() && !queue()?.reservation}>
      <form
        class="ls-reserve-form"
        data-card="reserve-form"
        aria-label="Reserve the main lane"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <p class="ls-muted ls-small ls-wide">
          While the lane is reserved, the main-lane jobs of other owners stay pending; the owner's jobs start in their usual order. It ends at the deadline, after the grace period once the owner has had no job, or when cancelled.
        </p>
        <div class="ls-reserve-field">
          <span class="ls-label">Owner</span>
          <void-input
            aria-label="Owner"
            data-field="reserve-owner"
            placeholder="the owner of the jobs that may run"
            value={owner()}
            ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setOwner(e.detail.value))}
          />
        </div>
        <div class="ls-reserve-field">
          <span class="ls-label">Minutes</span>
          <void-number-input
            aria-label="Minutes"
            data-field="reserve-minutes"
            min={1}
            max={1440}
            step={1}
            value={minutes()}
            ref={listen("void-change", (e: CustomEvent<{ value: number | null }>) => {
              if (e.detail.value !== null) setMinutes(Math.round(Number(e.detail.value)));
            })}
          />
        </div>
        <div class="ls-reserve-field">
          <span class="ls-label">Grace, minutes</span>
          <void-number-input
            aria-label="Grace in minutes"
            data-field="reserve-grace"
            min={0}
            max={120}
            step={1}
            value={grace()}
            ref={listen("void-change", (e: CustomEvent<{ value: number | null }>) => {
              if (e.detail.value !== null) setGrace(Math.round(Number(e.detail.value)));
            })}
          />
        </div>
        <div class="ls-reserve-field ls-wide">
          <span class="ls-label">Note</span>
          <void-input
            aria-label="Note"
            data-field="reserve-note"
            placeholder="optional, shown with the reservation"
            value={note()}
            ref={listen("void-input", (e: CustomEvent<{ value: string }>) => setNote(e.detail.value))}
          />
        </div>
        <label class="ls-inline ls-reserve-hold ls-wide">
          <void-switch
            checked={hold()}
            aria-label="Hold the background lane too"
            data-field="reserve-hold"
            ref={listen("void-change", (e: CustomEvent<{ checked: boolean }>) => setHold(e.detail.checked))}
          />
          <span class="ls-small">Hold the background lane too</span>
        </label>
        <div class="ls-row ls-wide">
          <span class="ls-grow" />
          <void-button data-action="reserve-close" size="sm" ref={listen("void-click", () => setReserveOpen(false))}>
            Close
          </void-button>
          <void-button data-action="reserve-submit" size="sm" variant="filled" color="info" ref={listen("void-click", () => void submit())}>
            Reserve
          </void-button>
        </div>
      </form>
    </Show>
  );
}

const [confirming, setConfirming] = createSignal(false);

// ReservationBanner shows the reservation in force: who, until when, what ends it, and a button
// to cancel it (with a confirmation).
export function ReservationBanner() {
  return (
    <Show when={queue()?.reservation}>
      {(r) => {
        const left = () => Math.max(0, (Date.parse(r().ends_at) - now()) / 1000);
        const graceLeft = () => (r().grace_ends_at ? Math.max(0, (Date.parse(r().grace_ends_at!) - now()) / 1000) : undefined);
        return (
          <section class="ls-reserve" data-card="reservation" aria-label="Main lane reservation">
            <div class="ls-reserve-main">
              <p class="ls-reserve-head">
                <span class="ls-label">Main lane reserved</span>
                <span data-field="reserve-owner-name">
                  for <strong>{r().owner}</strong>
                </span>
                <span class="ls-muted ls-num" data-field="reserve-left">
                  until {hhmm(r().ends_at)} · {leftWords(left())}
                </span>
                <Show when={r().hold_background}>
                  <void-badge color="info" variant="outline" data-field="reserve-background" title="Background jobs of other owners do not start either; running ones continue.">
                    holds background
                  </void-badge>
                </Show>
              </p>
              <p class="ls-muted ls-small" data-field="reserve-grace-state">
                <Show
                  when={r().first_job_started}
                  fallback={<>Waiting for the first job of {r().owner}; other owners' main-lane jobs wait.</>}
                >
                  <Show when={r().grace_ends_at} fallback={<>A job of {r().owner} is in the lane; the grace period ({r().grace_minutes} min) starts when none is left.</>}>
                    Grace period: <span class="ls-num" data-field="reserve-grace-left">{clock(graceLeft())}</span> left; it ends the reservation unless {r().owner} submits a job.
                  </Show>
                </Show>
              </p>
              <Show when={r().note}>
                <p class="ls-small" data-field="reserve-note-text">
                  {r().note}
                </p>
              </Show>
            </div>
            <void-button data-action="cancel-reservation" size="sm" color="error" ref={listen("void-click", () => setConfirming(true))}>
              Cancel reservation
            </void-button>
            {/* A new dialog for every opening: void-dialog keeps its content only until it is first closed. */}
            <Show when={confirming()}>
              <void-dialog open size="sm" ref={listen("void-close", () => setConfirming(false))}>
                <void-dialog-title>Cancel the reservation</void-dialog-title>
                <void-dialog-body>
                  <div class="ls-stack">
                    <p>
                      End the reservation for <span class="ls-mono">{r().owner}</span> now? The main-lane jobs of other owners start at once.
                    </p>
                  </div>
                </void-dialog-body>
                <void-dialog-actions>
                  <void-button data-action="keep-reservation" size="sm" ref={listen("void-click", () => setConfirming(false))}>
                    Keep it
                  </void-button>
                  <void-button
                    data-action="confirm-cancel-reservation"
                    size="sm"
                    variant="filled"
                    color="error"
                    ref={listen("void-click", async () => {
                      const who = r().owner; // read before the banner goes: the accessor is stale after that
                      setConfirming(false);
                      if (await act("Cancel the reservation", api.unreserve)) toast(`Reservation for ${who} cancelled`, "success");
                    })}
                  >
                    Cancel reservation
                  </void-button>
                </void-dialog-actions>
              </void-dialog>
            </Show>
          </section>
        );
      }}
    </Show>
  );
}
