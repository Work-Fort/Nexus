import { Show, createEffect, createSignal, onSettled } from "solid-js";
import { listen } from "./ui";
import type { VMItem } from "./api";
import { at } from "./machine";
import { readLogEvents, type LogEvent } from "./vmlog";

type LogState = "connecting" | "connected" | "ended" | "error";

function stateBadgeColor(state: LogState): "default" | "error" | "success" | "warning" {
  switch (state) {
    case "connected":
      return "success";
    case "error":
      return "error";
    case "ended":
      return "warning";
    default:
      return "default";
  }
}

// The element's own API (see https://voidable.dev/components/log-view/).
interface LogViewElement extends HTMLElement {
  append(...lines: unknown[]): void;
  clear(): void;
}

// How long to wait before reconnecting a dropped stream: doubles each time, up to the cap.
const retryFirstMs = 500;
const retryMaxMs = 10_000;

// VMLogPane follows GET /v1/vms/{id}/logs?follow=true. A dropped stream reconnects from the
// offset of the last event it showed (the server starts again at that event, which is skipped),
// so no line is lost or shown twice. When the log was reset under it (a snapshot restored, a new
// start), the first event comes back below that offset, and the log goes on from there. A log that
// ended goes on when its VM runs again.
export function VMLogPane(props: { vm: VMItem }) {
  const [connState, setConnState] = createSignal<LogState>("connecting");
  const [statusLabel, setStatusLabel] = createSignal("connecting");
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  let view: LogViewElement | undefined;
  let abort: AbortController | undefined;
  let retryTimer: ReturnType<typeof setTimeout> | undefined;
  let retryMs = retryFirstMs;
  let disposed = false;
  // The offset of the last event shown, -1 before the first.
  let last = -1;
  // Whether the next event is the first of a resumed stream.
  let resumed = false;

  const stop = () => {
    if (retryTimer) clearTimeout(retryTimer);
    retryTimer = undefined;
    abort?.abort();
    abort = undefined;
  };

  const show = (ev: LogEvent) => {
    if (resumed) {
      resumed = false;
      if (ev.offset === last) return; // the event the stream resumed at, shown already
      if (ev.offset < last) last = -1; // the log was reset: go on from here
    }
    if (ev.offset <= last) return;
    last = ev.offset;
    view?.append({ text: ev.partial ? ev.line : ev.line + "\n", time: ev.time ?? null, stream: ev.stream });
  };

  const scheduleRetry = () => {
    if (disposed) return;
    setConnState("connecting");
    setStatusLabel("reconnecting");
    retryTimer = setTimeout(() => void connect(), retryMs);
    retryMs = Math.min(retryMs * 2, retryMaxMs);
  };

  const connect = async () => {
    stop();
    if (disposed) return;
    const ctl = new AbortController();
    abort = ctl;
    setErrorMsg(null);
    const url = new URL(at(`/v1/vms/${encodeURIComponent(props.vm.id)}/logs`), window.location.href);
    url.searchParams.set("follow", "true");
    if (last >= 0) {
      url.searchParams.set("offset", String(last));
      resumed = true;
    }
    let res: Response;
    try {
      res = await fetch(url, { signal: ctl.signal, credentials: "same-origin", headers: { Accept: "text/event-stream" } });
    } catch {
      if (!ctl.signal.aborted) scheduleRetry();
      return;
    }
    if (!res.ok || !res.body) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body && typeof body.detail === "string") detail = body.detail;
        else if (body && typeof body.title === "string") detail = body.title;
      } catch {
        /* not JSON */
      }
      if (ctl.signal.aborted) return;
      if (res.status >= 500 && res.status !== 501) {
        scheduleRetry();
        return;
      }
      setConnState("error");
      setStatusLabel("error");
      setErrorMsg(detail);
      return;
    }
    setConnState("connected");
    setStatusLabel("connected");
    let ended: string | null = null;
    try {
      await readLogEvents(res.body, {
        log: (ev) => {
          retryMs = retryFirstMs;
          show(ev);
        },
        end: (reason) => {
          ended = reason;
        },
      });
    } catch {
      /* dropped: reconnect below */
    }
    if (ctl.signal.aborted || disposed) return;
    if (ended !== null) {
      setConnState("ended");
      setStatusLabel(ended || "ended");
      return;
    }
    scheduleRetry();
  };

  onSettled(() => {
    void connect();
    return () => {
      disposed = true;
      stop();
    };
  });

  const reconnect = () => {
    retryMs = retryFirstMs;
    void connect();
  };

  createEffect(
    () => props.vm.state,
    (now, before) => {
      if (before !== undefined && now !== before && now === "running" && (connState() === "ended" || connState() === "error")) reconnect();
    },
  );

  return (
    <div class="ls-vm-logpane" data-card="vm-log">
      <Show when={connState() === "error" || (connState() === "ended" && props.vm.state === "running")}>
        <div class="ls-vm-logerr">
          <Show when={errorMsg()}>
            {(msg) => <p class="ls-console-err" data-field="logs-error">{msg()}</p>}
          </Show>
          <void-button size="sm" variant="outline" data-action="logs-reconnect" ref={listen("void-click", reconnect)}>
            Reconnect
          </void-button>
        </div>
      </Show>
      <void-log-view class="ls-vm-log" follow show-time max-lines={50000} data-field="vm-log" ref={(el: LogViewElement) => (view = el)}>
        <void-log-view-header>
          <void-log-view-title>
            Logs{" "}
            <void-badge size="sm" variant="outline" color={stateBadgeColor(connState())} data-field="logs-state">
              {statusLabel()}
            </void-badge>
          </void-log-view-title>
          <void-log-view-search>
            <input type="search" placeholder="Search" />
          </void-log-view-search>
          <void-log-view-count></void-log-view-count>
          <void-log-view-previous>
            <button type="button"></button>
          </void-log-view-previous>
          <void-log-view-next>
            <button type="button"></button>
          </void-log-view-next>
          <void-log-view-copy>
            <button type="button"></button>
          </void-log-view-copy>
        </void-log-view-header>
        <void-log-view-body></void-log-view-body>
        <void-log-view-latest>
          <button type="button"></button>
        </void-log-view-latest>
      </void-log-view>
    </div>
  );
}
