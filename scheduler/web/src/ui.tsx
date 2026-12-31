// Small building blocks shared by the screens. They are made from Voidable's tokens; where
// Voidable has a component for the job (buttons, badges, tables, tabs, dialogs, menus,
// alerts, progress), that component is used instead.
import { For, Show, onCleanup } from "solid-js";
import type { JSX } from "@solidjs/web";
import type { ServerSpec } from "./api";
import { now } from "./store";
import { exact, relative } from "./format";

const icon = (path: JSX.Element, size = 16) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    {path}
  </svg>
);

export const Icons = {
  // the Nexus mark: two stacked machines
  logo: () => (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="3.5" y="4" width="17" height="7" rx="2" />
      <rect x="3.5" y="13" width="17" height="7" rx="2" />
      <path d="M7.5 7.5h.01M7.5 16.5h.01" stroke-width="2.4" />
    </svg>
  ),
  warning: () => icon(<path d="M8 2.2 14.6 13.6H1.4zM8 6.6v3.2M8 11.7v.01" />),
  // the sidebar
  jobs: () => icon(<path d="M2.5 4h11M2.5 8h11M2.5 12h6.5" />),
  vms: () => icon(<path d="M2.5 3h11v7.5h-11zM8 10.5V13M5.5 13h5" />),
  drives: () => icon(<path d="M3 4.5h10a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5H3A1.5 1.5 0 0 1 1.5 10V6A1.5 1.5 0 0 1 3 4.5zM4.5 8h4M11.5 8v.01" />),
  machines: () => icon(<path d="M4 4h8v8H4zM6.5 6.5h3v3h-3zM6 4V1.8M10 4V1.8M6 14.2V12M10 14.2V12M4 6H1.8M4 10H1.8M14.2 6H12M14.2 10H12" />),
  networks: () => icon(<path d="M8 5.2a1.6 1.6 0 1 0 0-3.2 1.6 1.6 0 0 0 0 3.2zM3.6 14a1.6 1.6 0 1 0 0-3.2 1.6 1.6 0 0 0 0 3.2zM12.4 14a1.6 1.6 0 1 0 0-3.2 1.6 1.6 0 0 0 0 3.2zM7.2 5l-2.8 6M8.8 5l2.8 6M5.2 12.4h5.6" />),
  disk: () => icon(<path d="M8 6c3 0 5-.9 5-2s-2-2-5-2-5 .9-5 2 2 2 5 2zM3 4v8c0 1.1 2 2 5 2s5-.9 5-2V4M3 8c0 1.1 2 2 5 2s5-.9 5-2" />),
  storage: () => icon(<path d="M2 12V4a1 1 0 0 1 1-1h3.2l1.6 2H13a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z" />),
  usage: () => icon(<path d="M3.5 13.5V9M8 13.5v-11M12.5 13.5V6.5" />),
  states: () => icon(<path d="M8 2l6 3-6 3-6-3zM2 8l6 3 6-3M2 11l6 3 6-3" />),
  grip: () => icon(<path d="M6 3.5v.01M10 3.5v.01M6 8v.01M10 8v.01M6 12.5v.01M10 12.5v.01" stroke-width="2" />),
  dots: () => icon(<path d="M3.5 8v.01M8 8v.01M12.5 8v.01" stroke-width="2" />),
  restart: () => icon(<path d="M13 8a5 5 0 1 1-1.6-3.7M13 3v3h-3" />, 12),
  sun: () => icon(<path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1M10.7 8a2.7 2.7 0 1 1-5.4 0 2.7 2.7 0 0 1 5.4 0z" />),
  moon: () => icon(<path d="M13.5 9.5A5.5 5.5 0 0 1 6.5 2.5a5.5 5.5 0 1 0 7 7z" />),
  copy: () => icon(<path d="M5.5 5.5v-2a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-2M3.5 5.5h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z" />, 14),
  queue: () => icon(<path d="M2.5 4h11M2.5 8h11M2.5 12h7" />, 28),
  idle: () => icon(<path d="M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM6.5 5.5v5M9.5 5.5v5" />, 28),
  history: () => icon(<path d="M8 14A6 6 0 1 0 2.3 6.1M2 2.5v3.6h3.6M8 5v3l2 1.5" />, 28),
  back: () => icon(<path d="M9.5 3.5L5 8l4.5 4.5" />, 14),
};

// listen attaches a DOM event listener through a ref: Voidable's elements send custom events
// (void-click, void-change, ...), which Solid's JSX no longer binds with "on:". It is removed
// when the owner (the component or row around the element) goes away.
// Use it as <void-button ref={listen("void-click", () => ...)} />.
export function listen<E extends Event = CustomEvent<any>>(type: string, handler: (e: E) => void) {
  let el: Element | undefined;
  const fn = (e: Event) => handler(e as E);
  onCleanup(() => el?.removeEventListener(type, fn));
  return (next: Element) => {
    el?.removeEventListener(type, fn);
    el = next;
    next.addEventListener(type, fn);
  };
}

// Panel is a titled section: the heading stands outside, the content sits in a hairline frame. One
// that is all its page shows is named by the page's title: it takes a label and has no heading.
export function Panel(props: { card: string; title?: JSX.Element; label?: string; meta?: JSX.Element; actions?: JSX.Element; flush?: boolean; count?: number; children: JSX.Element }) {
  return (
    <section class="ls-panel" data-card={props.card} data-count={props.count} aria-label={props.label ?? (typeof props.title === "string" ? props.title : undefined)}>
      <Show when={!props.label}>
        <header class="ls-panel-head">
          <h2>{props.title}</h2>
          <span class="ls-grow" />
          <Show when={props.meta}>
            <span class="ls-meta">{props.meta}</span>
          </Show>
          {props.actions}
        </header>
      </Show>
      <div class={["ls-panel-body", { "ls-flush": props.flush }]}>
        {props.children}
      </div>
    </section>
  );
}

// TabCount is how many things a tab holds: a small quiet number after its name, never in brackets.
export function TabCount(props: { name: string; n: number }) {
  return (
    <span class="ls-num ls-small ls-muted" data-field={`count-${props.name}`}>
      {props.n}
    </span>
  );
}

// KindBadge shows the kind a job set for itself: its machine time counts under that kind in the Usage report.
export function KindBadge(props: { kind: string | undefined }) {
  return (
    <Show when={props.kind}>
      <void-badge color="default" variant="outline" data-field="job-kind" title="The kind this job set: all its machine time counts under it in the Usage report">
        {props.kind}
      </void-badge>
    </Show>
  );
}

// PageHead is the strip under the top bar: where you are, and the main actions. A crumb that would
// only repeat the title is left out.
export function PageHead(props: { crumb?: string; title: JSX.Element; children?: JSX.Element }) {
  return (
    <div class="ls-pagehead">
      <div>
        <Show when={props.crumb}>
          <div class="ls-crumb">{props.crumb}</div>
        </Show>
        <h1>{props.title}</h1>
      </div>
      <span class="ls-grow" />
      <div class="ls-row">{props.children}</div>
    </div>
  );
}

const stateWords: Record<string, string> = { ok: "ok", guard_unreadable: "guard unreadable", spawn_failed: "did not start" };

// State is a coloured dot and a word; the colour always means the same thing.
export function State(props: { state: string | undefined; fallback?: string }) {
  const s = () => props.state || props.fallback || "";
  return (
    <span class="ls-state" data-state={s()}>
      <i class="ls-dot" />
      {stateWords[s()] ?? s()}
    </span>
  );
}

// StallBadge says, in words, how long a running step's progress has not moved. Empty unless
// the step is flagged stalled; the colour is a second signal, never the only one.
// stalledFor reads "stalled <1 min" until a full minute has passed, then whole minutes.
function stalledFor(since: string | undefined, nowMs: number): string {
  const min = Math.floor((nowMs - Date.parse(since ?? "")) / 60000);
  return min < 1 ? "stalled <1 min" : `stalled ${min} min`;
}

export function StallBadge(props: { since?: string; nowMs: number }) {
  return (
    <Show when={props.since}>
      <void-badge
        color="warning"
        variant="outline"
        data-field="stalled"
        title="The step's progress has not moved for this long. A step can be set to stop once it has been stalled for its stall_fail_min."
      >
        {stalledFor(props.since, props.nowMs)}
      </void-badge>
    </Show>
  );
}

// configItems lists a server variant's edits to the baseline as key and value pairs.
export function configItems(spec: ServerSpec | undefined): { k: string; v: string }[] {
  if (!spec || spec === "baseline") return [];
  if (spec === "stopped") return [{ k: "Gufo", v: "stopped while the job runs" }];
  const out: { k: string; v: string }[] = [];
  if (spec.engine) {
    // a job on an engine: the engine and its image tag, the memory limit, then the flags
    out.push({ k: "engine", v: `${spec.engine} ${spec.image_tag ?? ""}`.trim() });
    if (spec.memory_gib) out.push({ k: "memory", v: `${spec.memory_gib} GiB` });
    if (spec.models_dir) out.push({ k: "models_dir", v: spec.models_dir });
  } else if (spec.image_tag) out.push(spec.image_name ? { k: "local image", v: `${spec.image_name}:${spec.image_tag}` } : { k: "image", v: spec.image_tag });
  // the variables of an engine configured by environment, as NAME=value
  for (const [name, v] of Object.entries(spec.env ?? {})) out.push({ k: `${name}=${v}`, v: "" });
  for (const [flag, v] of Object.entries(spec.flags ?? {})) out.push(v === null ? { k: "remove", v: flag } : { k: flag, v: v === true ? "" : String(v) });
  // the worker part of an engine that runs on two machines: its image tag and flags
  if (spec.worker) {
    out.push({ k: "worker", v: spec.worker.image_tag ?? "" });
    for (const [flag, v] of Object.entries(spec.worker.flags ?? {})) out.push({ k: `worker ${flag}`, v: v === true ? "" : String(v ?? "") });
  }
  for (const [host, path] of Object.entries(spec.volumes ?? {})) out.push({ k: "volume", v: `${host} at ${path}` });
  for (const [key, v] of Object.entries(spec.service ?? {})) out.push({ k: key, v });
  for (const [unit, what] of Object.entries(spec.companions ?? {})) if (what === "stop") out.push({ k: "stop", v: unit });
  return out;
}

// Config shows a server variant's edits as quiet monospace text; "baseline" when none.
export function Config(props: { spec: ServerSpec | undefined }) {
  const items = () => configItems(props.spec);
  return (
    <Show when={items().length > 0} fallback={<span class="ls-muted">baseline</span>}>
      <span class="ls-config">
        <For each={items()}>
          {(e) => (
            <span class="ls-kv">
              <span class="ls-k">{e.k}</span> <span class="ls-v">{e.v}</span>
            </span>
          )}
        </For>
      </span>
    </Show>
  );
}

// ConfigDisclosure is Config behind a native disclosure, for a narrow place such as a key
// figure: the summary says how many changes there are, the list opens on request.
export function ConfigDisclosure(props: { spec: ServerSpec | undefined; what?: string }) {
  const n = () => configItems(props.spec).length;
  return (
    <Show when={n() > 0} fallback={<span class="ls-muted">baseline</span>}>
      <details class="ls-disclosure" data-field="config-details">
        <summary>
          {n()} {n() === 1 ? "change" : "changes"}
          <span class="ls-sr"> to the {props.what ?? "baseline"}</span>
        </summary>
        <Config spec={props.spec} />
      </details>
    </Show>
  );
}

// Rel is a time as "3 min ago", with the exact time on hover.
// FixedBadge marks a GPU clock the machine's driver does not allow setting.
export function FixedBadge() {
  return (
    <void-badge color="default" variant="outline" data-field="gpu-fixed" title="this machine's driver does not allow setting this clock">
      fixed
    </void-badge>
  );
}

export function Rel(props: { iso: string | undefined }) {
  return (
    <Show when={props.iso}>
      <time class="ls-num" datetime={props.iso} title={exact(props.iso)}>
        {relative(props.iso, now())}
      </time>
    </Show>
  );
}

export function Empty(props: { icon: JSX.Element; title: string; children?: JSX.Element }) {
  return (
    <div class="ls-empty">
      <span class="ls-empty-icon">{props.icon}</span>
      <p class="ls-empty-title">{props.title}</p>
      <Show when={props.children}>
        <p class="ls-muted">{props.children}</p>
      </Show>
    </div>
  );
}

// copyText works on plain http too, where the clipboard API is not offered.
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through */
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}

// Bar is a slim progress bar. With a value (0 to 1) it is determinate and says so to
// assistive technology; without one it only shows that work goes on. The text beside it
// always carries the same information.
export function Bar(props: { value?: number; label: string; text?: string; state?: string }) {
  const pct = () => (props.value === undefined ? undefined : Math.round(Math.max(0, Math.min(1, props.value)) * 100));
  return (
    <div
      class="ls-bar"
      role="progressbar"
      aria-label={props.label}
      aria-valuemin={pct() === undefined ? undefined : 0}
      aria-valuemax={pct() === undefined ? undefined : 100}
      aria-valuenow={pct()}
      aria-valuetext={props.text}
      data-determinate={String(pct() !== undefined)}
      data-state={props.state}
    >
      <i style={pct() === undefined ? undefined : { width: `${pct()}%` }} />
    </div>
  );
}

// Diff shows a unit's changes against the baseline, added and removed lines marked.
export function Diff(props: { text: string }) {
  const lines = () => props.text.split("\n").filter((l) => l !== "");
  return (
    <pre class="ls-code" tabindex="0" role="region" aria-label="Changes to the baseline unit">
      <For each={lines()}>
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
}

// RowMenu is the "More actions" button at the end of a row and the menu it opens: a row shows at
// most three controls, the rest go in here, a destructive one last after a separator. Render the
// row in a <For> keyed by id, or each reload of the list closes the menu.
export function RowMenu(props: { action: string; children: JSX.Element }) {
  return (
    <void-dropdown-menu side="bottom" align="end">
      <void-dropdown-menu-trigger>
        <void-button size="sm" variant="ghost" data-action={props.action} aria-label="More actions" title="More actions">
          <Icons.dots />
        </void-button>
      </void-dropdown-menu-trigger>
      <void-dropdown-menu-content>{props.children}</void-dropdown-menu-content>
    </void-dropdown-menu>
  );
}

// The item acts once the menu has closed and given the focus back to its button, so that a dialog
// it opens returns the focus there too.
export function RowMenuItem(props: { action: string; disabled?: boolean; destructive?: boolean; onSelect: () => void; children: JSX.Element }) {
  return (
    <void-dropdown-menu-item data-action={props.action} disabled={props.disabled} destructive={props.destructive} ref={listen("void-select", () => queueMicrotask(() => props.onSelect()))}>
      {props.children}
    </void-dropdown-menu-item>
  );
}

// ActionDialog asks before an action: a question to confirm, or a field or two to fill in. Enter
// in a field submits. Make a new one for every opening (inside a <Show>); onClose removes it.
export function ActionDialog(props: {
  card: string;
  title: string;
  submit: string;
  color?: "error";
  disabled?: boolean;
  onSubmit: () => void;
  onClose: () => void;
  children: JSX.Element;
}) {
  const submit = () => {
    if (props.disabled) return;
    props.onSubmit();
    props.onClose();
  };
  return (
    <void-dialog open size="sm" data-card={props.card} ref={listen("void-close", () => props.onClose())}>
      <void-dialog-title>{props.title}</void-dialog-title>
      <void-dialog-body>
        <form
          class="ls-stack"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          {props.children}
        </form>
      </void-dialog-body>
      <void-dialog-actions>
        <void-button data-action="dialog-cancel" size="sm" ref={listen("void-click", () => props.onClose())}>
          Cancel
        </void-button>
        <void-button data-action="dialog-submit" size="sm" variant="filled" color={props.color} disabled={props.disabled} ref={listen("void-click", submit)}>
          {props.submit}
        </void-button>
      </void-dialog-actions>
    </void-dialog>
  );
}
