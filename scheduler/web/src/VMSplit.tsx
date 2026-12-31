// The MicroVMs page: the list of VMs on the left, the chosen one beside it with what can be done
// with it and its live log. On a narrow screen the chosen VM takes the list's place.
import { For, Loading, Show, createMemo, createSignal, flush, lazy } from "solid-js";
import type { JSX } from "@solidjs/web";
import type { VMItem } from "./api";
import { RowMenu, RowMenuItem, listen } from "./ui";

const VMLogPane = lazy(() => import("./VMLogPane"), { export: "VMLogPane" });

export interface VMAction {
  id: string;
  label: string;
  icon?: () => JSX.Element;
  run: () => void;
  disabled?: boolean;
  title?: string;
  // life: changes whether the VM runs. look: opens something. danger: cannot be undone.
  // more: rarely needed, in the "More actions" menu.
  group: "life" | "look" | "danger" | "more";
}

const glyph = (path: JSX.Element) => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    {path}
  </svg>
);

export const glyphs = {
  start: () => glyph(<path d="M5 3.2v9.6L12.5 8z" />),
  stop: () => glyph(<rect x="4" y="4" width="8" height="8" rx="1" />),
  interrupt: () => glyph(<path d="M5.8 3.5v9M10.2 3.5v9" />),
  release: () => glyph(<path d="M4 7.5h8v6H4zM5.5 7.5V5a2.5 2.5 0 0 1 4.8-1" />),
  console: () => glyph(<path d="M2 3h12v10H2zM4.5 6l2 2-2 2M8.5 10h3" />),
  snapshots: () => glyph(<path d="M2 5h3l1-1.5h4L11 5h3v8H2zM8 11a2.2 2.2 0 1 0 0-4.4A2.2 2.2 0 0 0 8 11z" />),
  remove: () => glyph(<path d="M2.5 4.5h11M6 4.5v-2h4v2M4 4.5l.6 9h6.8l.6-9M6.8 7v4M9.2 7v4" />),
  back: () => glyph(<path d="M10 3.5L5.5 8l4.5 4.5" />),
};

// A list longer than this gets a search field.
const searchFrom = 8;

function VMState(props: { vm: VMItem }) {
  return (
    <span class="ls-vm-state">
      <span class="ls-state" data-state={props.vm.state === "running" ? "running" : props.vm.state === "error" ? "failed" : props.vm.state === "stopped" ? "pending" : "paused"}>
        <i class="ls-dot" />
        {props.vm.state}
      </span>
      <Show when={props.vm.held}>
        <void-badge size="sm" variant="outline" color="error" data-field="vm-held">
          held
        </void-badge>
      </Show>
    </span>
  );
}

export function VMSplit(props: {
  vms: VMItem[];
  shown: VMItem | undefined;
  // narrow: the list and the chosen VM do not fit side by side
  narrow: boolean;
  network: (id: string | undefined) => string;
  actions: (vm: VMItem) => VMAction[];
  onShow: (id: string | null) => void;
}) {
  let root: HTMLDivElement | undefined;
  const [search, setSearch] = createSignal("");
  const facts = (vm: VMItem) => [vm.node_id || "local", props.network(vm.network_id), vm.ip || "no IP", vm.image];
  const searchable = () => props.vms.length > searchFrom;
  const listed = createMemo(() => {
    const want = search().trim().toLowerCase();
    if (!want || !searchable()) return props.vms;
    return props.vms.filter((vm) => [vm.name, vm.state, ...facts(vm)].some((text) => text.toLowerCase().includes(want)));
  });
  // On a narrow screen the pressed button goes away with its view: the focus moves to the new one.
  const show = (id: string | null) => {
    const from = props.shown?.id;
    props.onShow(id);
    if (!props.narrow) return;
    flush();
    const next = id === null ? `[data-vm-id="${CSS.escape(from ?? "")}"]` : "[data-action='vm-back']";
    root?.querySelector<HTMLElement>(next)?.focus();
  };
  return (
    <div class="ls-vm-split" data-open={props.shown ? "" : undefined} ref={(el) => (root = el)}>
      <Show when={!props.narrow || !props.shown}>
        <div class="ls-vm-side">
          <Show when={searchable()}>
            <div class="ls-vm-find">
              <input type="search" placeholder="Search" aria-label="Search" data-field="vm-search" value={search()} onInput={(e) => setSearch(e.currentTarget.value)} />
              <span class="ls-small ls-muted" data-field="vm-search-count" role="status">
                {listed().length}/{props.vms.length}
              </span>
            </div>
          </Show>
          <div class="ls-vm-list" role="list" data-field="vms-list">
            <For each={listed()} keyed={(vm) => vm.id}>
              {(vm) => (
                <div role="listitem" data-shown={props.shown?.id === vm().id ? "" : undefined}>
                  <button type="button" class="ls-vm-row" data-vm-id={vm().id} aria-current={props.shown?.id === vm().id ? "true" : undefined} onClick={() => show(vm().id)}>
                    <span class="ls-name ls-vm-name">{vm().name}</span>
                    <VMState vm={vm()} />
                    <span class="ls-mono ls-small ls-muted ls-vm-sub">{facts(vm()).join(" · ")}</span>
                  </button>
                </div>
              )}
            </For>
          </div>
        </div>
      </Show>
      {/* keyed by id: a reload of the list brings a new object for the same VM, and its log goes on */}
      <For each={props.shown ? [props.shown] : []} keyed={(vm) => vm.id}>
        {(vm) => <VMDetail vm={vm()} network={props.network(vm().network_id)} actions={props.actions(vm())} onBack={props.narrow ? () => show(null) : undefined} />}
      </For>
    </div>
  );
}

function VMDetail(props: { vm: VMItem; network: string; actions: VMAction[]; onBack?: () => void }) {
  const facts = (): [string, string][] => [
    ["Node", props.vm.node_id || "local"],
    ["Network", props.network],
    ["IP", props.vm.ip || "—"],
    ["Image", props.vm.image],
  ];
  const buttons = (group: VMAction["group"]) => (
    <For each={props.actions.filter((a) => a.group === group)} keyed={(a) => a.id}>
      {(a, i) => (
        <void-button
          size="sm"
          class={group === "look" ? undefined : "ls-write"}
          variant={group !== "life" ? "ghost" : i() === 0 ? "filled" : "outline"}
          color={group === "danger" ? "error" : undefined}
          data-action={a().id}
          disabled={a().disabled}
          title={a().title}
          ref={listen("void-click", () => a().run())}
        >
          {a().icon?.()}
          {a().label}
        </void-button>
      )}
    </For>
  );
  const more = () => props.actions.filter((a) => a.group === "more");
  return (
    <section class="ls-vm-detail" aria-label={props.vm.name} data-card="vm-detail">
      <Show when={props.onBack}>
        <div>
          <void-button size="sm" variant="ghost" class="ls-vm-back" data-action="vm-back" ref={listen("void-click", () => props.onBack?.())}>
            {glyphs.back()}
            Show all VMs
          </void-button>
        </div>
      </Show>
      <header class="ls-vm-bar">
        <h3 class="ls-name">{props.vm.name}</h3>
        <VMState vm={props.vm} />
        <span class="ls-vm-acts">{buttons("life")}</span>
      </header>
      <dl class="ls-vm-facts">
        <For each={facts()}>
          {([k, v]) => (
            <div>
              <dt class="ls-label">{k}</dt>
              <dd class="ls-mono ls-small">{v}</dd>
            </div>
          )}
        </For>
      </dl>
      <Loading>
        <VMLogPane vm={props.vm} />
      </Loading>
      <footer class="ls-vm-bar ls-vm-foot">
        {buttons("look")}
        <span class="ls-vm-acts">
          {buttons("danger")}
          <Show when={more().length > 0}>
            <RowMenu action="vm-menu">
              <For each={more()} keyed={(a) => a.id}>
                {(a) => (
                  <RowMenuItem action={a().id} disabled={a().disabled} onSelect={() => a().run()}>
                    {a().label}
                  </RowMenuItem>
                )}
              </For>
            </RowMenu>
          </Show>
        </span>
      </footer>
    </section>
  );
}
