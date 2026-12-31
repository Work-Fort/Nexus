import { For, Show, createSignal, onSettled } from "solid-js";
import { api, type HostShareItem } from "./api";
import { Panel } from "./ui";

const REFRESH_MS = 60_000;

// What the caller can name when attaching: the share, or only the subpaths a scoped grant covers.
const entries = (s: HostShareItem) => (s.attachable_subpaths?.length ? s.attachable_subpaths.map((sub) => `${s.name}/${sub}`) : [s.name]);

// HostShares lists the host shares the caller may attach to a VM. It is not there at all when the
// daemon does not say (no VM service).
export function HostShares() {
  const [shares, setShares] = createSignal<HostShareItem[] | null>(null);
  const load = async () => {
    try {
      setShares(((await api.hostShares()) ?? []).filter((s) => s.attachable));
    } catch {
      setShares(null);
    }
  };
  onSettled(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  });
  return (
    <Show when={shares()}>
      {(list) => (
        <Panel card="host-shares" title="Host shares" count={list().length} flush={list().length > 0}>
          <Show when={list().length > 0} fallback={<p class="ls-muted ls-pad">No host shares are available for this account.</p>}>
            <ul class="ls-shares">
              <For each={list()} keyed={(s) => s.name}>
                {(s) => (
                  <li data-share={s().name}>
                    <span class="ls-mono ls-break">{entries(s()).join(", ")}</span>
                    <span class="ls-mono ls-small ls-muted ls-break">
                      {s().container_path} {s().writable ? "rw" : "ro"}
                    </span>
                  </li>
                )}
              </For>
            </ul>
          </Show>
        </Panel>
      )}
    </Show>
  );
}
