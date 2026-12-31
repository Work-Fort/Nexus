import { For, Show, createSignal, onSettled } from "solid-js";
import { api, type StorageUsage } from "./api";
import { size } from "./format";
import { Panel } from "./ui";

const REFRESH_MS = 60_000;
const STALE = "STORAGE_INCOMPLETE_REASON_STALE";
const UNAVAILABLE = "STORAGE_INCOMPLETE_REASON_STORAGE_UNAVAILABLE";

interface Row {
  category: string;
  count?: number;
  bytes?: number;
}

// rowsOf adds the buckets up by category; what is not known stays undefined, never 0. The daemon
// does not measure the VMs' root filesystems, so only their number (vms) is known, and it leaves the
// drives out while their sizes are out of date.
function rowsOf(u: StorageUsage, vms: number | undefined): Row[] {
  const sum = (category: string, kind: string, unread: boolean): Row => {
    const of = (u.buckets ?? []).filter((b) => b.kind === kind);
    if (of.length === 0 && unread) return { category };
    const known = of.every((b) => b.live_bytes !== undefined);
    return { category, count: of.length, bytes: known ? of.reduce((n, b) => n + Number(b.live_bytes), 0) : undefined };
  };
  const unread = u.incomplete_reason === UNAVAILABLE;
  return [sum("Jobs", "artifact", unread), { category: "VMs", count: vms }, sum("Drives", "drive", unread || u.incomplete_reason === STALE)];
}

// StorageUsagePanel shows what jobs, VMs and drives hold on this node's disks, as far as the caller
// may read them. It is not there when the daemon does not say (an older one, or a peer's).
export function StorageUsagePanel() {
  const [usage, setUsage] = createSignal<{ rows: Row[]; stale: boolean } | null>(null);
  const load = async () => {
    const [u, vms] = await Promise.allSettled([api.storageUsage(), api.vms()]);
    if (u.status === "rejected") return void setUsage(null);
    setUsage({
      rows: rowsOf(u.value, vms.status === "fulfilled" ? (vms.value ?? []).length : undefined),
      stale: u.value.incomplete_reason === STALE,
    });
  };
  onSettled(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  });
  return (
    <Show when={usage()}>
      {(u) => (
        <Panel card="storage-usage" title="Storage usage" flush>
          <Show when={u().stale}>
            <p class="ls-pad">
              <void-badge color="warning" variant="outline" data-field="storage-stale">
                Some drive sizes are out of date while filesystem quotas rescan.
              </void-badge>
            </p>
          </Show>
          <void-table class="ls-table">
            <table>
              <thead>
                <tr>
                  <th>Category</th>
                  <th class="ls-right">Count</th>
                  <th class="ls-right">Used</th>
                </tr>
              </thead>
              <tbody>
                <For each={u().rows} keyed={(r) => r.category}>
                  {(r) => (
                    <tr data-category={r().category}>
                      <td>{r().category}</td>
                      <td class="ls-right ls-num">{r().count ?? "–"}</td>
                      <td class="ls-right ls-num">{r().bytes === undefined ? "–" : size(r().bytes)}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </void-table>
        </Panel>
      )}
    </Show>
  );
}
