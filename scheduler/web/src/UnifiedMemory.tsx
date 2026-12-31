import { For, Show, createMemo, createSignal, onSettled } from "solid-js";
import {
  ApiError,
  api,
  type ClusterStateSnapshot,
  type HostTelemetry,
  type PeerRow,
  type QueueState,
  type VMItem,
} from "./api";
import { Panel } from "./ui";

interface NodeMemorySnapshot {
  name: string;
  online: boolean;
  why?: string;
  ephemeral?: boolean;
  totalGiB: number;
  availableGiB: number;
  usedGiB: number;
  inferenceGiB: number;
  buildsGiB: number;
  vmsHostGiB: number;
  usablePoolGiB: number;
  engineLabel: string;
  engineHealthy: boolean;
  currentJob?: string;
  vms: VMDisplayItem[];
}

interface VMDisplayItem {
  id: string;
  name: string;
  node: string;
  state: string;
  runtime?: string;
  ip?: string;
}

function fmtGiB(gib: number): string {
  if (!Number.isFinite(gib) || gib <= 0) return "0.0";
  return gib >= 100 ? gib.toFixed(0) : gib.toFixed(1);
}

function pctOf(part: number, total: number): string {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0 || part <= 0) return "0%";
  const pct = (part / total) * 100;
  return `${pct < 1 ? pct.toFixed(1) : Math.round(pct)}%`;
}

function widthPct(part: number, total: number): string {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0 || part <= 0) return "0%";
  return `${Math.min(100, Math.max(0, (part / total) * 100)).toFixed(2)}%`;
}

function activeEngineSummary(q: QueueState | undefined): { label: string; healthy: boolean } {
  if (!q) return { label: "idle", healthy: true };
  if (q.engine?.name) {
    const tag = q.engine.image_tag ? `:${q.engine.image_tag}` : "";
    return { label: `${q.engine.name}${tag}`, healthy: q.engine.healthy };
  }
  if (typeof q.installed_server === "object" && q.installed_server?.engine) {
    const tag = q.installed_server.image_tag ? `:${q.installed_server.image_tag}` : "";
    return { label: `${q.installed_server.engine}${tag}`, healthy: !q.server_stopped };
  }
  if (q.installed_state) {
    return { label: q.installed_state, healthy: !q.server_stopped };
  }
  if (q.server_stopped) {
    return { label: "stopped", healthy: false };
  }
  return { label: q.installed || "idle", healthy: true };
}

function vmStateColor(state: string): "success" | "warning" | "error" | "default" {
  if (state === "running") return "success";
  if (state === "paused") return "warning";
  return state === "error" ? "error" : "default";
}

function buildNodeSnapshot(
  name: string,
  online: boolean,
  why: string | undefined,
  ephemeral: boolean | undefined,
  telem: HostTelemetry | undefined,
  q: QueueState | undefined,
  peer: PeerRow | undefined,
  directVMs: VMItem[] | undefined,
  clusterVMs: ClusterStateSnapshot["vms"] | undefined,
): NodeMemorySnapshot {
  const mem = q?.memory ?? peer?.memory;
  const totalGiB = telem?.memory?.total_gib && telem.memory.total_gib > 0
    ? telem.memory.total_gib
    : (mem?.capacity_gib ?? 0);
  const availableGiB = telem?.memory
    ? Math.max(0, telem.memory.available_gib)
    : Math.max(0, q?.mem_available_gib ?? mem?.free_gib ?? 0);
  const usedGiB = telem?.memory
    ? Math.max(0, telem.memory.used_gib)
    : Math.max(0, totalGiB - availableGiB);

  const serverObj = q && typeof q.installed_server === "object" ? q.installed_server : undefined;
  const inferenceGiB = Math.max(0, mem?.main_gib ?? serverObj?.memory_gib ?? 0);
  const buildsGiB = Math.max(0, (mem?.builds_gib ?? 0) + (mem?.kept_gib ?? 0));
  const vmsHostGiB = Math.max(0, usedGiB - inferenceGiB - buildsGiB);
  const eng = activeEngineSummary(q);

  let vms: VMDisplayItem[] = [];
  if (directVMs && directVMs.length > 0) {
    vms = directVMs.map((v) => ({
      id: v.id,
      name: v.name,
      node: v.node_id || name,
      state: v.state,
      runtime: v.runtime,
      ip: v.ip,
    }));
  } else if (clusterVMs && clusterVMs.length > 0) {
    vms = clusterVMs
      .filter((v) => v.node_id === name)
      .map((v) => ({
        id: v.id,
        name: v.name,
        node: v.node_id || name,
        state: v.state,
        ip: v.ip,
      }));
  }

  return {
    name,
    online,
    why,
    ephemeral,
    totalGiB,
    availableGiB,
    usedGiB,
    inferenceGiB,
    buildsGiB,
    vmsHostGiB,
    usablePoolGiB: mem?.usable_gib ?? 0,
    engineLabel: eng.label,
    engineHealthy: eng.healthy,
    currentJob: q?.current_job ?? peer?.job,
    vms,
  };
}

// UnifiedMemoryPanel shows cluster-wide unified RAM alongside per-node splits between VMs/containers and inference engines.
export function UnifiedMemoryPanel(props: { clusterState: ClusterStateSnapshot | null }) {
  const [nodes, setNodes] = createSignal<NodeMemorySnapshot[]>([]);
  const [loaded, setLoaded] = createSignal(false);
  const [loadError, setLoadError] = createSignal<string | null>(null);

  let vmEndpointMissing = false;
  const load = async () => {
    const [peersRes, selfTelemRes, selfQueueRes, selfVMsRes] = await Promise.allSettled([
      api.peers(),
      api.ownTelemetry(),
      api.ownQueue(),
      vmEndpointMissing ? Promise.resolve([] as VMItem[]) : api.ownVMs(),
    ]);
    if (
      !vmEndpointMissing &&
      selfVMsRes.status === "rejected" &&
      selfVMsRes.reason instanceof ApiError &&
      (selfVMsRes.reason.status === 404 || selfVMsRes.reason.status === 501)
    ) {
      vmEndpointMissing = true;
    }

    if (
      peersRes.status === "rejected" &&
      selfTelemRes.status === "rejected" &&
      selfQueueRes.status === "rejected" &&
      selfVMsRes.status === "rejected"
    ) {
      const reason = selfQueueRes.reason ?? peersRes.reason ?? selfTelemRes.reason;
      const msg =
        reason instanceof ApiError
          ? reason.status
            ? `HTTP ${reason.status}: ${reason.message}`
            : reason.message
          : reason instanceof Error && reason.message
            ? reason.message
            : "Failed to load unified memory telemetry.";
      setLoadError(msg);
      setLoaded(true);
      return;
    }
    setLoadError(null);

    const peerList = peersRes.status === "fulfilled" ? peersRes.value : null;
    const selfQueue = selfQueueRes.status === "fulfilled" ? selfQueueRes.value : undefined;
    const selfTelem = selfTelemRes.status === "fulfilled" ? selfTelemRes.value : undefined;
    const selfVMs = selfVMsRes.status === "fulfilled" ? (selfVMsRes.value ?? []) : undefined;
    const selfName = peerList?.self || selfTelem?.node || selfQueue?.machine || "local";

    const clusterVMs = props.clusterState?.vms;
    const clusterNodesById = new Map((props.clusterState?.nodes ?? []).map((n) => [n.id, n]));

    const entries: NodeMemorySnapshot[] = [
      buildNodeSnapshot(
        selfName,
        true,
        undefined,
        clusterNodesById.get(selfName)?.ephemeral,
        selfTelem,
        selfQueue,
        undefined,
        selfVMs,
        clusterVMs,
      ),
    ];

    const peers = peerList?.peers ?? [];
    if (peers.length > 0) {
      const peerSnapshots = await Promise.all(
        peers.map(async (p) => {
          const isUp = p.health === "up";
          if (!isUp) {
            return buildNodeSnapshot(
              p.name,
              false,
              p.health.replace(/^down: /, ""),
              clusterNodesById.get(p.name)?.ephemeral,
              undefined,
              undefined,
              p,
              undefined,
              clusterVMs,
            );
          }
          const [tRes, qRes, vRes] = await Promise.allSettled([
            api.peerTelemetry(p.name),
            api.peerQueue(p.name),
            vmEndpointMissing ? Promise.resolve([] as VMItem[]) : api.peerVMs(p.name),
          ]);
          return buildNodeSnapshot(
            p.name,
            true,
            undefined,
            clusterNodesById.get(p.name)?.ephemeral,
            tRes.status === "fulfilled" ? tRes.value : undefined,
            qRes.status === "fulfilled" ? qRes.value : undefined,
            p,
            vRes.status === "fulfilled" ? (vRes.value ?? []) : undefined,
            clusterVMs,
          );
        }),
      );
      entries.push(...peerSnapshots);
    }

    setNodes(entries);
    setLoaded(true);
  };

  onSettled(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => clearInterval(timer);
  });

  const totals = createMemo(() => {
    const list = nodes();
    let total = 0;
    let available = 0;
    let inference = 0;
    let builds = 0;
    let vmsHost = 0;
    let onlineCount = 0;
    const allVMs: VMDisplayItem[] = [];
    // This node's own list already holds the VMs of the peers it reaches: each VM counts once.
    const seen = new Set<string>();
    for (const n of list) {
      if (n.online) onlineCount++;
      total += n.totalGiB;
      available += n.availableGiB;
      inference += n.inferenceGiB;
      builds += n.buildsGiB;
      vmsHost += n.vmsHostGiB;
      for (const vm of n.vms) {
        if (seen.has(vm.id)) continue;
        seen.add(vm.id);
        allVMs.push(vm);
      }
    }
    const runningVMs = allVMs.filter((v) => v.state === "running").length;
    return {
      total,
      available,
      inference,
      builds,
      vmsHost,
      onlineCount,
      nodeCount: list.length,
      allVMs,
      runningVMs,
    };
  });

  return (
    <Panel
      card="unified-memory"
      title="Cluster Unified Memory"
      meta={
        <Show when={loaded()}>
          <span class="ls-num">
            {fmtGiB(totals().total)} GiB across {totals().onlineCount}/{totals().nodeCount} nodes
          </span>
        </Show>
      }
    >
      <Show
        when={loaded()}
        fallback={<p class="ls-muted">Collecting host telemetry and scheduler allocations…</p>}
      >
        <Show
          when={!loadError()}
          fallback={
            <p class="ls-muted ls-pad" data-field="umem-error">
              {loadError()}
            </p>
          }
        >
        <div class="ls-stack">
          <div class="ls-umem-bar" data-field="cluster-memory-bar" aria-label="Cluster unified memory distribution">
            <span
              class="ls-umem-seg ls-umem-seg-inference"
              style={{ width: widthPct(totals().inference, totals().total) }}
              title={`Inference engines: ${fmtGiB(totals().inference)} GiB`}
            />
            <Show when={totals().builds > 0}>
              <span
                class="ls-umem-seg ls-umem-seg-builds"
                style={{ width: widthPct(totals().builds, totals().total) }}
                title={`Builds & workspaces: ${fmtGiB(totals().builds)} GiB`}
              />
            </Show>
            <span
              class="ls-umem-seg ls-umem-seg-vms"
              style={{ width: widthPct(totals().vmsHost, totals().total) }}
              title={`VMs, containers & host: ${fmtGiB(totals().vmsHost)} GiB`}
            />
            <span
              class="ls-umem-seg ls-umem-seg-free"
              style={{ width: widthPct(totals().available, totals().total) }}
              title={`Available: ${fmtGiB(totals().available)} GiB`}
            />
          </div>

          <ul class="ls-umem-legend ls-small ls-num">
            <li>
              <span class="ls-seg-key ls-umem-seg-inference" />
              Inference engines: <strong>{fmtGiB(totals().inference)} GiB</strong> ({pctOf(totals().inference, totals().total)})
            </li>
            <Show when={totals().builds > 0}>
              <li>
                <span class="ls-seg-key ls-umem-seg-builds" />
                Builds &amp; workspaces: <strong>{fmtGiB(totals().builds)} GiB</strong> ({pctOf(totals().builds, totals().total)})
              </li>
            </Show>
            <li>
              <span class="ls-seg-key ls-umem-seg-vms" />
              VMs / Containers &amp; Host: <strong>{fmtGiB(totals().vmsHost)} GiB</strong> ({pctOf(totals().vmsHost, totals().total)})
            </li>
            <li>
              <span class="ls-seg-key ls-umem-seg-free" />
              Available: <strong>{fmtGiB(totals().available)} GiB</strong> ({pctOf(totals().available, totals().total)})
            </li>
          </ul>

          <div class="ls-umem-compare">
            <section class="ls-resource ls-umem-card" data-card="umem-inference" aria-label="Inference engine allocations">
              <header class="ls-resource-head">
                <h3>Inference Engines</h3>
                <span class="ls-grow" />
                <span class="ls-mono ls-num ls-strong">{fmtGiB(totals().inference)} GiB</span>
              </header>
              <ul class="ls-umem-list">
                <For each={nodes()}>
                  {(n) => (
                    <li class="ls-umem-item">
                      <span class="ls-name">{n.name}</span>
                      <span class="ls-grow" />
                      <Show
                        when={n.online}
                        fallback={<span class="ls-muted ls-small">offline</span>}
                      >
                        <void-badge
                          color={n.inferenceGiB > 0 ? "info" : "default"}
                          variant="outline"
                        >
                          {n.engineLabel}
                        </void-badge>
                        <span class="ls-mono ls-small ls-num">
                          {fmtGiB(n.inferenceGiB)}
                          <Show when={n.usablePoolGiB > 0}>{` / ${fmtGiB(n.usablePoolGiB)}`}</Show> GiB
                        </span>
                      </Show>
                    </li>
                  )}
                </For>
              </ul>
            </section>

            <section class="ls-resource ls-umem-card" data-card="umem-vms" aria-label="MicroVMs and containers">
              <header class="ls-resource-head">
                <h3>MicroVMs &amp; Containers</h3>
                <span class="ls-grow" />
                <span class="ls-mono ls-num ls-small">
                  {totals().runningVMs}/{totals().allVMs.length} running · {fmtGiB(totals().vmsHost)} GiB host+VMs
                </span>
              </header>
              <Show
                when={totals().allVMs.length > 0}
                fallback={<p class="ls-muted ls-small">No microVMs or containers reported across nodes.</p>}
              >
                <ul class="ls-umem-list">
                  <For each={totals().allVMs}>
                    {(vm) => (
                      <li class="ls-umem-item">
                        <span class="ls-umem-vm">
                          <span class="ls-name ls-strong">{vm.name}</span>
                          <span class="ls-name ls-small ls-muted">{vm.node}</span>
                          <span class="ls-grow" />
                          <Show when={vm.runtime}>
                            <void-tag data-field="umem-vm-runtime">{vm.runtime}</void-tag>
                          </Show>
                          <Show when={vm.ip}>
                            <span class="ls-mono ls-small ls-muted">{vm.ip}</span>
                          </Show>
                        </span>
                        <void-state color={vmStateColor(vm.state)} data-field="umem-vm-state">
                          {vm.state}
                        </void-state>
                      </li>
                    )}
                  </For>
                </ul>
              </Show>
            </section>
          </div>

          <div class="ls-umem-nodes" data-field="umem-nodes" aria-label="Per-node unified memory">
            <For each={nodes()}>
              {(n) => (
                <div class="ls-umem-node-row" data-node={n.name} data-online={n.online ? "true" : "false"}>
                  <div class="ls-umem-node-head">
                    <span class="ls-name ls-strong">{n.name}</span>
                    <Show when={n.ephemeral}>
                      <void-badge color="info" variant="outline">ephemeral</void-badge>
                    </Show>
                    <void-state color={n.online ? "success" : "warning"} data-field="umem-node-state">
                      {n.online ? "online" : "offline"}
                    </void-state>
                    <span class="ls-grow" />
                    <span class="ls-mono ls-small ls-num">
                      <Show when={n.online} fallback={<span>{n.why || "unreachable"}</span>}>
                        {fmtGiB(n.usedGiB)} / {fmtGiB(n.totalGiB)} GiB used ({fmtGiB(n.availableGiB)} GiB free)
                      </Show>
                    </span>
                  </div>
                  <Show when={n.online && n.totalGiB > 0}>
                    <div class="ls-umem-bar ls-umem-bar-sm">
                      <span
                        class="ls-umem-seg ls-umem-seg-inference"
                        style={{ width: widthPct(n.inferenceGiB, n.totalGiB) }}
                      />
                      <Show when={n.buildsGiB > 0}>
                        <span
                          class="ls-umem-seg ls-umem-seg-builds"
                          style={{ width: widthPct(n.buildsGiB, n.totalGiB) }}
                        />
                      </Show>
                      <span
                        class="ls-umem-seg ls-umem-seg-vms"
                        style={{ width: widthPct(n.vmsHostGiB, n.totalGiB) }}
                      />
                      <span
                        class="ls-umem-seg ls-umem-seg-free"
                        style={{ width: widthPct(n.availableGiB, n.totalGiB) }}
                      />
                    </div>
                  </Show>
                </div>
              )}
            </For>
          </div>
        </div>
        </Show>
      </Show>
    </Panel>
  );
}
