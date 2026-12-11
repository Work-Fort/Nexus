import { For, Show, createSignal, onCleanup, onMount } from "solid-js";
import {
  ApiError,
  api,
  type ConsensusStatus,
  type NFSMountStatus,
  type NodeStatusSnapshot,
  type VMItem,
} from "./api";
import { readOnly } from "./store";
import { Empty, Icons, PageHead, Panel } from "./ui";

function isOptionalEndpointMissing(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 404 || err.status === 501 || err.status === 503);
}

export function ClusterVMs() {
  const [node, setNode] = createSignal<NodeStatusSnapshot | null>(null);
  const [consensus, setConsensus] = createSignal<ConsensusStatus | null>(null);
  const [nfs, setNfs] = createSignal<NFSMountStatus[] | null>(null);
  const [vms, setVms] = createSignal<VMItem[] | null>(null);
  const [vmsDisabled, setVmsDisabled] = createSignal(false);
  const [busyAction, setBusyAction] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<{ kind: "info" | "error"; text: string } | null>(null);

  const load = async () => {
    const results = await Promise.allSettled([
      api.nodeStatus(),
      api.consensus(),
      api.nfsStatus(),
      api.vms(),
    ]);
    const [nodeRes, consRes, nfsRes, vmsRes] = results;

    if (nodeRes.status === "fulfilled") {
      setNode(nodeRes.value);
      setConsensus(consRes.status === "fulfilled" ? consRes.value : nodeRes.value.consensus);
    } else if (consRes.status === "fulfilled") {
      setConsensus(consRes.value);
    }

    if (nfsRes.status === "fulfilled") {
      setNfs(nfsRes.value.mounts ?? []);
    } else if (isOptionalEndpointMissing(nfsRes.reason)) {
      setNfs([]);
    }

    if (vmsRes.status === "fulfilled") {
      setVmsDisabled(false);
      setVms(vmsRes.value ?? []);
    } else if (isOptionalEndpointMissing(vmsRes.reason)) {
      setVmsDisabled(true);
      setVms([]);
    }
  };

  onMount(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    onCleanup(() => clearInterval(timer));
  });

  const runAction = async (label: string, fn: () => Promise<unknown>) => {
    setBusyAction(label);
    setNotice(null);
    try {
      await fn();
      await load();
      setNotice({ kind: "info", text: `${label} updated.` });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : `${label} failed.` });
    } finally {
      setBusyAction(null);
    }
  };

  const awayActive = () => node()?.away?.mode === "away";
  const cordoned = () => Boolean(node()?.schedule?.cordoned);

  return (
    <>
      <PageHead crumb="Cluster & VMs" title="Cluster & VMs">
        <Show when={node()}>
          <void-button
            data-action="toggle-away"
            size="sm"
            disabled={readOnly() || busyAction() !== null}
            on:void-click={() =>
              void runAction(awayActive() ? "Come back" : "Away mode", () =>
                awayActive() ? api.nodeBack() : api.nodeAway()
              )
            }
          >
            {awayActive() ? "Come back" : "Go away"}
          </void-button>
          <void-button
            data-action="toggle-cordon"
            size="sm"
            disabled={readOnly() || busyAction() !== null}
            on:void-click={() =>
              void runAction(cordoned() ? "Uncordon" : "Cordon", () => api.nodeCordon(!cordoned()))
            }
          >
            {cordoned() ? "Uncordon" : "Cordon node"}
          </void-button>
        </Show>
      </PageHead>

      <Show when={notice()}>
        {(n) => (
          <void-alert color={n().kind === "error" ? "error" : "info"} data-card="cluster-notice">
            <span>{n().text}</span>
          </void-alert>
        )}
      </Show>

      <Panel
        card="cluster-node"
        title="Node & Consensus"
        meta={
          <Show when={node()}>
            <span class="ls-mono">{node()!.name}</span>
          </Show>
        }
        actions={
          <Show when={node()}>
            <div class="ls-row">
              <Show when={node()!.schedule.ephemeral}>
                <void-badge color="info" variant="outline" data-field="badge-ephemeral">
                  ephemeral
                </void-badge>
              </Show>
              <Show when={awayActive()}>
                <void-badge color="warning" variant="outline" data-field="badge-away">
                  away
                </void-badge>
              </Show>
              <Show when={cordoned()}>
                <void-badge color="warning" variant="filled" data-field="badge-cordoned">
                  cordoned
                </void-badge>
              </Show>
              <Show when={consensus()?.enabled}>
                <void-badge
                  color={consensus()?.leader ? "success" : "default"}
                  variant="outline"
                  data-field="badge-raft"
                >
                  {consensus()?.leader ? "raft leader" : "raft follower"}
                </void-badge>
              </Show>
            </div>
          </Show>
        }
      >
        <Show
          when={node()}
          fallback={<p class="ls-muted ls-pad">Waiting for node governance status from the daemon.</p>}
        >
          {(n) => (
            <dl class="ls-resource-facts" data-field="node-facts">
              <dt>Node role</dt>
              <dd>{n().schedule.ephemeral ? "transient / ephemeral" : "permanent cluster member"}</dd>
              <dt>Scheduling</dt>
              <dd>{n().schedule.cordoned ? (n().schedule.draining ? "cordoned · draining" : "cordoned") : "schedulable"}</dd>
              <dt>Workstation mode</dt>
              <dd>{n().away?.mode === "away" ? `away (${n().away?.borrowed_preemptible_gib ?? 0} GiB preemptible)` : "available for cluster work"}</dd>
              <dt>Consensus</dt>
              <dd class="ls-mono ls-small">
                <Show when={consensus()?.enabled} fallback={<span class="ls-muted">single-node (Raft off)</span>}>
                  term {consensus()!.term ?? 0} · leader {consensus()!.leader_id || (consensus()!.leader ? n().name : "unknown")}
                  <Show when={consensus()!.holding_vip && consensus()!.vip_cidr}>
                    {` · VIP ${consensus()!.vip_cidr}`}
                  </Show>
                </Show>
              </dd>
              <Show when={(n().schedule.taints ?? []).length > 0}>
                <dt>Taints</dt>
                <dd class="ls-mono ls-small">
                  {n().schedule.taints!.map((t) => `${t.key}${t.value ? `=${t.value}` : ""}:${t.effect}`).join(", ")}
                </dd>
              </Show>
              <Show when={(n().rdma_ports ?? []).length > 0}>
                <dt>RDMA links</dt>
                <dd class="ls-mono ls-small">
                  {n().rdma_ports!.map((p) => `${p.ibdev}:${p.port} (${p.state}${p.link_layer ? `, ${p.link_layer}` : ""})`).join(", ")}
                </dd>
              </Show>
            </dl>
          )}
        </Show>
      </Panel>

      <Panel
        card="cluster-nfs"
        title="Shared Storage (NFSv4)"
        count={(nfs() ?? []).length}
        flush={(nfs() ?? []).length > 0}
      >
        <Show
          when={(nfs() ?? []).length > 0}
          fallback={<p class="ls-muted ls-pad">No NFSv4 shared mounts configured on this node.</p>}
        >
          <void-table class="ls-table ls-scroll" data-field="nfs-table">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Mount point</th>
                  <th>Transport</th>
                  <th>Status</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                <For each={nfs() ?? []}>
                  {(m) => (
                    <tr>
                      <td class="ls-mono">{m.name}</td>
                      <td class="ls-mono ls-small">{m.mount_point}</td>
                      <td>
                        <void-badge
                          color={m.active_transport === "rdma" ? "info" : "default"}
                          variant="outline"
                        >
                          {(m.active_transport || "unmounted").toUpperCase()}
                        </void-badge>
                      </td>
                      <td>
                        <span class="ls-state" data-state={m.mounted ? "done" : m.error ? "failed" : "paused"}>
                          <i class="ls-dot" />
                          {m.mounted ? "mounted" : m.error ? m.error : "not mounted"}
                        </span>
                      </td>
                      <td class="ls-mono ls-small ls-muted">{m.source || "—"}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </void-table>
        </Show>
      </Panel>

      <Panel
        card="cluster-vms"
        title="MicroVMs"
        count={(vms() ?? []).length}
        flush={(vms() ?? []).length > 0}
      >
        <Show
          when={!vmsDisabled()}
          fallback={
            <Empty icon={<Icons.idle />} title="VM service is not enabled on this listener.">
              Enable the VM runtime in <span class="ls-mono">config.yaml</span> to manage microVMs alongside scheduler workloads on port 8377.
            </Empty>
          }
        >
          <Show
            when={(vms() ?? []).length > 0}
            fallback={<p class="ls-muted ls-pad">No microVMs defined on this node.</p>}
          >
            <void-table class="ls-table ls-scroll" data-field="vms-table">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>State</th>
                    <th>Runtime</th>
                    <th>IP</th>
                    <th>Image</th>
                    <th>Tags</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={vms() ?? []}>
                    {(vm) => (
                      <tr>
                        <td class="ls-mono">{vm.name}</td>
                        <td>
                          <span
                            class="ls-state"
                            data-state={vm.state === "running" ? "running" : vm.state === "error" ? "failed" : "paused"}
                          >
                            <i class="ls-dot" />
                            {vm.state}
                          </span>
                        </td>
                        <td class="ls-mono ls-small">{vm.runtime || "containerd"}</td>
                        <td class="ls-mono ls-small">{vm.ip || "—"}</td>
                        <td class="ls-mono ls-small ls-muted">{vm.image}</td>
                        <td class="ls-mono ls-small">{vm.tags?.length ? vm.tags.join(", ") : "—"}</td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </void-table>
          </Show>
        </Show>
      </Panel>
    </>
  );
}
