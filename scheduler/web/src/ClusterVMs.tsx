import { For, Show, Loading, createEffect, createMemo, createSignal, lazy, onSettled } from "solid-js";
import {
  ApiError,
  api,
  type ClusterStateSnapshot,
  type ConsensusStatus,
  type DriveItem,
  driveAttachments,
  type NFSMountStatus,
  type NodeStatusSnapshot,
  type VMItem,
  type VMSnapshotItem,
  type VirtualNetworkItem,
} from "./api";
import { markSaved } from "./busy";
import { navigate, readOnly } from "./store";
import { Empty, Icons, PageHead, Panel, RowActions, listen } from "./ui";
import { UnifiedMemoryPanel } from "./UnifiedMemory";
import { DriveSnapshotsPanel } from "./DriveSnapshots";

function isOptionalEndpointMissing(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 404 || err.status === 501 || err.status === 503);
}

function formatLoadError(err: unknown): string {
  if (err instanceof ApiError) {
    return err.status ? `HTTP ${err.status}: ${err.message}` : err.message;
  }
  return err instanceof Error && err.message ? err.message : "Failed to load cluster status.";
}

function formatGiB(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const gib = 1024 * 1024 * 1024;
  if (bytes >= gib) return `${(bytes / gib).toFixed(bytes % gib === 0 ? 0 : 1)} GiB`;
  const mib = 1024 * 1024;
  return `${Math.max(1, Math.round(bytes / mib))} MiB`;
}

// The terminal is a third of the page's code and only the console needs it: it is fetched when
// a console is opened, not before the queue can be painted.
const VMConsoleModal = lazy(() => import("./VMConsoleModal"), { export: "VMConsoleModal" });
const VMLogModal = lazy(() => import("./VMLogModal"), { export: "VMLogModal" });

// The route of each tab, and the tab a route opens.
const tabRoutes: Record<string, string> = { cluster: "#/cluster", vms: "#/vms", drives: "#/drives", nfs: "#/nfs" };
function tabOfRoute(r: string): string {
  if (r === "#/vms" || r.startsWith("#/vms/")) return "vms";
  if (r === "#/drives" || r.startsWith("#/drives/")) return "drives";
  if (r === "#/nfs") return "nfs";
  if (r === "#/cluster") return "cluster";
  return "";
}

export function ClusterVMs(props: { route?: string; focusVMID?: string } = {}) {
  const [activeTab, setActiveTab] = createSignal("cluster");
  // A deep link picks the tab when the route changes (on mount too); clicks on the tabs are left
  // alone until the route changes again.
  createEffect(
    () => props.route ?? "",
    (r) => {
      const tab = tabOfRoute(r);
      if (tab) setActiveTab(tab);
    },
  );
  // A tab click records the tab in the address, unless the route already shows it (a
  // #/vms/<id> link stays as it is while the MicroVMs tab is clicked again).
  const onTabChange = (e: CustomEvent<{ value: string }>) => {
    const tab = e.detail?.value;
    if (typeof tab !== "string" || !(tab in tabRoutes)) return; // a control inside a tab
    setActiveTab(tab);
    if (tabOfRoute(props.route ?? "") !== tab) navigate(tabRoutes[tab]);
  };
  const [node, setNode] = createSignal<NodeStatusSnapshot | null>(null);
  const [consensus, setConsensus] = createSignal<ConsensusStatus | null>(null);
  const [clusterState, setClusterState] = createSignal<ClusterStateSnapshot | null>(null);
  const [nfs, setNfs] = createSignal<NFSMountStatus[] | null>(null);
  const [vms, setVms] = createSignal<VMItem[] | null>(null);
  const [drives, setDrives] = createSignal<DriveItem[] | null>(null);
  // which drives have their actions open on a narrow screen, by drive id: the rows are made anew with each load
  const [openDriveActions, setOpenDriveActions] = createSignal<Record<string, boolean>>({});
  const [networks, setNetworks] = createSignal<VirtualNetworkItem[]>([]);
  const [vmsDisabled, setVmsDisabled] = createSignal(false);
  const [canConsole, setCanConsole] = createSignal(false);
  const [consoleVM, setConsoleVM] = createSignal<VMItem | null>(null);
  const [logVM, setLogVM] = createSignal<VMItem | null>(null);
  // The VM whose Interrupt button was clicked, waiting for the confirm dialog.
  const [interruptAsk, setInterruptAsk] = createSignal<VMItem | null>(null);
  // The held VM whose Release (resume = false) or Resume (resume = true) was clicked, waiting for confirmation.
  const [releaseAsk, setReleaseAsk] = createSignal<{ vm: VMItem; resume: boolean } | null>(null);
  const [busyAction, setBusyAction] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<{ kind: "info" | "error"; text: string } | null>(null);
  const [loadError, setLoadError] = createSignal<string | null>(null);

  // Add cluster member form state.
  const [memberID, setMemberID] = createSignal("");
  const [memberAddr, setMemberAddr] = createSignal("");
  const [memberRole, setMemberRole] = createSignal<"voter" | "witness" | "non_voter">("voter");

  // Create VM form state.
  const [showCreateVM, setShowCreateVM] = createSignal(false);
  const [vmName, setVmName] = createSignal("");
  const [vmImage, setVmImage] = createSignal("docker.io/library/alpine:latest");
  const [vmRuntime, setVmRuntime] = createSignal("");
  const [vmNetworkID, setVmNetworkID] = createSignal("");
  const [vmRootSize, setVmRootSize] = createSignal("");
  const [vmRestartPolicy, setVmRestartPolicy] = createSignal("none");
  const [vmTags, setVmTags] = createSignal("");
  const [vmInit, setVmInit] = createSignal(false);

  // Snapshots sub-panel state.
  const [snapVMID, setSnapVMID] = createSignal<string | null>(null);
  const [snapshots, setSnapshots] = createSignal<VMSnapshotItem[]>([]);
  const [newSnapName, setNewSnapName] = createSignal("");

  // Create / attach / clone drive form state.
  const [showCreateDrive, setShowCreateDrive] = createSignal(false);
  const [driveName, setDriveName] = createSignal("");
  const [driveSize, setDriveSize] = createSignal("1G");
  const [driveMountPath, setDriveMountPath] = createSignal("/data");
  const [attachTargets, setAttachTargets] = createSignal<Record<string, string>>({});
  const [attachReadOnly, setAttachReadOnly] = createSignal<Record<string, boolean>>({});
  const attachedVMName = (id: string) => (vms() ?? []).find((vm) => vm.id === id)?.name ?? id;
  const [cloneSource, setCloneSource] = createSignal<string | null>(null);
  const [cloneName, setCloneName] = createSignal("");
  // The drive whose snapshots are shown (#/drives/<id> opens it).
  const [snapDriveID, setSnapDriveID] = createSignal<string | null>(null);
  const [canSnapshotAdmin, setCanSnapshotAdmin] = createSignal(false);
  createEffect(
    () => props.route ?? "",
    (r) => {
      if (r.startsWith("#/drives/")) setSnapDriveID(decodeURIComponent(r.slice("#/drives/".length)) || null);
    },
  );
  const snapDrive = () => (drives() ?? []).find((d) => d.id === snapDriveID() || d.name === snapDriveID());
  const toggleDriveSnapshots = (id: string) => {
    const open = snapDriveID() !== id;
    setSnapDriveID(open ? id : null);
    navigate(open ? `#/drives/${encodeURIComponent(id)}` : "#/drives");
  };

  let vmEndpointsMissing = false;
  const load = async () => {
    const [nodeRes, consRes, stateRes, nfsRes, vmsRes, drivesRes, netsRes, authRes] = await Promise.allSettled([
      api.nodeStatus(),
      api.consensus(),
      api.clusterState(),
      api.nfsStatus(),
      vmEndpointsMissing ? Promise.resolve([] as VMItem[]) : api.vms(),
      vmEndpointsMissing ? Promise.resolve([] as DriveItem[]) : api.drives(),
      vmEndpointsMissing ? Promise.resolve([] as VirtualNetworkItem[]) : api.networks(),
      api.authMe(),
    ]);

    if (
      !vmEndpointsMissing &&
      vmsRes.status === "rejected" &&
      isOptionalEndpointMissing(vmsRes.reason) &&
      drivesRes.status === "rejected" &&
      isOptionalEndpointMissing(drivesRes.reason)
    ) {
      vmEndpointsMissing = true;
    }

    if (nodeRes.status === "fulfilled") {
      setNode(nodeRes.value);
      setConsensus(consRes.status === "fulfilled" ? consRes.value : nodeRes.value.consensus);
    } else if (consRes.status === "fulfilled") {
      setConsensus(consRes.value);
    }

    if (stateRes.status === "fulfilled") {
      setClusterState(stateRes.value);
    }

    if (nodeRes.status === "fulfilled" || stateRes.status === "fulfilled" || vmsRes.status === "fulfilled") {
      setLoadError(null);
    } else {
      const firstErr =
        nodeRes.status === "rejected" && !isOptionalEndpointMissing(nodeRes.reason)
          ? nodeRes.reason
          : stateRes.status === "rejected"
            ? stateRes.reason
            : vmsRes.status === "rejected"
              ? vmsRes.reason
              : null;
      if (firstErr) setLoadError(formatLoadError(firstErr));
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

    if (drivesRes.status === "fulfilled") {
      setDrives(drivesRes.value ?? []);
    } else if (isOptionalEndpointMissing(drivesRes.reason)) {
      setDrives([]);
    }

    if (netsRes.status === "fulfilled") {
      setNetworks(netsRes.value ?? []);
    }

    if (authRes.status === "fulfilled") {
      setCanConsole(Boolean(authRes.value?.can_console));
      setCanSnapshotAdmin(Boolean(authRes.value?.can_snapshot_admin));
    } else if (authRes.reason instanceof ApiError) {
      if (authRes.reason.status === 404 || authRes.reason.status === 501) {
        setCanConsole(true);
        setCanSnapshotAdmin(true);
      } else if (authRes.reason.status === 401 || authRes.reason.status === 403) {
        setCanConsole(false);
        setCanSnapshotAdmin(false);
      }
    }

    if (snapVMID()) {
      try {
        const list = await api.vmSnapshots(snapVMID()!);
        setSnapshots(list ?? []);
      } catch {
        /* VM may have been deleted */
      }
    }
  };

  onSettled(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => clearInterval(timer);
  });

  const runAction = async (label: string, fn: () => Promise<unknown>) => {
    setBusyAction(label);
    setNotice(null);
    try {
      await fn();
      await load();
      setNotice({ kind: "info", text: `${label} succeeded.` });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : `${label} failed.` });
    } finally {
      setBusyAction(null);
    }
  };

  const openSnapshots = async (vmID: string) => {
    if (snapVMID() === vmID) {
      setSnapVMID(null);
      return;
    }
    setSnapVMID(vmID);
    try {
      const list = await api.vmSnapshots(vmID);
      setSnapshots(list ?? []);
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : "Failed to load snapshots." });
    }
  };

  const lending = () => node()?.lend?.mode === "lending";
  const cordoned = () => Boolean(node()?.schedule?.cordoned);
  const netNameByID = (id?: string) => {
    if (!id) return "default";
    return networks().find((n) => n.id === id)?.name || id;
  };
  const snapVM = () => (vms() ?? []).find((v) => v.id === snapVMID());

  // The VM a #/vms/<id> link points at: by id, or by name when no id matches.
  const focusID = () => props.focusVMID ?? "";
  const focusedVM = createMemo(() => {
    const want = focusID();
    if (!want) return undefined;
    const list = vms() ?? [];
    return list.find((v) => v.id === want) ?? list.find((v) => v.name === want);
  });
  const vmNotFound = () => focusID() !== "" && vms() !== null && !vmsDisabled() && !focusedVM();
  // Scroll the focused row into view once per focus target, when its tab is shown.
  let vmRows: HTMLTableSectionElement | undefined;
  let scrolledTo = "";
  createEffect(
    () => [focusID(), focusedVM()?.id ?? "", activeTab()] as const,
    ([want, id, tab]) => {
      if (!want) scrolledTo = "";
      if (!want || !id || tab !== "vms" || scrolledTo === want) return;
      scrolledTo = want;
      requestAnimationFrame(() => {
        const row = vmRows?.querySelector<HTMLElement>(`tr[data-vm-id="${CSS.escape(id)}"]`);
        row?.scrollIntoView({ block: "nearest" });
      });
    },
  );

  return (
    <>
      <PageHead crumb="Cluster & VMs" title="Cluster & VMs">
        <Show when={node()}>
          <void-button
            class="ls-write"
            data-action="toggle-lend"
            size="sm"
            title={
              lending()
                ? "Cancel the preemptible jobs using lent memory and restore the desktop reserve. Ordinary jobs keep running."
                : "Lend part of the desktop memory reserve to preemptible jobs. To keep jobs off this node, use Cordon."
            }
            disabled={readOnly() || busyAction() !== null}
            ref={listen("void-click", () =>
              void runAction(lending() ? "Reclaim memory" : "Lend memory", () =>
                lending() ? api.nodeReclaim() : api.nodeLend()
              )
            )}
          >
            {lending() ? "Reclaim memory" : "Lend memory"}
          </void-button>
          <void-button
            class="ls-write"
            data-action="toggle-cordon"
            size="sm"
            disabled={readOnly() || busyAction() !== null}
            ref={listen("void-click", () =>
              void runAction(cordoned() ? "Uncordon" : "Cordon", () => api.nodeCordon(!cordoned()))
            )}
          >
            {cordoned() ? "Uncordon" : "Cordon node"}
          </void-button>
          <void-button
            class="ls-write"
            data-action="drain-node"
            size="sm"
            disabled={readOnly() || busyAction() !== null}
            ref={listen("void-click", () => void runAction("Drain node", () => api.nodeDrain()))}
          >
            Drain node
          </void-button>
        </Show>
      </PageHead>

      <Show when={loadError()}>
        {(msg) => (
          <void-alert color="error" data-card="cluster-load-error">
            <void-alert-description>
              <span class="ls-row">
                <span>{msg()}</span>
                <span class="ls-grow" />
                <void-button size="sm" data-action="retry-cluster" ref={listen("void-click", () => void load())}>
                  Retry
                </void-button>
              </span>
            </void-alert-description>
          </void-alert>
        )}
      </Show>

      <Show when={notice()}>
        {(n) => (
          <void-alert color={n().kind === "error" ? "error" : "info"} data-card="cluster-notice">
            <void-alert-description>{n().text}</void-alert-description>
          </void-alert>
        )}
      </Show>

      <void-tabs
        value={activeTab()}
        ref={listen("void-change", onTabChange)}
      >
        <void-tabs-list>
          <void-tabs-trigger value="cluster">Cluster & Consensus</void-tabs-trigger>
          <void-tabs-trigger value="vms">MicroVMs ({(vms() ?? []).length})</void-tabs-trigger>
          <void-tabs-trigger value="drives">Drives ({(drives() ?? []).length})</void-tabs-trigger>
          <void-tabs-trigger value="nfs">Storage (NFS) ({(nfs() ?? []).length})</void-tabs-trigger>
        </void-tabs-list>

        <void-tabs-content value="cluster">
          <div class="ls-stack">
            <UnifiedMemoryPanel clusterState={clusterState()} />
            <Panel
              card="cluster-node"
              title="Node & Consensus"
              meta={<Show when={node()}><span class="ls-mono">{node()!.name}</span></Show>}
              actions={
                <Show when={node()}>
                  <div class="ls-row">
                    <Show when={node()!.schedule.ephemeral}>
                      <void-badge color="info" variant="outline" data-field="badge-ephemeral">
                        ephemeral
                      </void-badge>
                    </Show>
                    <Show when={lending()}>
                      <void-badge color="warning" variant="outline" data-field="badge-lending">
                        lending memory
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
                    <dt>Desktop memory</dt>
                    <dd>{lending() ? `lending (${n().lend?.borrowed_preemptible_gib ?? 0} GiB to preemptible jobs)` : "reserved for the desktop"}</dd>
                    <dt>Consensus</dt>
                    <dd class="ls-mono ls-small">
                      <Show when={consensus()?.enabled} fallback={<span class="ls-muted">single-node (Raft off)</span>}>
                        term {consensus()!.term ?? 0} · commit {consensus()!.commit_index ?? 0} · leader{" "}
                        {consensus()!.leader_id || (consensus()!.leader ? n().name : "unknown")}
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
              card="cluster-members"
              title="Cluster Quorum & Members"
              count={(clusterState()?.nodes ?? []).length}
              flush={(clusterState()?.nodes ?? []).length > 0}
            >
              <Show
                when={(clusterState()?.nodes ?? []).length > 0}
                fallback={<p class="ls-muted ls-pad">No replicated cluster members recorded yet.</p>}
              >
                <void-table class="ls-table ls-scroll" data-field="members-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Node ID</th>
                        <th>Raft ID</th>
                        <th>Role</th>
                        <th>Address</th>
                        <th>Status</th>
                        <th class="ls-write">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={clusterState()?.nodes ?? []}>
                        {(m) => (
                          <tr>
                            <td class="ls-mono">{m.id}</td>
                            <td class="ls-num">{m.raft_id ?? "—"}</td>
                            <td>
                              <void-badge
                                color={m.role === "voter" ? "success" : m.role === "witness" ? "info" : "default"}
                                variant="outline"
                              >
                                {m.role}
                              </void-badge>
                            </td>
                            <td class="ls-mono ls-small">{m.addr || "—"}</td>
                            <td class="ls-small">
                              {m.cordoned ? (m.draining ? "cordoned · draining" : "cordoned") : m.ephemeral ? "ephemeral" : "ready"}
                            </td>
                            <td class="ls-write">
                              <void-button
                                size="sm"
                                disabled={busyAction() !== null}
                                ref={listen("void-click", () =>
                                  void runAction(`Remove member ${m.id}`, () => api.removeClusterMember(m.id))
                                )}
                              >
                                Remove
                              </void-button>
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </void-table>
              </Show>

              <Show when={consensus()?.enabled && !readOnly()}>
                <form
                  class="ls-form-grid ls-pad ls-write"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const form = e.currentTarget;
                    void runAction(`Add member ${memberID().trim()}`, async () => {
                      await api.addClusterMember({
                        id: memberID().trim(),
                        addr: memberAddr().trim(),
                        role: memberRole(),
                      });
                      setMemberID("");
                      setMemberAddr("");
                      markSaved(form); // the role stays chosen
                    });
                  }}
                >
                  <label class="ls-form-field">
                    <span class="ls-label">Node ID</span>
                    <input type="text" required placeholder="node-3" value={memberID()} onInput={(e) => setMemberID(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Address</span>
                    <input type="text" required placeholder="https://10.0.0.3:8377" value={memberAddr()} onInput={(e) => setMemberAddr(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Role</span>
                    <select value={memberRole()} onChange={(e) => setMemberRole(e.currentTarget.value as "voter" | "witness" | "non_voter")}>
                      <option value="voter">voter</option>
                      <option value="witness">witness</option>
                      <option value="non_voter">non_voter</option>
                    </select>
                  </label>
                  <div class="ls-actions-inline">
                    <void-button type="submit" size="sm" variant="filled" disabled={busyAction() !== null}>
                      Add member
                    </void-button>
                  </div>
                </form>
              </Show>
            </Panel>
          </div>
        </void-tabs-content>

        <void-tabs-content value="vms">
          <div class="ls-stack">
            <Panel
              card="cluster-vms"
              title="MicroVMs"
              count={(vms() ?? []).length}
              flush={(vms() ?? []).length > 0 && !showCreateVM()}
              actions={
                <Show when={!vmsDisabled()}>
                  <void-button
                    class="ls-write"
                    size="sm"
                    variant="filled"
                    disabled={readOnly() || busyAction() !== null}
                    ref={listen("void-click", () => setShowCreateVM((v) => !v))}
                  >
                    {showCreateVM() ? "Close form" : "New VM"}
                  </void-button>
                </Show>
              }
            >
              <Show when={showCreateVM()}>
                <form
                  class="ls-form-grid ls-pad ls-subpanel ls-write"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const tags = vmTags()
                      .split(",")
                      .map((t) => t.trim())
                      .filter(Boolean);
                    void runAction(`Create VM ${vmName().trim()}`, async () => {
                      await api.createVM({
                        name: vmName().trim(),
                        image: vmImage().trim() || undefined,
                        runtime: vmRuntime().trim() || undefined,
                        network_id: vmNetworkID().trim() || undefined,
                        root_size: vmRootSize().trim() || undefined,
                        restart_policy: vmRestartPolicy(),
                        init: vmInit(),
                        tags: tags.length ? tags : undefined,
                      });
                      setVmName("");
                      setVmTags("");
                      setShowCreateVM(false);
                    });
                  }}
                >
                  <label class="ls-form-field">
                    <span class="ls-label">Name</span>
                    <input type="text" required placeholder="worker-1" value={vmName()} onInput={(e) => setVmName(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">OCI Image</span>
                    <input type="text" value={vmImage()} onInput={(e) => setVmImage(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Runtime (optional)</span>
                    <input type="text" placeholder="default (runc / kata)" value={vmRuntime()} onInput={(e) => setVmRuntime(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Virtual Network</span>
                    <select value={vmNetworkID()} onChange={(e) => setVmNetworkID(e.currentTarget.value)}>
                      <option value="">Default CNI bridge</option>
                      <For each={networks()}>
                        {(net) => (
                          <option value={net.id}>
                            {net.name} ({net.cidr})
                          </option>
                        )}
                      </For>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Root Size (optional)</span>
                    <input type="text" placeholder="2G" value={vmRootSize()} onInput={(e) => setVmRootSize(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Restart Policy</span>
                    <select value={vmRestartPolicy()} onChange={(e) => setVmRestartPolicy(e.currentTarget.value)}>
                      <option value="none">none</option>
                      <option value="on-boot">on-boot</option>
                      <option value="always">always</option>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Tags</span>
                    <input type="text" placeholder="agent, prod" value={vmTags()} onInput={(e) => setVmTags(e.currentTarget.value)} />
                  </label>
                  <label class="ls-inline">
                    <void-switch
                      checked={vmInit()}
                      color="info"
                      ref={listen("void-change", (e: CustomEvent<{ checked: boolean }>) => setVmInit(e.detail.checked))}
                    >
                      Provision init script
                    </void-switch>
                  </label>
                  <div class="ls-actions-inline">
                    <void-button type="submit" size="sm" variant="filled" disabled={busyAction() !== null}>
                      Create VM
                    </void-button>
                  </div>
                </form>
              </Show>

              <Show when={vmNotFound()}>
                <void-alert color="info" data-card="vm-not-found">
                  <void-alert-description>
                    <span class="ls-row">
                      <span>
                        No microVM <span class="ls-mono">{focusID()}</span> on this node: it may have been deleted or live on another machine.
                      </span>
                      <span class="ls-grow" />
                      <void-button size="sm" data-action="clear-vm-focus" ref={listen("void-click", () => navigate("#/vms"))}>
                        Show all VMs
                      </void-button>
                    </span>
                  </void-alert-description>
                </void-alert>
              </Show>

              <Show
                when={!vmsDisabled()}
                fallback={
                  <Empty icon={<Icons.idle />} title="VM service is not enabled on this listener.">
                    Enable <span class="ls-mono">vm-enabled: true</span> in <span class="ls-mono">config.yaml</span> to manage microVMs alongside scheduler workloads on port 8377.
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
                          <th>Node</th>
                          <th>Network</th>
                          <th>State</th>
                          <th>IP</th>
                          <th>Image</th>
                          <th class="ls-write">Actions</th>
                        </tr>
                      </thead>
                      <tbody ref={(el) => (vmRows = el)}>
                        <For each={vms() ?? []}>
                          {(vm) => (
                            <tr data-vm-id={vm.id} data-focused={focusedVM()?.id === vm.id ? "true" : undefined}>
                              <td class="ls-mono">{vm.name}</td>
                              <td class="ls-mono ls-small">{vm.node_id || "local"}</td>
                              <td class="ls-mono ls-small">{netNameByID(vm.network_id)}</td>
                              <td>
                                <span
                                  class="ls-state"
                                  data-state={vm.state === "running" ? "running" : vm.state === "error" ? "failed" : "paused"}
                                >
                                  <i class="ls-dot" />
                                  {vm.state}
                                </span>
                                <Show when={vm.held}>
                                  {" "}
                                  <void-badge size="sm" color="error" data-field="vm-held">
                                    held
                                  </void-badge>
                                </Show>
                              </td>
                              <td class="ls-mono ls-small">{vm.ip || "—"}</td>
                              <td class="ls-mono ls-small ls-muted">{vm.image}</td>
                              <td class="ls-write">
                                <div class="ls-actions-inline">
                                  <Show when={vm.state === "running"}>
                                    <void-button
                                      size="sm"
                                      variant="filled"
                                      color="error"
                                      data-action="interrupt-vm"
                                      disabled={busyAction() !== null}
                                      ref={listen("void-click", () => setInterruptAsk(vm))}
                                    >
                                      Interrupt
                                    </void-button>
                                  </Show>
                                  <Show when={vm.state === "paused"}>
                                    <void-button
                                      size="sm"
                                      variant="filled"
                                      data-action="resume-vm"
                                      disabled={busyAction() !== null}
                                      title={vm.held ? "Continue the interrupted command" : undefined}
                                      ref={listen("void-click", () =>
                                        // A held VM is resumed by releasing its hold with resume, after confirmation.
                                        vm.held
                                          ? setReleaseAsk({ vm, resume: true })
                                          : void runAction(`Resume ${vm.name}`, () => api.resumeVM(vm.id)),
                                      )}
                                    >
                                      Resume
                                    </void-button>
                                  </Show>
                                  <Show when={vm.held}>
                                    <void-button
                                      size="sm"
                                      variant="outline"
                                      data-action="release-vm"
                                      disabled={busyAction() !== null}
                                      title={vm.state === "paused" ? "Stop the VM and release its hold" : "Release the hold"}
                                      ref={listen("void-click", () => setReleaseAsk({ vm, resume: false }))}
                                    >
                                      Release
                                    </void-button>
                                  </Show>
                                  <Show
                                    when={vm.state === "running" || vm.state === "paused"}
                                    fallback={
                                      <void-button
                                        size="sm"
                                        disabled={busyAction() !== null || vm.held}
                                        title={vm.held ? "Release the hold to start this VM" : undefined}
                                        ref={listen("void-click", () => void runAction(`Start ${vm.name}`, () => api.startVM(vm.id)))}
                                      >
                                        Start
                                      </void-button>
                                    }
                                  >
                                    <void-button
                                      size="sm"
                                      data-action="stop-vm"
                                      disabled={busyAction() !== null}
                                      ref={listen("void-click", () => void runAction(`Stop ${vm.name}`, () => api.stopVM(vm.id)))}
                                    >
                                      Stop
                                    </void-button>
                                    <Show when={!readOnly() && canConsole() && vm.state === "running"}>
                                      <void-button
                                        size="sm"
                                        variant="outline"
                                        disabled={busyAction() !== null}
                                        ref={listen("void-click", () => setConsoleVM(vm))}
                                      >
                                        Console
                                      </void-button>
                                    </Show>
                                  </Show>
                                  <void-button size="sm" variant="outline" data-action="vm-logs" ref={listen("void-click", () => setLogVM(vm))}>
                                    Logs
                                  </void-button>
                                  <void-button size="sm" ref={listen("void-click", () => void openSnapshots(vm.id))}>
                                    Snapshots
                                  </void-button>
                                  <void-button
                                    size="sm"
                                    disabled={busyAction() !== null}
                                    ref={listen("void-click", () => void runAction(`Delete ${vm.name}`, () => api.deleteVM(vm.id)))}
                                  >
                                    Delete
                                  </void-button>
                                </div>
                              </td>
                            </tr>
                          )}
                        </For>
                      </tbody>
                    </table>
                  </void-table>
                </Show>
              </Show>
            </Panel>

            <Show when={snapVM()}>
              {(vm) => (
                <Panel
                  card="vm-snapshots"
                  title={`Snapshots · ${vm().name}`}
                  count={snapshots().length}
                  actions={
                    <void-button size="sm" ref={listen("void-click", () => setSnapVMID(null))}>
                      Close
                    </void-button>
                  }
                >
                  <div class="ls-pad ls-stack">
                    <form
                      class="ls-actions-inline ls-write"
                      onSubmit={(e) => {
                        e.preventDefault();
                        void runAction(`Create snapshot ${newSnapName().trim()}`, async () => {
                          await api.createVMSnapshot(vm().id, newSnapName().trim());
                          setNewSnapName("");
                        });
                      }}
                    >
                      <input
                        type="text"
                        required
                        placeholder="before-upgrade"
                        value={newSnapName()}
                        onInput={(e) => setNewSnapName(e.currentTarget.value)}
                      />
                      <void-button type="submit" size="sm" variant="filled" disabled={busyAction() !== null}>
                        Take snapshot
                      </void-button>
                    </form>

                    <Show when={snapshots().length > 0} fallback={<p class="ls-muted">No snapshots for {vm().name}.</p>}>
                      <void-table class="ls-table ls-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>Name</th>
                              <th>Created</th>
                              <th class="ls-write">Actions</th>
                            </tr>
                          </thead>
                          <tbody>
                            <For each={snapshots()}>
                              {(s) => (
                                <tr>
                                  <td class="ls-mono">{s.name}</td>
                                  <td class="ls-mono ls-small">{s.created_at}</td>
                                  <td class="ls-write">
                                    <div class="ls-actions-inline">
                                      <void-button
                                        size="sm"
                                        disabled={vm().state === "running" || busyAction() !== null}
                                        ref={listen("void-click", () =>
                                          void runAction(`Restore ${s.name}`, () => api.restoreVMSnapshot(vm().id, s.name))
                                        )}
                                      >
                                        Restore
                                      </void-button>
                                      <void-button
                                        size="sm"
                                        disabled={busyAction() !== null}
                                        ref={listen("void-click", () =>
                                          void runAction(`Delete ${s.name}`, () => api.deleteVMSnapshot(vm().id, s.name))
                                        )}
                                      >
                                        Delete
                                      </void-button>
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      </void-table>
                    </Show>
                  </div>
                </Panel>
              )}
            </Show>
          </div>
        </void-tabs-content>

        <void-tabs-content value="drives">
          <Panel
            card="cluster-drives"
            title="Persistent Drives"
            count={(drives() ?? []).length}
            flush={(drives() ?? []).length > 0 && !showCreateDrive()}
            actions={
              <Show when={!vmsDisabled()}>
                <void-button
                  class="ls-write"
                  size="sm"
                  variant="filled"
                  disabled={readOnly() || busyAction() !== null}
                  ref={listen("void-click", () => setShowCreateDrive((v) => !v))}
                >
                  {showCreateDrive() ? "Close form" : "New drive"}
                </void-button>
              </Show>
            }
          >
            <Show when={showCreateDrive()}>
              <form
                class="ls-form-grid ls-pad ls-subpanel ls-write"
                onSubmit={(e) => {
                  e.preventDefault();
                  void runAction(`Create drive ${driveName().trim()}`, async () => {
                    await api.createDrive({
                      name: driveName().trim(),
                      size: driveSize().trim(),
                      mount_path: driveMountPath().trim(),
                    });
                    setDriveName("");
                    setShowCreateDrive(false);
                  });
                }}
              >
                <label class="ls-form-field">
                  <span class="ls-label">Name</span>
                  <input type="text" required placeholder="workspace-vol" value={driveName()} onInput={(e) => setDriveName(e.currentTarget.value)} />
                </label>
                <label class="ls-form-field">
                  <span class="ls-label">Size</span>
                  <input type="text" required placeholder="10G" value={driveSize()} onInput={(e) => setDriveSize(e.currentTarget.value)} />
                </label>
                <label class="ls-form-field">
                  <span class="ls-label">Mount Path</span>
                  <input type="text" required placeholder="/data" value={driveMountPath()} onInput={(e) => setDriveMountPath(e.currentTarget.value)} />
                </label>
                <div class="ls-actions-inline">
                  <void-button type="submit" size="sm" variant="filled" disabled={busyAction() !== null}>
                    Create drive
                  </void-button>
                </div>
              </form>
            </Show>

            <Show
              when={(drives() ?? []).length > 0}
              fallback={<p class="ls-muted ls-pad">No persistent drives configured on this node.</p>}
            >
              <void-table class="ls-table ls-scroll ls-cards" data-field="drives-table">
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Node</th>
                      <th>Size</th>
                      <th>Mount Path</th>
                      <th>Attached VMs</th>
                      <th>Snapshots</th>
                      <th class="ls-write">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    <For each={drives() ?? []}>
                      {(d) => (
                        <tr>
                          <td class="ls-mono ls-card-title">{d.name}</td>
                          <td class="ls-mono ls-small ls-card-half" data-label="Node">{d.node_id || "local"}</td>
                          <td class="ls-mono ls-small ls-card-half" data-label="Size">{formatGiB(d.size_bytes)}</td>
                          <td class="ls-mono ls-small" data-label="Mount path">{d.mount_path}</td>
                          <td class="ls-mono ls-small" data-label="Attached" data-field="drive-attachments">
                            <Show when={driveAttachments(d).length > 0} fallback="unattached">
                              <div>
                                <For each={driveAttachments(d)}>
                                  {(a) => (
                                    <div>
                                      {attachedVMName(a.vm_id)} <span class="ls-muted">{a.read_only ? "ro" : "rw"}</span>
                                    </div>
                                  )}
                                </For>
                              </div>
                            </Show>
                          </td>
                          <td class="ls-small" data-label="Snapshots" data-field="drive-snapshots">
                            <div class="ls-actions-inline">
                              <void-button
                                size="sm"
                                variant={snapDriveID() === d.id ? "filled" : undefined}
                                aria-label={`Snapshots of ${d.name}`}
                                ref={listen("void-click", () => toggleDriveSnapshots(d.id))}
                              >
                                {d.snapshot_count ?? 0}
                              </void-button>
                              <Show when={d.snapshot_space_full}>
                                <void-badge size="sm" color="error" variant="outline" title="Snapshot space full: writes to the drive fail">
                                  space full
                                </void-badge>
                              </Show>
                            </div>
                          </td>
                          {/* the rows are made anew with each load, so the draft is marked here and not read from its fields */}
                          <td
                            class="ls-write ls-rowactions-cell"
                            data-busy-ignore
                            data-unsaved={
                              attachTargets()[d.id] || attachReadOnly()[d.id] !== undefined || (cloneSource() === d.id && cloneName() !== `${d.name}-clone`) ? "true" : undefined
                            }
                          >
                            <RowActions
                              label={`Actions for ${d.name}`}
                              open={!!openDriveActions()[d.id]}
                              onToggle={(open) => setOpenDriveActions({ ...openDriveActions(), [d.id]: open })}
                            >
                              <div class="ls-actions-inline">
                                <select
                                  aria-label={`Attach ${d.name} to VM`}
                                  value={attachTargets()[d.id] ?? ""}
                                  onChange={(e) => setAttachTargets({ ...attachTargets(), [d.id]: e.currentTarget.value })}
                                >
                                  <option value="">Attach to VM…</option>
                                  <For each={(vms() ?? []).filter((vm) => !driveAttachments(d).some((a) => a.vm_id === vm.id))}>
                                    {(vm) => <option value={vm.id}>{vm.name}</option>}
                                  </For>
                                </select>
                                <label class="ls-small">
                                  <input
                                    type="checkbox"
                                    aria-label={`Attach ${d.name} read-only`}
                                    checked={attachReadOnly()[d.id] ?? driveAttachments(d).some((a) => !a.read_only)}
                                    onChange={(e) => setAttachReadOnly({ ...attachReadOnly(), [d.id]: e.currentTarget.checked })}
                                  />{" "}
                                  read-only
                                </label>
                                <void-button
                                  size="sm"
                                  disabled={!attachTargets()[d.id] || busyAction() !== null}
                                  ref={listen("void-click", () =>
                                    void runAction(`Attach ${d.name}`, async () => {
                                      const ro = attachReadOnly()[d.id] ?? driveAttachments(d).some((a) => !a.read_only);
                                      await api.attachDrive(d.id, attachTargets()[d.id], ro);
                                      setAttachTargets({ ...attachTargets(), [d.id]: "" });
                                      const { [d.id]: _, ...rest } = attachReadOnly();
                                      setAttachReadOnly(rest);
                                    })
                                  )}
                                >
                                  Attach
                                </void-button>
                                <For each={driveAttachments(d)}>
                                  {(a) => (
                                    <void-button
                                      size="sm"
                                      disabled={busyAction() !== null}
                                      ref={listen("void-click", () =>
                                        void runAction(`Detach ${d.name} from ${attachedVMName(a.vm_id)}`, () => api.detachDrive(d.id, a.vm_id))
                                      )}
                                    >
                                      {driveAttachments(d).length > 1 ? `Detach ${attachedVMName(a.vm_id)}` : "Detach"}
                                    </void-button>
                                  )}
                                </For>
                                <Show
                                  when={cloneSource() === d.id}
                                  fallback={
                                    <void-button
                                      size="sm"
                                      disabled={busyAction() !== null}
                                      ref={listen("void-click", () => {
                                        setCloneSource(d.id);
                                        setCloneName(`${d.name}-clone`);
                                      })}
                                    >
                                      Clone
                                    </void-button>
                                  }
                                >
                                  <input
                                    type="text"
                                    value={cloneName()}
                                    onInput={(e) => setCloneName(e.currentTarget.value)}
                                  />
                                  <void-button
                                    size="sm"
                                    variant="filled"
                                    disabled={!cloneName().trim() || busyAction() !== null}
                                    ref={listen("void-click", () =>
                                      void runAction(`Clone ${d.name}`, async () => {
                                        await api.cloneDrive({
                                          source_volume_ref: d.id,
                                          name: cloneName().trim(),
                                        });
                                        setCloneSource(null);
                                      })
                                    )}
                                  >
                                    Save clone
                                  </void-button>
                                </Show>
                                <void-button
                                  size="sm"
                                  disabled={driveAttachments(d).length > 0 || busyAction() !== null}
                                  ref={listen("void-click", () => void runAction(`Delete ${d.name}`, () => api.deleteDrive(d.id)))}
                                >
                                  Delete
                                </void-button>
                              </div>
                            </RowActions>
                          </td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
              </void-table>
            </Show>
          </Panel>

          <Show when={snapDrive()}>
            {(d) => (
              <DriveSnapshotsPanel
                drive={d()}
                canWrite={!readOnly()}
                canAdmin={canSnapshotAdmin()}
                busy={busyAction() !== null}
                driveName={(id) => (drives() ?? []).find((x) => x.id === id)?.name ?? id}
                run={runAction}
                onClose={() => toggleDriveSnapshots(d().id)}
              />
            )}
          </Show>
        </void-tabs-content>

        <void-tabs-content value="nfs">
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
                      <th class="ls-write">Actions</th>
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
                          <td class="ls-write">
                            <Show
                              when={m.mounted}
                              fallback={
                                <void-button
                                  size="sm"
                                  disabled={busyAction() !== null}
                                  ref={listen("void-click", () => void runAction(`Mount ${m.name}`, () => api.nfsMount(m.name)))}
                                >
                                  Mount
                                </void-button>
                              }
                            >
                              <void-button
                                size="sm"
                                disabled={busyAction() !== null}
                                ref={listen("void-click", () =>
                                  void runAction(`Unmount ${m.name}`, () => api.nfsUnmount(m.name))
                                )}
                              >
                                Unmount
                              </void-button>
                            </Show>
                          </td>
                        </tr>
                      )}
                    </For>
                  </tbody>
                </table>
              </void-table>
            </Show>
          </Panel>
        </void-tabs-content>
      </void-tabs>

      <Show when={interruptAsk()}>
        {(vm) => (
          <void-dialog open size="sm" data-card="vm-interrupt-confirm" ref={listen("void-close", () => setInterruptAsk(null))}>
            <void-dialog-title>Interrupt {vm().name}?</void-dialog-title>
            <void-dialog-body>
              <div class="ls-stack">
                <dl class="ls-kv">
                  <dt>VM</dt>
                  <dd class="ls-mono" data-field="interrupt-name">
                    {vm().name}
                  </dd>
                  <dt>Runs as</dt>
                  <dd class="ls-mono" data-field="interrupt-runs-as">
                    {vm().runs_as || <span class="ls-muted">not known</span>}
                  </dd>
                </dl>
                <p>
                  The VM is frozen in place, keeping its memory and state, and held: no restart, wake or start brings it
                  back until you look at it. Then stop it, release it (which stops it), or continue the interrupted command.
                </p>
              </div>
            </void-dialog-body>
            <void-dialog-actions>
              <void-button data-action="cancel-interrupt" size="sm" ref={listen("void-click", () => setInterruptAsk(null))}>
                Cancel
              </void-button>
              <void-button
                data-action="confirm-interrupt"
                size="sm"
                variant="filled"
                color="error"
                ref={listen("void-click", () => {
                  const target = vm();
                  setInterruptAsk(null);
                  void runAction(`Interrupt ${target.name}`, () => api.interruptVM(target.id));
                })}
              >
                Interrupt
              </void-button>
            </void-dialog-actions>
          </void-dialog>
        )}
      </Show>
      <Show when={releaseAsk()}>
        {(ask) => (
          <void-dialog open size="sm" data-card="vm-release-confirm" ref={listen("void-close", () => setReleaseAsk(null))}>
            <void-dialog-title>
              {ask().resume ? `Continue ${ask().vm.name}?` : `Release ${ask().vm.name}?`}
            </void-dialog-title>
            <void-dialog-body>
              <div class="ls-stack">
                <dl class="ls-kv">
                  <dt>VM</dt>
                  <dd class="ls-mono" data-field="release-name">
                    {ask().vm.name}
                  </dd>
                  <dt>Runs as</dt>
                  <dd class="ls-mono" data-field="release-runs-as">
                    {ask().vm.runs_as || <span class="ls-muted">not known</span>}
                  </dd>
                  <Show when={ask().vm.hold_reason}>
                    <dt>Reason</dt>
                    <dd data-field="release-reason">{ask().vm.hold_reason}</dd>
                  </Show>
                </dl>
                <p data-field="release-effect">
                  {ask().resume
                    ? "The VM is thawed and continues the exact command that was interrupted, and its hold is released."
                    : ask().vm.state === "paused"
                      ? "The VM is stopped, never thawed, and its hold is released. Its next start is a fresh launch."
                      : "The hold is released. The VM is not started."}
                </p>
              </div>
            </void-dialog-body>
            <void-dialog-actions>
              <void-button data-action="cancel-release" size="sm" ref={listen("void-click", () => setReleaseAsk(null))}>
                Cancel
              </void-button>
              <void-button
                data-action="confirm-release"
                size="sm"
                variant="filled"
                color={ask().resume ? "warning" : undefined}
                ref={listen("void-click", () => {
                  const { vm, resume } = ask();
                  setReleaseAsk(null);
                  void runAction(`${resume ? "Resume" : "Release"} ${vm.name}`, () =>
                    api.releaseVM(vm.id, vm.hold_generation ?? 0, resume),
                  );
                })}
              >
                {ask().resume ? "Continue the interrupted command" : ask().vm.state === "paused" ? "Stop and release" : "Release"}
              </void-button>
            </void-dialog-actions>
          </void-dialog>
        )}
      </Show>
      <Show when={consoleVM()}>
        {(vm) => (
          <Loading>
            <VMConsoleModal vm={vm()} onClose={() => setConsoleVM(null)} />
          </Loading>
        )}
      </Show>
      <Show when={logVM()}>
        {(vm) => (
          <Loading>
            <VMLogModal vm={vm()} onClose={() => setLogVM(null)} />
          </Loading>
        )}
      </Show>
    </>
  );
}
