import { For, Show, createSignal, onSettled } from "solid-js";
import {
  ApiError,
  api,
  type FirewallRuleItem,
  type VPNStatusItem,
  type VirtualNetworkItem,
} from "./api";
import { markSaved } from "./busy";
import { readOnly } from "./store";
import { Empty, Icons, PageHead, Panel, listen } from "./ui";

function isOptionalEndpointMissing(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 404 || err.status === 501 || err.status === 503);
}

export function Networks() {
  const [networks, setNetworks] = createSignal<VirtualNetworkItem[] | null>(null);
  const [vpn, setVPN] = createSignal<VPNStatusItem | null>(null);
  const [serviceDisabled, setServiceDisabled] = createSignal(false);
  const [busy, setBusy] = createSignal<string | null>(null);
  const [notice, setNotice] = createSignal<{ kind: "info" | "error"; text: string } | null>(null);

  // Create network form state.
  const [showCreate, setShowCreate] = createSignal(false);
  const [newName, setNewName] = createSignal("");
  const [newCIDR, setNewCIDR] = createSignal("10.89.1.0/24");
  const [newBridge, setNewBridge] = createSignal("");
  const [newIsolation, setNewIsolation] = createSignal<"vpc" | "strict" | "none">("vpc");
  const [newVPNExpose, setNewVPNExpose] = createSignal(false);

  // Interactive firewall policy editor state.
  const [editingID, setEditingID] = createSignal<string | null>(null);
  const [editIsolation, setEditIsolation] = createSignal<"vpc" | "strict" | "none">("vpc");
  const [editVPNExpose, setEditVPNExpose] = createSignal(false);
  const [editRules, setEditRules] = createSignal<FirewallRuleItem[]>([]);
  const [ruleDir, setRuleDir] = createSignal<"ingress" | "egress">("ingress");
  const [ruleAction, setRuleAction] = createSignal<"allow" | "deny">("allow");
  const [ruleProto, setRuleProto] = createSignal<"any" | "tcp" | "udp" | "icmp">("tcp");
  const [rulePort, setRulePort] = createSignal("");
  const [rulePortEnd, setRulePortEnd] = createSignal("");
  const [ruleCIDR, setRuleCIDR] = createSignal("");
  const [ruleTargetNet, setRuleTargetNet] = createSignal("");
  const [rulePriority, setRulePriority] = createSignal("10");
  const [ruleDesc, setRuleDesc] = createSignal("");

  // The rules differ from the saved ones; the other settings are read from their fields.
  const [rulesChanged, setRulesChanged] = createSignal(false);
  let settingsForm: HTMLDivElement | undefined;
  let ruleForm: HTMLDivElement | undefined;

  const load = async () => {
    const [netsRes, vpnRes] = await Promise.allSettled([api.networks(), api.vpnStatus()]);
    if (netsRes.status === "fulfilled") {
      setServiceDisabled(false);
      setNetworks(netsRes.value ?? []);
    } else if (isOptionalEndpointMissing(netsRes.reason)) {
      setServiceDisabled(true);
      setNetworks([]);
    }
    if (vpnRes.status === "fulfilled") {
      setVPN(vpnRes.value);
    } else if (isOptionalEndpointMissing(vpnRes.reason)) {
      setVPN(null);
    }
  };

  onSettled(() => {
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  });

  const runAction = async (label: string, fn: () => Promise<unknown>) => {
    setBusy(label);
    setNotice(null);
    try {
      await fn();
      await load();
      setNotice({ kind: "info", text: `${label} succeeded.` });
    } catch (err) {
      setNotice({ kind: "error", text: err instanceof Error ? err.message : `${label} failed.` });
    } finally {
      setBusy(null);
    }
  };

  const openPolicyEditor = (net: VirtualNetworkItem) => {
    setEditingID(net.id);
    setEditIsolation(net.isolation);
    setEditVPNExpose(net.vpn_expose);
    setEditRules(net.firewall_rules ? [...net.firewall_rules] : []);
    setRulesChanged(false);
    markSaved(settingsForm); // the editor may be open already, for another network
  };

  const addDraftRule = () => {
    const portNum = rulePort().trim() ? Number.parseInt(rulePort().trim(), 10) : 0;
    const portEndNum = rulePortEnd().trim() ? Number.parseInt(rulePortEnd().trim(), 10) : 0;
    const prio = Number.parseInt(rulePriority().trim() || "10", 10);
    const next: FirewallRuleItem = {
      direction: ruleDir(),
      action: ruleAction(),
      protocol: ruleProto(),
      port: Number.isFinite(portNum) ? portNum : 0,
      port_end: Number.isFinite(portEndNum) ? portEndNum : 0,
      cidr: ruleCIDR().trim() || undefined,
      target_net_id: ruleTargetNet().trim() || undefined,
      priority: Number.isFinite(prio) ? prio : 10,
      description: ruleDesc().trim() || undefined,
    };
    setEditRules([...editRules(), next]);
    setRulesChanged(true);
    setRulePort("");
    setRulePortEnd("");
    setRuleCIDR("");
    setRuleTargetNet("");
    setRuleDesc("");
    markSaved(ruleForm); // the rule is in the list now; its direction, action and protocol stay chosen
  };

  const editingNetwork = () => (networks() ?? []).find((n) => n.id === editingID());

  return (
    <>
      <PageHead crumb="Networking" title="Networks & VPN">
        <Show when={!serviceDisabled()}>
          <void-button
            class="ls-write"
            data-action="new-network"
            size="sm"
            variant="filled"
            disabled={readOnly() || busy() !== null}
            ref={listen("void-click", () => setShowCreate((v) => !v))}
          >
            {showCreate() ? "Close form" : "New network"}
          </void-button>
          <void-button
            class="ls-write"
            data-action="reset-network"
            size="sm"
            disabled={readOnly() || busy() !== null}
            ref={listen("void-click", () => void runAction("Reset default bridge", () => api.resetNetwork()))}
          >
            Reset default bridge
          </void-button>
        </Show>
      </PageHead>

      <Show when={notice()}>
        {(n) => (
          <void-alert color={n().kind === "error" ? "error" : "info"} data-card="network-notice">
            <void-alert-description>{n().text}</void-alert-description>
          </void-alert>
        )}
      </Show>

      <Show
        when={!serviceDisabled()}
        fallback={
          <Panel card="networks-disabled" title="VM Networking">
            <Empty icon={<Icons.idle />} title="VM service is not enabled on this listener.">
              Enable <span class="ls-mono">vm-enabled: true</span> in <span class="ls-mono">config.yaml</span> to manage virtual networks and firewall policy.
            </Empty>
          </Panel>
        }
      >
        <Panel
          card="vpn-status"
          title="VPN Provider"
          meta={<Show when={vpn()}><span class="ls-mono">{vpn()!.provider}</span></Show>}
          actions={
            <Show when={vpn()}>
              <void-badge color={vpn()!.connected ? "success" : "default"} variant="outline">
                {vpn()!.connected ? "connected" : "disconnected"}
              </void-badge>
            </Show>
          }
        >
          <Show
            when={vpn()}
            fallback={<p class="ls-muted ls-pad">Waiting for VPN provider status.</p>}
          >
            {(v) => (
              <dl class="ls-resource-facts" data-field="vpn-facts">
                <dt>Provider</dt>
                <dd class="ls-mono">{v().provider}</dd>
                <dt>Tunnel</dt>
                <dd>
                  <span class="ls-state" data-state={v().connected ? "done" : "paused"}>
                    <i class="ls-dot" />
                    {v().connected ? `connected (${v().interface || "auto"})` : "inactive"}
                  </span>
                </dd>
                <dt>Node IP</dt>
                <dd class="ls-mono ls-small">{v().node_ip || "—"}</dd>
                <dt>Advertised routes</dt>
                <dd class="ls-mono ls-small">
                  {(v().advertised_routes ?? []).length > 0 ? v().advertised_routes!.join(", ") : "none"}
                </dd>
                <Show when={v().detail}>
                  <dt>Detail</dt>
                  <dd class="ls-mono ls-small ls-muted">{v().detail}</dd>
                </Show>
              </dl>
            )}
          </Show>
        </Panel>

        <Show when={showCreate()}>
          <Panel card="create-network" title="Create Virtual Network (VPC)">
            <form
              class="ls-form-grid ls-pad"
              onSubmit={(e) => {
                e.preventDefault();
                void runAction(`Create network ${newName().trim()}`, async () => {
                  await api.createNetwork({
                    name: newName().trim(),
                    cidr: newCIDR().trim(),
                    bridge_name: newBridge().trim() || undefined,
                    isolation: newIsolation(),
                    vpn_expose: newVPNExpose(),
                  });
                  setNewName("");
                  setNewBridge("");
                  setShowCreate(false);
                });
              }}
            >
              <label class="ls-form-field">
                <span class="ls-label">Name</span>
                <input type="text" required placeholder="team-alpha" value={newName()} onInput={(e) => setNewName(e.currentTarget.value)} />
              </label>
              <label class="ls-form-field">
                <span class="ls-label">IPv4 CIDR</span>
                <input type="text" required placeholder="10.89.1.0/24" value={newCIDR()} onInput={(e) => setNewCIDR(e.currentTarget.value)} />
              </label>
              <label class="ls-form-field">
                <span class="ls-label">Bridge (optional)</span>
                <input type="text" maxlength={15} placeholder="auto (nxv-...)" value={newBridge()} onInput={(e) => setNewBridge(e.currentTarget.value)} />
              </label>
              <label class="ls-form-field">
                <span class="ls-label">Isolation Mode</span>
                <select value={newIsolation()} onChange={(e) => setNewIsolation(e.currentTarget.value as "vpc" | "strict" | "none")}>
                  <option value="vpc">vpc (isolated from other VPCs)</option>
                  <option value="strict">strict (default deny all)</option>
                  <option value="none">none (unrestricted bridge)</option>
                </select>
              </label>
              <label class="ls-inline">
                <void-switch
                  checked={newVPNExpose()}
                  color="info"
                  ref={listen("void-change", (e: CustomEvent<{ checked: boolean }>) => setNewVPNExpose(e.detail.checked))}
                >
                  Expose over VPN
                </void-switch>
              </label>
              <div class="ls-actions-inline">
                <void-button type="submit" size="sm" variant="filled" disabled={busy() !== null}>
                  Create VPC
                </void-button>
              </div>
            </form>
          </Panel>
        </Show>

        <Panel
          card="vpc-networks"
          title="Virtual Networks (VPCs)"
          count={(networks() ?? []).length}
          flush={(networks() ?? []).length > 0}
        >
          <Show
            when={(networks() ?? []).length > 0}
            fallback={<p class="ls-muted ls-pad">No custom VPCs configured. Workloads without a network use the default CNI bridge.</p>}
          >
            <void-table class="ls-table ls-scroll" data-field="networks-table">
              <table>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>CIDR</th>
                    <th>Gateway</th>
                    <th>Bridge</th>
                    <th>Isolation</th>
                    <th>VPN</th>
                    <th>Rules</th>
                    <th class="ls-write">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={networks() ?? []}>
                    {(n) => (
                      <tr>
                        <td class="ls-mono">{n.name}</td>
                        <td class="ls-mono ls-small">{n.cidr}</td>
                        <td class="ls-mono ls-small">{n.gateway}</td>
                        <td class="ls-mono ls-small">{n.bridge_name}</td>
                        <td>
                          <void-badge
                            color={n.isolation === "strict" ? "warning" : n.isolation === "vpc" ? "info" : "default"}
                            variant="outline"
                          >
                            {n.isolation}
                          </void-badge>
                        </td>
                        <td>
                          <void-badge color={n.vpn_expose ? "success" : "default"} variant="outline">
                            {n.vpn_expose ? "exposed" : "private"}
                          </void-badge>
                        </td>
                        <td class="ls-num">{n.firewall_rules?.length ?? 0}</td>
                        <td class="ls-write">
                          <div class="ls-actions-inline">
                            <void-button size="sm" ref={listen("void-click", () => openPolicyEditor(n))}>
                              Policy
                            </void-button>
                            <void-button
                              size="sm"
                              disabled={busy() !== null}
                              ref={listen("void-click", () => void runAction(`Delete ${n.name}`, () => api.deleteNetwork(n.id)))}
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
        </Panel>

        <Show when={editingNetwork()}>
          {(net) => (
            <Panel
              card="vpc-policy-editor"
              title={`Firewall Policy · ${net().name}`}
              meta={<span class="ls-mono">{net().cidr}</span>}
              actions={
                <void-button size="sm" ref={listen("void-click", () => setEditingID(null))}>
                  Close
                </void-button>
              }
            >
              <div class="ls-pad ls-stack" data-unsaved={rulesChanged() ? "true" : undefined}>
                <div class="ls-form-grid" ref={settingsForm}>
                  <label class="ls-form-field">
                    <span class="ls-label">Isolation Mode</span>
                    <select value={editIsolation()} onChange={(e) => setEditIsolation(e.currentTarget.value as "vpc" | "strict" | "none")}>
                      <option value="vpc">vpc</option>
                      <option value="strict">strict</option>
                      <option value="none">none</option>
                    </select>
                  </label>
                  <label class="ls-inline">
                    <void-switch
                      checked={editVPNExpose()}
                      color="info"
                      ref={listen("void-change", (e: CustomEvent<{ checked: boolean }>) => setEditVPNExpose(e.detail.checked))}
                    >
                      Expose over VPN
                    </void-switch>
                  </label>
                </div>

                <Show when={editRules().length > 0}>
                  <void-table class="ls-table ls-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>Priority</th>
                          <th>Direction</th>
                          <th>Action</th>
                          <th>Protocol</th>
                          <th>Ports</th>
                          <th>CIDR / Peer</th>
                          <th>Description</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        <For each={editRules()}>
                          {(r, idx) => (
                            <tr>
                              <td class="ls-num">{r.priority ?? 0}</td>
                              <td class="ls-mono ls-small">{r.direction}</td>
                              <td>
                                <void-badge color={r.action === "allow" ? "success" : "error"} variant="outline">
                                  {r.action}
                                </void-badge>
                              </td>
                              <td class="ls-mono ls-small">{r.protocol}</td>
                              <td class="ls-mono ls-small">
                                {r.port ? (r.port_end && r.port_end > r.port ? `${r.port}-${r.port_end}` : `${r.port}`) : "any"}
                              </td>
                              <td class="ls-mono ls-small">{r.cidr || r.target_net_id || "any"}</td>
                              <td class="ls-small ls-muted">{r.description || "—"}</td>
                              <td>
                                <void-button
                                  size="sm"
                                  ref={listen("void-click", () => {
                                    setEditRules(editRules().filter((_, i) => i !== idx()));
                                    setRulesChanged(true);
                                  })}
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

                <div class="ls-form-grid ls-subpanel" ref={ruleForm}>
                  <label class="ls-form-field">
                    <span class="ls-label">Direction</span>
                    <select value={ruleDir()} onChange={(e) => setRuleDir(e.currentTarget.value as "ingress" | "egress")}>
                      <option value="ingress">ingress</option>
                      <option value="egress">egress</option>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Action</span>
                    <select value={ruleAction()} onChange={(e) => setRuleAction(e.currentTarget.value as "allow" | "deny")}>
                      <option value="allow">allow</option>
                      <option value="deny">deny</option>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Protocol</span>
                    <select value={ruleProto()} onChange={(e) => setRuleProto(e.currentTarget.value as "any" | "tcp" | "udp" | "icmp")}>
                      <option value="tcp">tcp</option>
                      <option value="udp">udp</option>
                      <option value="icmp">icmp</option>
                      <option value="any">any</option>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Port</span>
                    <input type="number" min="0" max="65535" placeholder="443" value={rulePort()} onInput={(e) => setRulePort(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Port End</span>
                    <input type="number" min="0" max="65535" placeholder="optional" value={rulePortEnd()} onInput={(e) => setRulePortEnd(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">CIDR</span>
                    <input type="text" placeholder="100.64.0.0/10" value={ruleCIDR()} onInput={(e) => setRuleCIDR(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Target VPC</span>
                    <select value={ruleTargetNet()} onChange={(e) => setRuleTargetNet(e.currentTarget.value)}>
                      <option value="">None (use CIDR)</option>
                      <For each={(networks() ?? []).filter((other) => other.id !== net().id)}>
                        {(other) => <option value={other.id}>{other.name} ({other.cidr})</option>}
                      </For>
                    </select>
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Priority</span>
                    <input type="number" value={rulePriority()} onInput={(e) => setRulePriority(e.currentTarget.value)} />
                  </label>
                  <label class="ls-form-field">
                    <span class="ls-label">Description</span>
                    <input type="text" placeholder="Optional note" value={ruleDesc()} onInput={(e) => setRuleDesc(e.currentTarget.value)} />
                  </label>
                  <div class="ls-actions-inline">
                    <void-button size="sm" ref={listen("void-click", addDraftRule)}>
                      Add rule
                    </void-button>
                    <void-button
                      size="sm"
                      variant="filled"
                      disabled={busy() !== null}
                      ref={listen("void-click", () =>
                        void runAction(`Save policy for ${net().name}`, async () => {
                          await api.updateNetworkPolicy(net().id, {
                            isolation: editIsolation(),
                            vpn_expose: editVPNExpose(),
                            firewall_rules: editRules(),
                          });
                          setRulesChanged(false);
                          markSaved(settingsForm); // not a rule that is typed but not added
                        })
                      )}
                    >
                      Save policy
                    </void-button>
                  </div>
                </div>
              </div>
            </Panel>
          )}
        </Show>
      </Show>
    </>
  );
}
