// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// remoteDeviceVMs is the VM host's view of its VMs for cross-node remote
// device bridges.
type remoteDeviceVMs struct {
	svc *app.VMService
	fwd *clusterVMForwarder
}

func (v *remoteDeviceVMs) SelfID() string { return v.fwd.SelfID() }

// ResolveLive implements httpapi.RemoteDeviceVMs: only a running VM with a
// known run start has a live instance.
func (v *remoteDeviceVMs) ResolveLive(ctx context.Context, ref string) (remotedev.BridgeVM, error) {
	vm, err := v.svc.GetVM(ctx, ref)
	if err != nil {
		return remotedev.BridgeVM{}, fmt.Errorf("%w: %v", remotedev.ErrBridgeVMNotFound, err)
	}
	if vm.State != domain.VMStateRunning || vm.StartedAt == nil || vm.IP == "" || vm.Gateway == "" {
		return remotedev.BridgeVM{}, fmt.Errorf("%w: vm %s is not running", remotedev.ErrBridgeVMNotFound, ref)
	}
	return remotedev.BridgeVM{ID: vm.ID, InstanceID: remotedev.VMInstanceID(vm.ID, *vm.StartedAt), IP: vm.IP, Gateway: vm.Gateway, Owner: vm.Owner, RunsAs: vm.RunsAs}, nil
}

// MayUse implements httpapi.RemoteDeviceVMs with the live VM authorization
// rule for forwarded callers.
func (v *remoteDeviceVMs) MayUse(ctx context.Context, caller auth.Principal, bvm remotedev.BridgeVM) bool {
	_, pe := v.svc.CallerPolicy(ctx)
	vm, err := v.svc.GetVM(ctx, bvm.ID)
	if err != nil {
		return false
	}
	return httpapi.PolicyVMAccess(auth.EngineOf(pe), caller, vm.ID, vm.Owner, vm.Tags)
}

// wireRemoteDeviceBridges connects the remote device manager to the other
// cluster nodes: leases for VMs other nodes run, and the bridges this node
// hosts for its own VMs. It returns the bridge host, or nil without remote
// devices.
func wireRemoteDeviceBridges(ctx context.Context, vmRT *vmRuntimeHandle, fwd remoteDevicePeerView) *remotedev.BridgeHost {
	mgr := vmRT.remoteDevices
	if mgr == nil {
		return nil
	}
	vms := &remoteDeviceVMs{svc: vmRT.svc, fwd: fwd.clusterVMForwarder}
	client := &httpapi.PeerBridgeHostClient{Peers: fwd, Streams: fwd}
	host, err := remotedev.NewBridgeHost(remotedev.BridgeHostOptions{
		Firewall:  vmRT.remoteDeviceFW,
		FencePath: filepath.Join(config.GlobalPaths.StateDir, "remote-device-bridge-fences.json"),
		LiveVM: func(ctx context.Context, vmID string) (remotedev.BridgeVM, error) {
			return vms.ResolveLive(ctx, vmID)
		},
		Confirm:          client.Confirm,
		ConfirmCommitted: client.ConfirmCommitted,
		OpenStream:       client.OpenStream,
		NotifyEnded:      client.NotifyEnded,
	})
	if err != nil {
		log.Warn("cross-node remote device bridges disabled", "err", err)
		return nil
	}
	bridge := &httpapi.PeerRemoteBridge{Peers: fwd, Caller: func(ctx context.Context) *nexusv1.PeerCallerIdentity {
		return httpapi.PublicCallerIdentity(ctx, fwd)
	}}
	mgr.SetRemoteBridge(bridge)
	// Create-time attaches other nodes ask for (POST
	// /v1/peer/remote-devices/{id}/attach) bind through the same bridge path,
	// sending the VM host the forwarded caller of the attach.
	mgr.SetAttachBinder(mgr.LeaseAttachBinder(func(ctx context.Context) *nexusv1.PeerCallerIdentity {
		return httpapi.PublicCallerIdentity(ctx, fwd)
	}))
	// Attaches this node's VM runs and job attempts ask for at create time
	// fall back to devices other nodes own through their /attach route. It
	// acts only on an exact target (VM run or job attempt); a request without
	// one keeps failing closed.
	mgr.SetCrossNodeAttacher(&httpapi.PeerCrossNodeAttacher{Peers: fwd, Bridges: host,
		Caller: func(ctx context.Context) *nexusv1.PeerCallerIdentity { return httpapi.PublicCallerIdentity(ctx, fwd) }})
	// New VMs with remote_devices prepare their first run here before the
	// create-time attach, and activate it once StartVM booted it.
	vmRT.svc.SetRemoteDeviceRunPreparer(host)
	// Job attempts with remote_devices get their own CNI network namespace
	// (never a host address) before the create-time attach; their step
	// containers join it. Without networking every such attach fails closed.
	if vmRT.attemptPreparer != nil {
		vmRT.attemptPreparer.Set(&remotedev.JobAttemptPreparer{Host: host,
			Network: &remotedev.NetworkAttemptAllocator{Net: vmRT.network}})
	}
	if obls, err := remotedev.OpenObligationStore(filepath.Join(config.GlobalPaths.StateDir, "remote-device-cleanup-obligations.json"), nil); err != nil {
		log.Warn("remote device cleanup obligations not loaded; unbinds stay best effort", "err", err)
	} else {
		mgr.SetObligations(obls)
		// Drive bridges a previous run left behind to verified teardown. A VM
		// host that is unreachable now is retried until it returns or the
		// daemon stops: an obligation is never dropped unverified.
		go reconcileObligationsUntilClear(ctx, mgr)
	}
	mgr.SetRemoteVMResolver(func(ctx context.Context, ref string) (*remotedev.RemoteVMTarget, error) {
		if len(fwd.Peers()) == 0 {
			return nil, fmt.Errorf("vm %s not found: %w", ref, domain.ErrNotFound)
		}
		return bridge.ResolveVM(ctx, ref)
	})
	mgr.SetVMReleaseHook(host.ReleaseVM)
	host.OnBridgeEnded(mgr.CrossLeaseEnded)
	// This node is the sole writer of its VMs' endpoint snapshots, bridged
	// leases included.
	host.SetEndpointWriter(vmRT.remoteDeviceEndpoints)
	vmRT.cleanups = append(vmRT.cleanups, host.Close)
	return host
}

// wireRemoteDeviceOwnership turns on cluster ownership for remote devices:
// once the replicated cutover is preparing or active, every registration is
// claimed through the Raft leader before "registered", renewed while
// connected, and released only after verified quiescence. It also runs the
// two-phase cutover driver on every node, with or without remote devices, so
// each node's coverage barrier is recorded.
func wireRemoteDeviceOwnership(ctx context.Context, vmRT *vmRuntimeHandle, fwd remoteDevicePeerView, nodeID string, rn *consensus.RaftNode) {
	if rn == nil || rn.ClusterFSM() == nil {
		return
	}
	fsm := rn.ClusterFSM()
	local := &httpapi.RemoteDeviceOwnershipRoutes{Backend: func() httpapi.RemoteDeviceOwnershipBackend {
		return httpapi.RaftOwnershipBackend{Node: rn}
	}}
	client := httpapi.NewRaftPeerOwnershipClient(fwd, rn, local)
	mgr := vmRT.remoteDevices
	if mgr != nil {
		mgr.SetOwnership(&httpapi.RemoteDeviceOwnershipAdapter{Client: client, Cutover: fsm.RemoteDeviceCutoverState}, nodeID)
		// A device another node's client plugs in, or another node frees, may
		// be granted to a VM here.
		fsm.SetRemoteDeviceObserver(mgr.WakeStandingGrants)
		go releaseStaleOwnedDevices(ctx, mgr, rn, nodeID)
	}
	be := httpapi.RaftOwnershipBackend{Node: rn}
	drv := &remotedev.CutoverDriver{
		Manager: mgr,
		SelfID:  nodeID,
		State: func() (remotedev.CutoverState, error) {
			c, err := fsm.RemoteDeviceCutoverState()
			return remotedev.CutoverState{CutoverID: c.CutoverID, State: c.State, PreparingIndex: c.PreparingIndex}, err
		},
		Readiness: fsm.RemoteDeviceCutoverReadiness,
		Covered: func(id string) (bool, error) {
			return fsm.RemoteDeviceCoverageRecorded(nodeID, id)
		},
		AppliedIndex: fsm.AppliedIndex,
		IsLeader:     be.IsLeader,
		Prepare: func(ctx context.Context, id string) error {
			_, err := rn.PrepareRemoteDeviceCutover(ctx, id)
			return err
		},
		Activate: func(ctx context.Context, id string) error {
			_, err := rn.ActivateRemoteDeviceCutover(ctx, id)
			return err
		},
		RecordCoverage: func(ctx context.Context, id string, at uint64) error {
			return client.RecordCoverage(ctx, &nexusv1.RecordRemoteDeviceCoverageRequest{NodeId: nodeID, CutoverId: id, CoveredAtIndex: at})
		},
		NewID: func() string { return "rdc_" + nxid.New() },
	}
	go drv.Run(ctx, 5*time.Second)
}

// reconcileObligationsUntilClear drives every recorded cleanup obligation to verified teardown,
// retrying with backoff (capped at 30s) until none is left or ctx ends.
func reconcileObligationsUntilClear(ctx context.Context, mgr *remotedev.Manager) {
	backoff := time.Second
	for {
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		left := mgr.ReconcileObligations(cctx)
		cancel()
		if len(left) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// releaseStaleOwnedDevices releases, after a restart, the devices this node
// still owns in the cluster under a previous run's sessions, each once its
// cleanup obligations are verified clear, so a clean restart does not strand
// them. It retries with backoff (capped at 30s) until none is left.
func releaseStaleOwnedDevices(ctx context.Context, mgr *remotedev.Manager, rn *consensus.RaftNode, nodeID string) {
	fsm := rn.ClusterFSM()
	backoff := time.Second
	for {
		left := 1
		if _, err := rn.LinearizableRead(ctx, 5*time.Second); err == nil {
			if rows, err := fsm.RemoteDevices(); err == nil {
				var owned []remotedev.OwnedRow
				for _, r := range rows {
					if r.Active && r.OwnerNodeID == nodeID {
						owned = append(owned, remotedev.OwnedRow{DeviceKey: r.DeviceKey, DeviceID: r.DeviceID, SessionID: r.SessionID, Epoch: r.RegistrationEpoch})
					}
				}
				left = 0
				if len(owned) > 0 {
					// Drive leftover obligations toward verified teardown first, so
					// a VM host that returns later still lets these devices go.
					cctx, cancel := context.WithTimeout(ctx, time.Minute)
					mgr.ReconcileObligations(cctx)
					cancel()
					left = mgr.ReleaseStaleOwned(ctx, owned)
				}
			}
		}
		if left == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}
