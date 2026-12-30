// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// mainLaneClaimID owns the main lane's claim in the node's hardware ledger: the lane always
// holds one claim (its job's, else the baseline server's), replaced as its jobs change.
const mainLaneClaimID = "main-lane"

// syncHardwareUsable keeps the ledger's usable memory at the memory block's usable memory
// (0, unchecked, without one).
func (r *Runner) syncHardwareUsable() {
	if r.hw == nil {
		return
	}
	var usable int64
	if m := r.policy().Memory; m != nil {
		usable = int64(m.Usable() * bytesPerGiB)
	}
	if r.hw.UsableBytes() != usable {
		r.hw.SetUsableBytes(usable)
	}
}

// reserveJobClaim reserves gib GiB for id ("job:<id>") in the node's hardware ledger,
// checked against the VMs' and the other jobs' claims. Without a ledger it does nothing.
func (r *Runner) reserveJobClaim(id string, gib float64) error {
	if r.hw == nil {
		return nil
	}
	r.syncHardwareUsable()
	return r.hw.Reserve(rootdomain.HardwareClaim{Owner: rootdomain.HardwareClaimJobPrefix + id, MemoryBytes: int64(gib * bytesPerGiB)})
}

// releaseJobClaim drops job id's claim from the node's hardware ledger; for a main-lane job
// the lane's claim goes back to the baseline server's.
func (r *Runner) releaseJobClaim(job *domain.Job) {
	if r.hw == nil || job == nil {
		return
	}
	r.hw.Release(rootdomain.HardwareClaimJobPrefix + job.ID)
	if job.Spec.LaneName() == domain.LaneMain {
		if m := r.policy().Memory; m != nil {
			if err := r.reserveJobClaim(mainLaneClaimID, m.BaselineGiB); err != nil {
				r.hw.Release(rootdomain.HardwareClaimJobPrefix + mainLaneClaimID)
			}
		}
	}
}

// deviceKeyOf names a device's physical device (replaced in tests).
var deviceKeyOf = rootdomain.PhysicalDeviceKey

// jobDeviceKeys are the physical keys of the devices job uses on this node: its device
// classes and its build profile's, resolved against the host inventory, and its engine's
// device nodes. A job uses them shared, so they conflict only with a VM's exclusive hold.
func (r *Runner) jobDeviceKeys(ctx context.Context, job *domain.Job) []string {
	var classes []rootdomain.DeviceClass
	classes = append(classes, job.Spec.DeviceClasses...)
	if prof := r.buildProfile(job); prof != nil {
		classes = append(classes, prof.Devices...)
	}
	var paths []string
	if set := r.policy().Engine(job.Spec.Server.Engine); set != nil && job.Spec.LaneName() == domain.LaneMain {
		paths = append(paths, set.Devices...)
	}
	if len(classes) > 0 && r.inv != nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		inv, err := r.inv.Probe(pctx)
		cancel()
		if err == nil {
			if spec, err := inv.ResolveSpec(rootdomain.WorkloadSpec{DeviceClasses: classes}); err == nil {
				for _, d := range spec.Devices {
					paths = append(paths, d.HostPath)
				}
			}
		}
	}
	keys := make([]string, 0, len(paths))
	for _, p := range paths {
		if p = strings.TrimSpace(p); p != "" {
			keys = append(keys, deviceKeyOf(p))
		}
	}
	return keys
}

// reserveJobHardware reserves job's claim ("job:<id>") in the node's hardware ledger: gib
// GiB of memory, the devices it uses (shared) and, for a quiet job, the machine to itself
// (no hardware VM beside it, nor one starting while it runs). It fails with
// ErrInsufficientCapacity when a VM holds one of its devices exclusively or the memory, or
// (quiet) a hardware VM runs. Without a ledger it does nothing.
func (r *Runner) reserveJobHardware(ctx context.Context, job *domain.Job, gib float64) error {
	if r.hw == nil || job == nil {
		return nil
	}
	keys := r.jobDeviceKeys(ctx, job)
	if gib <= 0 && len(keys) == 0 && !job.Spec.Quiet {
		return nil
	}
	r.syncHardwareUsable()
	r.sweepJobClaims(ctx, job.ID)
	return r.hw.Reserve(rootdomain.HardwareClaim{Owner: rootdomain.HardwareClaimJobPrefix + job.ID,
		MemoryBytes: int64(max(gib, 0) * bytesPerGiB), SharedKeys: keys, MachineExclusive: job.Spec.Quiet})
}

// sweepJobClaims drops the claims of jobs that ended (or are gone) without releasing them,
// so a stale claim never holds a device or the machine against a VM. but is skipped.
func (r *Runner) sweepJobClaims(ctx context.Context, but string) {
	if r.hw == nil || r.store == nil {
		return
	}
	for _, c := range r.hw.Claims() {
		id, ok := strings.CutPrefix(c.Owner, rootdomain.HardwareClaimJobPrefix)
		if !ok || id == mainLaneClaimID || id == but {
			continue
		}
		j, err := r.store.GetJob(ctx, id)
		if errors.Is(err, domain.ErrNotFound) || (err == nil && j.State.Terminal()) {
			r.hw.Release(c.Owner)
		}
	}
}

// hardwareVMHold is why a quiet (machine-exclusive) job waits: a hardware VM runs on this
// node. "" when none runs.
func (r *Runner) hardwareVMHold() string {
	if r.hw == nil {
		return ""
	}
	n := r.hw.HardwareVMs()
	switch n {
	case 0:
		return ""
	case 1:
		return "waiting for the machine: 1 hardware VM runs (a quiet job needs the machine to itself)"
	}
	return fmt.Sprintf("waiting for the machine: %d hardware VMs run (a quiet job needs the machine to itself)", n)
}

// hardwareClaimsKey is the gossip key node publishes its VM hardware claims under.
func hardwareClaimsKey(node string) string { return rootdomain.HardwareClaimsGossipPrefix + node }

// PublishHardwareClaims publishes the ledger's VM claims to gossip under this node's key
// (advisory for a leader placing jobs: each node still reserves locally on launch). The
// record carries the ledger's version of the claims, read with them in one step: it rises
// on every change, so two publishes racing each other never let the older view win.
func PublishHardwareClaims(g domain.ObservationStore, node string, l *rootdomain.HardwareClaimLedger) error {
	if g == nil || l == nil {
		return nil
	}
	claims, version := l.VMSnapshot()
	return g.Set(hardwareClaimsKey(node), claims, version, node)
}

// GossipHardwareClaims reads every node's published VM hardware claims from gossip.
func GossipHardwareClaims(g domain.ObservationStore) map[string][]rootdomain.HardwareClaimSummary {
	out := map[string][]rootdomain.HardwareClaimSummary{}
	if g == nil {
		return out
	}
	for k, rec := range g.Snapshot().Entries {
		node, ok := strings.CutPrefix(k, rootdomain.HardwareClaimsGossipPrefix)
		if !ok || node == "" {
			continue
		}
		var claims []rootdomain.HardwareClaimSummary
		if json.Unmarshal(rec.Value, &claims) == nil {
			out[node] = claims
		}
	}
	return out
}

// overlayHardwareClaims sets each node's running hardware VMs (count and memory) from
// gossip where the request left them unset.
func overlayHardwareClaims(nodes []domain.NodeCapacity, claims map[string][]rootdomain.HardwareClaimSummary) {
	for i := range nodes {
		if nodes[i].HardwareVMs > 0 || nodes[i].HardwareVMGiB > 0 {
			continue
		}
		cs := claims[nodes[i].Name]
		var mib int64
		for _, c := range cs {
			mib += c.MemoryMiB
		}
		nodes[i].HardwareVMs = len(cs)
		nodes[i].HardwareVMGiB = int((mib + 1023) / 1024)
	}
}
