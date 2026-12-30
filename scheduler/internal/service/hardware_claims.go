// SPDX-License-Identifier: Apache-2.0
package service

import (
	"encoding/json"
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
// (advisory for a leader placing jobs: each node still reserves locally on launch).
func PublishHardwareClaims(g domain.ObservationStore, node string, l *rootdomain.HardwareClaimLedger, now func() time.Time) error {
	if g == nil || l == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return g.Set(hardwareClaimsKey(node), l.VMSummaries(), now().UnixNano(), node)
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
