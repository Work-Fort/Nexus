// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"slices"
	"sort"
	"time"
)

// RunningAssignment summarizes an active workload consuming memory on a node.
type RunningAssignment struct {
	JobID        string `json:"job_id"`
	MemoryGiB    int    `json:"memory_gib"`
	Preemptible  bool   `json:"preemptible,omitempty"`
	UsesBorrowed bool   `json:"uses_borrowed,omitempty"`
}

// NodeCapacity captures the single unified memory capacity and reservation state of one node.
type NodeCapacity struct {
	Name               string              `json:"name"`
	CapacityGiB        int                 `json:"capacity_gib"`
	ReservedSystemGiB  int                 `json:"reserved_system_gib,omitempty"`
	UsedOrdinaryGiB    int                 `json:"used_ordinary_gib,omitempty"`
	UsedPreemptibleGiB int                 `json:"used_preemptible_gib,omitempty"`
	LentGiB            int                 `json:"lent_gib,omitempty"`
	ReservedForJob     string              `json:"reserved_for_job,omitempty"`
	ExclusiveJob       string              `json:"exclusive_job,omitempty"`
	RunningJobs        []RunningAssignment `json:"running_jobs,omitempty"`
	Schedule           NodeScheduleState   `json:"schedule"`
	// HardwareVMs counts the hardware VMs running on the node and HardwareVMGiB the bounded
	// memory they hold (advisory, from gossip: the node still reserves locally on launch).
	HardwareVMs   int `json:"hardware_vms,omitempty"`
	HardwareVMGiB int `json:"hardware_vm_gib,omitempty"`
}

// BaseUsableGiB returns the unified node capacity available before any memory lent by an
// interactive node, less the memory running hardware VMs hold.
func (n NodeCapacity) BaseUsableGiB() int {
	return max(n.CapacityGiB-n.ReservedSystemGiB-n.HardwareVMGiB, 0)
}

// ScheduleAction indicates the planner's decision for a queued job.
type ScheduleAction string

const (
	ActionSchedule ScheduleAction = "schedule"
	ActionReserve  ScheduleAction = "reserve"
	ActionWait     ScheduleAction = "wait"
)

// ScheduleRequest describes one scheduling request evaluated against cluster node capacities.
type ScheduleRequest struct {
	JobID       string       `json:"job_id"`
	MemoryGiB   int          `json:"memory_gib"`
	NodeCount   int          `json:"node_count,omitempty"`
	Exclusive   bool         `json:"exclusive,omitempty"`
	Preemptible bool         `json:"preemptible,omitempty"`
	Tolerations []Toleration `json:"tolerations,omitempty"`
	// HostNetwork: the job needs the host network (or is an RDMA gang rank); it is never
	// placed on a node carrying TaintCloudBroker.
	HostNetwork bool `json:"host_network,omitempty"`
	// Cloud: the job runs in a cloud pool (cloud:<pool>), so a node without local
	// workloads (TaintNoLocalWorkloads) may still take it.
	Cloud       bool      `json:"cloud,omitempty"`
	SubmittedAt time.Time `json:"submitted_at,omitempty"`
	Priority    int       `json:"priority,omitempty"`
}

// ScheduleDecision describes chosen nodes, any preemptible jobs to evict (never ordinary jobs),
// or reserved nodes to hold while draining for a multi-node/exclusive request.
type ScheduleDecision struct {
	Action              ScheduleAction `json:"action"`
	Nodes               []string       `json:"nodes,omitempty"`
	EvictPreemptibleIDs []string       `json:"evict_preemptible_ids,omitempty"`
	Reason              string         `json:"reason,omitempty"`
}

// EffectivePriority adds an anti-starvation boost once a queued job waits past agedAfter.
func EffectivePriority(req ScheduleRequest, now time.Time, agedAfter time.Duration) int {
	prio := req.Priority
	if agedAfter > 0 && !req.SubmittedAt.IsZero() && now.After(req.SubmittedAt) {
		wait := now.Sub(req.SubmittedAt)
		if wait >= agedAfter {
			prio += 1000 + int(wait/agedAfter)
		}
	}
	return prio
}

type scoredNode struct {
	node            NodeCapacity
	penalty         int
	freeOrdinary    int
	freePreemptible int
	evictPreemptIDs []string
	readyNow        bool
}

// PlanScheduling places jobs across a single unified memory pool per node without preempting
// ordinary jobs, allows preemptible backfill on reserved nodes or memory lent by interactive nodes, and reserves nodes
// for draining multi-node or exclusive jobs.
func PlanScheduling(now time.Time, agedAfter time.Duration, nodes []NodeCapacity, req ScheduleRequest) ScheduleDecision {
	_ = EffectivePriority(req, now, agedAfter)
	needNodes := max(req.NodeCount, 1)

	var ready []scoredNode
	var reservable []scoredNode

	for _, n := range nodes {
		if n.Schedule.Name == "" {
			n.Schedule.Name = n.Name
		}
		admitted, penalty, _, _ := EvaluateTaints(n.Schedule, req.Tolerations)
		if ok, _ := CloudBrokerAdmits(n.Schedule, req.HostNetwork); !ok {
			admitted = false
		}
		if ok, _ := LocalWorkloadsAdmits(n.Schedule, req.Cloud); !ok {
			admitted = false
		}
		if !admitted || n.ExclusiveJob != "" {
			continue
		}
		// A machine-exclusive job (a benchmark) never takes a node a hardware VM runs on: the
		// VM holds its hardware until it stops, so the node is not reservable either.
		if req.Exclusive && n.HardwareVMs > 0 {
			continue
		}

		base := n.BaseUsableGiB()
		if req.MemoryGiB <= 0 || base < req.MemoryGiB {
			if !req.Preemptible || base+n.LentGiB < req.MemoryGiB {
				continue
			}
		}

		// Reserved nodes block ordinary jobs (other than the reservation owner) while
		// permitting preemptible backfill if room remains and node is not exclusive-locked.
		reservedOther := n.ReservedForJob != "" && n.ReservedForJob != req.JobID
		if reservedOther && !req.Preemptible {
			continue
		}

		freeOrdinary := base - n.UsedOrdinaryGiB
		freePreempt := base + n.LentGiB - (n.UsedOrdinaryGiB + n.UsedPreemptibleGiB)

		sn := scoredNode{
			node:            n,
			penalty:         penalty,
			freeOrdinary:    freeOrdinary,
			freePreemptible: freePreempt,
		}

		if req.Exclusive {
			if n.UsedOrdinaryGiB == 0 && base >= req.MemoryGiB {
				sn.readyNow = true
				for _, r := range n.RunningJobs {
					if r.Preemptible {
						sn.evictPreemptIDs = append(sn.evictPreemptIDs, r.JobID)
					}
				}
				ready = append(ready, sn)
			}
			if !reservedOther && base >= req.MemoryGiB {
				reservable = append(reservable, sn)
			}
			continue
		}

		if req.Preemptible {
			if freePreempt >= req.MemoryGiB {
				sn.readyNow = true
				ready = append(ready, sn)
			}
			continue
		}

		// Ordinary (non-preemptible) job: must fit strictly inside BaseUsableGiB without
		// memory lent by an interactive node, and may reclaim space from preemptible backfill (never ordinary).
		if freeOrdinary >= req.MemoryGiB {
			sn.readyNow = true
			totalFree := base - (n.UsedOrdinaryGiB + n.UsedPreemptibleGiB)
			if totalFree < req.MemoryGiB {
				reclaimNeed := req.MemoryGiB - totalFree
				reclaimed := 0
				for _, r := range n.RunningJobs {
					if r.Preemptible {
						sn.evictPreemptIDs = append(sn.evictPreemptIDs, r.JobID)
						reclaimed += r.MemoryGiB
						if reclaimed >= reclaimNeed {
							break
						}
					}
				}
			}
			ready = append(ready, sn)
		}
		if !reservedOther && base >= req.MemoryGiB {
			reservable = append(reservable, sn)
		}
	}

	sortScoredNodes(ready)
	sortScoredNodes(reservable)

	if len(ready) >= needNodes {
		picked := ready[:needNodes]
		nodeNames := make([]string, 0, needNodes)
		var evicts []string
		for _, p := range picked {
			nodeNames = append(nodeNames, p.node.Name)
			evicts = append(evicts, p.evictPreemptIDs...)
		}
		return ScheduleDecision{
			Action:              ActionSchedule,
			Nodes:               nodeNames,
			EvictPreemptibleIDs: slices.Clip(evicts),
		}
	}

	// For multi-node or exclusive jobs, reserve enough eligible nodes to drain ordinary jobs.
	if (needNodes > 1 || req.Exclusive) && !req.Preemptible && len(reservable) >= needNodes {
		picked := reservable[:needNodes]
		targets := make([]string, 0, needNodes)
		for _, p := range picked {
			targets = append(targets, p.node.Name)
		}
		return ScheduleDecision{
			Action: ActionReserve,
			Nodes:  targets,
			Reason: "reserving nodes to drain for multi-node/exclusive placement",
		}
	}

	return ScheduleDecision{
		Action: ActionWait,
		Reason: "insufficient ready capacity",
	}
}

func sortScoredNodes(nodes []scoredNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].penalty != nodes[j].penalty {
			return nodes[i].penalty < nodes[j].penalty
		}
		if nodes[i].readyNow != nodes[j].readyNow {
			return nodes[i].readyNow
		}
		// Prefer zero preemptible evictions, then tighter fit to maximize utilization.
		if len(nodes[i].evictPreemptIDs) != len(nodes[j].evictPreemptIDs) {
			return len(nodes[i].evictPreemptIDs) < len(nodes[j].evictPreemptIDs)
		}
		if nodes[i].freeOrdinary != nodes[j].freeOrdinary {
			return nodes[i].freeOrdinary < nodes[j].freeOrdinary
		}
		return nodes[i].node.Name < nodes[j].node.Name
	})
}

// ReclaimBorrowed returns IDs of preemptible jobs using borrowed interactive memory so they can
// be evicted and requeued immediately when desktop activity resumes (ordinary jobs untouched).
func ReclaimBorrowed(node NodeCapacity) []string {
	var evict []string
	overBase := (node.UsedOrdinaryGiB + node.UsedPreemptibleGiB) > node.BaseUsableGiB()
	for _, r := range node.RunningJobs {
		if !r.Preemptible {
			continue
		}
		if r.UsesBorrowed || overBase {
			evict = append(evict, r.JobID)
		}
	}
	return evict
}
