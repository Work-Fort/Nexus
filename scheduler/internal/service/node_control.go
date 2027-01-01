// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// PeerStatusReader queries live peer scheduling metadata (taints, cordon, ephemeral).
type PeerStatusReader interface {
	NodeSchedule(ctx context.Context, peer string) (domain.NodeScheduleState, error)
}

// ConsensusStatusSnapshot summarizes local embedded Raft state when consensus is enabled.
type ConsensusStatusSnapshot struct {
	Enabled     bool   `json:"enabled"`
	Term        uint64 `json:"term,omitempty"`
	Leader      bool   `json:"leader,omitempty"`
	LeaderID    string `json:"leader_id,omitempty"`
	CommitIndex uint64 `json:"commit_index,omitempty"`
	HoldingVIP  bool   `json:"holding_vip,omitempty"`
	VIPCIDR     string `json:"vip_cidr,omitempty"`
}

// NodeStatusSnapshot reports the live governance, consensus, workstation, RDMA, and gossip
// state of this cluster node.
type NodeStatusSnapshot struct {
	Name            string                        `json:"name"`
	Schedule        domain.NodeScheduleState      `json:"schedule"`
	Lend            *rootdomain.LendStatus        `json:"lend,omitempty"`
	Consensus       ConsensusStatusSnapshot       `json:"consensus"`
	Link            *rootdomain.LinkStatus        `json:"link,omitempty"`
	RecentEvictions []rootdomain.MigratedWorkload `json:"recent_evictions,omitempty"`
	RDMAPorts       []rootdomain.RDMAPortInfo     `json:"rdma_ports,omitempty"`
	ActiveGangs     []string                      `json:"active_gangs,omitempty"`
	// ClusterLinks: the configured link graph with live RDMA health overlaid (configured and
	// effective health per link); RDMAObservations: every node's last published RDMA ports.
	ClusterLinks     []domain.ClusterPair                  `json:"cluster_links,omitempty"`
	RDMAObservations map[string]domain.NodeRDMAObservation `json:"rdma_observations,omitempty"`
	BuildGroups      []GroupSummary                        `json:"build_groups,omitempty"`
	Gossip           rootdomain.GossipSnapshot             `json:"gossip"`
	// CSRIssuer: whether this node can enroll drive credentials; unset when
	// the node can't.
	CSRIssuer *rootdomain.CSRIssuerCapability `json:"csr_issuer,omitempty"`
	// HardwareClaims: the hardware VMs running on this node with their classes and bounded
	// memory (never host paths or device numbers).
	HardwareClaims []rootdomain.HardwareClaimSummary `json:"hardware_claims"`
	// SupportsVMDeviceClasses: the node's VM service takes device_classes on
	// POST /v1/vms and POST /v1/keyed/vms; callers check it before relying on them.
	SupportsVMDeviceClasses bool `json:"supports_vm_device_classes"`
	// StorageWarnings: storage misconfigurations found when the daemon started, as text for
	// operators (for example drive quotas on a Btrfs filesystem shared with /).
	StorageWarnings []string `json:"storage_warnings,omitempty"`
}

// DrainPlan describes the result of cordoning and planning drainage for a node.
type DrainPlan struct {
	Node           string                        `json:"node"`
	Cordoned       bool                          `json:"cordoned"`
	EvictImmediate []string                      `json:"evict_immediate,omitempty"`
	WaitGraceful   []string                      `json:"wait_graceful,omitempty"`
	MigratedVMs    []rootdomain.MigratedWorkload `json:"migrated_vms,omitempty"`
}

// EvacuateRequest configures active node evacuation (shunting containers and preemptible jobs
// onto eligible cluster peers).
type EvacuateRequest struct {
	TargetNode      string `json:"target_node,omitempty"`
	PreferredTarget string `json:"preferred_target,omitempty"`
	PreferPermanent bool   `json:"prefer_permanent,omitempty"`
	IncludeJobs     *bool  `json:"include_jobs,omitempty"`
	Reason          string `json:"reason,omitempty"`
	// localCordonFallback: when replicating the cordon fails, cordon in memory anyway
	// (automatic undock, where the leader may be out of reach).
	localCordonFallback bool
}

// EvacuationResult reports the outcome of draining and migrating workloads off a node.
type EvacuationResult struct {
	Node         string                        `json:"node"`
	Cordoned     bool                          `json:"cordoned"`
	MigratedVMs  []rootdomain.MigratedWorkload `json:"migrated_vms,omitempty"`
	EvictedJobs  []string                      `json:"evicted_jobs,omitempty"`
	WaitGraceful []string                      `json:"wait_graceful,omitempty"`
}

// NodeControl holds Phase 6.2 live governance, consensus, workstation, RDMA, and build-group
// state wired on Service.
type NodeControl struct {
	mu           sync.RWMutex
	nodeName     string
	ephemeral    bool
	cordoned     bool
	autoCordoned bool
	taints       []domain.Taint
	// taintsSet: the standalone store holds taints set explicitly (SetNodeTaints), which
	// then replace the configured initial taints on restart.
	taintsSet bool
	// cloudBroker: the initial taints carry the cloud-broker taint (the node
	// has a cloud account); SetNodeTaints always keeps it.
	cloudBroker bool
	lendStatus  *rootdomain.LendStatus
	agedAfter   time.Duration
	raft        domain.ClusterCoordinator
	gossip      domain.ObservationStore
	vip         domain.VIPStatus
	lend        domain.LendControl
	router      *rootdomain.RuntimeRouter
	rdmaMon     rootdomain.RDMAMonitor
	rdmaGang    *RDMAGangCoordinator
	// linkHealthInterval: see Deps.LinkHealthInterval.
	linkHealthInterval time.Duration
	checkouts          *SharedCheckoutManager
	oci                domain.OCIArtifacts
	nfsmgr             domain.NFSMounts
	nfsSpecs           []rootdomain.NFSMountSpec
	evictor            rootdomain.WorkloadEvictor
	csrIssuer          func() rootdomain.CSRIssuerCapability
	peerPool           domain.PeerEndpoints
	linkMon            domain.LinkControl
	peerStatus         PeerStatusReader
	peerEphemeral      map[string]bool
	peerNames          []string
	recentEvictions    []rootdomain.MigratedWorkload
	bundles            domain.BundleStore
	logReader          LogReader
	serviceUnit        string
	diagPaths          []struct{ name, path string }
	activeGangs        map[string]*ActiveRDMAGang
	buildGroups        map[string]*JobGroupTracker
	// hw: the node's hardware claim ledger (nil: none); its VM claims are published on
	// gossip and GET /v1/node/status.
	hw *rootdomain.HardwareClaimLedger
	// storageWarnings is set once at start.
	storageWarnings []string
}

func newNodeControl(cfg Config, d Deps) *NodeControl {
	gossip := d.Gossip
	if gossip == nil {
		gossip = rootdomain.NewObservationalStore()
	}
	var aged time.Duration
	if cfg.Policy != nil && cfg.Policy.Cluster != nil {
		aged = cfg.Policy.Cluster.AgedAfter
	}
	name := cfg.MachineName
	if name == "" {
		name = "local"
	}
	peerNames := make([]string, 0, len(d.PeerURLs))
	for pn := range d.PeerURLs {
		peerNames = append(peerNames, pn)
	}
	peerEphem := make(map[string]bool, len(d.PeerEphemeral))
	for k, v := range d.PeerEphemeral {
		peerEphem[k] = v
	}
	var diagPaths []struct{ name, path string }
	for _, dp := range d.DiagPaths {
		if dp.Path != "" {
			diagPaths = append(diagPaths, struct{ name, path string }{dp.Name, dp.Path})
		}
	}
	nc := &NodeControl{
		nodeName:           name,
		ephemeral:          d.Ephemeral,
		taints:             append([]domain.Taint(nil), d.InitialTaints...),
		cloudBroker:        domain.HasCloudBrokerTaint(d.InitialTaints),
		agedAfter:          aged,
		raft:               d.Raft,
		gossip:             gossip,
		vip:                d.VIP,
		lend:               d.Lend,
		router:             d.Router,
		rdmaMon:            d.RDMAMon,
		rdmaGang:           d.RDMAGang,
		linkHealthInterval: d.LinkHealthInterval,
		checkouts:          d.Checkouts,
		oci:                d.OCI,
		nfsmgr:             d.NFSMgr,
		nfsSpecs:           append([]rootdomain.NFSMountSpec(nil), d.NFSSpecs...),
		evictor:            d.Evictor,
		csrIssuer:          d.CSRIssuer,
		peerPool:           d.PeerPool,
		linkMon:            d.LinkMonitor,
		peerStatus:         d.PeerStatusReader,
		peerEphemeral:      peerEphem,
		peerNames:          peerNames,
		bundles:            d.Bundles,
		logReader:          d.LogReader,
		serviceUnit:        cfg.ServerUnit,
		diagPaths:          diagPaths,
		activeGangs:        make(map[string]*ActiveRDMAGang),
		buildGroups:        make(map[string]*JobGroupTracker),
		hw:                 d.HardwareClaims,
		storageWarnings:    slices.Clone(d.StorageWarnings),
	}
	var store domain.ConfigStore
	if d.Store != nil {
		store = d.Store
	}
	nc.hydrateNodeSchedule(store)
	return nc
}

func validateTaints(taints []domain.Taint) error {
	for i, t := range taints {
		if strings.TrimSpace(t.Key) == "" {
			return fmt.Errorf("taints[%d].key is required: %w", i, rootdomain.ErrValidation)
		}
		switch t.Effect {
		case domain.EffectNoSchedule, domain.EffectPreferNoSchedule, domain.EffectNoExecute:
		default:
			return fmt.Errorf("taints[%d].effect %q must be NoSchedule, PreferNoSchedule or NoExecute: %w", i, t.Effect, rootdomain.ErrValidation)
		}
	}
	return nil
}

func formatTaints(taints []domain.Taint) []string {
	out := make([]string, 0, len(taints))
	for _, t := range taints {
		if t.Value != "" {
			out = append(out, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, t.Effect))
		} else {
			out = append(out, fmt.Sprintf("%s:%s", t.Key, t.Effect))
		}
	}
	return out
}

// gangSchedules returns the schedule state of every machine a gang names: the
// local node's own, and each peer's as its status reader reports it (a peer
// that cannot be read is left out; its router refuses host-network ranks on a
// cloud broker anyway).
func (n *NodeControl) gangSchedules(ctx context.Context, spec domain.RDMAGangSpec) map[string]domain.NodeScheduleState {
	n.mu.RLock()
	local := n.scheduleStateLocked()
	reader := n.peerStatus
	n.mu.RUnlock()
	out := map[string]domain.NodeScheduleState{}
	for _, r := range spec.Ranks {
		if _, ok := out[r.Machine]; ok {
			continue
		}
		if r.Machine == local.Name || r.Machine == "" {
			out[r.Machine] = local
			continue
		}
		if reader != nil {
			if st, err := reader.NodeSchedule(ctx, r.Machine); err == nil {
				out[r.Machine] = st
			}
		}
	}
	return out
}

func (n *NodeControl) scheduleStateLocked() domain.NodeScheduleState {
	return domain.NodeScheduleState{
		Name:      n.nodeName,
		Cordoned:  n.cordoned,
		Ephemeral: n.ephemeral,
		Taints:    append([]domain.Taint(nil), n.taints...),
	}
}

// NodeStatus returns a live snapshot of node governance, consensus, memory lending, RDMA, and gossip.
func (s *Service) NodeStatus(ctx context.Context) NodeStatusSnapshot {
	nc := s.nodeCtrl
	nc.mu.RLock()
	sched := nc.scheduleStateLocked()
	var lendCopy *rootdomain.LendStatus
	if nc.lendStatus != nil {
		cp := *nc.lendStatus
		lendCopy = &cp
	}
	gangIDs := make([]string, 0, len(nc.activeGangs))
	for id := range nc.activeGangs {
		gangIDs = append(gangIDs, id)
	}
	groups := make([]GroupSummary, 0, len(nc.buildGroups))
	for _, tr := range nc.buildGroups {
		groups = append(groups, tr.Summary())
	}
	name := nc.nodeName
	raftNode := nc.raft
	vipMgr := nc.vip
	rdmaMon := nc.rdmaMon
	gossip := nc.gossip
	linkMon := nc.linkMon
	peerPool := nc.peerPool
	recentEvicts := append([]rootdomain.MigratedWorkload(nil), nc.recentEvictions...)
	csrFn := nc.csrIssuer
	nc.mu.RUnlock()

	var linkStatus *rootdomain.LinkStatus
	if linkMon != nil {
		st := linkMon.Status()
		linkStatus = &st
	} else if peerPool != nil {
		mode := "primary"
		forced := peerPool.ForcedFallback()
		if forced {
			mode = "fallback"
		}
		linkStatus = &rootdomain.LinkStatus{
			Enabled:        false,
			Mode:           mode,
			ForcedFallback: forced,
		}
	}

	cons := ConsensusStatusSnapshot{Enabled: raftNode != nil}
	if raftNode != nil {
		term, isLeader, leaderID, commitIdx := raftNode.Status()
		cons.Term = term
		cons.Leader = isLeader
		cons.LeaderID = leaderID
		cons.CommitIndex = commitIdx
	}
	if vipMgr != nil {
		cons.HoldingVIP = vipMgr.Holding()
		cons.VIPCIDR = vipMgr.VirtualCIDR()
	}

	var ports []rootdomain.RDMAPortInfo
	if rdmaMon != nil {
		if probed, err := rdmaMon.ProbePorts(ctx); err == nil {
			ports = probed
		}
	}

	var csr *rootdomain.CSRIssuerCapability
	if csrFn != nil {
		c := csrFn()
		csr = &c
	}

	return NodeStatusSnapshot{
		CSRIssuer:        csr,
		Name:             name,
		Schedule:         sched,
		Lend:             lendCopy,
		Consensus:        cons,
		Link:             linkStatus,
		RecentEvictions:  recentEvicts,
		RDMAPorts:        ports,
		ActiveGangs:      gangIDs,
		BuildGroups:      groups,
		Gossip:           gossip.Snapshot(),
		ClusterLinks:     s.EffectiveClusterLinks(ctx),
		RDMAObservations: rdmaObservations(gossip),
		HardwareClaims:   nodeHardwareClaims(nc.hw),
		// The hardware ledger is wired only when this node runs the VM service.
		SupportsVMDeviceClasses: nc.hw != nil,
		StorageWarnings:         slices.Clone(nc.storageWarnings),
	}
}

// nodeHardwareClaims is the ledger's VM claims for GET /v1/node/status (an empty list
// without a ledger or running hardware VM).
func nodeHardwareClaims(l *rootdomain.HardwareClaimLedger) []rootdomain.HardwareClaimSummary {
	if l == nil {
		return []rootdomain.HardwareClaimSummary{}
	}
	return l.VMSummaries()
}

// SetNodeTaints validates and updates node taints. With consensus on, the change is proposed
// (or forwarded to the leader) through Raft and the in-memory taints change only once it
// commits; standalone, it is saved in the local store first. An observational update goes to
// gossip. On a node with a cloud account the cloud-broker taint is always kept: a new list
// without it gets it re-added.
func (s *Service) SetNodeTaints(ctx context.Context, taints []domain.Taint) error {
	if err := validateTaints(taints); err != nil {
		return err
	}
	nc := s.nodeCtrl
	nc.mu.RLock()
	taints = domain.WithCloudBrokerTaint(taints, nc.cloudBroker)
	nodeName := nc.nodeName
	raftNode := nc.raft
	gossip := nc.gossip
	cordoned := nc.cordoned
	nc.mu.RUnlock()

	formatted := formatTaints(taints)
	if raftNode != nil {
		if err := s.proposeNodeSchedule(ctx, raftNode, rootdomain.CoordinationCommand{
			Op:     rootdomain.OpSetTaints,
			NodeID: nodeName,
			Taints: formatted,
		}); err != nil {
			return fmt.Errorf("replicate node taints: %w", err)
		}
	} else if err := s.saveLocalNodeSchedule(ctx, localNodeSchedule{Cordoned: cordoned, Taints: formatted, TaintsSet: true}); err != nil {
		return err
	}
	nc.mu.Lock()
	nc.taints = append([]domain.Taint(nil), taints...)
	nc.mu.Unlock()
	_ = gossip.Set("node."+nodeName+".taints", formatted, time.Now().UTC().UnixMilli(), nodeName)
	for _, t := range taints {
		if t.Effect == domain.EffectNoExecute {
			s.enforceNoExecuteTaints(ctx, taints)
			break
		}
	}
	return nil
}

// SetNodeCordon updates whether new workloads may schedule on this node. With consensus on,
// the change is proposed (or forwarded to the leader) through Raft; standalone, it is saved in
// the local store. The in-memory flag changes only after that succeeds, so it survives a
// daemon restart.
func (s *Service) SetNodeCordon(ctx context.Context, cordoned bool) error {
	nc := s.nodeCtrl
	nc.mu.RLock()
	nodeName := nc.nodeName
	raftNode := nc.raft
	gossip := nc.gossip
	local := localNodeSchedule{Cordoned: cordoned, Taints: formatTaints(nc.taints), TaintsSet: nc.taintsSet}
	nc.mu.RUnlock()

	if raftNode != nil {
		if err := s.proposeNodeSchedule(ctx, raftNode, rootdomain.CoordinationCommand{
			Op:       rootdomain.OpSetCordon,
			NodeID:   nodeName,
			Cordoned: cordoned,
		}); err != nil {
			return fmt.Errorf("replicate node cordon: %w", err)
		}
	} else if err := s.saveLocalNodeSchedule(ctx, local); err != nil {
		return err
	}
	nc.mu.Lock()
	nc.cordoned = cordoned
	nc.mu.Unlock()
	_ = gossip.Set("node."+nodeName+".cordoned", cordoned, time.Now().UTC().UnixMilli(), nodeName)
	return nil
}

// DrainNode cordons the node and partitions running candidates into immediate evictions vs
// graceful wait using domain.PlanNodeDrain.
func (s *Service) DrainNode(ctx context.Context, targetNode string, candidates []domain.DrainCandidate) (DrainPlan, error) {
	return s.DrainNodeWithOptions(ctx, targetNode, candidates, false, "")
}

// DrainNodeWithOptions optionally executes container migration and job eviction when execute is true.
func (s *Service) DrainNodeWithOptions(ctx context.Context, targetNode string, candidates []domain.DrainCandidate, execute bool, preferredTarget string) (DrainPlan, error) {
	if execute {
		res, err := s.EvacuateNode(ctx, EvacuateRequest{
			TargetNode:      targetNode,
			PreferredTarget: preferredTarget,
			Reason:          "node drain",
		})
		if err != nil {
			return DrainPlan{}, err
		}
		return DrainPlan{
			Node:           res.Node,
			Cordoned:       res.Cordoned,
			EvictImmediate: res.EvictedJobs,
			WaitGraceful:   res.WaitGraceful,
			MigratedVMs:    res.MigratedVMs,
		}, nil
	}
	if strings.TrimSpace(targetNode) == "" {
		targetNode = s.nodeCtrl.nodeName
	}
	if targetNode == s.nodeCtrl.nodeName {
		if err := s.SetNodeCordon(ctx, true); err != nil {
			return DrainPlan{}, err
		}
	}
	if len(candidates) == 0 && s.store != nil {
		jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{})
		if err != nil {
			return DrainPlan{}, err
		}
		for _, j := range jobs {
			if j.State == domain.JobRunning || j.State == domain.JobPaused {
				candidates = append(candidates, domain.DrainCandidate{
					JobID:       j.ID,
					Preemptible: s.isPreemptibleJob(j),
				})
			}
		}
	}

	s.nodeCtrl.mu.RLock()
	sched := s.nodeCtrl.scheduleStateLocked()
	ephem := s.nodeCtrl.ephemeral
	nfsmgr := s.nodeCtrl.nfsmgr
	nfsSpecs := append([]rootdomain.NFSMountSpec(nil), s.nodeCtrl.nfsSpecs...)
	s.nodeCtrl.mu.RUnlock()

	if ephem && nfsmgr != nil && len(nfsSpecs) > 0 && targetNode == s.nodeCtrl.nodeName {
		_ = nfsmgr.UnmountAll(ctx, nfsSpecs, true)
	}

	sched.Name = targetNode
	sched.Cordoned = true
	sched.Draining = true

	evict, wait := domain.PlanNodeDrain(sched, candidates)
	return DrainPlan{
		Node:           targetNode,
		Cordoned:       true,
		EvictImmediate: evict,
		WaitGraceful:   wait,
	}, nil
}

func (s *Service) isPreemptibleJob(j *domain.Job) bool {
	if j == nil {
		return false
	}
	if j.Spec.Build != nil && s.policy() != nil && s.policy().Builds != nil {
		if prof := s.policy().Builds.Profiles[j.Spec.Build.Profile]; prof != nil && prof.Preemptible {
			return true
		}
	}
	return false
}

// ReclaimPreemptibleJobs cancels running preemptible jobs (used by LendController.ReclaimMemory
// when the desktop reserve is reclaimed from memory lent to preemptible jobs).
func (s *Service) ReclaimPreemptibleJobs(ctx context.Context) ([]string, error) {
	if s.store == nil {
		return nil, nil
	}
	jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{})
	if err != nil {
		return nil, err
	}
	var evicted []string
	for _, j := range jobs {
		if !j.State.Active() || !s.isPreemptibleJob(j) {
			continue
		}
		if _, err := s.cancelJob(ctx, j.ID); err != nil && !errors.Is(err, domain.ErrAlreadyFinished) {
			return evicted, err
		}
		evicted = append(evicted, j.ID)
	}
	return evicted, nil
}

// LendMemory lends part of the interactive workstation's desktop memory reserve to preemptible
// jobs. It does not change whether the node takes ordinary jobs (see Cordon).
func (s *Service) LendMemory(ctx context.Context) (rootdomain.LendStatus, error) {
	nc := s.nodeCtrl
	if nc.lend == nil {
		return rootdomain.LendStatus{}, fmt.Errorf("memory lending is not enabled (set interactive.enabled): %w", rootdomain.ErrValidation)
	}
	st, err := nc.lend.LendMemory(ctx)
	if err != nil {
		return rootdomain.LendStatus{}, err
	}
	now := time.Now().UTC().UnixMilli()
	nc.mu.Lock()
	nc.lendStatus = &st
	nc.mu.Unlock()
	_ = nc.gossip.Set("node."+nc.nodeName+".mode", string(st.Mode), now, nc.nodeName)
	_ = nc.gossip.Set("node."+nc.nodeName+".borrowed_gib", st.BorrowedPreemptibleGiB, now, nc.nodeName)
	return st, nil
}

// ReclaimMemory cancels the preemptible jobs using lent memory and restores the workstation's
// desktop memory reserve.
func (s *Service) ReclaimMemory(ctx context.Context) (rootdomain.LendStatus, error) {
	nc := s.nodeCtrl
	if nc.lend == nil {
		return rootdomain.LendStatus{}, fmt.Errorf("memory lending is not enabled (set interactive.enabled): %w", rootdomain.ErrValidation)
	}
	st, err := nc.lend.ReclaimMemory(ctx)
	if err != nil {
		return rootdomain.LendStatus{}, err
	}
	now := time.Now().UTC().UnixMilli()
	nc.mu.Lock()
	nc.lendStatus = &st
	nc.mu.Unlock()
	_ = nc.gossip.Set("node."+nc.nodeName+".mode", string(st.Mode), now, nc.nodeName)
	_ = nc.gossip.Set("node."+nc.nodeName+".borrowed_gib", 0, now, nc.nodeName)
	return st, nil
}

// ConsensusStatus returns current Raft leadership/term/commit status.
func (s *Service) ConsensusStatus() ConsensusStatusSnapshot {
	nc := s.nodeCtrl
	snap := ConsensusStatusSnapshot{Enabled: nc.raft != nil}
	if nc.raft != nil {
		term, isLeader, leaderID, commitIdx := nc.raft.Status()
		snap.Term = term
		snap.Leader = isLeader
		snap.LeaderID = leaderID
		snap.CommitIndex = commitIdx
	}
	if nc.vip != nil {
		snap.HoldingVIP = nc.vip.Holding()
		snap.VIPCIDR = nc.vip.VirtualCIDR()
	}
	return snap
}

// SchedulePreview evaluates domain.PlanScheduling against provided node capacities (defaulting
// local node schedule state onto any matching entry).
func (s *Service) SchedulePreview(req domain.ScheduleRequest, nodes []domain.NodeCapacity) domain.ScheduleDecision {
	nc := s.nodeCtrl
	nc.mu.RLock()
	localSched := nc.scheduleStateLocked()
	agedAfter := nc.agedAfter
	nc.mu.RUnlock()

	cp := make([]domain.NodeCapacity, len(nodes))
	copy(cp, nodes)
	overlayHardwareClaims(cp, GossipHardwareClaims(nc.gossip))
	if nc.hw != nil {
		for i := range cp {
			if cp[i].Name == localSched.Name && cp[i].HardwareVMs == 0 && cp[i].HardwareVMGiB == 0 {
				// this node's own claims are read from its ledger, not gossip
				sum := nc.hw.VMSummaries()
				var mib int64
				for _, c := range sum {
					mib += c.MemoryMiB
				}
				cp[i].HardwareVMs, cp[i].HardwareVMGiB = len(sum), int((mib+1023)/1024)
			}
		}
	}
	for i := range cp {
		if cp[i].Name == localSched.Name && len(cp[i].Schedule.Taints) == 0 && !cp[i].Schedule.Cordoned && !cp[i].Schedule.Ephemeral {
			cp[i].Schedule = localSched
		}
	}
	return domain.PlanScheduling(time.Now().UTC(), agedAfter, cp, req)
}

// RDMAPorts probes local RDMA adapters using the configured RDMAMonitor.
func (s *Service) RDMAPorts(ctx context.Context) ([]rootdomain.RDMAPortInfo, error) {
	if s.nodeCtrl.rdmaMon == nil {
		return nil, fmt.Errorf("rdma monitor is not enabled: %w", rootdomain.ErrValidation)
	}
	return s.nodeCtrl.rdmaMon.ProbePorts(ctx)
}

// StartRDMAGang launches an atomic multi-rank RDMA gang and tracks it for lifecycle teardown.
func (s *Service) StartRDMAGang(ctx context.Context, spec domain.RDMAGangSpec, invByMachine map[string]rootdomain.HostInventory) (*ActiveRDMAGang, error) {
	nc := s.nodeCtrl
	if nc.rdmaGang == nil {
		return nil, fmt.Errorf("rdma gang coordinator is not enabled: %w", rootdomain.ErrValidation)
	}
	spec, err := s.resolveGangTransport(ctx, spec)
	if err != nil {
		return nil, err
	}
	if err := spec.CheckCloudBrokerPlacement(nc.gangSchedules(ctx, spec)); err != nil {
		return nil, err
	}
	active, err := nc.rdmaGang.StartGang(ctx, spec, invByMachine)
	if err != nil {
		return nil, err
	}
	nc.mu.Lock()
	nc.activeGangs[spec.ID] = active
	nc.mu.Unlock()
	return active, nil
}

// StopRDMAGang tears down all ranks of an active RDMA gang.
func (s *Service) StopRDMAGang(ctx context.Context, id string) error {
	nc := s.nodeCtrl
	if nc.rdmaGang == nil {
		return fmt.Errorf("rdma gang coordinator is not enabled: %w", rootdomain.ErrValidation)
	}
	nc.mu.Lock()
	active, ok := nc.activeGangs[id]
	if ok {
		delete(nc.activeGangs, id)
	}
	nc.mu.Unlock()
	if !ok {
		return domain.ErrNotFound
	}
	return nc.rdmaGang.TeardownGang(ctx, active)
}

// ShutdownGangs best-effort tears down all running RDMA gangs during daemon shutdown.
func (s *Service) ShutdownGangs(ctx context.Context) {
	nc := s.nodeCtrl
	if nc.rdmaGang == nil {
		return
	}
	nc.mu.Lock()
	gangs := make([]*ActiveRDMAGang, 0, len(nc.activeGangs))
	for id, g := range nc.activeGangs {
		gangs = append(gangs, g)
		delete(nc.activeGangs, id)
	}
	nc.mu.Unlock()
	for _, g := range gangs {
		_ = nc.rdmaGang.TeardownGang(ctx, g)
	}
}

// PlanBuildGroup expands a JobGroupSpec into individual matrix/shard jobs and registers a
// live JobGroupTracker for status inspection.
func (s *Service) PlanBuildGroup(spec domain.JobGroupSpec) (*domain.JobGroupPlan, GroupSummary, error) {
	plan, err := domain.ExpandJobGroup(spec)
	if err != nil {
		return nil, GroupSummary{}, err
	}
	tracker := NewJobGroupTracker(plan)
	nc := s.nodeCtrl
	nc.mu.Lock()
	nc.buildGroups[plan.GroupID] = tracker
	nc.mu.Unlock()
	return plan, tracker.Summary(), nil
}

// GetBuildGroup returns the summary of a tracked build group.
func (s *Service) GetBuildGroup(id string) (GroupSummary, bool) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	tr, ok := nc.buildGroups[id]
	nc.mu.RUnlock()
	if !ok {
		return GroupSummary{}, false
	}
	return tr.Summary(), true
}

// PushOCIArtifact publishes artifact files to the configured OCI registry.
func (s *Service) PushOCIArtifact(ctx context.Context, repo, tag string, files []rootdomain.ArtifactFile) (string, error) {
	if s.nodeCtrl.oci == nil {
		return "", fmt.Errorf("oci artifact client is not configured: %w", rootdomain.ErrValidation)
	}
	return s.nodeCtrl.oci.Push(ctx, repo, tag, files)
}

// PullOCIArtifact fetches artifact files from the configured OCI registry.
func (s *Service) PullOCIArtifact(ctx context.Context, repo, ref string) ([]rootdomain.ArtifactFile, error) {
	if s.nodeCtrl.oci == nil {
		return nil, fmt.Errorf("oci artifact client is not configured: %w", rootdomain.ErrValidation)
	}
	return s.nodeCtrl.oci.Pull(ctx, repo, ref)
}

// NFSStatus reports mountinfo status across configured shared NFSv4 mounts.
func (s *Service) NFSStatus(ctx context.Context) ([]rootdomain.NFSMountStatus, error) {
	nc := s.nodeCtrl
	if nc.nfsmgr == nil {
		return []rootdomain.NFSMountStatus{}, nil
	}
	nc.mu.RLock()
	specs := append([]rootdomain.NFSMountSpec(nil), nc.nfsSpecs...)
	nc.mu.RUnlock()
	return nc.nfsmgr.Status(ctx, specs)
}

func (s *Service) findNFSSpec(name string) (rootdomain.NFSMountSpec, bool) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	defer nc.mu.RUnlock()
	for _, spec := range nc.nfsSpecs {
		if spec.Name == name {
			return spec, true
		}
	}
	return rootdomain.NFSMountSpec{}, false
}

// MountNFS reconciles a named configured NFSv4 mount (or all when name is empty).
func (s *Service) MountNFS(ctx context.Context, name string) ([]rootdomain.NFSMountStatus, error) {
	nc := s.nodeCtrl
	if nc.nfsmgr == nil {
		return nil, fmt.Errorf("nfs storage manager is not configured: %w", rootdomain.ErrValidation)
	}
	var specs []rootdomain.NFSMountSpec
	if strings.TrimSpace(name) != "" {
		spec, ok := s.findNFSSpec(name)
		if !ok {
			return nil, fmt.Errorf("nfs mount %q not configured: %w", name, domain.ErrNotFound)
		}
		specs = []rootdomain.NFSMountSpec{spec}
	} else {
		nc.mu.RLock()
		specs = append([]rootdomain.NFSMountSpec(nil), nc.nfsSpecs...)
		nc.mu.RUnlock()
	}
	out := make([]rootdomain.NFSMountStatus, 0, len(specs))
	for _, sp := range specs {
		st, err := nc.nfsmgr.EnsureMounted(ctx, sp)
		if err != nil {
			return out, err
		}
		out = append(out, st)
	}
	return out, nil
}

// UnmountNFS cleanly unmounts a named configured NFSv4 mount (or all when name is empty).
func (s *Service) UnmountNFS(ctx context.Context, name string, lazy bool) error {
	nc := s.nodeCtrl
	if nc.nfsmgr == nil {
		return fmt.Errorf("nfs storage manager is not configured: %w", rootdomain.ErrValidation)
	}
	if strings.TrimSpace(name) != "" {
		spec, ok := s.findNFSSpec(name)
		if !ok {
			return fmt.Errorf("nfs mount %q not configured: %w", name, domain.ErrNotFound)
		}
		return nc.nfsmgr.Unmount(ctx, spec.MountPoint, lazy)
	}
	nc.mu.RLock()
	specs := append([]rootdomain.NFSMountSpec(nil), nc.nfsSpecs...)
	nc.mu.RUnlock()
	return nc.nfsmgr.UnmountAll(ctx, specs, lazy)
}

// ClusterState returns the replicated ClusterFSM SQLite snapshot when Raft consensus is enabled.
func (s *Service) ClusterState() (rootdomain.ClusterStateSnapshot, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil || raftNode.StateReader() == nil {
		return rootdomain.ClusterStateSnapshot{}, nil
	}
	return raftNode.StateReader().SnapshotState()
}

// AddClusterMember dynamically adds or promotes a Raft member on the current cluster leader.
func (s *Service) AddClusterMember(ctx context.Context, peer rootdomain.PeerConfig) ([]rootdomain.PeerConfig, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil {
		return nil, fmt.Errorf("consensus is not enabled: %w", rootdomain.ErrValidation)
	}
	peer.ID = strings.TrimSpace(peer.ID)
	peer.Addr = strings.TrimRight(strings.TrimSpace(peer.Addr), "/")
	if peer.ID == "" || peer.Addr == "" {
		return nil, fmt.Errorf("id and addr are required: %w", rootdomain.ErrValidation)
	}
	if peer.Role == "" {
		peer.Role = rootdomain.RoleVoter
	}
	switch peer.Role {
	case rootdomain.RoleVoter, rootdomain.RoleWitness, rootdomain.RoleNonVoter:
	default:
		return nil, fmt.Errorf("invalid role %q: %w", peer.Role, rootdomain.ErrValidation)
	}
	var err error
	if peer.Role == rootdomain.RoleNonVoter {
		err = raftNode.AddLearner(ctx, peer)
	} else {
		err = raftNode.AddVoter(ctx, peer)
	}
	if err != nil {
		return nil, err
	}
	return raftNode.Peers(), nil
}

// RemoveClusterMember dynamically removes a Raft member on the current cluster leader.
func (s *Service) RemoveClusterMember(ctx context.Context, id string) ([]rootdomain.PeerConfig, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil {
		return nil, fmt.Errorf("consensus is not enabled: %w", rootdomain.ErrValidation)
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("member id is required: %w", rootdomain.ErrValidation)
	}
	if err := raftNode.RemoveNode(ctx, id); err != nil {
		return nil, err
	}
	return raftNode.Peers(), nil
}

// ProposeClusterSync proposes a cluster-state replication mutation (nodes/VMs/drives/config/KV)
// through the Raft leader into ClusterFSM.
func (s *Service) ProposeClusterSync(ctx context.Context, cmd rootdomain.CoordinationCommand) (uint64, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil {
		return 0, fmt.Errorf("consensus is not enabled: %w", rootdomain.ErrValidation)
	}
	if !raftNode.SyncableOp(cmd.Op) {
		return 0, fmt.Errorf("unsupported cluster sync op %q: %w", cmd.Op, rootdomain.ErrValidation)
	}
	if err := raftNode.ValidateSyncCommand(cmd); err != nil {
		return 0, fmt.Errorf("%v: %w", err, rootdomain.ErrValidation)
	}
	if cmd.RequestID != "" {
		// The proposer wants the command's own outcome (a refused condition is a
		// conflict error).
		return 0, raftNode.ProposeChecked(ctx, cmd)
	}
	return raftNode.Propose(ctx, cmd)
}

func (n *NodeControl) recordEvictions(list []rootdomain.MigratedWorkload) {
	if len(list) == 0 {
		return
	}
	n.mu.Lock()
	n.recentEvictions = append(n.recentEvictions, list...)
	if len(n.recentEvictions) > 50 {
		n.recentEvictions = append([]rootdomain.MigratedWorkload(nil), n.recentEvictions[len(n.recentEvictions)-50:]...)
	}
	n.mu.Unlock()
}

// LocalEvictionPeer returns this node's live schedule state (cordon,
// ephemeral, taints) as seen by POST /v1/node/cordon and /v1/node/taints, so
// the VM service can refuse VMs this node does not admit.
func (s *Service) LocalEvictionPeer() rootdomain.EvictionPeer {
	if s == nil || s.nodeCtrl == nil {
		return rootdomain.EvictionPeer{}
	}
	nc := s.nodeCtrl
	nc.mu.RLock()
	defer nc.mu.RUnlock()
	st := nc.scheduleStateLocked()
	// A node without local workloads keeps its system taint even when
	// POST /v1/node/taints replaced the list without it.
	taints := domain.WithNoLocalWorkloadsTaint(st.Taints, s.cfg.NoLocalWorkloads)
	return rootdomain.EvictionPeer{
		Name:      st.Name,
		Ephemeral: st.Ephemeral,
		Cordoned:  st.Cordoned,
		Draining:  st.Draining,
		Taints:    toEvictionTaints(taints),
	}
}

func toEvictionTaints(taints []domain.Taint) []rootdomain.EvictionTaint {
	out := make([]rootdomain.EvictionTaint, 0, len(taints))
	for _, t := range taints {
		out = append(out, rootdomain.EvictionTaint{
			Key:    t.Key,
			Value:  t.Value,
			Effect: string(t.Effect),
		})
	}
	return out
}

func (s *Service) collectEvictionPeers(ctx context.Context) []rootdomain.EvictionPeer {
	nc := s.nodeCtrl
	nc.mu.RLock()
	nodeName := nc.nodeName
	names := append([]string(nil), nc.peerNames...)
	reader := nc.peerStatus
	ephemMap := nc.peerEphemeral
	raftNode := nc.raft
	nc.mu.RUnlock()

	// Nodes added through the directory are candidates too; witnesses run no workloads.
	if raftNode != nil {
		for _, rec := range raftNode.Directory() {
			if rec.Role != rootdomain.RoleWitness && !slices.Contains(names, rec.ID) {
				names = append(names, rec.ID)
			}
		}
	}
	slices.Sort(names)
	if raftNode != nil {
		removed := raftNode.RemovedNodes()
		names = slices.DeleteFunc(names, func(name string) bool { return removed[name] })
	}
	peers := make([]rootdomain.EvictionPeer, 0, len(names))
	for _, name := range names {
		if name == "" || name == nodeName {
			continue
		}
		ep := rootdomain.EvictionPeer{
			Name:      name,
			Ephemeral: ephemMap[name],
		}
		if reader != nil {
			qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			st, err := reader.NodeSchedule(qCtx, name)
			cancel()
			if err == nil {
				ep.Ephemeral = st.Ephemeral
				ep.Cordoned = st.Cordoned
				ep.Draining = st.Draining
				ep.Taints = toEvictionTaints(st.Taints)
			}
		}
		peers = append(peers, ep)
	}
	return peers
}

func (s *Service) enforceNoExecuteTaints(ctx context.Context, taints []domain.Taint) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	evictor := nc.evictor
	nodeName := nc.nodeName
	sched := nc.scheduleStateLocked()
	nc.mu.RUnlock()

	if evictor != nil {
		migrated, err := evictor.EvictWorkloads(ctx, rootdomain.EvictionRequest{
			Reason:       "NoExecute taint",
			SourceNode:   nodeName,
			SourceTaints: toEvictionTaints(taints),
			Candidates:   s.collectEvictionPeers(ctx),
		})
		if err != nil {
			s.log.Warn("NoExecute VM eviction failed", "node", nodeName, "error", errText(err))
		} else if len(migrated) > 0 {
			nc.recordEvictions(migrated)
		}
	}

	if s.store != nil {
		jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{})
		if err == nil {
			for _, j := range jobs {
				if !j.State.Active() {
					continue
				}
				_, _, evict, _ := domain.EvaluateTaints(sched, j.Spec.Tolerations)
				if evict && s.isPreemptibleJob(j) {
					_, _ = s.cancelJob(ctx, j.ID)
				}
			}
		}
	}
}

// EvacuateNode cordons the node, migrates running non-pinned VMs/containers to eligible peers,
// and optionally evicts immediate jobs (preemptible or untolerated NoExecute).
func (s *Service) EvacuateNode(ctx context.Context, req EvacuateRequest) (EvacuationResult, error) {
	nc := s.nodeCtrl
	targetNode := strings.TrimSpace(req.TargetNode)
	if targetNode == "" {
		targetNode = nc.nodeName
	}
	if targetNode == nc.nodeName {
		if err := s.SetNodeCordon(ctx, true); err != nil {
			if !req.localCordonFallback {
				return EvacuationResult{}, err
			}
			// an undocked node may not reach the leader: cordon locally so it still
			// evacuates; the replicated flag catches up once it can propose again
			s.log.Warn("replicate undock cordon failed; cordoning locally", "node", nc.nodeName, "error", errText(err))
			s.cordonLocally(true)
		}
	}

	nc.mu.RLock()
	sched := nc.scheduleStateLocked()
	ephem := nc.ephemeral
	nfsmgr := nc.nfsmgr
	nfsSpecs := append([]rootdomain.NFSMountSpec(nil), nc.nfsSpecs...)
	evictor := nc.evictor
	nc.mu.RUnlock()

	if ephem && nfsmgr != nil && len(nfsSpecs) > 0 && targetNode == nc.nodeName {
		_ = nfsmgr.UnmountAll(ctx, nfsSpecs, true)
	}

	var migrated []rootdomain.MigratedWorkload
	if evictor != nil {
		res, err := evictor.EvictWorkloads(ctx, rootdomain.EvictionRequest{
			Reason:          req.Reason,
			SourceNode:      targetNode,
			PreferredTarget: req.PreferredTarget,
			PreferPermanent: req.PreferPermanent,
			Candidates:      s.collectEvictionPeers(ctx),
		})
		if err != nil {
			return EvacuationResult{}, err
		}
		migrated = res
		nc.recordEvictions(migrated)
	}

	includeJobs := true
	if req.IncludeJobs != nil {
		includeJobs = *req.IncludeJobs
	}

	var evictedJobs, waitGraceful []string
	if includeJobs && s.store != nil {
		sched.Name = targetNode
		sched.Cordoned = true
		sched.Draining = true

		jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{})
		if err != nil {
			return EvacuationResult{}, err
		}
		var cands []domain.DrainCandidate
		for _, j := range jobs {
			if j.State == domain.JobRunning || j.State == domain.JobPaused {
				cands = append(cands, domain.DrainCandidate{
					JobID:       j.ID,
					Preemptible: s.isPreemptibleJob(j),
					Tolerations: j.Spec.Tolerations,
				})
			}
		}
		evictIDs, waitIDs := domain.PlanNodeDrain(sched, cands)
		for _, id := range evictIDs {
			if _, err := s.cancelJob(ctx, id); err == nil || errors.Is(err, domain.ErrAlreadyFinished) {
				evictedJobs = append(evictedJobs, id)
			}
		}
		waitGraceful = waitIDs
	}

	return EvacuationResult{
		Node:         targetNode,
		Cordoned:     true,
		MigratedVMs:  migrated,
		EvictedJobs:  evictedJobs,
		WaitGraceful: waitGraceful,
	}, nil
}

// SetLinkMode switches peer routing between automatic carrier tracking ("auto") or pinned
// "primary" / "fallback" modes.
func (s *Service) SetLinkMode(mode string) (rootdomain.LinkStatus, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	linkMon := nc.linkMon
	peerPool := nc.peerPool
	nc.mu.RUnlock()

	if linkMon != nil {
		return linkMon.SetManualMode(mode)
	}
	if peerPool == nil {
		return rootdomain.LinkStatus{}, fmt.Errorf("link failover is not configured: %w", rootdomain.ErrValidation)
	}
	norm := strings.ToLower(strings.TrimSpace(mode))
	switch norm {
	case "auto", "primary":
		peerPool.ForceFallback(false)
	case "fallback":
		peerPool.ForceFallback(true)
	default:
		return rootdomain.LinkStatus{}, fmt.Errorf("invalid link mode %q: expected auto, primary, or fallback: %w", mode, rootdomain.ErrValidation)
	}
	forced := peerPool.ForcedFallback()
	resMode := "primary"
	if forced {
		resMode = "fallback"
	}
	return rootdomain.LinkStatus{
		Enabled:        false,
		Mode:           resMode,
		OverrideMode:   norm,
		ForcedFallback: forced,
	}, nil
}

// HandleUndock cordons this node and evacuates running workloads back onto permanent peers over
// any configured fallback links.
func (s *Service) HandleUndock(ctx context.Context) {
	nc := s.nodeCtrl
	nc.mu.Lock()
	nc.autoCordoned = true
	nc.mu.Unlock()
	res, err := s.EvacuateNode(ctx, EvacuateRequest{
		PreferPermanent:     true,
		Reason:              "primary link down",
		localCordonFallback: true,
	})
	if err != nil {
		s.log.Warn("undock evacuation failed", "node", nc.nodeName, "error", errText(err))
		return
	}
	s.log.Info("completed undock evacuation", "node", res.Node, "migrated_vms", len(res.MigratedVMs), "evicted_jobs", len(res.EvictedJobs))
}

// HandleRedock optionally uncordons the node when the primary dock link recovers after an
// automatic undock cordon.
func (s *Service) HandleRedock(ctx context.Context, uncordon bool) {
	if !uncordon {
		return
	}
	nc := s.nodeCtrl
	nc.mu.Lock()
	wasAuto := nc.autoCordoned
	nc.autoCordoned = false
	nc.mu.Unlock()
	if wasAuto {
		if err := s.SetNodeCordon(ctx, false); err != nil {
			s.log.Warn("redock uncordon failed", "node", nc.nodeName, "error", errText(err))
		}
	}
}
