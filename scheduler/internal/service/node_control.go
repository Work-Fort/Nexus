// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/artifacts"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/interactive"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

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
	Name        string                    `json:"name"`
	Schedule    domain.NodeScheduleState  `json:"schedule"`
	Away        *interactive.AwayStatus   `json:"away,omitempty"`
	Consensus   ConsensusStatusSnapshot   `json:"consensus"`
	RDMAPorts   []rootdomain.RDMAPortInfo `json:"rdma_ports,omitempty"`
	ActiveGangs []string                  `json:"active_gangs,omitempty"`
	BuildGroups []GroupSummary            `json:"build_groups,omitempty"`
	Gossip      consensus.GossipSnapshot  `json:"gossip"`
}

// DrainPlan describes the result of cordoning and planning drainage for a node.
type DrainPlan struct {
	Node           string   `json:"node"`
	Cordoned       bool     `json:"cordoned"`
	EvictImmediate []string `json:"evict_immediate,omitempty"`
	WaitGraceful   []string `json:"wait_graceful,omitempty"`
}

// NodeControl holds Phase 6.2 live governance, consensus, workstation, RDMA, and build-group
// state wired on Service.
type NodeControl struct {
	mu          sync.RWMutex
	nodeName    string
	ephemeral   bool
	cordoned    bool
	taints      []domain.Taint
	awayStatus  *interactive.AwayStatus
	agedAfter   time.Duration
	raft        *consensus.RaftNode
	gossip      *consensus.ObservationalStore
	vip         *consensus.VIPManager
	away        *interactive.AwayController
	router      *rootdomain.RuntimeRouter
	rdmaMon     rootdomain.RDMAMonitor
	rdmaGang    *RDMAGangCoordinator
	checkouts   *SharedCheckoutManager
	oci         *artifacts.OCIArtifactClient
	nfsmgr      *storage.NFSManager
	nfsSpecs    []rootdomain.NFSMountSpec
	activeGangs map[string]*ActiveRDMAGang
	buildGroups map[string]*JobGroupTracker
}

func newNodeControl(cfg Config, d Deps) *NodeControl {
	gossip := d.Gossip
	if gossip == nil {
		gossip = consensus.NewObservationalStore()
	}
	var aged time.Duration
	if cfg.Policy != nil && cfg.Policy.Cluster != nil {
		aged = cfg.Policy.Cluster.AgedAfter
	}
	name := cfg.MachineName
	if name == "" {
		name = "local"
	}
	return &NodeControl{
		nodeName:    name,
		ephemeral:   d.Ephemeral,
		taints:      append([]domain.Taint(nil), d.InitialTaints...),
		agedAfter:   aged,
		raft:        d.Raft,
		gossip:      gossip,
		vip:         d.VIP,
		away:        d.Away,
		router:      d.Router,
		rdmaMon:     d.RDMAMon,
		rdmaGang:    d.RDMAGang,
		checkouts:   d.Checkouts,
		oci:         d.OCI,
		nfsmgr:      d.NFSMgr,
		nfsSpecs:    append([]rootdomain.NFSMountSpec(nil), d.NFSSpecs...),
		activeGangs: make(map[string]*ActiveRDMAGang),
		buildGroups: make(map[string]*JobGroupTracker),
	}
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

func (n *NodeControl) scheduleStateLocked() domain.NodeScheduleState {
	return domain.NodeScheduleState{
		Name:      n.nodeName,
		Cordoned:  n.cordoned,
		Ephemeral: n.ephemeral,
		Taints:    append([]domain.Taint(nil), n.taints...),
	}
}

// NodeStatus returns a live snapshot of node governance, consensus, away mode, RDMA, and gossip.
func (s *Service) NodeStatus(ctx context.Context) NodeStatusSnapshot {
	nc := s.nodeCtrl
	nc.mu.RLock()
	sched := nc.scheduleStateLocked()
	var awayCopy *interactive.AwayStatus
	if nc.awayStatus != nil {
		cp := *nc.awayStatus
		awayCopy = &cp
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
	nc.mu.RUnlock()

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
		cons.VIPCIDR = vipMgr.CIDR
	}

	var ports []rootdomain.RDMAPortInfo
	if rdmaMon != nil {
		if probed, err := rdmaMon.ProbePorts(ctx); err == nil {
			ports = probed
		}
	}

	return NodeStatusSnapshot{
		Name:        name,
		Schedule:    sched,
		Away:        awayCopy,
		Consensus:   cons,
		RDMAPorts:   ports,
		ActiveGangs: gangIDs,
		BuildGroups: groups,
		Gossip:      gossip.Snapshot(),
	}
}

// SetNodeTaints validates and updates node taints, replicating through Raft when leader and
// recording an observational update in gossip.
func (s *Service) SetNodeTaints(ctx context.Context, taints []domain.Taint) error {
	if err := validateTaints(taints); err != nil {
		return err
	}
	nc := s.nodeCtrl
	nc.mu.Lock()
	nc.taints = append([]domain.Taint(nil), taints...)
	nodeName := nc.nodeName
	raftNode := nc.raft
	gossip := nc.gossip
	nc.mu.Unlock()

	formatted := formatTaints(taints)
	if raftNode != nil {
		if _, isLeader, _, _ := raftNode.Status(); isLeader {
			if _, err := raftNode.Propose(ctx, consensus.CoordinationCommand{
				Op:     consensus.OpSetTaints,
				NodeID: nodeName,
				Taints: formatted,
			}); err != nil && !errors.Is(err, consensus.ErrNotLeader) {
				return err
			}
		}
	}
	_ = gossip.Set("node."+nodeName+".taints", formatted, time.Now().UTC().UnixMilli(), nodeName)
	return nil
}

// SetNodeCordon updates whether new workloads may schedule on this node.
func (s *Service) SetNodeCordon(ctx context.Context, cordoned bool) error {
	nc := s.nodeCtrl
	nc.mu.Lock()
	nc.cordoned = cordoned
	nodeName := nc.nodeName
	raftNode := nc.raft
	gossip := nc.gossip
	nc.mu.Unlock()

	if raftNode != nil {
		if _, isLeader, _, _ := raftNode.Status(); isLeader {
			if _, err := raftNode.Propose(ctx, consensus.CoordinationCommand{
				Op:       consensus.OpSetCordon,
				NodeID:   nodeName,
				Cordoned: cordoned,
			}); err != nil && !errors.Is(err, consensus.ErrNotLeader) {
				return err
			}
		}
	}
	_ = gossip.Set("node."+nodeName+".cordoned", cordoned, time.Now().UTC().UnixMilli(), nodeName)
	return nil
}

// DrainNode cordons the node and partitions running candidates into immediate evictions vs
// graceful wait using domain.PlanNodeDrain.
func (s *Service) DrainNode(ctx context.Context, targetNode string, candidates []domain.DrainCandidate) (DrainPlan, error) {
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
	if j.Spec.Build != nil && s.cfg.Policy != nil && s.cfg.Policy.Builds != nil {
		if prof := s.cfg.Policy.Builds.Profiles[j.Spec.Build.Profile]; prof != nil && prof.Preemptible {
			return true
		}
	}
	return false
}

// ReclaimPreemptibleJobs cancels running preemptible jobs (used by AwayController.ComeBack
// when desktop memory is reclaimed from borrowed away-mode capacity).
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
		if _, err := s.Cancel(ctx, j.ID); err != nil && !errors.Is(err, domain.ErrAlreadyFinished) {
			return evicted, err
		}
		evicted = append(evicted, j.ID)
	}
	return evicted, nil
}

// GoAway switches the interactive workstation to away mode, reclaiming desktop memory for
// preemptible backfill jobs.
func (s *Service) GoAway(ctx context.Context) (interactive.AwayStatus, error) {
	nc := s.nodeCtrl
	if nc.away == nil {
		return interactive.AwayStatus{}, fmt.Errorf("interactive away mode is not enabled: %w", rootdomain.ErrValidation)
	}
	st, err := nc.away.GoAway(ctx)
	if err != nil {
		return interactive.AwayStatus{}, err
	}
	now := time.Now().UTC().UnixMilli()
	nc.mu.Lock()
	nc.awayStatus = &st
	nc.mu.Unlock()
	_ = nc.gossip.Set("node."+nc.nodeName+".mode", string(st.Mode), now, nc.nodeName)
	_ = nc.gossip.Set("node."+nc.nodeName+".borrowed_gib", st.BorrowedPreemptibleGiB, now, nc.nodeName)
	return st, nil
}

// ComeBack restores the interactive workstation reserve and evicts borrowed preemptible jobs.
func (s *Service) ComeBack(ctx context.Context) (interactive.AwayStatus, error) {
	nc := s.nodeCtrl
	if nc.away == nil {
		return interactive.AwayStatus{}, fmt.Errorf("interactive away mode is not enabled: %w", rootdomain.ErrValidation)
	}
	st, err := nc.away.ComeBack(ctx)
	if err != nil {
		return interactive.AwayStatus{}, err
	}
	now := time.Now().UTC().UnixMilli()
	nc.mu.Lock()
	nc.awayStatus = &st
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
		snap.VIPCIDR = nc.vip.CIDR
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
func (s *Service) PushOCIArtifact(ctx context.Context, repo, tag string, files []artifacts.ArtifactFile) (string, error) {
	if s.nodeCtrl.oci == nil {
		return "", fmt.Errorf("oci artifact client is not configured: %w", rootdomain.ErrValidation)
	}
	return s.nodeCtrl.oci.Push(ctx, repo, tag, files)
}

// PullOCIArtifact fetches artifact files from the configured OCI registry.
func (s *Service) PullOCIArtifact(ctx context.Context, repo, ref string) ([]artifacts.ArtifactFile, error) {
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
func (s *Service) ClusterState() (consensus.ClusterStateSnapshot, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil || raftNode.ClusterFSM() == nil {
		return consensus.ClusterStateSnapshot{}, nil
	}
	return raftNode.ClusterFSM().SnapshotState()
}

// AddClusterMember dynamically adds or promotes a Raft member on the current cluster leader.
func (s *Service) AddClusterMember(ctx context.Context, peer consensus.PeerConfig) ([]consensus.PeerConfig, error) {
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
		peer.Role = consensus.RoleVoter
	}
	switch peer.Role {
	case consensus.RoleVoter, consensus.RoleWitness, consensus.RoleNonVoter:
	default:
		return nil, fmt.Errorf("invalid role %q: %w", peer.Role, rootdomain.ErrValidation)
	}
	var err error
	if peer.Role == consensus.RoleNonVoter {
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
func (s *Service) RemoveClusterMember(ctx context.Context, id string) ([]consensus.PeerConfig, error) {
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
func (s *Service) ProposeClusterSync(ctx context.Context, cmd consensus.CoordinationCommand) (uint64, error) {
	nc := s.nodeCtrl
	nc.mu.RLock()
	raftNode := nc.raft
	nc.mu.RUnlock()
	if raftNode == nil {
		return 0, fmt.Errorf("consensus is not enabled: %w", rootdomain.ErrValidation)
	}
	switch cmd.Op {
	case consensus.OpUpsertNode, consensus.OpDeleteNode,
		consensus.OpUpsertVM, consensus.OpDeleteVM,
		consensus.OpUpsertDrive, consensus.OpDeleteDrive,
		consensus.OpSetConfig, consensus.OpSetKV, consensus.OpDeleteKV:
	default:
		return 0, fmt.Errorf("unsupported cluster sync op %q: %w", cmd.Op, rootdomain.ErrValidation)
	}
	return raftNode.Propose(ctx, cmd)
}
