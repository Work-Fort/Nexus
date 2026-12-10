// SPDX-License-Identifier: Apache-2.0

// Package consensus implements embedded Raft leader election via go.etcd.io/raft/v3
// (with PreVote, CheckQuorum, witness voters, and non-voting learners), an HTTP+LWW CRDT
// gossip store for observational state, and floating VIP/GARP failover.
package consensus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"go.etcd.io/raft/v3"
	"go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
)

// NodeRole defines a member's Raft quorum and leadership eligibility.
type NodeRole string

const (
	// RoleVoter participates in quorum, replicates state, may become leader, and may run workloads.
	RoleVoter NodeRole = "voter"
	// RoleWitness votes in Raft quorum and replicates logs but never becomes leader or runs workloads.
	RoleWitness NodeRole = "witness"
	// RoleNonVoter replicates committed state as a Raft learner without voting or leading.
	RoleNonVoter NodeRole = "non_voter"
)

// PeerConfig identifies a peer in the Raft consensus group.
type PeerConfig struct {
	ID     string   `json:"id"`
	RaftID uint64   `json:"raft_id,omitempty"`
	Addr   string   `json:"addr"`
	Role   NodeRole `json:"role"`
}

// CountsInQuorum reports whether role participates in Raft voting quorum.
func (r NodeRole) CountsInQuorum() bool {
	return r == RoleVoter || r == RoleWitness
}

// CanLead reports whether role is eligible to campaign or become Raft leader.
func (r NodeRole) CanLead() bool {
	return r == RoleVoter
}

// CoordinationOp identifies replicated cluster control-plane mutations.
type CoordinationOp string

const (
	OpEnqueueJob  CoordinationOp = "enqueue_job"
	OpAssignJob   CoordinationOp = "assign_job"
	OpCompleteJob CoordinationOp = "complete_job"
	OpSetTaints   CoordinationOp = "set_taints"
	OpSetCordon   CoordinationOp = "set_cordon"
)

// CoordinationCommand is a serialized state-machine command replicated via Raft.
type CoordinationCommand struct {
	Op       CoordinationOp `json:"op"`
	JobID    string         `json:"job_id,omitempty"`
	NodeID   string         `json:"node_id,omitempty"`
	Status   string         `json:"status,omitempty"`
	Taints   []string       `json:"taints,omitempty"`
	Cordoned bool           `json:"cordoned,omitempty"`
}

// JobCoordRecord tracks a job's replicated coordination state.
type JobCoordRecord struct {
	JobID        string `json:"job_id"`
	Status       string `json:"status"`
	AssignedNode string `json:"assigned_node,omitempty"`
}

// CoordinationFSM applies committed CoordinationCommands deterministically.
type CoordinationFSM struct {
	mu         sync.RWMutex
	jobs       map[string]JobCoordRecord
	nodeTaints map[string][]string
	cordoned   map[string]bool
}

// NewCoordinationFSM creates an empty CoordinationFSM.
func NewCoordinationFSM() *CoordinationFSM {
	return &CoordinationFSM{
		jobs:       make(map[string]JobCoordRecord),
		nodeTaints: make(map[string][]string),
		cordoned:   make(map[string]bool),
	}
}

// Apply decodes and applies cmdBytes to the FSM.
func (f *CoordinationFSM) Apply(cmdBytes []byte) error {
	if len(cmdBytes) == 0 {
		return nil
	}
	var cmd CoordinationCommand
	if err := json.Unmarshal(cmdBytes, &cmd); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch cmd.Op {
	case OpEnqueueJob:
		st := cmd.Status
		if st == "" {
			st = "pending"
		}
		f.jobs[cmd.JobID] = JobCoordRecord{JobID: cmd.JobID, Status: st}
	case OpAssignJob:
		rec := f.jobs[cmd.JobID]
		rec.JobID = cmd.JobID
		rec.Status = "assigned"
		rec.AssignedNode = cmd.NodeID
		f.jobs[cmd.JobID] = rec
	case OpCompleteJob:
		rec := f.jobs[cmd.JobID]
		rec.JobID = cmd.JobID
		st := cmd.Status
		if st == "" {
			st = "done"
		}
		rec.Status = st
		f.jobs[cmd.JobID] = rec
	case OpSetTaints:
		f.nodeTaints[cmd.NodeID] = append([]string(nil), cmd.Taints...)
	case OpSetCordon:
		f.cordoned[cmd.NodeID] = cmd.Cordoned
	default:
		return fmt.Errorf("unknown coordination op %q", cmd.Op)
	}
	return nil
}

// Job returns a snapshot copy of a replicated job record.
func (f *CoordinationFSM) Job(jobID string) (JobCoordRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, ok := f.jobs[jobID]
	return rec, ok
}

// IsCordoned reports whether nodeID is marked cordoned in the replicated FSM.
func (f *CoordinationFSM) IsCordoned(nodeID string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cordoned[nodeID]
}

// NodeTaints returns a copy of replicated taints for nodeID.
func (f *CoordinationFSM) NodeTaints(nodeID string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]string(nil), f.nodeTaints[nodeID]...)
}

// RaftTransport sends serialized go.etcd.io/raft/v3 messages to peers.
type RaftTransport interface {
	Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error
}

var (
	// ErrNotLeader indicates a proposal targeted a follower or witness rather than the current leader.
	ErrNotLeader = errors.New("node is not raft leader")
	// ErrIneligibleLeader indicates a witness or non-voter attempted to start an election.
	ErrIneligibleLeader = errors.New("node role cannot lead raft cluster")
)

type persistedRaftState struct {
	HardState *raftpb.HardState  `json:"hard_state,omitempty"`
	ConfState *raftpb.ConfState  `json:"conf_state,omitempty"`
	Entries   []*raftpb.Entry    `json:"entries,omitempty"`
}

// RaftConfig configures an etcd/raft-backed RaftNode.
type RaftConfig struct {
	ID                 string
	RaftID             uint64
	Role               NodeRole
	Peers              []PeerConfig
	StatePath          string
	RPCTimeout         time.Duration
	Transport          RaftTransport
	FSM                *CoordinationFSM
	OnLeadershipChange func(isLeader bool)
}

type discardRaftLogger struct{}

func (discardRaftLogger) Debug(...any)          {}
func (discardRaftLogger) Debugf(string, ...any) {}
func (discardRaftLogger) Info(...any)           {}
func (discardRaftLogger) Infof(string, ...any)  {}
func (discardRaftLogger) Warning(...any)        {}
func (discardRaftLogger) Warningf(string, ...any) {
}
func (discardRaftLogger) Error(...any)          {}
func (discardRaftLogger) Errorf(string, ...any) {}
func (discardRaftLogger) Fatal(...any)          {}
func (discardRaftLogger) Fatalf(string, ...any) {}
func (discardRaftLogger) Panic(...any)          {}
func (discardRaftLogger) Panicf(string, ...any) {}

func u64(v uint64) *uint64 { return &v }

// RaftNode wraps go.etcd.io/raft/v3 RawNode with Nexus roles (voter/witness/non-voter),
// deterministic ID mapping, persistence, and HTTP/in-memory transport support.
type RaftNode struct {
	mu                 sync.Mutex
	id                 string
	raftID             uint64
	role               NodeRole
	peersByID          map[uint64]PeerConfig
	idByName           map[string]uint64
	statePath          string
	rpcTimeout         time.Duration
	transport          RaftTransport
	fsm                *CoordinationFSM
	storage            *raft.MemoryStorage
	rn                 *raft.RawNode
	onLeadershipChange func(bool)

	lastApplied     uint64
	wasLeader       bool
	confState       *raftpb.ConfState
	witnessElapsed  int
}

// NewRaftNode constructs and bootstraps or reloads an etcd/raft RawNode.
func NewRaftNode(cfg RaftConfig) (*RaftNode, error) {
	if cfg.ID == "" {
		return nil, errors.New("raft node id is required")
	}
	if cfg.Role == "" {
		cfg.Role = RoleVoter
	}
	fsm := cfg.FSM
	if fsm == nil {
		fsm = NewCoordinationFSM()
	}
	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	peersMap, idByName, voters, learners := resolveClusterTopology(cfg)
	selfRaftID := idByName[cfg.ID]

	storage := raft.NewMemoryStorage()
	n := &RaftNode{
		id:                 cfg.ID,
		raftID:             selfRaftID,
		role:               cfg.Role,
		peersByID:          peersMap,
		idByName:           idByName,
		statePath:          cfg.StatePath,
		rpcTimeout:         timeout,
		transport:          cfg.Transport,
		fsm:                fsm,
		storage:            storage,
		onLeadershipChange: cfg.OnLeadershipChange,
		confState: &raftpb.ConfState{
			Voters:   voters,
			Learners: learners,
		},
	}

	loaded, err := n.loadStateLocked()
	if err != nil {
		return nil, err
	}
	if !loaded {
		// Initialize storage cleanly at index 1 with the full cluster ConfState (voters + witnesses as voters, non_voters as learners).
		if err := storage.ApplySnapshot(&raftpb.Snapshot{
			Metadata: &raftpb.SnapshotMetadata{
				Index:     u64(1),
				Term:      u64(1),
				ConfState: n.confState,
			},
		}); err != nil {
			return nil, fmt.Errorf("init raft storage: %w", err)
		}
	}

	electionTick := 10

	rc := &raft.Config{
		ID:                        selfRaftID,
		ElectionTick:              electionTick,
		HeartbeatTick:             1,
		Storage:                   storage,
		MaxSizePerMsg:             1 << 20,
		MaxInflightMsgs:           64,
		PreVote:                   true,
		CheckQuorum:               true,
		DisableProposalForwarding: !cfg.Role.CanLead(),
		StepDownOnRemoval:         true,
		Logger:                    discardRaftLogger{},
	}
	if lastApplied := n.lastApplied; lastApplied > 0 {
		rc.Applied = lastApplied
	}

	rn, err := raft.NewRawNode(rc)
	if err != nil {
		return nil, fmt.Errorf("create etcd/raft RawNode: %w", err)
	}
	n.rn = rn
	return n, nil
}

func resolveClusterTopology(cfg RaftConfig) (peersByID map[uint64]PeerConfig, idByName map[string]uint64, voters, learners []uint64) {
	all := make(map[string]PeerConfig, len(cfg.Peers)+1)
	for _, p := range cfg.Peers {
		if p.ID != "" {
			all[p.ID] = p
		}
	}
	if _, exists := all[cfg.ID]; !exists {
		all[cfg.ID] = PeerConfig{ID: cfg.ID, RaftID: cfg.RaftID, Role: cfg.Role}
	}

	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	sort.Strings(names)

	peersByID = make(map[uint64]PeerConfig, len(names))
	idByName = make(map[string]uint64, len(names))
	usedIDs := make(map[uint64]bool, len(names))
	for _, name := range names {
		p := all[name]
		if p.RaftID > 0 {
			usedIDs[p.RaftID] = true
		}
	}
	nextAuto := uint64(1)
	for _, name := range names {
		p := all[name]
		rid := p.RaftID
		if rid == 0 {
			for usedIDs[nextAuto] {
				nextAuto++
			}
			rid = nextAuto
			usedIDs[rid] = true
		}
		p.RaftID = rid
		if p.Role == "" {
			p.Role = RoleVoter
		}
		peersByID[rid] = p
		idByName[name] = rid
		if p.Role.CountsInQuorum() {
			voters = append(voters, rid)
		} else {
			learners = append(learners, rid)
		}
	}
	slices.Sort(voters)
	slices.Sort(learners)
	return peersByID, idByName, voters, learners
}

// ID returns the string identifier of the node.
func (n *RaftNode) ID() string { return n.id }

// RaftID returns the numeric etcd/raft ID of the node.
func (n *RaftNode) RaftID() uint64 { return n.raftID }

// Role returns the node's Nexus consensus role.
func (n *RaftNode) Role() NodeRole { return n.role }

// FSM returns the replicated coordination state machine.
func (n *RaftNode) FSM() *CoordinationFSM { return n.fsm }

// Status returns (term, isLeader, leaderID, commitIndex).
func (n *RaftNode) Status() (term uint64, leader bool, leaderID string, commitIndex uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.rn.Status()
	lid := ""
	if p, ok := n.peersByID[st.Lead]; ok {
		lid = p.ID
	}
	return st.GetTerm(), st.RaftState == raft.StateLeader, lid, st.GetCommit()
}

// StartElection campaigns for Raft leadership if this node is a RoleVoter, processing PreVote
// and Vote rounds until leadership is won or the election settles/fails.
func (n *RaftNode) StartElection(ctx context.Context) (bool, error) {
	if !n.role.CanLead() {
		return false, fmt.Errorf("%w: role %s", ErrIneligibleLeader, n.role)
	}
	n.mu.Lock()
	if err := n.rn.Campaign(); err != nil {
		n.mu.Unlock()
		return false, err
	}
	n.mu.Unlock()

	if err := n.drainMessages(ctx); err != nil {
		return false, err
	}
	_, isLeader, _, _ := n.Status()
	return isLeader, nil
}

// Step feeds an incoming Raft message from a peer into etcd/raft and drains any response Ready state.
func (n *RaftNode) Step(ctx context.Context, msg *raftpb.Message) error {
	if msg == nil {
		return nil
	}
	if !n.role.CanLead() && msg.GetType() == raftpb.MsgHup {
		return fmt.Errorf("%w: role %s ignores MsgHup", ErrIneligibleLeader, n.role)
	}
	n.mu.Lock()
	if !n.role.CanLead() && (msg.GetType() == raftpb.MsgApp || msg.GetType() == raftpb.MsgHeartbeat) {
		n.witnessElapsed = 0
	}
	err := n.rn.Step(msg)
	n.mu.Unlock()
	if err != nil {
		return err
	}
	return n.drainMessages(ctx)
}

// ForgetLeader clears the follower's cached leader so PreVote/Vote can proceed immediately.
func (n *RaftNode) ForgetLeader() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rn.ForgetLeader()
}

// Tick advances the internal etcd/raft logical clock cleanly and processes Ready work.
// Witness and non-voter nodes track leader-lease expiry without campaigning.
func (n *RaftNode) Tick(ctx context.Context) {
	n.mu.Lock()
	if !n.role.CanLead() {
		n.witnessElapsed++
		if n.witnessElapsed >= 10 {
			_ = n.rn.ForgetLeader()
		}
		n.mu.Unlock()
		return
	}
	n.rn.Tick()
	n.mu.Unlock()
	_ = n.drainMessages(ctx)
}

// StepDown transfers or relinquishes leadership cleanly.
func (n *RaftNode) StepDown(ctx context.Context) {
	n.mu.Lock()
	st := n.rn.Status()
	wasLeader := st.RaftState == raft.StateLeader
	if wasLeader {
		for rid, peer := range n.peersByID {
			if rid != n.raftID && peer.Role.CanLead() {
				n.rn.TransferLeader(rid)
				break
			}
		}
	}
	n.mu.Unlock()
	if wasLeader {
		_ = n.drainMessages(ctx)
	}
}

// Propose submits a CoordinationCommand on the current Raft leader, replicates it across the
// voting quorum via etcd/raft, and returns once applied to the local FSM.
func (n *RaftNode) Propose(ctx context.Context, cmd CoordinationCommand) (uint64, error) {
	_, isLeader, leaderID, _ := n.Status()
	if !isLeader || !n.role.CanLead() {
		if leaderID != "" {
			return 0, fmt.Errorf("%w (leader=%s)", ErrNotLeader, leaderID)
		}
		return 0, ErrNotLeader
	}

	cmdBytes, err := json.Marshal(cmd)
	if err != nil {
		return 0, err
	}

	n.mu.Lock()
	prevIdx, _ := n.storage.LastIndex()
	if err := n.rn.Propose(cmdBytes); err != nil {
		n.mu.Unlock()
		return 0, err
	}
	n.mu.Unlock()

	if err := n.drainMessages(ctx); err != nil {
		return 0, err
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.rn.Status().RaftState != raft.StateLeader {
		return 0, ErrNotLeader
	}
	if n.lastApplied <= prevIdx {
		return 0, fmt.Errorf("quorum not reached for proposal at index %d", prevIdx+1)
	}
	return n.lastApplied, nil
}

func (n *RaftNode) drainMessages(ctx context.Context) error {
	for range 8 {
		n.mu.Lock()
		if !n.rn.HasReady() {
			n.mu.Unlock()
			return nil
		}
		rd := n.rn.Ready()
		if !raft.IsEmptySnap(rd.Snapshot) {
			if err := n.storage.ApplySnapshot(rd.Snapshot); err != nil {
				n.mu.Unlock()
				return err
			}
			n.confState = rd.Snapshot.Metadata.ConfState
		}
		if !raft.IsEmptyHardState(rd.HardState) {
			if err := n.storage.SetHardState(rd.HardState); err != nil {
				n.mu.Unlock()
				return err
			}
		}
		if len(rd.Entries) > 0 {
			if err := n.storage.Append(rd.Entries); err != nil {
				n.mu.Unlock()
				return err
			}
		}
		for _, entry := range rd.CommittedEntries {
			switch entry.GetType() {
			case raftpb.EntryNormal:
				_ = n.fsm.Apply(entry.GetData())
			case raftpb.EntryConfChange:
				var cc raftpb.ConfChange
				if proto.Unmarshal(entry.GetData(), &cc) == nil {
					n.confState = n.rn.ApplyConfChange(&cc)
				}
			}
			if entry.GetIndex() > n.lastApplied {
				n.lastApplied = entry.GetIndex()
			}
		}
		n.saveStateLocked()

		var notify bool
		var nowLeader bool
		if rd.SoftState != nil {
			nowLeader = rd.SoftState.RaftState == raft.StateLeader
			if nowLeader != n.wasLeader {
				n.wasLeader = nowLeader
				notify = true
			}
		}
		cb := n.onLeadershipChange
		msgs := make([]*raftpb.Message, 0, len(rd.Messages))
		for _, m := range rd.Messages {
			// Guard invariant: witness and non-voter nodes never emit election/campaign messages.
			if !n.role.CanLead() && (m.GetType() == raftpb.MsgPreVote || m.GetType() == raftpb.MsgVote || m.GetType() == raftpb.MsgHup) {
				continue
			}
			msgs = append(msgs, m)
		}
		n.rn.Advance(rd)
		peersCopy := make(map[uint64]PeerConfig, len(n.peersByID))
		for k, v := range n.peersByID {
			peersCopy[k] = v
		}
		transport := n.transport
		n.mu.Unlock()

		if notify && cb != nil {
			cb(nowLeader)
		}

		if len(msgs) == 0 || transport == nil {
			continue
		}

		var wg sync.WaitGroup
		for _, msg := range msgs {
			peer, ok := peersCopy[msg.GetTo()]
			if !ok {
				continue
			}
			wg.Add(1)
			go func(p PeerConfig, m *raftpb.Message) {
				defer wg.Done()
				rpcCtx, cancel := context.WithTimeout(ctx, n.rpcTimeout)
				defer cancel()
				if err := transport.Send(rpcCtx, p, m); err != nil {
					n.mu.Lock()
					n.rn.ReportUnreachable(p.RaftID)
					n.mu.Unlock()
				}
			}(peer, msg)
		}
		wg.Wait()
	}
	return nil
}

// Handler exposes HTTP RPC endpoints (`/v1/raft/msg`, `/healthz`).
func (n *RaftNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		term, isLeader, leaderID, commitIdx := n.Status()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":           n.id,
			"raft_id":      n.raftID,
			"role":         n.role,
			"term":         term,
			"leader":       isLeader,
			"leader_id":    leaderID,
			"commit_index": commitIdx,
		})
	})
	mux.HandleFunc("/v1/raft/msg", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var msg raftpb.Message
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := n.Step(r.Context(), &msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func (n *RaftNode) loadStateLocked() (bool, error) {
	if n.statePath == "" {
		return false, nil
	}
	b, err := os.ReadFile(n.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var st persistedRaftState
	if err := json.Unmarshal(b, &st); err != nil {
		return false, err
	}
	if st.ConfState != nil {
		_ = n.storage.ApplySnapshot(&raftpb.Snapshot{
			Metadata: &raftpb.SnapshotMetadata{
				Index:     u64(1),
				Term:      u64(1),
				ConfState: st.ConfState,
			},
		})
		n.confState = st.ConfState
	}
	if st.HardState != nil {
		_ = n.storage.SetHardState(st.HardState)
	}
	if len(st.Entries) > 0 {
		_ = n.storage.Append(st.Entries)
	}
	return true, nil
}

func (n *RaftNode) saveStateLocked() {
	if n.statePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(n.statePath), 0o700)
	hs, _, err := n.storage.InitialState()
	if err != nil {
		return
	}
	first, _ := n.storage.FirstIndex()
	last, _ := n.storage.LastIndex()
	var entries []*raftpb.Entry
	if last >= first {
		entries, _ = n.storage.Entries(first, last+1, 1<<24)
	}
	b, err := json.Marshal(persistedRaftState{
		HardState: hs,
		ConfState: n.confState,
		Entries:   entries,
	})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(n.statePath), ".raft-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	_ = os.Rename(tmpPath, n.statePath)
}

// HTTPTransport implements RaftTransport over HTTP+JSON (`/v1/raft/msg`).
type HTTPTransport struct {
	Client *http.Client
}

func (h *HTTPTransport) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return http.DefaultClient
}

// Send delivers a Raft message to peer.Addr+"/v1/raft/msg".
func (h *HTTPTransport) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, peer.Addr+"/v1/raft/msg", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client().Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("raft msg to %s: status %d", peer.Addr, resp.StatusCode)
	}
	return nil
}

// InMemNetwork provides deterministic etcd/raft message routing with partition injection for tests.
type InMemNetwork struct {
	mu       sync.RWMutex
	nodes    map[string]*RaftNode
	isolated map[string]bool
}

// NewInMemNetwork creates an empty InMemNetwork.
func NewInMemNetwork() *InMemNetwork {
	return &InMemNetwork{
		nodes:    make(map[string]*RaftNode),
		isolated: make(map[string]bool),
	}
}

// Register binds node to the in-memory network.
func (n *InMemNetwork) Register(node *RaftNode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nodes[node.ID()] = node
}

// Isolate partitions id from sending or receiving any Raft messages.
func (n *InMemNetwork) Isolate(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.isolated[id] = true
}

// Reconnect removes any network partition on id.
func (n *InMemNetwork) Reconnect(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.isolated, id)
}

// TransportFor returns a RaftTransport scoped to senderID so partitions block both directions.
func (n *InMemNetwork) TransportFor(senderID string) RaftTransport {
	return inMemPeerTransport{net: n, sender: senderID}
}

type inMemPeerTransport struct {
	net    *InMemNetwork
	sender string
}

func (t inMemPeerTransport) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	t.net.mu.RLock()
	if t.net.isolated[t.sender] || t.net.isolated[peer.ID] {
		t.net.mu.RUnlock()
		return fmt.Errorf("network partition between %s and %s", t.sender, peer.ID)
	}
	target, ok := t.net.nodes[peer.ID]
	t.net.mu.RUnlock()
	if !ok {
		return fmt.Errorf("peer %s not registered", peer.ID)
	}
	return target.Step(ctx, msg)
}

// NonVoterAddrs filters peers returning observer addresses.
func NonVoterAddrs(peers []PeerConfig) []string {
	var out []string
	for _, p := range peers {
		if p.Role == RoleNonVoter {
			out = append(out, p.Addr)
		}
	}
	slices.Sort(out)
	return out
}
