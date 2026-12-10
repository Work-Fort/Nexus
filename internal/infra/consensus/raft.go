// SPDX-License-Identifier: Apache-2.0

// Package consensus implements embedded Raft leader election for the cluster coordination core,
// an HTTP+LWW CRDT gossip store for observational state, floating VIP/GARP failover, and witness
// quorum helpers.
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
	"sync"
	"time"
)

// NodeRole defines a member's Raft quorum and leadership eligibility.
type NodeRole string

const (
	// RoleVoter participates in quorum, replicates state, may become leader, and may run workloads.
	RoleVoter NodeRole = "voter"
	// RoleWitness votes in Raft quorum and replicates logs but never becomes leader or runs workloads.
	RoleWitness NodeRole = "witness"
	// RoleNonVoter replicates committed state as an observer (e.g., ephemeral laptops) without voting or leading.
	RoleNonVoter NodeRole = "non_voter"
)

// PeerConfig identifies a peer in the Raft consensus group.
type PeerConfig struct {
	ID   string   `json:"id"`
	Addr string   `json:"addr"`
	Role NodeRole `json:"role"`
}

// CountsInQuorum reports whether role participates in Raft majority calculations.
func (r NodeRole) CountsInQuorum() bool {
	return r == RoleVoter || r == RoleWitness
}

// CanLead reports whether role is eligible to become Raft leader.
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

// LogEntry represents one replicated entry in the Raft log.
type LogEntry struct {
	Term    uint64 `json:"term"`
	Index   uint64 `json:"index"`
	Command []byte `json:"command"`
}

// VoteRequest is the Raft RequestVote RPC payload.
type VoteRequest struct {
	Term         uint64 `json:"term"`
	CandidateID  string `json:"candidate_id"`
	LastLogIndex uint64 `json:"last_log_index"`
	LastLogTerm  uint64 `json:"last_log_term"`
}

// VoteResponse is the Raft RequestVote RPC response.
type VoteResponse struct {
	Term        uint64 `json:"term"`
	VoteGranted bool   `json:"vote_granted"`
}

// AppendRequest is the Raft AppendEntries RPC payload.
type AppendRequest struct {
	Term         uint64     `json:"term"`
	LeaderID     string     `json:"leader_id"`
	PrevLogIndex uint64     `json:"prev_log_index"`
	PrevLogTerm  uint64     `json:"prev_log_term"`
	Entries      []LogEntry `json:"entries,omitempty"`
	LeaderCommit uint64     `json:"leader_commit"`
}

// AppendResponse is the Raft AppendEntries RPC response.
type AppendResponse struct {
	Term    uint64 `json:"term"`
	Success bool   `json:"success"`
}

// RaftTransport sends Raft RPCs to peer nodes.
type RaftTransport interface {
	RequestVote(ctx context.Context, peer PeerConfig, req VoteRequest) (VoteResponse, error)
	AppendEntries(ctx context.Context, peer PeerConfig, req AppendRequest) (AppendResponse, error)
}

var (
	// ErrNotLeader indicates a proposal targeted a follower or witness rather than the current leader.
	ErrNotLeader = errors.New("node is not raft leader")
	// ErrIneligibleLeader indicates a witness or non-voter attempted to start an election.
	ErrIneligibleLeader = errors.New("node role cannot lead raft cluster")
)

type persistedRaftState struct {
	CurrentTerm uint64     `json:"current_term"`
	VotedFor    string     `json:"voted_for"`
	Log         []LogEntry `json:"log"`
}

// RaftConfig configures a RaftNode.
type RaftConfig struct {
	ID                 string
	Role               NodeRole
	Peers              []PeerConfig
	StatePath          string
	RPCTimeout         time.Duration
	Transport          RaftTransport
	FSM                *CoordinationFSM
	OnLeadershipChange func(isLeader bool)
}

// RaftNode implements embedded Raft consensus with voter/witness/non-voter roles.
type RaftNode struct {
	mu                 sync.Mutex
	id                 string
	role               NodeRole
	peers              []PeerConfig
	statePath          string
	rpcTimeout         time.Duration
	transport          RaftTransport
	fsm                *CoordinationFSM
	onLeadershipChange func(bool)

	currentTerm uint64
	votedFor    string
	log         []LogEntry // 1-indexed logically (slice index i corresponds to Raft index i+1)

	commitIndex uint64
	lastApplied uint64
	isLeader    bool
	leaderID    string

	nextIndex  map[string]uint64
	matchIndex map[string]uint64
}

// NewRaftNode constructs and optionally reloads persisted state for a RaftNode.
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
	n := &RaftNode{
		id:                 cfg.ID,
		role:               cfg.Role,
		peers:              append([]PeerConfig(nil), cfg.Peers...),
		statePath:          cfg.StatePath,
		rpcTimeout:         timeout,
		transport:          cfg.Transport,
		fsm:                fsm,
		onLeadershipChange: cfg.OnLeadershipChange,
		nextIndex:          make(map[string]uint64),
		matchIndex:         make(map[string]uint64),
	}
	if err := n.loadState(); err != nil {
		return nil, err
	}
	return n, nil
}

// ID returns the node identifier.
func (n *RaftNode) ID() string { return n.id }

// Role returns the node's Raft role.
func (n *RaftNode) Role() NodeRole { return n.role }

// FSM returns the replicated coordination state machine.
func (n *RaftNode) FSM() *CoordinationFSM { return n.fsm }

// Status returns (term, isLeader, leaderID, commitIndex).
func (n *RaftNode) Status() (term uint64, leader bool, leaderID string, commitIndex uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.currentTerm, n.isLeader, n.leaderID, n.commitIndex
}

func (n *RaftNode) lastLogInfo() (index, term uint64) {
	if len(n.log) == 0 {
		return 0, 0
	}
	last := n.log[len(n.log)-1]
	return last.Index, last.Term
}

func (n *RaftNode) quorumSize() int {
	voters := 0
	if n.role.CountsInQuorum() {
		voters++
	}
	for _, p := range n.peers {
		if p.ID != n.id && p.Role.CountsInQuorum() {
			voters++
		}
	}
	return voters/2 + 1
}

func (n *RaftNode) stepDownLocked(newTerm uint64, leader string) bool {
	changed := false
	if newTerm > n.currentTerm {
		n.currentTerm = newTerm
		n.votedFor = ""
		changed = true
	}
	wasLeader := n.isLeader
	n.isLeader = false
	n.leaderID = leader
	if changed {
		n.saveStateLocked()
	}
	return wasLeader
}

func (n *RaftNode) notifyLeadership(cb func(bool), isLeader bool) {
	if cb != nil {
		cb(isLeader)
	}
}

func (n *RaftNode) applyCommittedLocked() {
	for n.lastApplied < n.commitIndex && int(n.lastApplied) < len(n.log) {
		entry := n.log[n.lastApplied]
		_ = n.fsm.Apply(entry.Command)
		n.lastApplied++
	}
}

// StartElection starts a Raft leader election if this node is a RoleVoter and returns true
// if it obtained a majority of votes across RoleVoter and RoleWitness members.
func (n *RaftNode) StartElection(ctx context.Context) (bool, error) {
	if !n.role.CanLead() {
		return false, fmt.Errorf("%w: role %s", ErrIneligibleLeader, n.role)
	}
	n.mu.Lock()
	if n.isLeader {
		n.mu.Unlock()
		return true, nil
	}
	n.currentTerm++
	term := n.currentTerm
	n.votedFor = n.id
	lastIdx, lastTerm := n.lastLogInfo()
	n.saveStateLocked()
	peers := append([]PeerConfig(nil), n.peers...)
	quorum := n.quorumSize()
	transport := n.transport
	n.mu.Unlock()

	votes := 1
	if votes >= quorum {
		n.becomeLeader(term, peers)
		return true, nil
	}
	if transport == nil {
		return false, nil
	}

	req := VoteRequest{
		Term:         term,
		CandidateID:  n.id,
		LastLogIndex: lastIdx,
		LastLogTerm:  lastTerm,
	}

	var voters []PeerConfig
	for _, p := range peers {
		if p.ID != n.id && p.Role.CountsInQuorum() {
			voters = append(voters, p)
		}
	}

	resCh := make(chan VoteResponse, len(voters))
	for _, peer := range voters {
		go func(p PeerConfig) {
			rpcCtx, cancel := context.WithTimeout(ctx, n.rpcTimeout)
			defer cancel()
			resp, err := transport.RequestVote(rpcCtx, p, req)
			if err != nil {
				resCh <- VoteResponse{}
				return
			}
			resCh <- resp
		}(peer)
	}

	for range voters {
		resp := <-resCh
		if resp.Term > term {
			n.mu.Lock()
			wasLeader := n.stepDownLocked(resp.Term, "")
			cb := n.onLeadershipChange
			n.mu.Unlock()
			if wasLeader {
				n.notifyLeadership(cb, false)
			}
			return false, nil
		}
		if resp.VoteGranted {
			votes++
		}
	}

	if votes >= quorum {
		if n.becomeLeader(term, peers) {
			_ = n.SyncFollowers(ctx)
			return true, nil
		}
	}
	return false, nil
}

func (n *RaftNode) becomeLeader(expectedTerm uint64, peers []PeerConfig) bool {
	n.mu.Lock()
	if n.currentTerm != expectedTerm || !n.role.CanLead() {
		n.mu.Unlock()
		return false
	}
	n.isLeader = true
	n.leaderID = n.id
	lastIdx, _ := n.lastLogInfo()
	for _, p := range peers {
		n.nextIndex[p.ID] = lastIdx + 1
		n.matchIndex[p.ID] = 0
	}
	cb := n.onLeadershipChange
	n.mu.Unlock()
	n.notifyLeadership(cb, true)
	return true
}

// StepDown voluntarily relinquishes leadership cleanly (e.g. during graceful shutdown or drain).
func (n *RaftNode) StepDown() {
	n.mu.Lock()
	wasLeader := n.isLeader
	n.isLeader = false
	if n.leaderID == n.id {
		n.leaderID = ""
	}
	cb := n.onLeadershipChange
	n.mu.Unlock()
	if wasLeader {
		n.notifyLeadership(cb, false)
	}
}

// HandleVote handles an incoming RequestVote RPC. Both RoleVoter and RoleWitness vote.
func (n *RaftNode) HandleVote(req VoteRequest) VoteResponse {
	n.mu.Lock()
	var stepDownCB func(bool)
	var lostLeader bool
	if req.Term > n.currentTerm {
		lostLeader = n.stepDownLocked(req.Term, "")
		stepDownCB = n.onLeadershipChange
	}
	defer func() {
		if lostLeader {
			n.notifyLeadership(stepDownCB, false)
		}
	}()
	defer n.mu.Unlock()

	if !n.role.CountsInQuorum() || req.Term < n.currentTerm {
		return VoteResponse{Term: n.currentTerm, VoteGranted: false}
	}

	lastIdx, lastTerm := n.lastLogInfo()
	upToDate := req.LastLogTerm > lastTerm || (req.LastLogTerm == lastTerm && req.LastLogIndex >= lastIdx)
	if (n.votedFor == "" || n.votedFor == req.CandidateID) && upToDate {
		n.votedFor = req.CandidateID
		n.saveStateLocked()
		return VoteResponse{Term: n.currentTerm, VoteGranted: true}
	}
	return VoteResponse{Term: n.currentTerm, VoteGranted: false}
}

// HandleAppend handles an incoming AppendEntries RPC across voters, witnesses, and non-voters.
func (n *RaftNode) HandleAppend(req AppendRequest) AppendResponse {
	n.mu.Lock()
	var lostLeader bool
	var stepDownCB func(bool)
	if req.Term < n.currentTerm {
		term := n.currentTerm
		n.mu.Unlock()
		return AppendResponse{Term: term, Success: false}
	}
	if req.Term > n.currentTerm || n.isLeader {
		lostLeader = n.stepDownLocked(req.Term, req.LeaderID)
		stepDownCB = n.onLeadershipChange
	} else {
		n.leaderID = req.LeaderID
	}

	if req.PrevLogIndex > 0 {
		if int(req.PrevLogIndex) > len(n.log) || n.log[req.PrevLogIndex-1].Term != req.PrevLogTerm {
			term := n.currentTerm
			n.mu.Unlock()
			if lostLeader {
				n.notifyLeadership(stepDownCB, false)
			}
			return AppendResponse{Term: term, Success: false}
		}
	}

	modified := false
	for i, entry := range req.Entries {
		idx := req.PrevLogIndex + uint64(i) + 1
		if int(idx) <= len(n.log) {
			if n.log[idx-1].Term != entry.Term {
				n.log = n.log[:idx-1]
				n.log = append(n.log, entry)
				modified = true
			}
		} else {
			n.log = append(n.log, entry)
			modified = true
		}
	}
	if modified {
		n.saveStateLocked()
	}

	if req.LeaderCommit > n.commitIndex {
		lastIdx, _ := n.lastLogInfo()
		n.commitIndex = min(req.LeaderCommit, lastIdx)
		n.applyCommittedLocked()
	}
	term := n.currentTerm
	n.mu.Unlock()
	if lostLeader {
		n.notifyLeadership(stepDownCB, false)
	}
	return AppendResponse{Term: term, Success: true}
}

// Propose replicates a CoordinationCommand through Raft quorum and applies it to the FSM.
func (n *RaftNode) Propose(ctx context.Context, cmd CoordinationCommand) (uint64, error) {
	cmdBytes, err := json.Marshal(cmd)
	if err != nil {
		return 0, err
	}

	n.mu.Lock()
	if !n.isLeader || !n.role.CanLead() {
		leader := n.leaderID
		n.mu.Unlock()
		if leader != "" {
			return 0, fmt.Errorf("%w (leader=%s)", ErrNotLeader, leader)
		}
		return 0, ErrNotLeader
	}
	idx := uint64(len(n.log) + 1)
	entry := LogEntry{Term: n.currentTerm, Index: idx, Command: cmdBytes}
	n.log = append(n.log, entry)
	n.saveStateLocked()
	term := n.currentTerm
	quorum := n.quorumSize()
	n.mu.Unlock()

	if quorum == 1 {
		n.mu.Lock()
		n.commitIndex = max(n.commitIndex, idx)
		n.applyCommittedLocked()
		n.mu.Unlock()
		return idx, nil
	}

	if err := n.SyncFollowers(ctx); err != nil {
		return 0, err
	}

	n.mu.Lock()
	if !n.isLeader || n.currentTerm != term {
		n.mu.Unlock()
		return 0, ErrNotLeader
	}
	matchVotes := 1
	for _, p := range n.peers {
		if p.ID != n.id && p.Role.CountsInQuorum() && n.matchIndex[p.ID] >= idx {
			matchVotes++
		}
	}
	if matchVotes < quorum {
		n.mu.Unlock()
		return 0, fmt.Errorf("quorum not reached for log index %d (%d/%d)", idx, matchVotes, quorum)
	}
	n.commitIndex = max(n.commitIndex, idx)
	n.applyCommittedLocked()
	n.mu.Unlock()

	// Push updated commitIndex to peers so followers apply immediately.
	_ = n.SyncFollowers(ctx)
	return idx, nil
}

// SyncFollowers replicates outstanding log entries and commitIndex to peers.
func (n *RaftNode) SyncFollowers(ctx context.Context) error {
	n.mu.Lock()
	if !n.isLeader {
		n.mu.Unlock()
		return ErrNotLeader
	}
	term := n.currentTerm
	peers := append([]PeerConfig(nil), n.peers...)
	transport := n.transport
	commit := n.commitIndex
	logCopy := append([]LogEntry(nil), n.log...)
	nextCopy := make(map[string]uint64, len(peers))
	for _, p := range peers {
		nextCopy[p.ID] = max(n.nextIndex[p.ID], 1)
	}
	n.mu.Unlock()

	if transport == nil {
		return nil
	}

	var wg sync.WaitGroup
	var stepDownTerm uint64
	var mu sync.Mutex

	for _, peer := range peers {
		if peer.ID == n.id {
			continue
		}
		wg.Add(1)
		go func(p PeerConfig) {
			defer wg.Done()
			nextIdx := nextCopy[p.ID]
			for {
				var prevIdx, prevTerm uint64
				if nextIdx > 1 {
					prevIdx = nextIdx - 1
					if int(prevIdx) <= len(logCopy) {
						prevTerm = logCopy[prevIdx-1].Term
					}
				}
				var entries []LogEntry
				if int(nextIdx) <= len(logCopy) {
					entries = append(entries, logCopy[nextIdx-1:]...)
				}
				rpcCtx, cancel := context.WithTimeout(ctx, n.rpcTimeout)
				resp, err := transport.AppendEntries(rpcCtx, p, AppendRequest{
					Term:         term,
					LeaderID:     n.id,
					PrevLogIndex: prevIdx,
					PrevLogTerm:  prevTerm,
					Entries:      entries,
					LeaderCommit: commit,
				})
				cancel()
				if err != nil {
					return
				}
				if resp.Term > term {
					mu.Lock()
					stepDownTerm = max(stepDownTerm, resp.Term)
					mu.Unlock()
					return
				}
				if resp.Success {
					lastSent := prevIdx + uint64(len(entries))
					n.mu.Lock()
					n.matchIndex[p.ID] = max(n.matchIndex[p.ID], lastSent)
					n.nextIndex[p.ID] = lastSent + 1
					n.mu.Unlock()
					return
				}
				if nextIdx <= 1 {
					return
				}
				nextIdx--
			}
		}(peer)
	}
	wg.Wait()

	if stepDownTerm > 0 {
		n.mu.Lock()
		wasLeader := n.stepDownLocked(stepDownTerm, "")
		cb := n.onLeadershipChange
		n.mu.Unlock()
		if wasLeader {
			n.notifyLeadership(cb, false)
		}
		return ErrNotLeader
	}
	return nil
}

// Handler exposes HTTP RPC endpoints (`/v1/raft/vote`, `/v1/raft/append`, `/healthz`).
func (n *RaftNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		term, isLeader, leaderID, commitIdx := n.Status()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":           n.id,
			"role":         n.role,
			"term":         term,
			"leader":       isLeader,
			"leader_id":    leaderID,
			"commit_index": commitIdx,
		})
	})
	mux.HandleFunc("/v1/raft/vote", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req VoteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(n.HandleVote(req))
	})
	mux.HandleFunc("/v1/raft/append", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req AppendRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(n.HandleAppend(req))
	})
	return mux
}

func (n *RaftNode) loadState() error {
	if n.statePath == "" {
		return nil
	}
	b, err := os.ReadFile(n.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st persistedRaftState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	n.currentTerm = st.CurrentTerm
	n.votedFor = st.VotedFor
	n.log = st.Log
	return nil
}

func (n *RaftNode) saveStateLocked() {
	if n.statePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(n.statePath), 0o700)
	b, err := json.Marshal(persistedRaftState{
		CurrentTerm: n.currentTerm,
		VotedFor:    n.votedFor,
		Log:         n.log,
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

// HTTPTransport implements RaftTransport over HTTP+JSON.
type HTTPTransport struct {
	Client *http.Client
}

func (h *HTTPTransport) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return http.DefaultClient
}

func (h *HTTPTransport) postJSON(ctx context.Context, url string, reqBody, out any) error {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("raft rpc %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// RequestVote sends a RequestVote RPC to peer.Addr.
func (h *HTTPTransport) RequestVote(ctx context.Context, peer PeerConfig, req VoteRequest) (VoteResponse, error) {
	var resp VoteResponse
	err := h.postJSON(ctx, peer.Addr+"/v1/raft/vote", req, &resp)
	return resp, err
}

// AppendEntries sends an AppendEntries RPC to peer.Addr.
func (h *HTTPTransport) AppendEntries(ctx context.Context, peer PeerConfig, req AppendRequest) (AppendResponse, error) {
	var resp AppendResponse
	err := h.postJSON(ctx, peer.Addr+"/v1/raft/append", req, &resp)
	return resp, err
}

// InMemNetwork provides deterministic Raft RPC routing with partition injection for tests.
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

// Isolate partitions id from sending or receiving any RPCs.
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

// TransportFor returns a RaftTransport scoped to senderID so sender isolation is enforced too.
func (n *InMemNetwork) TransportFor(senderID string) RaftTransport {
	return inMemPeerTransport{net: n, sender: senderID}
}

type inMemPeerTransport struct {
	net    *InMemNetwork
	sender string
}

func (t inMemPeerTransport) lookup(peerID string) (*RaftNode, error) {
	t.net.mu.RLock()
	defer t.net.mu.RUnlock()
	if t.net.isolated[t.sender] || t.net.isolated[peerID] {
		return nil, fmt.Errorf("network partition between %s and %s", t.sender, peerID)
	}
	target, ok := t.net.nodes[peerID]
	if !ok {
		return nil, fmt.Errorf("peer %s not registered", peerID)
	}
	return target, nil
}

func (t inMemPeerTransport) RequestVote(_ context.Context, peer PeerConfig, req VoteRequest) (VoteResponse, error) {
	target, err := t.lookup(peer.ID)
	if err != nil {
		return VoteResponse{}, err
	}
	return target.HandleVote(req), nil
}

func (t inMemPeerTransport) AppendEntries(_ context.Context, peer PeerConfig, req AppendRequest) (AppendResponse, error) {
	target, err := t.lookup(peer.ID)
	if err != nil {
		return AppendResponse{}, err
	}
	return target.HandleAppend(req), nil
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
