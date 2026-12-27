// SPDX-License-Identifier: Apache-2.0

// Package consensus implements embedded Raft leader election and state replication via
// go.etcd.io/raft/v3 (with PreVote, CheckQuorum, witness voters, non-voting learners,
// durable SQLite WAL storage, snapshotting/compaction, and dynamic membership), an HTTP+LWW
// CRDT gossip store for observational state, and floating VIP/GARP failover.
package consensus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/transport"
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
	ID            string   `json:"id"`
	RaftID        uint64   `json:"raft_id,omitempty"`
	Addr          string   `json:"addr"`
	FallbackAddrs []string `json:"fallback_addrs,omitempty"`
	Role          NodeRole `json:"role"`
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

	OpUpsertNode    CoordinationOp = "upsert_node"
	OpDeleteNode    CoordinationOp = "delete_node"
	OpUpsertVM      CoordinationOp = "upsert_vm"
	OpDeleteVM      CoordinationOp = "delete_vm"
	OpUpsertDrive   CoordinationOp = "upsert_drive"
	OpDeleteDrive   CoordinationOp = "delete_drive"
	OpUpsertNetwork CoordinationOp = "upsert_network"
	OpDeleteNetwork CoordinationOp = "delete_network"
	OpSetConfig     CoordinationOp = "set_config"
	OpSetKV         CoordinationOp = "set_kv"
	OpDeleteKV      CoordinationOp = "delete_kv"
	OpUpsertAPIKey  CoordinationOp = "upsert_api_key"
	OpRevokeAPIKey  CoordinationOp = "revoke_api_key"
	OpSetPolicy     CoordinationOp = "set_policy"

	// OpRegisterNode writes a node's directory record (addresses, zone, role) and allocates its
	// Raft ID from the never-reused counter when it has none. Other node fields are kept.
	OpRegisterNode CoordinationOp = "register_node"

	// VM ownership (see cluster_fsm_ownership.go). All are conditional; a refused condition
	// is a *ConflictError and changes nothing.
	OpReserveVM  CoordinationOp = "reserve_vm"
	OpBeginMove  CoordinationOp = "begin_move"
	OpCommitMove CoordinationOp = "commit_move"
	OpAbortMove  CoordinationOp = "abort_move"
	OpForceOwner CoordinationOp = "force_owner"
)

// CoordinationCommand is a serialized state-machine command replicated via Raft.
type CoordinationCommand struct {
	Op       CoordinationOp  `json:"op"`
	JobID    string          `json:"job_id,omitempty"`
	NodeID   string          `json:"node_id,omitempty"`
	Status   string          `json:"status,omitempty"`
	Taints   []string        `json:"taints,omitempty"`
	Cordoned bool            `json:"cordoned,omitempty"`
	Key      string          `json:"key,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
	// RequestID, when set, makes every node remember the command's outcome so the proposer can
	// read it back (see ProposeChecked). It does not change how the command applies.
	RequestID string `json:"request_id,omitempty"`
	// Precondition, for OpSetConfig: the sha256 (hex) of the section body the proposer
	// read, or ConfigAbsent when it read none. Empty: no precondition. A command whose
	// precondition no longer holds changes nothing, so two concurrent edits do not
	// silently overwrite each other. The body hash is used rather than updated_at because
	// updated_at is each node's own apply time.
	Precondition string `json:"precondition,omitempty"`
	// ProposedAt is the proposer's clock (Unix milliseconds) when the command was proposed.
	// Records it writes take their updated_at from it, so every node holds the same value.
	// Entries from older releases carry none and use the applying node's clock.
	ProposedAt int64 `json:"proposed_at,omitempty"`
}

// IndexedFSM is a state machine that knows which entries it already holds: its state outlives
// restarts, so the committed entries RaftNode replays on start may already be in it. RaftNode
// applies entries through ApplyIndexed when the state machine has it.
type IndexedFSM interface {
	ApplyIndexed(index uint64, cmdBytes []byte) error
}

// IndexedRestorer is a state machine that checks a snapshot's data against the snapshot's Raft
// index before replacing its state.
type IndexedRestorer interface {
	RestoreIndexed(index uint64, data []byte) error
}

func restoreSnapshot(sm FSM, index uint64, data []byte) error {
	if ix, ok := sm.(IndexedRestorer); ok {
		return ix.RestoreIndexed(index, data)
	}
	return sm.Restore(data)
}

// markConfChangeApplied advances an indexed state machine's applied index past a conf change
// entry (which carries no command), so a healthy state machine's applied index always equals
// the node's last applied index and a snapshot taken at that index can be checked against it.
func markConfChangeApplied(sm FSM, index uint64) error {
	if ix, ok := sm.(IndexedFSM); ok {
		return ix.ApplyIndexed(index, nil)
	}
	return nil
}

func applyEntry(sm FSM, entry *raftpb.Entry) error {
	if ix, ok := sm.(IndexedFSM); ok {
		return ix.ApplyIndexed(entry.GetIndex(), entry.GetData())
	}
	return sm.Apply(entry.GetData())
}

// FSM is the deterministic replicated state machine interface driven by RaftNode.
type FSM interface {
	Apply(cmdBytes []byte) error
	Snapshot() ([]byte, error)
	Restore(data []byte) error
}

// JobCoordRecord tracks a job's replicated coordination state.
type JobCoordRecord struct {
	JobID        string `json:"job_id"`
	Status       string `json:"status"`
	AssignedNode string `json:"assigned_node,omitempty"`
}

// CoordinationFSM applies committed CoordinationCommands deterministically in memory.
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

// Snapshot serializes CoordinationFSM state cleanly.
func (f *CoordinationFSM) Snapshot() ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return json.Marshal(struct {
		Jobs       map[string]JobCoordRecord `json:"jobs"`
		NodeTaints map[string][]string       `json:"node_taints"`
		Cordoned   map[string]bool           `json:"cordoned"`
	}{
		Jobs:       f.jobs,
		NodeTaints: f.nodeTaints,
		Cordoned:   f.cordoned,
	})
}

// Restore replaces CoordinationFSM state from a snapshot payload.
func (f *CoordinationFSM) Restore(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var snap struct {
		Jobs       map[string]JobCoordRecord `json:"jobs"`
		NodeTaints map[string][]string       `json:"node_taints"`
		Cordoned   map[string]bool           `json:"cordoned"`
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobs = make(map[string]JobCoordRecord, len(snap.Jobs))
	for k, v := range snap.Jobs {
		f.jobs[k] = v
	}
	f.nodeTaints = make(map[string][]string, len(snap.NodeTaints))
	for k, v := range snap.NodeTaints {
		f.nodeTaints[k] = append([]string(nil), v...)
	}
	f.cordoned = make(map[string]bool, len(snap.Cordoned))
	for k, v := range snap.Cordoned {
		f.cordoned[k] = v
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

// RaftConfig configures an etcd/raft-backed RaftNode.
type RaftConfig struct {
	ID                 string
	RaftID             uint64
	Role               NodeRole
	Peers              []PeerConfig
	StatePath          string // Legacy path option; converted to SQLite DB sibling unless DBPath is set.
	DBPath             string // SQLite WAL + snapshot path (":memory:" or "" for in-memory).
	RPCTimeout         time.Duration
	SnapshotInterval   uint64 // Applied entries before automatic snapshot+compaction (default 1000).
	Transport          RaftTransport
	FSM                *CoordinationFSM
	ClusterFSM         *ClusterFSM
	StateMachine       FSM
	UseClusterFSM      bool
	OnLeadershipChange func(isLeader bool)
	// AsyncSend dispatches outbound Raft messages through bounded per-peer queues so a slow or
	// unreachable peer never blocks Tick/Step. It is also enabled automatically for *HTTPTransport.
	AsyncSend bool
	// Logger receives structured state-transition and peer-reachability logs. Nil keeps the node quiet.
	Logger *slog.Logger
	// Join starts a node that has no Raft state yet without bootstrapping one from Peers: it
	// waits for the leader to send it the log or a snapshot, membership and directory included.
	// Use it for a node added to an existing cluster (it must already be a member there). It
	// needs the node's Raft ID (RaftID or its entry in Peers). Peers then only seed addresses.
	Join bool
	// OnDirectoryChange is called, outside the node's locks, with the full directory whenever
	// applied entries or a restored snapshot change it, and once at start when it is not empty.
	OnDirectoryChange func([]ClusterNodeRecord)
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
func (discardRaftLogger) Fatal(v ...any)        { panic(fmt.Sprint(v...)) }
func (discardRaftLogger) Fatalf(f string, v ...any) {
	panic(fmt.Sprintf(f, v...))
}
func (discardRaftLogger) Panic(v ...any) { panic(fmt.Sprint(v...)) }
func (discardRaftLogger) Panicf(f string, v ...any) {
	panic(fmt.Sprintf(f, v...))
}

type legacyPersistedRaftState struct {
	HardState *raftpb.HardState `json:"hard_state,omitempty"`
	ConfState *raftpb.ConfState `json:"conf_state,omitempty"`
	Entries   []*raftpb.Entry   `json:"entries,omitempty"`
}

func legacyJSONStatePath(cfg RaftConfig, dbPath string) string {
	if sp := strings.TrimSpace(cfg.StatePath); sp != "" && strings.HasSuffix(strings.ToLower(sp), ".json") {
		return sp
	}
	if dbPath == "" || dbPath == ":memory:" {
		return ""
	}
	return strings.TrimSuffix(dbPath, filepath.Ext(dbPath)) + "-state.json"
}

func u64(v uint64) *uint64 { return &v }

// RaftNode wraps go.etcd.io/raft/v3 RawNode with Nexus roles (voter/witness/non-voter),
// SQLite WAL durability, ClusterFSM replication, snapshotting, async proposal waiters,
// dynamic membership changes, and HTTP/in-memory transport support.
type RaftNode struct {
	proposeMu  sync.Mutex
	mu         sync.Mutex
	id         string
	raftID     uint64
	role       NodeRole
	peersByID  map[uint64]PeerConfig
	idByName   map[string]uint64
	rpcTimeout time.Duration
	transport  RaftTransport

	asyncSend  bool
	logger     *slog.Logger
	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	senderMu   sync.Mutex
	senders    map[uint64]*peerSender
	sendersEnd bool
	senderWG   sync.WaitGroup

	logMu       sync.Mutex
	logInit     bool
	logTerm     uint64
	logLead     uint64
	logState    raft.StateType
	logCampaign string
	unreachable map[uint64]bool
	sendErrors  map[string]uint64 // per-peer transport.Send failures, keyed by peer ID; guarded by logMu

	electionsTotal atomic.Uint64
	elecInit       bool // guarded by mu
	elecState      raft.StateType
	elecTerm       uint64

	fsm          *CoordinationFSM
	clusterFSM   *ClusterFSM
	stateMachine FSM
	sqlStore     *SQLiteRaftStorage

	rn                 *raft.RawNode
	onLeadershipChange func(bool)

	lastApplied      uint64
	lastSnapshotIdx  uint64
	snapshotInterval uint64
	wasLeader        bool
	confState        *raftpb.ConfState
	witnessElapsed   int
	closed           bool

	// The read gate (guarded by mu): after start and after every leader or term change the node
	// asks the leader for its commit index with one read-index request and is not caught up
	// until the answer arrived and that index is applied.
	gateLead, gateTerm uint64
	gateKey            string // pending read-index request, "" when none
	gateAskedAt        time.Time
	gateIndex          uint64
	gateReady          bool
	readSeq            uint64
	// reads holds pending linearizable reads (ReadIndex request key -> answer channel).
	reads map[string]chan uint64

	notifyMu sync.Mutex
	notifyCh chan struct{}

	dirMu        sync.Mutex
	dirListeners []func([]ClusterNodeRecord)
}

// NewRaftNode constructs and bootstraps or reloads an etcd/raft RawNode backed by SQLite WAL.
func NewRaftNode(cfg RaftConfig) (*RaftNode, error) {
	if cfg.ID == "" {
		return nil, errors.New("raft node id is required")
	}
	if cfg.Role == "" {
		cfg.Role = RoleVoter
	}
	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	dbPath := strings.TrimSpace(cfg.DBPath)
	if dbPath == "" && strings.TrimSpace(cfg.StatePath) != "" {
		ext := filepath.Ext(cfg.StatePath)
		if ext == ".json" {
			dbPath = strings.TrimSuffix(cfg.StatePath, ext) + ".db"
		} else {
			dbPath = cfg.StatePath
		}
	}

	sqlStore, err := OpenSQLiteRaftStorage(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite raft storage: %w", err)
	}

	var (
		inMemFSM   = cfg.FSM
		clusterFSM = cfg.ClusterFSM
		sm         = cfg.StateMachine
	)
	if sm == nil {
		switch {
		case clusterFSM != nil:
			sm = clusterFSM
		case cfg.UseClusterFSM:
			cf, err := NewClusterFSM(sqlStore.DB())
			if err != nil {
				_ = sqlStore.Close()
				return nil, fmt.Errorf("init cluster fsm: %w", err)
			}
			clusterFSM = cf
			sm = cf
		case inMemFSM != nil:
			sm = inMemFSM
		default:
			inMemFSM = NewCoordinationFSM()
			sm = inMemFSM
		}
	}

	snapInterval := cfg.SnapshotInterval
	if snapInterval == 0 {
		snapInterval = 1000
	}

	peersMap, idByName, voters, learners := resolveClusterTopology(cfg)
	selfRaftID := idByName[cfg.ID]
	if cfg.Join {
		if explicitRaftID(cfg) == 0 {
			_ = sqlStore.Close()
			return nil, errors.New("joining a cluster needs this node's raft id")
		}
		// A joiner learns membership from the leader; its own peers are address seeds only.
		voters, learners = nil, nil
	}

	_, isHTTP := cfg.Transport.(*HTTPTransport)
	n := &RaftNode{
		asyncSend:          cfg.AsyncSend || isHTTP,
		id:                 cfg.ID,
		raftID:             selfRaftID,
		role:               cfg.Role,
		peersByID:          peersMap,
		idByName:           idByName,
		rpcTimeout:         timeout,
		transport:          cfg.Transport,
		logger:             cfg.Logger,
		unreachable:        map[uint64]bool{},
		sendErrors:         map[string]uint64{},
		senders:            map[uint64]*peerSender{},
		fsm:                inMemFSM,
		clusterFSM:         clusterFSM,
		stateMachine:       sm,
		sqlStore:           sqlStore,
		onLeadershipChange: cfg.OnLeadershipChange,
		snapshotInterval:   snapInterval,
		confState: &raftpb.ConfState{
			Voters:   voters,
			Learners: learners,
		},
		notifyCh: make(chan struct{}),
	}
	if cfg.OnDirectoryChange != nil {
		n.dirListeners = append(n.dirListeners, cfg.OnDirectoryChange)
	}
	n.lifeCtx, n.lifeCancel = context.WithCancel(context.Background())

	loaded, snap, loadedCS, loadedPeers, loadedApplied, replay, err := sqlStore.Load()
	if err != nil {
		_ = sqlStore.Close()
		return nil, err
	}

	var (
		migratedLegacy  bool
		migratedHS      *raftpb.HardState
		migratedEntries []*raftpb.Entry
	)
	curHS, _, _ := sqlStore.Mem().InitialState()
	curLastIdx, _ := sqlStore.Mem().LastIndex()
	curSnapIdx := snap.GetMetadata().GetIndex()
	isUntouchedBootstrap := !loaded || (curSnapIdx <= 1 && curLastIdx <= 1 && curHS.GetTerm() == 0 && curHS.GetCommit() <= 1)
	if isUntouchedBootstrap {
		if legacyPath := legacyJSONStatePath(cfg, dbPath); legacyPath != "" {
			if raw, readErr := os.ReadFile(legacyPath); readErr == nil {
				var legacy legacyPersistedRaftState
				if uErr := json.Unmarshal(raw, &legacy); uErr != nil {
					_ = sqlStore.Close()
					return nil, fmt.Errorf("decode legacy raft state %q: %w", legacyPath, uErr)
				}
				if legacy.HardState.GetTerm() > curHS.GetTerm() || legacy.HardState.GetCommit() > curLastIdx || len(legacy.Entries) > 0 {
					var sortedEntries []*raftpb.Entry
					for _, e := range legacy.Entries {
						if e != nil {
							sortedEntries = append(sortedEntries, e)
						}
					}
					sort.Slice(sortedEntries, func(i, j int) bool {
						return sortedEntries[i].GetIndex() < sortedEntries[j].GetIndex()
					})
					initSnapIdx := uint64(1)
					initSnapTerm := uint64(1)
					if len(sortedEntries) > 0 && sortedEntries[0].GetIndex() > 1 {
						initSnapIdx = sortedEntries[0].GetIndex() - 1
						if initSnapIdx > 1 && sortedEntries[0].GetTerm() > 0 {
							initSnapTerm = sortedEntries[0].GetTerm()
						}
					} else if len(sortedEntries) == 0 && legacy.HardState.GetCommit() > 1 {
						initSnapIdx = legacy.HardState.GetCommit()
						if legacy.HardState.GetTerm() > 0 {
							initSnapTerm = legacy.HardState.GetTerm()
						}
					}
					var validEntries []*raftpb.Entry
					for _, e := range sortedEntries {
						if e.GetIndex() > initSnapIdx {
							validEntries = append(validEntries, e)
						}
					}
					cs := legacy.ConfState
					if cs == nil {
						cs = n.confState
					}
					initSnap := &raftpb.Snapshot{
						Metadata: &raftpb.SnapshotMetadata{
							Index:     u64(initSnapIdx),
							Term:      u64(initSnapTerm),
							ConfState: cs,
						},
					}
					sqlStore.ResetMem()
					if err := sqlStore.Mem().ApplySnapshot(initSnap); err != nil {
						_ = sqlStore.Close()
						return nil, fmt.Errorf("migrate legacy raft snapshot: %w", err)
					}
					if len(validEntries) > 0 {
						if err := sqlStore.Mem().Append(validEntries); err != nil {
							_ = sqlStore.Close()
							return nil, fmt.Errorf("migrate legacy raft entries: %w", err)
						}
					}
					lastIdx, _ := sqlStore.Mem().LastIndex()
					if lastIdx < initSnapIdx {
						lastIdx = initSnapIdx
					}
					hs := &raftpb.HardState{}
					if legacy.HardState != nil {
						if cloned, ok := proto.Clone(legacy.HardState).(*raftpb.HardState); ok && cloned != nil {
							hs = cloned
						}
					}
					if hs.GetCommit() > lastIdx {
						hs.Commit = u64(lastIdx)
					} else if hs.GetCommit() < initSnapIdx {
						hs.Commit = u64(initSnapIdx)
					}
					if err := sqlStore.Mem().SetHardState(hs); err != nil {
						_ = sqlStore.Close()
						return nil, fmt.Errorf("migrate legacy raft hard_state: %w", err)
					}
					replay = nil
					commitIdx := hs.GetCommit()
					for _, e := range validEntries {
						if e.GetIndex() <= commitIdx {
							replay = append(replay, e)
						}
					}
					loaded = true
					snap = initSnap
					loadedCS = cs
					loadedPeers = nil
					loadedApplied = initSnapIdx
					migratedLegacy = true
					migratedHS = hs
					migratedEntries = validEntries
				}
			} else if !errors.Is(readErr, os.ErrNotExist) {
				_ = sqlStore.Close()
				return nil, fmt.Errorf("read legacy raft state %q: %w", legacyPath, readErr)
			}
		}
	}

	if loaded {
		if len(loadedPeers) > 0 {
			n.applyPeersLocked(loadedPeers)
			if rid, ok := n.idByName[cfg.ID]; ok {
				n.raftID = rid
			}
			// Addresses in the config apply on restart; Raft IDs and membership stay as stored.
			n.applyConfigAddrsLocked(cfg.Peers)
		}
		if loadedCS != nil {
			n.confState = loadedCS
		}
		if snap != nil && !raft.IsEmptySnap(snap) {
			if len(snap.Data) > 0 {
				if err := restoreSnapshot(sm, snap.Metadata.GetIndex(), snap.Data); err != nil {
					_ = sqlStore.Close()
					return nil, fmt.Errorf("restore fsm snapshot: %w", err)
				}
			}
			n.lastSnapshotIdx = snap.Metadata.GetIndex()
			if n.lastApplied < n.lastSnapshotIdx {
				n.lastApplied = n.lastSnapshotIdx
			}
		}
		if loadedApplied > n.lastApplied {
			n.lastApplied = loadedApplied
		}
		for _, entry := range replay {
			switch entry.GetType() {
			case raftpb.EntryNormal:
				if err := applyEntry(sm, entry); err != nil {
					_ = sqlStore.Close()
					return nil, fmt.Errorf("replay committed entry %d: %w", entry.GetIndex(), err)
				}
			case raftpb.EntryConfChange:
				var cc raftpb.ConfChange
				if proto.Unmarshal(entry.GetData(), &cc) == nil {
					n.applyConfChangeMetadataLocked(&cc)
				}
				if err := markConfChangeApplied(sm, entry.GetIndex()); err != nil {
					_ = sqlStore.Close()
					return nil, fmt.Errorf("replay conf change entry %d: %w", entry.GetIndex(), err)
				}
			}
			if entry.GetIndex() > n.lastApplied {
				n.lastApplied = entry.GetIndex()
			}
		}
		if migratedLegacy {
			if err := sqlStore.PersistBatch(snap, migratedHS, n.confState, n.peersSliceLocked(), migratedEntries, n.lastApplied); err != nil {
				_ = sqlStore.Close()
				return nil, fmt.Errorf("persist migrated legacy raft state: %w", err)
			}
		}
	} else if cfg.Join {
		// No bootstrap state: the leader sends the log or a snapshot. Only the seed addresses
		// are kept, so a restart before the first contact joins the same way.
		if err := sqlStore.PersistBatch(nil, nil, nil, n.peersSliceLocked(), nil, 0); err != nil {
			_ = sqlStore.Close()
			return nil, fmt.Errorf("persist join seeds: %w", err)
		}
	} else {
		// Initialize storage cleanly at index 1 with initial cluster ConfState.
		initSnap := &raftpb.Snapshot{
			Metadata: &raftpb.SnapshotMetadata{
				Index:     u64(1),
				Term:      u64(1),
				ConfState: n.confState,
			},
		}
		if err := sqlStore.Mem().ApplySnapshot(initSnap); err != nil {
			_ = sqlStore.Close()
			return nil, fmt.Errorf("init raft storage: %w", err)
		}
		n.lastSnapshotIdx = 1
		n.lastApplied = 1
		if err := sqlStore.PersistBatch(initSnap, nil, n.confState, n.peersSliceLocked(), nil, n.lastApplied); err != nil {
			_ = sqlStore.Close()
			return nil, fmt.Errorf("persist initial raft storage: %w", err)
		}
	}

	// The directory replicated in the state machine wins over stored and configured addresses.
	if n.clusterFSM != nil {
		n.clusterFSM.TakeNodesDirty()
		if n.mergeDirectoryLocked() && loaded {
			if err := sqlStore.PersistBatch(nil, nil, nil, n.peersSliceLocked(), nil, n.lastApplied); err != nil {
				_ = sqlStore.Close()
				return nil, fmt.Errorf("persist directory peers: %w", err)
			}
		}
	}

	rc := &raft.Config{
		ID:                        n.raftID,
		ElectionTick:              10,
		HeartbeatTick:             1,
		Storage:                   sqlStore.Mem(),
		MaxSizePerMsg:             1 << 20,
		MaxInflightMsgs:           64,
		PreVote:                   true,
		CheckQuorum:               true,
		DisableProposalForwarding: !cfg.Role.CanLead(),
		StepDownOnRemoval:         true,
		Logger:                    newRaftLogger(cfg.Logger),
	}
	memHS, _, _ := sqlStore.Mem().InitialState()
	firstIdx, _ := sqlStore.Mem().FirstIndex()
	minApplied := uint64(0)
	if firstIdx > 1 {
		minApplied = firstIdx - 1
	}
	maxApplied := max(minApplied, memHS.GetCommit())
	if n.lastApplied < minApplied {
		n.lastApplied = minApplied
	}
	if n.lastApplied > maxApplied {
		n.lastApplied = maxApplied
	}
	if n.lastApplied > 0 {
		rc.Applied = n.lastApplied
	}

	rn, err := raft.NewRawNode(rc)
	if err != nil {
		_ = sqlStore.Close()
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

func (n *RaftNode) applyPeersLocked(peers []PeerConfig) {
	n.peersByID = make(map[uint64]PeerConfig, len(peers))
	n.idByName = make(map[string]uint64, len(peers))
	for _, p := range peers {
		n.peersByID[p.RaftID] = p
		n.idByName[p.ID] = p.RaftID
	}
}

func (n *RaftNode) peersSliceLocked() []PeerConfig {
	out := make([]PeerConfig, 0, len(n.peersByID))
	for _, p := range n.peersByID {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RaftID != out[j].RaftID {
			return out[i].RaftID < out[j].RaftID
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (n *RaftNode) applyConfChangeMetadataLocked(cc *raftpb.ConfChange) {
	if cc == nil {
		return
	}
	rid := cc.GetNodeId()
	if cc.GetType() == raftpb.ConfChangeRemoveNode {
		if existing, ok := n.peersByID[rid]; ok {
			delete(n.idByName, existing.ID)
		}
		delete(n.peersByID, rid)
		return
	}
	var p PeerConfig
	if len(cc.Context) > 0 && json.Unmarshal(cc.Context, &p) == nil && p.ID != "" {
		p.RaftID = rid
		if cc.GetType() == raftpb.ConfChangeAddLearnerNode {
			p.Role = RoleNonVoter
		} else if p.Role == "" || p.Role == RoleNonVoter {
			p.Role = RoleVoter
		}
		n.peersByID[rid] = p
		n.idByName[p.ID] = rid
	}
}

// ID returns the string identifier of the node.
func (n *RaftNode) ID() string { return n.id }

// RaftID returns the numeric etcd/raft ID of the node.
func (n *RaftNode) RaftID() uint64 { return n.raftID }

// Role returns the node's Nexus consensus role.
func (n *RaftNode) Role() NodeRole { return n.role }

// FSM returns the legacy in-memory CoordinationFSM when configured.
func (n *RaftNode) FSM() *CoordinationFSM { return n.fsm }

// ClusterFSM returns the SQLite-backed ClusterFSM when configured.
func (n *RaftNode) ClusterFSM() *ClusterFSM { return n.clusterFSM }

// Close closes the underlying SQLite WAL (and shared ClusterFSM) cleanly.
func (n *RaftNode) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	n.mu.Unlock()
	n.stopSenders()
	n.broadcastNotify()
	var err error
	if n.clusterFSM != nil {
		err = errors.Join(err, n.clusterFSM.Close())
	}
	if n.sqlStore != nil {
		err = errors.Join(err, n.sqlStore.Close())
	}
	return err
}

// Peers returns a sorted snapshot of the cluster peer directory known to this Raft node.
func (n *RaftNode) Peers() []PeerConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.peersSliceLocked()
}

// LeaderAddr returns the current leader's node ID, advertised HTTP address, and whether this node leads.
func (n *RaftNode) LeaderAddr() (leaderID, addr string, isLeader bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.rn.Status()
	if p, ok := n.peersByID[st.Lead]; ok {
		return p.ID, p.Addr, st.RaftState == raft.StateLeader
	}
	return "", "", st.RaftState == raft.StateLeader
}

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
	if err := func() error {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.rn.Campaign()
	}(); err != nil {
		return false, err
	}

	if err := n.drainMessages(ctx); err != nil {
		return false, err
	}
	_, isLeader, _, _ := n.Status()
	if isLeader || !n.asyncSend {
		return isLeader, nil
	}
	// Async dispatch: vote replies arrive via Step; wait a bounded time for the outcome.
	deadline := time.NewTimer(2 * n.rpcTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, nil
		case <-deadline.C:
			_, isLeader, _, _ = n.Status()
			return isLeader, nil
		case <-poll.C:
			if _, isLeader, _, _ = n.Status(); isLeader {
				return true, nil
			}
		}
	}
}

// Step feeds an incoming Raft message from a peer into etcd/raft and drains any response Ready state.
func (n *RaftNode) Step(ctx context.Context, msg *raftpb.Message) error {
	if msg == nil {
		return nil
	}
	if !n.role.CanLead() && msg.GetType() == raftpb.MsgHup {
		return fmt.Errorf("%w: role %s ignores MsgHup", ErrIneligibleLeader, n.role)
	}
	closed, err := func() (bool, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed {
			return true, nil
		}
		if !n.role.CanLead() && (msg.GetType() == raftpb.MsgApp || msg.GetType() == raftpb.MsgHeartbeat) {
			n.witnessElapsed = 0
		}
		stepMsg := msg
		if msg.GetType() == raftpb.MsgHeartbeat {
			if lastIdx, idxErr := n.sqlStore.Mem().LastIndex(); idxErr == nil && msg.GetCommit() > lastIdx {
				if cloned, ok := proto.Clone(msg).(*raftpb.Message); ok && cloned != nil {
					cloned.Commit = u64(lastIdx)
					stepMsg = cloned
				}
			}
		}
		return false, n.rn.Step(stepMsg)
	}()
	if closed || err != nil {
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
	shouldDrain := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed {
			return false
		}
		if !n.role.CanLead() {
			n.witnessElapsed++
			if n.witnessElapsed >= 10 {
				_ = n.rn.ForgetLeader()
				// Reset the read gate now, under the same lock: a heartbeat arriving before the
				// next CaughtUp call would restore the same leader and term and hide the loss.
				n.resetGateLocked(0, 0)
			}
			return false
		}
		n.rn.Tick()
		if n.rn.Status().Lead == 0 {
			// The voter lost its leader on this tick (election timeout or PreVote); reset the
			// gate before draining, where a heartbeat from the old leader could hide the loss.
			n.resetGateLocked(0, 0)
		}
		return true
	}()
	if shouldDrain {
		_ = n.drainMessages(ctx)
		if _, asked := n.caughtUp(); asked {
			_ = n.drainMessages(ctx)
		}
	}
}

// StepDown transfers or relinquishes leadership cleanly.
func (n *RaftNode) StepDown(ctx context.Context) {
	wasLeader := func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		st := n.rn.Status()
		if st.RaftState != raft.StateLeader {
			return false
		}
		for rid, peer := range n.peersByID {
			if rid != n.raftID && peer.Role.CanLead() {
				n.rn.TransferLeader(rid)
				break
			}
		}
		return true
	}()
	if wasLeader {
		_ = n.drainMessages(ctx)
	}
}

func (n *RaftNode) watchNotify() <-chan struct{} {
	n.notifyMu.Lock()
	ch := n.notifyCh
	n.notifyMu.Unlock()
	return ch
}

func (n *RaftNode) broadcastNotify() {
	n.notifyMu.Lock()
	close(n.notifyCh)
	n.notifyCh = make(chan struct{})
	n.notifyMu.Unlock()
}

// Propose submits a CoordinationCommand on the current Raft leader, replicates it across the
// voting quorum via etcd/raft, and waits until it is applied to the local FSM.
func (n *RaftNode) Propose(ctx context.Context, cmd CoordinationCommand) (uint64, error) {
	if cmd.ProposedAt == 0 {
		cmd.ProposedAt = nowMillis()
	}
	cmdBytes, err := json.Marshal(cmd)
	if err != nil {
		return 0, err
	}
	return n.proposeAndWait(ctx, func() error {
		return n.rn.Propose(cmdBytes)
	})
}

func (n *RaftNode) proposeAndWait(ctx context.Context, submit func() error) (uint64, error) {
	n.proposeMu.Lock()
	defer n.proposeMu.Unlock()

	prevLast, err := func() (uint64, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.closed {
			return 0, ErrNotLeader
		}
		st := n.rn.Status()
		if st.RaftState != raft.StateLeader || !n.role.CanLead() {
			lid := ""
			if p, ok := n.peersByID[st.Lead]; ok {
				lid = p.ID
			}
			if lid != "" {
				return 0, fmt.Errorf("%w (leader=%s)", ErrNotLeader, lid)
			}
			return 0, ErrNotLeader
		}
		prev, _ := n.sqlStore.Mem().LastIndex()
		if err := submit(); err != nil {
			return 0, err
		}
		return prev, nil
	}()
	if err != nil {
		return 0, err
	}

	if err := n.drainMessages(ctx); err != nil {
		return 0, err
	}

	var newLast, applied uint64
	var stillLeader bool
	func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		newLast, _ = n.sqlStore.Mem().LastIndex()
		applied = n.lastApplied
		stillLeader = n.rn.Status().RaftState == raft.StateLeader
	}()

	if newLast <= prevLast {
		return 0, ErrNotLeader
	}
	targetIdx := newLast
	if applied >= targetIdx {
		return applied, nil
	}
	if !stillLeader {
		return 0, ErrNotLeader
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, n.rpcTimeout)
		defer cancel()
	}

	for {
		ch := n.watchNotify()
		n.mu.Lock()
		applied = n.lastApplied
		stillLeader = !n.closed && n.rn.Status().RaftState == raft.StateLeader
		n.mu.Unlock()
		if applied >= targetIdx {
			return applied, nil
		}
		if !stillLeader {
			return 0, ErrNotLeader
		}
		select {
		case <-ch:
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, fmt.Errorf("quorum not reached for proposal at index %d", targetIdx)
		}
	}
}

func (n *RaftNode) allocateRaftIDLocked(peer PeerConfig) uint64 {
	if peer.RaftID > 0 {
		return peer.RaftID
	}
	if existing, ok := n.idByName[peer.ID]; ok && existing > 0 {
		return existing
	}
	var maxID uint64
	for rid := range n.peersByID {
		if rid > maxID {
			maxID = rid
		}
	}
	if n.confState != nil {
		for _, rid := range n.confState.Voters {
			if rid > maxID {
				maxID = rid
			}
		}
		for _, rid := range n.confState.Learners {
			if rid > maxID {
				maxID = rid
			}
		}
	}
	return maxID + 1
}

// AddVoter adds (or updates/promotes) a voting node or witness in the Raft ConfState.
func (n *RaftNode) AddVoter(ctx context.Context, peer PeerConfig) error {
	if peer.ID == "" {
		return errors.New("peer id is required")
	}
	if peer.Role == "" || peer.Role == RoleNonVoter {
		peer.Role = RoleVoter
	}
	return n.proposeConfChange(ctx, raftpb.ConfChangeAddNode, peer)
}

// AddLearner adds a non-voting Raft learner that receives committed log/snapshot state.
func (n *RaftNode) AddLearner(ctx context.Context, peer PeerConfig) error {
	if peer.ID == "" {
		return errors.New("peer id is required")
	}
	peer.Role = RoleNonVoter
	return n.proposeConfChange(ctx, raftpb.ConfChangeAddLearnerNode, peer)
}

// PromoteLearner promotes an existing non-voting learner into a voting Raft member.
func (n *RaftNode) PromoteLearner(ctx context.Context, peer PeerConfig) error {
	return n.AddVoter(ctx, peer)
}

// RemoveNode marks a node removed in the directory and removes it from the Raft cluster
// ConfState. The directory goes first, while a leader removing itself can still propose.
func (n *RaftNode) RemoveNode(ctx context.Context, id string) error {
	n.mu.Lock()
	rid, ok := n.idByName[id]
	n.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown peer %q", id)
	}
	if n.clusterFSM != nil {
		raw, err := json.Marshal(deleteNodePayload{RaftID: rid})
		if err != nil {
			return err
		}
		cmd := CoordinationCommand{Op: OpDeleteNode, NodeID: id, Payload: raw, RequestID: NewRequestID()}
		if err := n.ProposeChecked(ctx, cmd); err != nil {
			return fmt.Errorf("remove %s from the directory: %w", id, err)
		}
	}
	ccType := raftpb.ConfChangeRemoveNode
	_, err := n.proposeAndWait(ctx, func() error {
		return n.rn.ProposeConfChange(&raftpb.ConfChange{
			Type:   &ccType,
			NodeId: u64(rid),
		})
	})
	return err
}

func (n *RaftNode) proposeConfChange(ctx context.Context, ccType raftpb.ConfChangeType, peer PeerConfig) error {
	var rid uint64
	if n.clusterFSM != nil {
		// The directory allocates the Raft ID (never reused) and records the addresses first,
		// so every member can reach the new node as soon as it is added.
		rec, err := n.RegisterNode(ctx, ClusterNodeRecord{
			ID:            peer.ID,
			RaftID:        peer.RaftID,
			Addr:          peer.Addr,
			FallbackAddrs: peer.FallbackAddrs,
			Role:          peer.Role,
		})
		if err != nil {
			return fmt.Errorf("register %s in the directory: %w", peer.ID, err)
		}
		rid = rec.RaftID
	} else {
		n.mu.Lock()
		rid = n.allocateRaftIDLocked(peer)
		n.mu.Unlock()
	}
	peer.RaftID = rid
	raw, err := json.Marshal(peer)
	if err != nil {
		return err
	}
	_, err = n.proposeAndWait(ctx, func() error {
		return n.rn.ProposeConfChange(&raftpb.ConfChange{
			Type:    &ccType,
			NodeId:  u64(rid),
			Context: raw,
		})
	})
	return err
}

// stateMachineStoppedLocked reports a state machine that stopped at a failed entry. Its tables
// lag lastApplied, so a snapshot at lastApplied would drop entries it never applied.
func (n *RaftNode) stateMachineStoppedLocked() bool {
	st, ok := n.stateMachine.(interface{ Stopped() error })
	return ok && st.Stopped() != nil
}

// CompactNow forces an immediate FSM snapshot and SQLite WAL compaction up to lastApplied.
func (n *RaftNode) CompactNow() error {
	if n.stateMachine == nil || n.sqlStore == nil {
		return nil
	}
	n.mu.Lock()
	applied := n.lastApplied
	cs := n.confState
	stopped := n.stateMachineStoppedLocked()
	n.mu.Unlock()
	if applied <= 1 || stopped {
		return nil
	}
	data, err := n.stateMachine.Snapshot()
	if err != nil {
		return err
	}
	if err := n.sqlStore.Compact(applied, cs, data); err != nil {
		return err
	}
	n.mu.Lock()
	if applied > n.lastSnapshotIdx {
		n.lastSnapshotIdx = applied
	}
	n.mu.Unlock()
	return nil
}

type drainStepResult struct {
	msgs        []*raftpb.Message
	peersCopy   map[uint64]PeerConfig
	transport   RaftTransport
	notify      bool
	nowLeader   bool
	cb          func(bool)
	needCompact bool
	compactIdx  uint64
	compactCS   *raftpb.ConfState
	dirChanged  bool
	done        bool
}

func (n *RaftNode) drainStepLocked() (drainStepResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.closed || !n.rn.HasReady() {
		return drainStepResult{done: true}, nil
	}
	rd := n.rn.Ready()

	var batchSnap *raftpb.Snapshot
	if !raft.IsEmptySnap(rd.Snapshot) {
		if err := n.sqlStore.Mem().ApplySnapshot(rd.Snapshot); err != nil {
			return drainStepResult{}, err
		}
		if len(rd.Snapshot.Data) > 0 && n.stateMachine != nil {
			if err := restoreSnapshot(n.stateMachine, rd.Snapshot.Metadata.GetIndex(), rd.Snapshot.Data); err != nil {
				return drainStepResult{}, err
			}
		}
		n.confState = rd.Snapshot.Metadata.ConfState
		snapIdx := rd.Snapshot.Metadata.GetIndex()
		if snapIdx > n.lastApplied {
			n.lastApplied = snapIdx
		}
		if snapIdx > n.lastSnapshotIdx {
			n.lastSnapshotIdx = snapIdx
		}
		batchSnap = rd.Snapshot
	}

	var batchHS *raftpb.HardState
	if !raft.IsEmptyHardState(rd.HardState) {
		if err := n.sqlStore.Mem().SetHardState(rd.HardState); err != nil {
			return drainStepResult{}, err
		}
		batchHS = rd.HardState
	}

	var batchEntries []*raftpb.Entry
	if len(rd.Entries) > 0 {
		if err := n.sqlStore.Mem().Append(rd.Entries); err != nil {
			return drainStepResult{}, err
		}
		batchEntries = rd.Entries
	}

	for _, rs := range rd.ReadStates {
		if n.gateKey != "" && string(rs.RequestCtx) == n.gateKey {
			n.gateIndex, n.gateReady, n.gateKey = rs.Index, true, ""
		}
		if ch, ok := n.reads[string(rs.RequestCtx)]; ok {
			delete(n.reads, string(rs.RequestCtx))
			ch <- rs.Index
		}
	}

	confChanged := false
	for _, entry := range rd.CommittedEntries {
		switch entry.GetType() {
		case raftpb.EntryNormal:
			if n.stateMachine != nil {
				if err := applyEntry(n.stateMachine, entry); err != nil {
					if n.logger != nil {
						n.logger.Error("apply committed raft entry", "index", entry.GetIndex(), "err", err)
					}
				}
			}
		case raftpb.EntryConfChange:
			var cc raftpb.ConfChange
			if proto.Unmarshal(entry.GetData(), &cc) == nil {
				n.confState = n.rn.ApplyConfChange(&cc)
				n.applyConfChangeMetadataLocked(&cc)
				confChanged = true
			}
			if n.stateMachine != nil {
				if err := markConfChangeApplied(n.stateMachine, entry.GetIndex()); err != nil && n.logger != nil {
					n.logger.Error("apply committed raft conf change", "index", entry.GetIndex(), "err", err)
				}
			}
		}
		if entry.GetIndex() > n.lastApplied {
			n.lastApplied = entry.GetIndex()
		}
	}

	dirChanged := false
	if n.clusterFSM != nil && n.clusterFSM.TakeNodesDirty() {
		dirChanged = true
		if n.mergeDirectoryLocked() {
			confChanged = true
		}
	}

	var persistCS *raftpb.ConfState
	var persistPeers []PeerConfig
	if confChanged || batchSnap != nil {
		persistCS = n.confState
		persistPeers = n.peersSliceLocked()
	}
	if confChanged {
		n.pruneSendersLocked()
	}
	if batchSnap != nil || batchHS != nil || len(batchEntries) > 0 || persistCS != nil || len(rd.CommittedEntries) > 0 {
		_ = n.sqlStore.PersistBatch(batchSnap, batchHS, persistCS, persistPeers, batchEntries, n.lastApplied)
	}

	var notify bool
	var nowLeader bool
	if rd.SoftState != nil {
		nowLeader = rd.SoftState.RaftState == raft.StateLeader
		if nowLeader != n.wasLeader {
			n.wasLeader = nowLeader
			notify = true
		}
	}
	msgs := make([]*raftpb.Message, 0, len(rd.Messages))
	for _, m := range rd.Messages {
		// Guard invariant: witness and non-voter nodes never emit election/campaign messages.
		if !n.role.CanLead() && (m.GetType() == raftpb.MsgPreVote || m.GetType() == raftpb.MsgVote || m.GetType() == raftpb.MsgHup) {
			continue
		}
		msgs = append(msgs, m)
		n.logCampaignLocked(m)
	}
	n.rn.Advance(rd)
	n.trackElectionLocked()
	n.logStateLocked()

	needCompact := n.snapshotInterval > 0 && n.stateMachine != nil &&
		n.lastApplied > n.lastSnapshotIdx && (n.lastApplied-n.lastSnapshotIdx) >= n.snapshotInterval &&
		!n.stateMachineStoppedLocked()
	compactIdx := n.lastApplied
	compactCS := n.confState

	peersCopy := make(map[uint64]PeerConfig, len(n.peersByID))
	for k, v := range n.peersByID {
		peersCopy[k] = v
	}
	return drainStepResult{
		msgs:        msgs,
		peersCopy:   peersCopy,
		transport:   n.transport,
		notify:      notify,
		nowLeader:   nowLeader,
		cb:          n.onLeadershipChange,
		needCompact: needCompact,
		compactIdx:  compactIdx,
		compactCS:   compactCS,
		dirChanged:  dirChanged,
	}, nil
}

func (n *RaftNode) drainMessages(ctx context.Context) error {
	for range 8 {
		res, err := n.drainStepLocked()
		if err != nil {
			return err
		}
		if res.done {
			return nil
		}

		if res.needCompact {
			if snapData, err := n.stateMachine.Snapshot(); err == nil {
				if err := n.sqlStore.Compact(res.compactIdx, res.compactCS, snapData); err == nil {
					n.mu.Lock()
					if res.compactIdx > n.lastSnapshotIdx {
						n.lastSnapshotIdx = res.compactIdx
					}
					n.mu.Unlock()
				}
			}
		}

		n.broadcastNotify()

		if res.dirChanged {
			n.notifyDirectory()
		}

		if res.notify && res.cb != nil {
			res.cb(res.nowLeader)
		}

		if len(res.msgs) > 0 && res.transport != nil {
			if n.asyncSend {
				n.enqueueMessages(res.msgs, res.peersCopy, res.transport)
				continue
			}
			var wg sync.WaitGroup
			for _, msg := range res.msgs {
				peer, ok := res.peersCopy[msg.GetTo()]
				if !ok {
					continue
				}
				wg.Add(1)
				go func(p PeerConfig, m *raftpb.Message) {
					defer wg.Done()
					rpcCtx, cancel := context.WithTimeout(ctx, n.rpcTimeout)
					defer cancel()
					n.deliver(rpcCtx, res.transport, p, m, 0)
				}(peer, msg)
			}
			wg.Wait()
		}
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

// HTTPTransport implements RaftTransport over HTTP+JSON (`/v1/raft/msg`), with
// optional EndpointPool failover across primary and fallback peer URLs.
type HTTPTransport struct {
	Client *http.Client
	Pool   *transport.EndpointPool
}

func (h *HTTPTransport) client() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return http.DefaultClient
}

// poolHonors reports whether the static pool may serve peer: true when
// peer.Addr is empty or already present in the pool's URLs for that peer.
func (h *HTTPTransport) poolHonors(peer PeerConfig) bool {
	addr := strings.TrimRight(strings.TrimSpace(peer.Addr), "/")
	if addr == "" {
		return true
	}
	for _, u := range h.Pool.URLs(peer.ID) {
		if strings.TrimRight(strings.TrimSpace(u), "/") == addr {
			return true
		}
	}
	return false
}

// Send delivers a Raft message to peer.Addr+"/v1/raft/msg" (or via Pool / FallbackAddrs).
func (h *HTTPTransport) Send(ctx context.Context, peer PeerConfig, msg *raftpb.Message) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if h.Pool != nil && h.Pool.Known(peer.ID) && h.poolHonors(peer) {
		resp, chosen, err := h.Pool.Do(ctx, h.client(), peer.ID, http.MethodPost, "/v1/raft/msg", b, "application/json")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("raft msg to %s: status %d", chosen, resp.StatusCode)
		}
		return nil
	}

	addrs := make([]string, 0, 1+len(peer.FallbackAddrs))
	if u := strings.TrimRight(strings.TrimSpace(peer.Addr), "/"); u != "" {
		addrs = append(addrs, u)
	}
	for _, fb := range peer.FallbackAddrs {
		if u := strings.TrimRight(strings.TrimSpace(fb), "/"); u != "" {
			addrs = append(addrs, u)
		}
	}
	if len(addrs) == 0 {
		return fmt.Errorf("peer %s has empty address", peer.ID)
	}

	var lastErr error
	for _, base := range addrs {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/raft/msg", bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := h.client().Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("raft msg to %s: status %d", base, resp.StatusCode)
		}
		return nil
	}
	return lastErr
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

const peerQueueCap = 64

type outboundMsg struct {
	peer PeerConfig
	msg  *raftpb.Message
}

type peerSender struct {
	ch chan outboundMsg
}

// deliver sends one message and updates reachability bookkeeping.
func (n *RaftNode) deliver(ctx context.Context, tr RaftTransport, p PeerConfig, m *raftpb.Message, queued int) {
	if err := tr.Send(ctx, p, m); err != nil {
		n.logMu.Lock()
		n.sendErrors[p.ID]++
		n.logMu.Unlock()
		n.mu.Lock()
		if !n.closed {
			n.rn.ReportUnreachable(p.RaftID)
			if m.GetType() == raftpb.MsgSnap {
				n.rn.ReportSnapshot(p.RaftID, raft.SnapshotFailure)
			}
		}
		n.mu.Unlock()
		n.markPeer(p, false, err)
		return
	}
	n.markPeerOK(p, queued)
}

// enqueueMessages hands messages to per-peer sender goroutines without blocking.
func (n *RaftNode) enqueueMessages(msgs []*raftpb.Message, peers map[uint64]PeerConfig, tr RaftTransport) {
	for _, m := range msgs {
		p, ok := peers[m.GetTo()]
		if !ok {
			continue
		}
		if !n.enqueue(p, m, tr) {
			n.mu.Lock()
			if !n.closed {
				n.rn.ReportUnreachable(p.RaftID)
				if m.GetType() == raftpb.MsgSnap {
					n.rn.ReportSnapshot(p.RaftID, raft.SnapshotFailure)
				}
			}
			n.mu.Unlock()
			n.markPeer(p, false, errors.New("outbound queue full"))
		}
	}
}

func (n *RaftNode) enqueue(p PeerConfig, m *raftpb.Message, tr RaftTransport) bool {
	n.senderMu.Lock()
	defer n.senderMu.Unlock()
	if n.sendersEnd {
		return true // closing: silently discard
	}
	ps := n.senders[p.RaftID]
	if ps == nil {
		ps = &peerSender{ch: make(chan outboundMsg, peerQueueCap)}
		n.senders[p.RaftID] = ps
		n.senderWG.Add(1)
		go n.runSender(ps, tr)
	}
	select {
	case ps.ch <- outboundMsg{peer: p, msg: m}:
		return true
	default:
		return false
	}
}

func (n *RaftNode) runSender(ps *peerSender, tr RaftTransport) {
	defer n.senderWG.Done()
	for om := range ps.ch {
		if n.lifeCtx.Err() != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(n.lifeCtx, n.rpcTimeout)
		n.deliver(ctx, tr, om.peer, om.msg, len(ps.ch))
		cancel()
	}
}

// pruneSendersLocked stops queues of peers no longer in the membership. Caller holds n.mu.
func (n *RaftNode) pruneSendersLocked() {
	n.senderMu.Lock()
	defer n.senderMu.Unlock()
	for id, ps := range n.senders {
		if _, ok := n.peersByID[id]; !ok {
			close(ps.ch)
			delete(n.senders, id)
		}
	}
	n.logMu.Lock()
	for id := range n.unreachable {
		if _, ok := n.peersByID[id]; !ok {
			delete(n.unreachable, id)
		}
	}
	for name := range n.sendErrors {
		if _, ok := n.idByName[name]; !ok {
			delete(n.sendErrors, name)
		}
	}
	n.logMu.Unlock()
}

// stopSenders cancels in-flight sends and waits for every sender goroutine to exit.
func (n *RaftNode) stopSenders() {
	n.lifeCancel()
	n.senderMu.Lock()
	if !n.sendersEnd {
		n.sendersEnd = true
		for id, ps := range n.senders {
			close(ps.ch)
			delete(n.senders, id)
		}
	}
	n.senderMu.Unlock()
	n.senderWG.Wait()
}

// markPeer logs reachability edge transitions only.
func (n *RaftNode) markPeer(p PeerConfig, ok bool, err error) {
	n.logMu.Lock()
	was := n.unreachable[p.RaftID]
	n.unreachable[p.RaftID] = !ok
	n.logMu.Unlock()
	if n.logger == nil {
		return
	}
	switch {
	case !ok && !was:
		n.logger.Warn("raft peer unreachable", "node", n.id, "peer", p.ID, "peer_role", string(p.Role), "err", err)
	case ok && was:
		n.logger.Info("raft peer recovered", "node", n.id, "peer", p.ID, "peer_role", string(p.Role))
	}
}

// logStateLocked logs term / leader / role changes. Caller holds n.mu.
func (n *RaftNode) logStateLocked() {
	if n.logger == nil {
		return
	}
	st := n.rn.BasicStatus()
	term, lead, state := st.GetTerm(), st.Lead, st.RaftState
	n.logMu.Lock()
	defer n.logMu.Unlock()
	if !n.logInit {
		n.logInit, n.logTerm, n.logLead, n.logState = true, term, lead, state
		return
	}
	if term == n.logTerm && lead == n.logLead && state == n.logState {
		return
	}
	n.logger.Info("raft state change",
		"node", n.id, "role", string(n.role), "term", term, "prev_term", n.logTerm,
		"raft_state", state.String(), "leader_id", n.peerNameLocked(lead), "prev_leader_id", n.peerNameLocked(n.logLead))
	n.logTerm, n.logLead, n.logState = term, lead, state
}

func (n *RaftNode) peerNameLocked(id uint64) string {
	if id == 0 {
		return ""
	}
	if id == n.raftID {
		return n.id
	}
	if p, ok := n.peersByID[id]; ok {
		return p.ID
	}
	return fmt.Sprintf("%d", id)
}

// logCampaignLocked logs one line per (type, term) campaign. Caller holds n.mu.
func (n *RaftNode) logCampaignLocked(m *raftpb.Message) {
	if n.logger == nil || (m.GetType() != raftpb.MsgPreVote && m.GetType() != raftpb.MsgVote) {
		return
	}
	key := fmt.Sprintf("%s/%d", m.GetType(), m.GetTerm())
	n.logMu.Lock()
	dup := n.logCampaign == key
	n.logCampaign = key
	n.logMu.Unlock()
	if dup {
		return
	}
	n.logger.Info("raft campaign started", "node", n.id, "term", m.GetTerm(), "msg_type", m.GetType().String())
}

// slogRaftLogger routes etcd/raft warnings and errors to slog and drops debug/info noise.
type slogRaftLogger struct {
	discardRaftLogger
	l *slog.Logger
}

func newRaftLogger(l *slog.Logger) raft.Logger {
	if l == nil {
		return discardRaftLogger{}
	}
	return slogRaftLogger{l: l}
}

func (s slogRaftLogger) Warning(v ...any) { s.l.Warn(fmt.Sprint(v...), "component", "raft") }
func (s slogRaftLogger) Warningf(f string, v ...any) {
	s.l.Warn(fmt.Sprintf(f, v...), "component", "raft")
}
func (s slogRaftLogger) Error(v ...any) { s.l.Error(fmt.Sprint(v...), "component", "raft") }
func (s slogRaftLogger) Errorf(f string, v ...any) {
	s.l.Error(fmt.Sprintf(f, v...), "component", "raft")
}
func (s slogRaftLogger) Fatal(v ...any) {
	s.l.Error(fmt.Sprint(v...), "component", "raft")
	panic(fmt.Sprint(v...))
}
func (s slogRaftLogger) Fatalf(f string, v ...any) {
	s.l.Error(fmt.Sprintf(f, v...), "component", "raft")
	panic(fmt.Sprintf(f, v...))
}
func (s slogRaftLogger) Panic(v ...any) {
	s.l.Error(fmt.Sprint(v...), "component", "raft")
	panic(fmt.Sprint(v...))
}
func (s slogRaftLogger) Panicf(f string, v ...any) {
	s.l.Error(fmt.Sprintf(f, v...), "component", "raft")
	panic(fmt.Sprintf(f, v...))
}

// markPeerOK records a successful send; while a backlog is still draining the peer is not yet
// reported recovered, so queue-full/recovery logs do not flap.
func (n *RaftNode) markPeerOK(p PeerConfig, queued int) {
	if queued > 0 {
		return
	}
	n.markPeer(p, true, nil)
}

// gateRetry is how long a read-index request may stay unanswered before it is sent again: the
// leader drops it while it has not yet committed an entry in its term, and messages get lost.
const gateRetry = 500 * time.Millisecond

// CaughtUp reports whether this node may trust its replicated state, such as API key
// revocations. A follower's commit index from heartbeats is clamped by the leader to what the
// follower has replicated, so a node back from being offline can look up to date while missing
// committed entries. So after start and after every leader or term change the node asks the
// leader for its commit index once (Raft read index, ReadOnlySafe) and CaughtUp stays false
// until that answer arrived and the index is applied; after that the local check is enough.
func (n *RaftNode) CaughtUp() bool {
	ok, _ := n.caughtUp()
	return ok
}

// caughtUp is CaughtUp also reporting whether it just queued a read-index request, which the
// caller should send by draining.
func (n *RaftNode) caughtUp() (ok, asked bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false, false
	}
	st := n.rn.Status()
	if st.Lead == 0 {
		n.resetGateLocked(0, 0)
		return false, false
	}
	if st.Lead != n.gateLead || st.GetTerm() != n.gateTerm {
		n.resetGateLocked(st.Lead, st.GetTerm())
	}
	if !n.gateReady {
		if n.gateKey == "" || time.Since(n.gateAskedAt) >= gateRetry {
			n.readSeq++
			n.gateKey = fmt.Sprintf("gate/%s/%d/%d", n.id, st.GetTerm(), n.readSeq)
			n.gateAskedAt = time.Now()
			n.rn.ReadIndex([]byte(n.gateKey))
			asked = true
		}
		return false, asked
	}
	if n.lastApplied < n.gateIndex || n.lastApplied < st.GetCommit() {
		return false, false
	}
	if n.clusterFSM != nil && n.clusterFSM.Stopped() != nil {
		return false, false
	}
	return true, false
}

func (n *RaftNode) resetGateLocked(lead, term uint64) {
	n.gateLead, n.gateTerm = lead, term
	n.gateKey, n.gateIndex, n.gateReady = "", 0, false
}

// AwaitCaughtUp waits up to max for CaughtUp, sending the read-index request it needs, so the
// short lag after start or a leader change does not refuse requests. It reports the final state
// and fails closed.
func (n *RaftNode) AwaitCaughtUp(ctx context.Context, max time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	tk := time.NewTicker(10 * time.Millisecond)
	defer tk.Stop()
	for {
		ok, asked := n.caughtUp()
		if ok {
			return true
		}
		if asked {
			_ = n.drainMessages(ctx)
			continue
		}
		select {
		case <-ctx.Done():
			ok, _ := n.caughtUp()
			return ok
		case <-tk.C:
		}
	}
}
