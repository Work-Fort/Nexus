// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"
)

// The replicated operations the application layer proposes.
const (
	OpSetTaints    CoordinationOp = "set_taints"
	OpSetCordon    CoordinationOp = "set_cordon"
	OpSetConfig    CoordinationOp = "set_config"
	OpUpsertAPIKey CoordinationOp = "upsert_api_key"
	OpRevokeAPIKey CoordinationOp = "revoke_api_key"
	OpSetPolicy    CoordinationOp = "set_policy"
)

// ErrNotLeader indicates a proposal targeted a follower or witness rather than the current leader.
var ErrNotLeader = errors.New("node is not raft leader")

// ConfigAbsent is the OpSetConfig precondition for a section that does not exist yet.
const ConfigAbsent = "absent"

// ErrConfigConflict reports an OpSetConfig whose precondition no longer held.
var ErrConfigConflict = errors.New("config section changed since it was read")

// ConfigBodyHash returns the precondition value for a stored section body.
func ConfigBodyHash(body json.RawMessage) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

const (
	// RoleVoter participates in quorum, replicates state, may become leader, and may run workloads.
	RoleVoter NodeRole = "voter"
	// RoleWitness votes in Raft quorum and replicates logs but never becomes leader or runs workloads.
	RoleWitness NodeRole = "witness"
	// RoleNonVoter replicates committed state as a Raft learner without voting or leading.
	RoleNonVoter NodeRole = "non_voter"
)

// ClusterStateReader reads the replicated cluster state.
type ClusterStateReader interface {
	SnapshotState() (ClusterStateSnapshot, error)
	ConfigSection(section string) (ClusterConfigRecord, bool, error)
	GetAPIKeyByHash(hash string) (ClusterAPIKeyRecord, bool, error)
	GetAPIKeyByID(id string) (ClusterAPIKeyRecord, bool, error)
	ListAPIKeys() ([]ClusterAPIKeyRecord, error)
	ListAPIKeyRevocations() ([]ClusterAPIKeyRevocation, error)
	APIKeyRevocation(id string) (ClusterAPIKeyRevocation, bool, error)
	ActivePolicy() (ClusterPolicyRevision, bool, error)
	PolicyRevision(revision int64) (ClusterPolicyRevision, bool, error)
	ListPolicyRevisions() ([]ClusterPolicyRevision, error)
}

// NodeRole defines a member's Raft quorum and leadership eligibility.
type NodeRole string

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

// ClusterNodeRecord holds replicated cluster membership and scheduling state for one node. Its
// addressing fields (RaftID, Addr, FallbackAddrs, Zone, Role) form the cluster directory, which
// drives the Raft transport and the peer endpoint pools on every member.
type ClusterNodeRecord struct {
	ID            string   `json:"id"`
	RaftID        uint64   `json:"raft_id,omitempty"`
	Addr          string   `json:"addr,omitempty"`
	FallbackAddrs []string `json:"fallback_addrs,omitempty"`
	// Zone is the site the node sits in. Only recorded for now; zones get their meaning later.
	Zone      string            `json:"zone,omitempty"`
	Role      NodeRole          `json:"role"`
	Ephemeral bool              `json:"ephemeral,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	Taints    []string          `json:"taints,omitempty"`
	Cordoned  bool              `json:"cordoned,omitempty"`
	Draining  bool              `json:"draining,omitempty"`
	UpdatedAt int64             `json:"updated_at,omitempty"`
	// Removed marks a node that left the cluster. The record stays so its RaftID is never
	// handed out again; it is hidden from node listings.
	Removed bool `json:"removed,omitempty"`
}

// ClusterVMRecord holds replicated cluster-wide VM placement and lifecycle metadata.
type ClusterVMRecord struct {
	ID        string          `json:"id"`
	NodeID    string          `json:"node_id"`
	Name      string          `json:"name"`
	State     string          `json:"state"`
	Image     string          `json:"image,omitempty"`
	Runtime   string          `json:"runtime,omitempty"`
	IP        string          `json:"ip,omitempty"`
	NetworkID string          `json:"network_id,omitempty"`
	Meta      json.RawMessage `json:"meta,omitempty"`
	UpdatedAt int64           `json:"updated_at,omitempty"`
	// OwnerNode is the node that holds the VM and alone may start it. It changes only through
	// commit_move and force_owner, which both raise Epoch. MoveID names the open move, if any.
	OwnerNode string `json:"owner_node,omitempty"`
	Epoch     uint64 `json:"epoch,omitempty"`
	MoveID    string `json:"move_id,omitempty"`
}

// Owner is the node that owns the VM: OwnerNode, or NodeID for a record that predates ownership.
func (r ClusterVMRecord) Owner() string {
	if r.OwnerNode != "" {
		return r.OwnerNode
	}
	return r.NodeID
}

// ClusterDriveRecord holds replicated cluster-wide drive ownership and attachment metadata.
type ClusterDriveRecord struct {
	ID        string `json:"id"`
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	SizeBytes uint64 `json:"size_bytes"`
	MountPath string `json:"mount_path,omitempty"`
	VMID      string `json:"vm_id,omitempty"` // the writer, else one read-only VM
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// ClusterConfigRecord holds a replicated cluster configuration section.
type ClusterConfigRecord struct {
	Section   string          `json:"section"`
	Body      json.RawMessage `json:"body"`
	UpdatedAt int64           `json:"updated_at,omitempty"`
}

// ClusterJobRecord holds a replicated cluster job coordination record.
type ClusterJobRecord struct {
	JobID        string          `json:"job_id"`
	Status       string          `json:"status"`
	AssignedNode string          `json:"assigned_node,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	UpdatedAt    int64           `json:"updated_at,omitempty"`
}

// ClusterKVRecord holds an arbitrary replicated key/value entry for cluster state (leases, epoch, etc.).
type ClusterKVRecord struct {
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	UpdatedAt int64           `json:"updated_at,omitempty"`
}

// ClusterAPIKeyRecord holds a replicated hashed API key (never raw nxk_ tokens).
type ClusterAPIKeyRecord struct {
	ID        string `json:"id"`
	Identity  string `json:"identity"`
	Prefix    string `json:"prefix"`
	TokenHash string `json:"token_hash"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

// ClusterNetworkRecord holds replicated cluster-wide virtual network/VPC definitions and policies.
type ClusterNetworkRecord struct {
	ID            string          `json:"id"`
	NodeID        string          `json:"node_id"`
	Name          string          `json:"name"`
	CIDR          string          `json:"cidr"`
	Gateway       string          `json:"gateway"`
	BridgeName    string          `json:"bridge_name"`
	Isolation     string          `json:"isolation"`
	VPNExpose     bool            `json:"vpn_expose,omitempty"`
	FirewallRules json.RawMessage `json:"firewall_rules,omitempty"`
	UpdatedAt     int64           `json:"updated_at,omitempty"`
}

// ClusterStateSnapshot is the deterministic serializable snapshot of all ClusterFSM tables.
type ClusterStateSnapshot struct {
	Nodes    []ClusterNodeRecord    `json:"nodes,omitempty"`
	Jobs     []ClusterJobRecord     `json:"jobs,omitempty"`
	VMs      []ClusterVMRecord      `json:"vms,omitempty"`
	VMNames  []ClusterVMNameRecord  `json:"vm_names,omitempty"`
	Moves    []ClusterMoveRecord    `json:"moves,omitempty"`
	Drives   []ClusterDriveRecord   `json:"drives,omitempty"`
	Networks []ClusterNetworkRecord `json:"networks,omitempty"`
	Config   []ClusterConfigRecord  `json:"config,omitempty"`
	KV       []ClusterKVRecord      `json:"kv,omitempty"`
}

// ClusterVMNameRecord reserves a cluster-unique VM name for one VM ID.
type ClusterVMNameRecord struct {
	Name string `json:"name"`
	VMID string `json:"vm_id"`
}

// ClusterMoveRecord is one move of a VM between nodes.
type ClusterMoveRecord struct {
	ID        string `json:"id"`
	VMID      string `json:"vm_id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Epoch     uint64 `json:"epoch"`
	Phase     string `json:"phase"`
	StartedAt int64  `json:"started_at,omitempty"`
	Decided   string `json:"decided"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// ClusterAPIKeyRevocation is a replicated revocation tombstone for an API key ID. It is kept
// whether or not the key is in cluster_api_keys, so keys that only exist in a node's local
// store are refused cluster-wide too.
type ClusterAPIKeyRevocation struct {
	ID        string `json:"id"`
	RevokedAt string `json:"revoked_at"`
}

// ClusterPolicyRevision is one replicated, immutable runtime authorization policy revision.
// The active policy is the revision with the highest number.
type ClusterPolicyRevision struct {
	Revision  int64  `json:"revision"`
	RawPolicy string `json:"raw_policy,omitempty"`
	SHA256    string `json:"sha256"`
	UpdatedBy string `json:"updated_by"`
	Comment   string `json:"comment"`
	CreatedAt string `json:"created_at"`
}

// SetPolicyPayload is the OpSetPolicy command payload. The FSM assigns Revision (the newest
// stored revision + 1) deterministically. When ExpectedRevision is set and differs from the newest
// stored revision (0 = none), the command is rejected without changing state.
type SetPolicyPayload struct {
	RawPolicy        string `json:"raw_policy"`
	SHA256           string `json:"sha256"`
	UpdatedBy        string `json:"updated_by"`
	Comment          string `json:"comment"`
	CreatedAt        string `json:"created_at"`
	ExpectedRevision *int64 `json:"expected_revision,omitempty"`
}

// GossipRecord holds one timestamped LWW entry in the observational CRDT store.
type GossipRecord struct {
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	Timestamp int64           `json:"timestamp"`
	NodeID    string          `json:"node_id"`
}

// GossipSnapshot exchanges LWW observational records (inventory, links, caches, images)
// and per-node monotonic G-Counters (ledger_counters).
type GossipSnapshot struct {
	Entries  map[string]GossipRecord      `json:"entries,omitempty"`
	Counters map[string]map[string]uint64 `json:"counters,omitempty"`
}

// LendStatus summarizes whether the workstation lends memory and how much preemptible jobs borrow.
type LendStatus struct {
	Mode                   InteractiveMode `json:"mode"`
	NexusMemoryGiB         int             `json:"nexus_memory_gib"`
	NexusCores             int             `json:"nexus_cores"`
	BorrowedPreemptibleGiB int             `json:"borrowed_preemptible_gib"`
	EvictedJobIDs          []string        `json:"evicted_job_ids,omitempty"`
}

// ArtifactFile represents a named build output stored in or pulled from an OCI artifact manifest.
type ArtifactFile struct {
	Name      string
	MediaType string
	Data      []byte
}

// LinkStatus describes the live carrier and active routing mode of the primary cluster link.
type LinkStatus struct {
	Enabled          bool       `json:"enabled"`
	Mode             string     `json:"mode"`
	OverrideMode     string     `json:"override_mode,omitempty"`
	PrimaryInterface string     `json:"primary_interface,omitempty"`
	PrimaryUp        bool       `json:"primary_up"`
	ForcedFallback   bool       `json:"forced_fallback"`
	LastTransitionAt *time.Time `json:"last_transition_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
}

// ObservationalStore implements a convergent LWW-Map + G-Counter CRDT store.
type ObservationalStore struct {
	mu       sync.RWMutex
	entries  map[string]GossipRecord
	counters map[string]map[string]uint64
}

// NewObservationalStore creates an empty ObservationalStore.
func NewObservationalStore() *ObservationalStore {
	return &ObservationalStore{
		entries:  make(map[string]GossipRecord),
		counters: make(map[string]map[string]uint64),
	}
}

func recordWins(a, b GossipRecord) bool {
	if a.Timestamp != b.Timestamp {
		return a.Timestamp > b.Timestamp
	}
	return a.NodeID > b.NodeID
}

// Set updates key with timestamped LWW semantics; deterministic tie-break uses NodeID.
func (s *ObservationalStore) Set(key string, value any, timestamp int64, nodeID string) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	rec := GossipRecord{Key: key, Value: raw, Timestamp: timestamp, NodeID: nodeID}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.entries[key]; !ok || recordWins(rec, cur) {
		s.entries[key] = rec
	}
	return nil
}

// IncCounter increments a per-counter, per-node monotonic G-Counter slot.
func (s *ObservationalStore) IncCounter(counterName, nodeID string, delta uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counters[counterName] == nil {
		s.counters[counterName] = make(map[string]uint64)
	}
	s.counters[counterName][nodeID] += delta
}

// CounterTotal returns the sum across all nodes for counterName.
func (s *ObservationalStore) CounterTotal(counterName string) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var sum uint64
	for _, v := range s.counters[counterName] {
		sum += v
	}
	return sum
}

// Merge applies remote state using commutative, associative, idempotent CRDT join semantics.
func (s *ObservationalStore) Merge(remote GossipSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, rec := range remote.Entries {
		if cur, ok := s.entries[k]; !ok || recordWins(rec, cur) {
			cp := rec
			cp.Value = append([]byte(nil), rec.Value...)
			s.entries[k] = cp
		}
	}
	for counterName, nodes := range remote.Counters {
		if s.counters[counterName] == nil {
			s.counters[counterName] = make(map[string]uint64)
		}
		for nodeID, val := range nodes {
			if val > s.counters[counterName][nodeID] {
				s.counters[counterName][nodeID] = val
			}
		}
	}
}

// Snapshot returns a deep copy safe for network serialization or comparison.
func (s *ObservationalStore) Snapshot() GossipSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := GossipSnapshot{
		Entries:  make(map[string]GossipRecord, len(s.entries)),
		Counters: make(map[string]map[string]uint64, len(s.counters)),
	}
	for k, v := range s.entries {
		cp := v
		cp.Value = append([]byte(nil), v.Value...)
		out.Entries[k] = cp
	}
	for k, m := range s.counters {
		out.Counters[k] = maps.Clone(m)
	}
	return out
}
