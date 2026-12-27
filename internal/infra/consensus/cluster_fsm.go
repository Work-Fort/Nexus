// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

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

type raftSnapshotData struct {
	ClusterStateSnapshot
	APIKeys []ClusterAPIKeyRecord `json:"api_keys,omitempty"`
	// APIKeyRevocations are the revocation tombstones by key ID, kept even for keys that only
	// exist in a node's local store.
	APIKeyRevocations []ClusterAPIKeyRevocation `json:"api_key_revocations,omitempty"`
	PolicyRevisions   []ClusterPolicyRevision   `json:"policy_revisions,omitempty"`
	// RaftIDCounter is the highest Raft ID ever handed out. IDs are never reused.
	RaftIDCounter uint64 `json:"raft_id_counter,omitempty"`
	// AppliedIndex is the Raft index of the last entry the snapshot includes (0 in snapshots
	// from before it was recorded).
	AppliedIndex uint64 `json:"applied_index,omitempty"`
	// remoteDeviceSnapshot is the private remote-device ownership state (never part of the
	// public ClusterStateSnapshot).
	remoteDeviceSnapshot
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

// ClusterFSM applies committed Raft coordination commands deterministically to SQLite tables.
type ClusterFSM struct {
	mu     sync.RWMutex
	db     *sql.DB
	ownsDB bool

	// tx is the transaction of the entry being applied; set and cleared with mu held for
	// writing, so readers holding mu never see it.
	tx *sql.Tx
	// appliedIdx is the Raft index of the last entry applied (persisted in cluster_fsm_local).
	appliedIdx uint64
	// applyingIdx is the Raft index of the entry being applied (0 for a direct Apply); set with
	// mu held for writing.
	applyingIdx uint64
	// stopped is the failure of the entry after appliedIdx. Once set, no later entry
	// applies (skipping one would diverge for good); a restart replays from that entry.
	stopped error

	// nodesDirty is set when an applied command or a restore changed the directory.
	nodesDirty atomic.Bool
	results    resultLog

	observerMu     sync.RWMutex
	policyObserver PolicyObserver
	configObserver ConfigObserver
	revokeObserver APIKeyRevokeObserver
}

const clusterFSMSchema = `
CREATE TABLE IF NOT EXISTS cluster_nodes (
	id          TEXT PRIMARY KEY,
	raft_id     INTEGER NOT NULL DEFAULT 0,
	addr        TEXT NOT NULL DEFAULT '',
	fallback_json TEXT NOT NULL DEFAULT '[]',
	zone        TEXT NOT NULL DEFAULT '',
	role        TEXT NOT NULL DEFAULT 'voter',
	ephemeral   INTEGER NOT NULL DEFAULT 0,
	labels_json TEXT NOT NULL DEFAULT '{}',
	taints_json TEXT NOT NULL DEFAULT '[]',
	cordoned    INTEGER NOT NULL DEFAULT 0,
	draining    INTEGER NOT NULL DEFAULT 0,
	updated_at  INTEGER NOT NULL DEFAULT 0,
	removed     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_jobs (
	job_id        TEXT PRIMARY KEY,
	status        TEXT NOT NULL,
	assigned_node TEXT NOT NULL DEFAULT '',
	payload_json  TEXT NOT NULL DEFAULT '{}',
	updated_at    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_vms (
	id         TEXT PRIMARY KEY,
	node_id    TEXT NOT NULL,
	name       TEXT NOT NULL,
	state      TEXT NOT NULL DEFAULT 'created',
	image      TEXT NOT NULL DEFAULT '',
	runtime    TEXT NOT NULL DEFAULT '',
	ip         TEXT NOT NULL DEFAULT '',
	network_id TEXT NOT NULL DEFAULT '',
	meta_json  TEXT NOT NULL DEFAULT '{}',
	updated_at INTEGER NOT NULL DEFAULT 0,
	owner_node TEXT NOT NULL DEFAULT '',
	epoch      INTEGER NOT NULL DEFAULT 0,
	move_id    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cluster_drives (
	id         TEXT PRIMARY KEY,
	node_id    TEXT NOT NULL,
	name       TEXT NOT NULL,
	size_bytes INTEGER NOT NULL DEFAULT 0,
	mount_path TEXT NOT NULL DEFAULT '',
	vm_id      TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_networks (
	id             TEXT PRIMARY KEY,
	node_id        TEXT NOT NULL DEFAULT '',
	name           TEXT NOT NULL,
	cidr           TEXT NOT NULL,
	gateway        TEXT NOT NULL,
	bridge_name    TEXT NOT NULL,
	isolation      TEXT NOT NULL DEFAULT 'vpc',
	vpn_expose     INTEGER NOT NULL DEFAULT 0,
	firewall_rules TEXT NOT NULL DEFAULT '[]',
	updated_at     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_config (
	section    TEXT PRIMARY KEY,
	body_json  TEXT NOT NULL,
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_kv (
	key        TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_api_keys (
	id         TEXT PRIMARY KEY,
	identity   TEXT NOT NULL,
	prefix     TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cluster_api_keys_hash ON cluster_api_keys(token_hash);
CREATE TABLE IF NOT EXISTS cluster_api_key_revocations (
	id         TEXT PRIMARY KEY,
	revoked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cluster_policy_revisions (
	revision   INTEGER PRIMARY KEY,
	raw_policy TEXT NOT NULL,
	sha256     TEXT NOT NULL,
	updated_by TEXT NOT NULL,
	comment    TEXT NOT NULL,
	created_at TEXT NOT NULL
);`

// NewClusterFSM initializes ClusterFSM tables on db (opening a private :memory: SQLite DB if nil).
func NewClusterFSM(db *sql.DB) (*ClusterFSM, error) {
	owns := false
	if db == nil {
		opened, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			return nil, fmt.Errorf("open in-memory cluster fsm sqlite: %w", err)
		}
		opened.SetMaxOpenConns(1)
		db = opened
		owns = true
	}
	if err := initClusterFSMSchema(db); err != nil {
		if owns {
			_ = db.Close()
		}
		return nil, fmt.Errorf("init cluster fsm schema: %w", err)
	}
	f := &ClusterFSM{db: db, ownsDB: owns}
	idx, err := readAppliedIndex(db)
	if err != nil {
		if owns {
			_ = db.Close()
		}
		return nil, fmt.Errorf("read cluster fsm applied index: %w", err)
	}
	f.appliedIdx = idx
	return f, nil
}

// Close closes the underlying SQLite connection if owned by this ClusterFSM.
func (f *ClusterFSM) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ownsDB && f.db != nil {
		err := f.db.Close()
		f.db = nil
		return err
	}
	return nil
}

func nowMillis() int64 { return time.Now().UTC().UnixMilli() }

// entryMillis is the updated_at a command's writes carry: the proposer's timestamp, so every
// node and every snapshot holds the same value.
func entryMillis(cmd CoordinationCommand) int64 {
	if cmd.ProposedAt > 0 {
		return cmd.ProposedAt
	}
	return nowMillis()
}

func rawOrDefault(raw json.RawMessage, def string) string {
	if len(raw) == 0 {
		return def
	}
	return string(raw)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// Apply decodes cmdBytes deterministically and mutates the replicated SQLite tables. It applies
// without an index, so it never skips; RaftNode uses ApplyIndexed.
func (f *ClusterFSM) Apply(cmdBytes []byte) error {
	return f.ApplyIndexed(0, cmdBytes)
}

// AppliedIndex returns the Raft index of the last entry applied to the tables.
func (f *ClusterFSM) AppliedIndex() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.appliedIdx
}

// ApplyIndexed applies the entry at Raft index. An entry at or below the applied index is
// already in the tables (the tables outlive restarts, and the log is replayed on start), so it
// is skipped. The entry's writes and the new applied index commit in one transaction.
//
// A refused condition or an invalid command (*ConflictError, including an unknown op or a
// payload that does not decode) is the command's recorded result, not an apply error: it changes
// nothing and the entry still counts as applied. Only database failures are returned, and they
// stop the state machine at that entry.
func (f *ClusterFSM) ApplyIndexed(index uint64, cmdBytes []byte) error {
	if len(cmdBytes) == 0 {
		return f.markApplied(index)
	}
	var cmd CoordinationCommand
	if err := json.Unmarshal(cmdBytes, &cmd); err != nil {
		// Every node fails to decode the same bytes, so the entry applies as nothing. Without
		// an index (a direct Apply) the caller still learns it was invalid.
		if index == 0 {
			return invalidCommand("decode command: %v", err)
		}
		return f.markApplied(index)
	}

	f.mu.Lock()
	if index > 0 && index <= f.appliedIdx {
		f.mu.Unlock()
		return nil
	}
	if index > 0 && f.stopped != nil {
		err := fmt.Errorf("cluster state machine stopped after entry %d: %w", f.appliedIdx, f.stopped)
		f.mu.Unlock()
		return err
	}
	notify, result, err := f.applyTxLocked(index, cmd)
	if err != nil && index > 0 {
		f.stopped = err
	}
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if cmd.RequestID != "" {
		f.results.record(cmd.RequestID, result)
	}
	if notify != nil {
		notify()
	}
	return nil
}

// markApplied records an entry with no command (an empty entry a new leader appends).
func (f *ClusterFSM) markApplied(index uint64) error {
	if index == 0 {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if index <= f.appliedIdx {
		return nil
	}
	if f.stopped != nil {
		return fmt.Errorf("cluster state machine stopped after entry %d: %w", f.appliedIdx, f.stopped)
	}
	if err := writeAppliedIndex(f.db, index); err != nil {
		f.stopped = err
		return err
	}
	f.appliedIdx = index
	return nil
}

// applyTxLocked runs cmd in a transaction. A refused condition rolls the command's writes back
// to a savepoint and is returned as result; the applied index is written either way.
func (f *ClusterFSM) applyTxLocked(index uint64, cmd CoordinationCommand) (notify func(), result, err error) {
	tx, err := f.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	f.tx = tx
	f.applyingIdx = index
	defer func() { f.tx, f.applyingIdx = nil, 0 }()

	if _, err := tx.Exec(`SAVEPOINT apply_cmd`); err != nil {
		return nil, nil, err
	}
	notify, result = f.apply(cmd)
	var conflict *ConflictError
	if result != nil {
		if !errors.As(result, &conflict) {
			return nil, nil, result
		}
		notify = nil
		if _, err := tx.Exec(`ROLLBACK TO apply_cmd`); err != nil {
			return nil, nil, err
		}
	}
	if _, err := tx.Exec(`RELEASE apply_cmd`); err != nil {
		return nil, nil, err
	}
	if index > 0 {
		if err := writeAppliedIndex(tx, index); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	if index > 0 {
		f.appliedIdx = index
	}
	return notify, result, nil
}

// apply runs cmd against f.x() with f.mu held. notify, when set, runs after the entry commits
// and the lock is released (observers may read the FSM).
func (f *ClusterFSM) apply(cmd CoordinationCommand) (notify func(), err error) {
	switch cmd.Op {
	case OpSetConfig:
		changed, err := f.applySetConfigLocked(cmd)
		if err != nil || !changed {
			return nil, err
		}
		key, body := cmd.Key, json.RawMessage(rawOrDefault(cmd.Payload, "{}"))
		return func() { f.notifyConfig(key, body) }, nil
	case OpSetPolicy:
		rev, err := f.applySetPolicyLocked(cmd.Payload)
		if err != nil {
			return nil, err
		}
		return func() { f.notifyPolicy(rev, true) }, nil
	case OpRevokeAPIKey:
		rev, err := f.applyRevokeAPIKeyLocked(cmd)
		if err != nil {
			return nil, err
		}
		return func() { f.notifyAPIKeyRevoked([]ClusterAPIKeyRevocation{rev}) }, nil
	}
	if handled, err := f.applyRemoteDeviceLocked(cmd); handled {
		return nil, err
	}
	return nil, f.applyRowLocked(cmd)
}

func (f *ClusterFSM) applyRowLocked(cmd CoordinationCommand) error {
	ts := entryMillis(cmd)
	switch cmd.Op {
	case OpEnqueueJob:
		st := cmd.Status
		if st == "" {
			st = "pending"
		}
		payload := rawOrDefault(cmd.Payload, "{}")
		_, err := f.x().Exec(
			`INSERT INTO cluster_jobs(job_id, status, assigned_node, payload_json, updated_at)
			 VALUES (?, ?, '', ?, ?)
			 ON CONFLICT(job_id) DO UPDATE SET status=excluded.status, payload_json=excluded.payload_json, updated_at=excluded.updated_at`,
			cmd.JobID, st, payload, ts,
		)
		return err

	case OpAssignJob:
		_, err := f.x().Exec(
			`INSERT INTO cluster_jobs(job_id, status, assigned_node, payload_json, updated_at)
			 VALUES (?, 'assigned', ?, ?, ?)
			 ON CONFLICT(job_id) DO UPDATE SET
			   status='assigned',
			   assigned_node=excluded.assigned_node,
			   payload_json=CASE WHEN length(?) > 0 THEN ? ELSE cluster_jobs.payload_json END,
			   updated_at=excluded.updated_at`,
			cmd.JobID, cmd.NodeID, rawOrDefault(cmd.Payload, "{}"), ts,
			string(cmd.Payload), string(cmd.Payload),
		)
		return err

	case OpCompleteJob:
		st := cmd.Status
		if st == "" {
			st = "done"
		}
		_, err := f.x().Exec(
			`INSERT INTO cluster_jobs(job_id, status, assigned_node, payload_json, updated_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(job_id) DO UPDATE SET
			   status=excluded.status,
			   assigned_node=CASE WHEN excluded.assigned_node != '' THEN excluded.assigned_node ELSE cluster_jobs.assigned_node END,
			   payload_json=CASE WHEN length(?) > 0 THEN ? ELSE cluster_jobs.payload_json END,
			   updated_at=excluded.updated_at`,
			cmd.JobID, st, cmd.NodeID, rawOrDefault(cmd.Payload, "{}"), ts,
			string(cmd.Payload), string(cmd.Payload),
		)
		return err

	case OpSetTaints:
		b, err := json.Marshal(cmd.Taints)
		if err != nil {
			return err
		}
		_, err = f.x().Exec(
			`INSERT INTO cluster_nodes(id, taints_json, updated_at)
			 VALUES (?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET taints_json=excluded.taints_json, updated_at=excluded.updated_at`,
			cmd.NodeID, string(b), ts,
		)
		return err

	case OpSetCordon:
		_, err := f.x().Exec(
			`INSERT INTO cluster_nodes(id, cordoned, updated_at)
			 VALUES (?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET cordoned=excluded.cordoned, updated_at=excluded.updated_at`,
			cmd.NodeID, boolInt(cmd.Cordoned), ts,
		)
		return err

	case OpUpsertNode:
		var rec ClusterNodeRecord
		if len(cmd.Payload) > 0 {
			if err := json.Unmarshal(cmd.Payload, &rec); err != nil {
				return invalidCommand("decode node payload: %v", err)
			}
		}
		if rec.ID == "" {
			rec.ID = cmd.NodeID
		}
		if err := f.checkNodeAdmissionLocked(rec.ID); err != nil {
			return err
		}
		return f.upsertNodeLocked(rec, ts)

	case OpRegisterNode:
		var p RegisterNodePayload
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return invalidCommand("decode register node payload: %v", err)
		}
		if p.Node.ID == "" {
			p.Node.ID = cmd.NodeID
		}
		if err := f.checkNodeAdmissionLocked(p.Node.ID); err != nil {
			return err
		}
		return f.registerNodeLocked(p, ts)

	case OpDeleteNode:
		id := cmd.NodeID
		if id == "" {
			id = cmd.Key
		}
		var p deleteNodePayload
		if len(cmd.Payload) > 0 {
			if err := json.Unmarshal(cmd.Payload, &p); err != nil {
				return invalidCommand("decode delete node payload: %v", err)
			}
		}
		return f.deleteNodeLocked(id, p.RaftID, ts)

	case OpUpsertVM:
		var rec ClusterVMRecord
		if err := json.Unmarshal(cmd.Payload, &rec); err != nil {
			return invalidCommand("decode vm payload: %v", err)
		}
		if rec.ID == "" {
			rec.ID = cmd.Key
		}
		if rec.NodeID == "" {
			rec.NodeID = cmd.NodeID
		}
		if rec.State == "" {
			rec.State = "created"
		}
		return f.upsertVMLocked(rec, ts)

	case OpDeleteVM:
		id := cmd.Key
		if id == "" {
			id = cmd.JobID
		}
		return f.deleteVMLocked(id, cmd.NodeID)

	case OpReserveVM, OpBeginMove, OpCommitMove, OpAbortMove, OpForceOwner:
		var p OwnershipPayload
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			return invalidCommand("decode %s payload: %v", cmd.Op, err)
		}
		return f.applyOwnershipLocked(cmd.Op, p, ts)

	case OpUpsertDrive:
		var rec ClusterDriveRecord
		if err := json.Unmarshal(cmd.Payload, &rec); err != nil {
			return invalidCommand("decode drive payload: %v", err)
		}
		if rec.ID == "" {
			rec.ID = cmd.Key
		}
		if rec.NodeID == "" {
			rec.NodeID = cmd.NodeID
		}
		_, err := f.x().Exec(
			`INSERT INTO cluster_drives(id, node_id, name, size_bytes, mount_path, vm_id, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			   node_id=excluded.node_id,
			   name=excluded.name,
			   size_bytes=excluded.size_bytes,
			   mount_path=excluded.mount_path,
			   vm_id=excluded.vm_id,
			   updated_at=excluded.updated_at`,
			rec.ID, rec.NodeID, rec.Name, rec.SizeBytes, rec.MountPath, rec.VMID, ts,
		)
		return err

	case OpDeleteDrive:
		_, err := f.x().Exec("DELETE FROM cluster_drives WHERE id = ?", cmd.Key)
		return err

	case OpUpsertNetwork:
		var rec ClusterNetworkRecord
		if err := json.Unmarshal(cmd.Payload, &rec); err != nil {
			return invalidCommand("decode network payload: %v", err)
		}
		if rec.ID == "" {
			rec.ID = cmd.Key
		}
		if rec.NodeID == "" {
			rec.NodeID = cmd.NodeID
		}
		_, err := f.x().Exec(
			`INSERT INTO cluster_networks(id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			   node_id=excluded.node_id,
			   name=excluded.name,
			   cidr=excluded.cidr,
			   gateway=excluded.gateway,
			   bridge_name=excluded.bridge_name,
			   isolation=excluded.isolation,
			   vpn_expose=excluded.vpn_expose,
			   firewall_rules=excluded.firewall_rules,
			   updated_at=excluded.updated_at`,
			rec.ID, rec.NodeID, rec.Name, rec.CIDR, rec.Gateway, rec.BridgeName,
			rec.Isolation, boolInt(rec.VPNExpose), rawOrDefault(rec.FirewallRules, "[]"), ts,
		)
		return err

	case OpDeleteNetwork:
		_, err := f.x().Exec("DELETE FROM cluster_networks WHERE id = ?", cmd.Key)
		return err

	case OpSetConfig:
		_, err := f.x().Exec(
			`INSERT INTO cluster_config(section, body_json, updated_at)
			 VALUES (?, ?, ?)
			 ON CONFLICT(section) DO UPDATE SET body_json=excluded.body_json, updated_at=excluded.updated_at`,
			cmd.Key, rawOrDefault(cmd.Payload, "{}"), ts,
		)
		return err

	case OpSetKV:
		_, err := f.x().Exec(
			`INSERT INTO cluster_kv(key, value_json, updated_at)
			 VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`,
			cmd.Key, rawOrDefault(cmd.Payload, "null"), ts,
		)
		return err

	case OpDeleteKV:
		_, err := f.x().Exec("DELETE FROM cluster_kv WHERE key = ?", cmd.Key)
		return err

	case OpUpsertAPIKey:
		var rec ClusterAPIKeyRecord
		if err := json.Unmarshal(cmd.Payload, &rec); err != nil {
			return invalidCommand("decode api key payload: %v", err)
		}
		_, err := f.x().Exec(
			`INSERT INTO cluster_api_keys(id, identity, prefix, token_hash, created_at, expires_at, revoked_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			   identity=excluded.identity, prefix=excluded.prefix, token_hash=excluded.token_hash,
			   created_at=excluded.created_at, expires_at=excluded.expires_at, revoked_at=excluded.revoked_at`,
			rec.ID, rec.Identity, rec.Prefix, rec.TokenHash, rec.CreatedAt, rec.ExpiresAt, rec.RevokedAt,
		)
		return err

	default:
		return invalidCommand("unknown coordination op %q", cmd.Op)
	}
}

// Snapshot serializes all ClusterFSM SQLite tables (including cluster_api_keys) deterministically as JSON.
func (f *ClusterFSM) Snapshot() ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.stopped != nil {
		return nil, fmt.Errorf("cluster state machine stopped after entry %d: %w", f.appliedIdx, f.stopped)
	}
	snap, err := f.snapshotLocked()
	if err != nil {
		return nil, err
	}
	keys, err := f.apiKeysLocked()
	if err != nil {
		return nil, err
	}
	revocations, err := f.apiKeyRevocationsLocked()
	if err != nil {
		return nil, err
	}
	policies, err := f.policyRevisionsLocked(true)
	if err != nil {
		return nil, err
	}
	counter, err := f.raftIDCounterLocked()
	if err != nil {
		return nil, err
	}
	remote, err := f.remoteDeviceSnapshotLocked()
	if err != nil {
		return nil, err
	}
	return json.Marshal(raftSnapshotData{
		remoteDeviceSnapshot: remote,
		ClusterStateSnapshot: snap,
		APIKeys:              keys,
		APIKeyRevocations:    revocations,
		PolicyRevisions:      policies,
		RaftIDCounter:        counter,
		AppliedIndex:         f.appliedIdx,
	})
}

// SnapshotState returns the structured ClusterStateSnapshot for inspection or API handlers.
func (f *ClusterFSM) SnapshotState() (ClusterStateSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	snap, err := f.snapshotLocked()
	snap.Nodes = liveNodes(snap.Nodes)
	return snap, err
}

func (f *ClusterFSM) snapshotLocked() (ClusterStateSnapshot, error) {
	var snap ClusterStateSnapshot
	var err error
	if snap.Nodes, err = f.nodesLocked(); err != nil {
		return snap, err
	}
	if snap.Jobs, err = f.jobsLocked(); err != nil {
		return snap, err
	}
	if snap.VMs, err = f.vmsLocked(""); err != nil {
		return snap, err
	}
	if snap.VMNames, err = f.vmNamesLocked(); err != nil {
		return snap, err
	}
	if snap.Moves, err = f.movesLocked(""); err != nil {
		return snap, err
	}
	if snap.Drives, err = f.drivesLocked(""); err != nil {
		return snap, err
	}
	if snap.Networks, err = f.networksLocked(); err != nil {
		return snap, err
	}
	if snap.Config, err = f.allConfigLocked(); err != nil {
		return snap, err
	}
	if snap.KV, err = f.allKVLocked(); err != nil {
		return snap, err
	}
	return snap, nil
}

// Stopped returns the failure that stopped the state machine, or nil.
func (f *ClusterFSM) Stopped() error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.stopped
}

// RestoreIndexed restores a snapshot taken at Raft index. A snapshot whose state stops short of
// its index (its applied index is set but lower) is missing entries the log no longer has, so it
// is refused rather than restored. Snapshots from older releases carry no applied index.
func (f *ClusterFSM) RestoreIndexed(index uint64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var probe struct {
		AppliedIndex uint64 `json:"applied_index,omitempty"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("decode cluster snapshot: %w", err)
	}
	if probe.AppliedIndex != 0 && probe.AppliedIndex < index {
		return fmt.Errorf("cluster snapshot at index %d holds state only up to entry %d", index, probe.AppliedIndex)
	}
	return f.Restore(data)
}

// Restore replaces all ClusterFSM SQLite tables atomically from a serialized ClusterStateSnapshot
// and then tells the policy observer about the restored active policy revision and the
// config observer about every restored config section.
func (f *ClusterFSM) Restore(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var snap raftSnapshotData
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("decode cluster snapshot: %w", err)
	}
	if err := f.restore(snap); err != nil {
		return err
	}
	rev, ok, err := f.ActivePolicy()
	if err != nil {
		return err
	}
	f.notifyPolicy(rev, ok)
	// config observers learn every restored section, as if each had just applied
	cfgs, err := f.AllConfig()
	if err != nil {
		return err
	}
	for _, c := range cfgs {
		f.notifyConfig(c.Section, c.Body)
	}
	// local key stores learn every restored revocation, so a node that caught up from a
	// snapshot marks its own stale rows revoked too
	revs, err := f.ListAPIKeyRevocations()
	if err != nil {
		return err
	}
	if len(revs) > 0 {
		f.notifyAPIKeyRevoked(revs)
	}
	return nil
}

func (f *ClusterFSM) restore(snap raftSnapshotData) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	defer f.nodesDirty.Store(true)
	for _, tbl := range []string{"cluster_nodes", "cluster_jobs", "cluster_vms", "cluster_drives", "cluster_networks", "cluster_config", "cluster_kv", "cluster_api_keys", "cluster_api_key_revocations", "cluster_policy_revisions", "cluster_meta", "cluster_vm_names", "cluster_vm_moves"} {
		if _, err := tx.Exec("DELETE FROM " + tbl); err != nil {
			return err
		}
	}

	for _, rec := range snap.Nodes {
		labelsJSON := "{}"
		if len(rec.Labels) > 0 {
			b, _ := json.Marshal(rec.Labels)
			labelsJSON = string(b)
		}
		taintsJSON := "[]"
		if len(rec.Taints) > 0 {
			b, _ := json.Marshal(rec.Taints)
			taintsJSON = string(b)
		}
		if _, err := tx.Exec(
			`INSERT INTO cluster_nodes(id, raft_id, addr, fallback_json, zone, role, ephemeral, labels_json, taints_json, cordoned, draining, updated_at, removed)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.RaftID, rec.Addr, stringsJSON(rec.FallbackAddrs), rec.Zone, string(rec.Role), boolInt(rec.Ephemeral),
			labelsJSON, taintsJSON, boolInt(rec.Cordoned), boolInt(rec.Draining), rec.UpdatedAt, boolInt(rec.Removed),
		); err != nil {
			return err
		}
	}
	if snap.RaftIDCounter > 0 {
		if _, err := tx.Exec(`INSERT INTO cluster_meta(key, value) VALUES (?, ?)`, metaRaftIDCounter, int64(snap.RaftIDCounter)); err != nil {
			return err
		}
	}

	for _, rec := range snap.Jobs {
		if _, err := tx.Exec(
			`INSERT INTO cluster_jobs(job_id, status, assigned_node, payload_json, updated_at) VALUES (?, ?, ?, ?, ?)`,
			rec.JobID, rec.Status, rec.AssignedNode, rawOrDefault(rec.Payload, "{}"), rec.UpdatedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.VMs {
		if _, err := tx.Exec(
			`INSERT INTO cluster_vms(id, node_id, name, state, image, runtime, ip, network_id, meta_json, updated_at, owner_node, epoch, move_id)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.NodeID, rec.Name, rec.State, rec.Image, rec.Runtime, rec.IP, rec.NetworkID, rawOrDefault(rec.Meta, "{}"), rec.UpdatedAt,
			rec.OwnerNode, int64(rec.Epoch), rec.MoveID,
		); err != nil {
			return err
		}
	}
	if err := restoreOwnershipTx(tx, snap.ClusterStateSnapshot); err != nil {
		return err
	}

	for _, rec := range snap.Drives {
		if _, err := tx.Exec(
			`INSERT INTO cluster_drives(id, node_id, name, size_bytes, mount_path, vm_id, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.NodeID, rec.Name, rec.SizeBytes, rec.MountPath, rec.VMID, rec.UpdatedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.Networks {
		if _, err := tx.Exec(
			`INSERT INTO cluster_networks(id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.NodeID, rec.Name, rec.CIDR, rec.Gateway, rec.BridgeName,
			rec.Isolation, boolInt(rec.VPNExpose), rawOrDefault(rec.FirewallRules, "[]"), rec.UpdatedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.Config {
		if _, err := tx.Exec(
			`INSERT INTO cluster_config(section, body_json, updated_at) VALUES (?, ?, ?)`,
			rec.Section, rawOrDefault(rec.Body, "{}"), rec.UpdatedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.KV {
		if _, err := tx.Exec(
			`INSERT INTO cluster_kv(key, value_json, updated_at) VALUES (?, ?, ?)`,
			rec.Key, rawOrDefault(rec.Value, "null"), rec.UpdatedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.APIKeys {
		if _, err := tx.Exec(
			`INSERT INTO cluster_api_keys(id, identity, prefix, token_hash, created_at, expires_at, revoked_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rec.ID, rec.Identity, rec.Prefix, rec.TokenHash, rec.CreatedAt, rec.ExpiresAt, rec.RevokedAt,
		); err != nil {
			return err
		}
	}

	for _, rec := range snap.APIKeyRevocations {
		if _, err := tx.Exec(
			`INSERT INTO cluster_api_key_revocations(id, revoked_at) VALUES (?, ?)`,
			rec.ID, rec.RevokedAt,
		); err != nil {
			return err
		}
	}
	// snapshots from before tombstones existed still carry revoked keys
	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO cluster_api_key_revocations(id, revoked_at)
		 SELECT id, revoked_at FROM cluster_api_keys WHERE revoked_at != ''`,
	); err != nil {
		return err
	}

	for _, rec := range snap.PolicyRevisions {
		if _, err := tx.Exec(
			`INSERT INTO cluster_policy_revisions(revision, raw_policy, sha256, updated_by, comment, created_at)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			rec.Revision, rec.RawPolicy, rec.SHA256, rec.UpdatedBy, rec.Comment, rec.CreatedAt,
		); err != nil {
			return err
		}
	}

	if err := restoreRemoteDevicesTx(tx, snap.remoteDeviceSnapshot); err != nil {
		return err
	}
	if err := writeAppliedIndex(tx, snap.AppliedIndex); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	f.appliedIdx = snap.AppliedIndex
	f.stopped = nil // the tables were replaced as a whole
	return nil
}

// Nodes returns the registered cluster nodes, without removed ones, sorted by id.
func (f *ClusterFSM) Nodes() ([]ClusterNodeRecord, error) {
	all, err := f.allNodes()
	return liveNodes(all), err
}

// allNodes returns every node record, removed ones included.
func (f *ClusterFSM) allNodes() ([]ClusterNodeRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.nodesLocked()
}

func liveNodes(nodes []ClusterNodeRecord) []ClusterNodeRecord {
	return slices.DeleteFunc(nodes, func(r ClusterNodeRecord) bool { return r.Removed })
}

func (f *ClusterFSM) nodesLocked() ([]ClusterNodeRecord, error) {
	rows, err := f.x().Query(
		`SELECT ` + nodeColumns + ` FROM cluster_nodes ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterNodeRecord
	for rows.Next() {
		rec, err := scanClusterNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Node returns one node record by id, removed or not.
func (f *ClusterFSM) Node(id string) (ClusterNodeRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.nodeLocked(id)
}

func (f *ClusterFSM) nodeLocked(id string) (ClusterNodeRecord, bool, error) {
	row := f.x().QueryRow(
		`SELECT `+nodeColumns+` FROM cluster_nodes WHERE id = ?`,
		id,
	)
	rec, err := scanClusterNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterNodeRecord{}, false, nil
	}
	if err != nil {
		return ClusterNodeRecord{}, false, err
	}
	return rec, true, nil
}

func scanClusterNode(sc interface{ Scan(...any) error }) (ClusterNodeRecord, error) {
	var rec ClusterNodeRecord
	var ephem, cordoned, draining, removed int64
	var roleStr, labelsStr, taintsStr, fallbackStr string
	if err := sc.Scan(&rec.ID, &rec.RaftID, &rec.Addr, &fallbackStr, &rec.Zone, &roleStr, &ephem, &labelsStr, &taintsStr, &cordoned, &draining, &rec.UpdatedAt, &removed); err != nil {
		return ClusterNodeRecord{}, err
	}
	if fallbackStr != "" && fallbackStr != "[]" {
		_ = json.Unmarshal([]byte(fallbackStr), &rec.FallbackAddrs)
	}
	rec.Role = NodeRole(roleStr)
	rec.Ephemeral = ephem != 0
	rec.Cordoned = cordoned != 0
	rec.Draining = draining != 0
	rec.Removed = removed != 0
	if labelsStr != "" && labelsStr != "{}" {
		_ = json.Unmarshal([]byte(labelsStr), &rec.Labels)
	}
	if taintsStr != "" && taintsStr != "[]" {
		_ = json.Unmarshal([]byte(taintsStr), &rec.Taints)
	}
	return rec, nil
}

// IsCordoned reports whether nodeID is marked cordoned in cluster_nodes.
func (f *ClusterFSM) IsCordoned(nodeID string) bool {
	rec, ok, err := f.Node(nodeID)
	return err == nil && ok && rec.Cordoned
}

// NodeTaints returns replicated taints for nodeID.
func (f *ClusterFSM) NodeTaints(nodeID string) []string {
	rec, ok, err := f.Node(nodeID)
	if err != nil || !ok {
		return nil
	}
	return append([]string(nil), rec.Taints...)
}

// Jobs returns all replicated job coordination records ordered by job_id.
func (f *ClusterFSM) Jobs() ([]ClusterJobRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.jobsLocked()
}

func (f *ClusterFSM) jobsLocked() ([]ClusterJobRecord, error) {
	rows, err := f.x().Query(
		`SELECT job_id, status, assigned_node, payload_json, updated_at FROM cluster_jobs ORDER BY job_id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterJobRecord
	for rows.Next() {
		var rec ClusterJobRecord
		var payload string
		if err := rows.Scan(&rec.JobID, &rec.Status, &rec.AssignedNode, &payload, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		if payload != "" {
			rec.Payload = json.RawMessage(payload)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Job returns a single replicated job coordination record.
func (f *ClusterFSM) Job(jobID string) (JobCoordRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec JobCoordRecord
	err := f.x().QueryRow(`SELECT job_id, status, assigned_node FROM cluster_jobs WHERE job_id = ?`, jobID).
		Scan(&rec.JobID, &rec.Status, &rec.AssignedNode)
	if err != nil {
		return JobCoordRecord{}, false
	}
	return rec, true
}

// VMs returns replicated VMs (filtered by nodeID when non-empty).
func (f *ClusterFSM) VMs(nodeID string) ([]ClusterVMRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.vmsLocked(nodeID)
}

const vmColumns = `id, node_id, name, state, image, runtime, ip, network_id, meta_json, updated_at, owner_node, epoch, move_id`

func scanClusterVM(sc interface{ Scan(...any) error }) (ClusterVMRecord, error) {
	var rec ClusterVMRecord
	var meta string
	var epoch int64
	if err := sc.Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.State, &rec.Image, &rec.Runtime, &rec.IP, &rec.NetworkID, &meta, &rec.UpdatedAt, &rec.OwnerNode, &epoch, &rec.MoveID); err != nil {
		return ClusterVMRecord{}, err
	}
	rec.Epoch = uint64(epoch)
	if meta != "" {
		rec.Meta = json.RawMessage(meta)
	}
	return rec, nil
}

func (f *ClusterFSM) vmsLocked(nodeID string) ([]ClusterVMRecord, error) {
	query := `SELECT ` + vmColumns + ` FROM cluster_vms`
	var args []any
	if nodeID != "" {
		query += ` WHERE node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY id ASC`
	rows, err := f.x().Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterVMRecord
	for rows.Next() {
		rec, err := scanClusterVM(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// VM returns one replicated VM record by id.
func (f *ClusterFSM) VM(id string) (ClusterVMRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.vmLocked(id)
}

func (f *ClusterFSM) vmLocked(id string) (ClusterVMRecord, bool, error) {
	rec, err := scanClusterVM(f.x().QueryRow(`SELECT `+vmColumns+` FROM cluster_vms WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterVMRecord{}, false, nil
	}
	if err != nil {
		return ClusterVMRecord{}, false, err
	}
	return rec, true, nil
}

// ResolveVM looks up a replicated VM record by ID first, then by its reserved cluster-unique
// name, then (for records from before names were reserved) by name with the newest update.
func (f *ClusterFSM) ResolveVM(ref string) (ClusterVMRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if rec, ok, err := f.vmLocked(ref); err != nil || ok {
		return rec, ok, err
	}
	if id, ok, err := f.vmNameLocked(ref); err != nil {
		return ClusterVMRecord{}, false, err
	} else if ok {
		if rec, ok, err := f.vmLocked(id); err != nil || ok {
			return rec, ok, err
		}
	}
	rec, err := scanClusterVM(f.x().QueryRow(
		`SELECT `+vmColumns+` FROM cluster_vms WHERE name = ? ORDER BY updated_at DESC LIMIT 1`, ref))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterVMRecord{}, false, nil
	}
	if err != nil {
		return ClusterVMRecord{}, false, err
	}
	return rec, true, nil
}

// Drives returns replicated drives (filtered by nodeID when non-empty).
func (f *ClusterFSM) Drives(nodeID string) ([]ClusterDriveRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.drivesLocked(nodeID)
}

func (f *ClusterFSM) drivesLocked(nodeID string) ([]ClusterDriveRecord, error) {
	query := `SELECT id, node_id, name, size_bytes, mount_path, vm_id, updated_at FROM cluster_drives`
	var args []any
	if nodeID != "" {
		query += ` WHERE node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY id ASC`
	rows, err := f.x().Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterDriveRecord
	for rows.Next() {
		var rec ClusterDriveRecord
		if err := rows.Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.SizeBytes, &rec.MountPath, &rec.VMID, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Drive returns one replicated drive record by id.
func (f *ClusterFSM) Drive(id string) (ClusterDriveRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterDriveRecord
	err := f.x().QueryRow(
		`SELECT id, node_id, name, size_bytes, mount_path, vm_id, updated_at FROM cluster_drives WHERE id = ?`,
		id,
	).Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.SizeBytes, &rec.MountPath, &rec.VMID, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterDriveRecord{}, false, nil
	}
	if err != nil {
		return ClusterDriveRecord{}, false, err
	}
	return rec, true, nil
}

// ConfigSection returns one replicated configuration section.
func (f *ClusterFSM) ConfigSection(section string) (ClusterConfigRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterConfigRecord
	var body string
	err := f.x().QueryRow(`SELECT section, body_json, updated_at FROM cluster_config WHERE section = ?`, section).
		Scan(&rec.Section, &body, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterConfigRecord{}, false, nil
	}
	if err != nil {
		return ClusterConfigRecord{}, false, err
	}
	rec.Body = json.RawMessage(body)
	return rec, true, nil
}

// AllConfig returns all replicated configuration sections ordered by section name.
func (f *ClusterFSM) AllConfig() ([]ClusterConfigRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.allConfigLocked()
}

func (f *ClusterFSM) allConfigLocked() ([]ClusterConfigRecord, error) {
	rows, err := f.x().Query(`SELECT section, body_json, updated_at FROM cluster_config ORDER BY section ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterConfigRecord
	for rows.Next() {
		var rec ClusterConfigRecord
		var body string
		if err := rows.Scan(&rec.Section, &body, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.Body = json.RawMessage(body)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// KV returns one replicated key/value entry.
func (f *ClusterFSM) KV(key string) (json.RawMessage, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var raw string
	err := f.x().QueryRow(`SELECT value_json FROM cluster_kv WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return json.RawMessage(raw), true, nil
}

func (f *ClusterFSM) allKVLocked() ([]ClusterKVRecord, error) {
	rows, err := f.x().Query(`SELECT key, value_json, updated_at FROM cluster_kv ORDER BY key ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterKVRecord
	for rows.Next() {
		var rec ClusterKVRecord
		var raw string
		if err := rows.Scan(&rec.Key, &raw, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.Value = json.RawMessage(raw)
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, rows.Err()
}

// ListNetworks returns all replicated virtual networks sorted by id.
func (f *ClusterFSM) ListNetworks() ([]ClusterNetworkRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.networksLocked()
}

func (f *ClusterFSM) networksLocked() ([]ClusterNetworkRecord, error) {
	rows, err := f.x().Query(
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, updated_at
		 FROM cluster_networks ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterNetworkRecord
	for rows.Next() {
		var rec ClusterNetworkRecord
		var vpnExpose int64
		var rules string
		if err := rows.Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.CIDR, &rec.Gateway, &rec.BridgeName, &rec.Isolation, &vpnExpose, &rules, &rec.UpdatedAt); err != nil {
			return nil, err
		}
		rec.VPNExpose = vpnExpose != 0
		rec.FirewallRules = json.RawMessage(rules)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetNetwork returns one replicated virtual network record by id.
func (f *ClusterFSM) GetNetwork(id string) (ClusterNetworkRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterNetworkRecord
	var vpnExpose int64
	var rules string
	err := f.x().QueryRow(
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, updated_at
		 FROM cluster_networks WHERE id = ?`,
		id,
	).Scan(&rec.ID, &rec.NodeID, &rec.Name, &rec.CIDR, &rec.Gateway, &rec.BridgeName, &rec.Isolation, &vpnExpose, &rules, &rec.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterNetworkRecord{}, false, nil
	}
	if err != nil {
		return ClusterNetworkRecord{}, false, err
	}
	rec.VPNExpose = vpnExpose != 0
	rec.FirewallRules = json.RawMessage(rules)
	return rec, true, nil
}

// GetAPIKeyByHash looks up a replicated API key record by SHA-256 hex digest.
func (f *ClusterFSM) GetAPIKeyByHash(hash string) (ClusterAPIKeyRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var rec ClusterAPIKeyRecord
	err := f.x().QueryRow(
		`SELECT id, identity, prefix, token_hash, created_at, expires_at, revoked_at
		 FROM cluster_api_keys WHERE token_hash = ?`,
		hash,
	).Scan(&rec.ID, &rec.Identity, &rec.Prefix, &rec.TokenHash, &rec.CreatedAt, &rec.ExpiresAt, &rec.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterAPIKeyRecord{}, false, nil
	}
	if err != nil {
		return ClusterAPIKeyRecord{}, false, err
	}
	return rec, true, nil
}

// ListAPIKeys returns all replicated API key records sorted by id ascending.
func (f *ClusterFSM) ListAPIKeys() ([]ClusterAPIKeyRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.apiKeysLocked()
}

func (f *ClusterFSM) apiKeysLocked() ([]ClusterAPIKeyRecord, error) {
	rows, err := f.x().Query(
		`SELECT id, identity, prefix, token_hash, created_at, expires_at, revoked_at
		 FROM cluster_api_keys ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterAPIKeyRecord
	for rows.Next() {
		var rec ClusterAPIKeyRecord
		if err := rows.Scan(&rec.ID, &rec.Identity, &rec.Prefix, &rec.TokenHash, &rec.CreatedAt, &rec.ExpiresAt, &rec.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
