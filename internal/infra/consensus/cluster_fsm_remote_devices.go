// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// Exclusive remote-device ownership, replicated in the coordination core.
//
// A remote device is registered by exactly one node at a time. Ownership is a quorum-backed
// row keyed by a stable device key (canonical owner/kind/serial), carrying a registration epoch
// that rises by one on every fresh claim, the exact tunnel session that holds it, and a
// per-epoch projection revision that orders lease projections. Ownership never expires on a
// clock: liveness is advisory (it hides stale rows from public listings) and only the owner,
// after verified quiescence, releases a device. A released device keeps an inactive tombstone so
// the next claim must name the epoch it supersedes.
//
// The cutover from untracked (node-local) registrations is two-phase: a preparing barrier makes
// every upgraded node dual-write its registrations, each node records a coverage barrier at or
// after the preparing index, and activation (irreversible) is refused until every live node has
// recorded the ownership capability and every live non-witness node has covered the cutover.

const (
	OpClaimRemoteDevice           CoordinationOp = "claim_remote_device"
	OpReleaseRemoteDevice         CoordinationOp = "release_remote_device"
	OpRenewRemoteDevice           CoordinationOp = "renew_remote_device"
	OpSyncRemoteDeviceLease       CoordinationOp = "sync_remote_device_lease"
	OpRecordNodeCapability        CoordinationOp = "record_node_capability"
	OpPrepareRemoteDeviceCutover  CoordinationOp = "prepare_remote_device_cutover"
	OpRecordRemoteDeviceCoverage  CoordinationOp = "record_remote_device_coverage"
	OpActivateRemoteDeviceCutover CoordinationOp = "activate_remote_device_cutover"
)

// RemoteDeviceOwnershipCapability is the capability every applying replica records once it
// understands the remote-device ownership ops.
const RemoteDeviceOwnershipCapability = "remote-device-ownership-v1"

// Remote-device conflict checks. They are part of the API.
const (
	CheckAlreadyOwned            = "already_owned"
	CheckStaleProjectionRevision = "stale_projection_revision"
	CheckSessionMismatch         = "session_mismatch"
	CheckNotActive               = "not_active"
	CheckCutoverState            = "cutover_state"
	CheckCutoverNotReady         = "cutover_not_ready"
	CheckMissingCapability       = "missing_capability"
	CheckProposerMismatch        = "proposer_mismatch"
)

// Cutover states.
const (
	RemoteDeviceCutoverNone      = ""
	RemoteDeviceCutoverPreparing = "preparing"
	RemoteDeviceCutoverActive    = "active"
)

const clusterRemoteDeviceSchema = `
CREATE TABLE IF NOT EXISTS cluster_remote_devices (
	device_key          TEXT PRIMARY KEY,
	device_id           TEXT NOT NULL,
	owner_node_id       TEXT NOT NULL,
	session_id          TEXT NOT NULL,
	registration_epoch  INTEGER NOT NULL,
	active              INTEGER NOT NULL,
	projection_revision INTEGER NOT NULL DEFAULT 0,
	lease_json          TEXT NOT NULL DEFAULT '',
	liveness_expires_at INTEGER NOT NULL DEFAULT 0,
	updated_at          INTEGER NOT NULL DEFAULT 0,
	device_owner        TEXT NOT NULL DEFAULT '',
	kind                TEXT NOT NULL DEFAULT '',
	serial              TEXT NOT NULL DEFAULT '',
	label               TEXT NOT NULL DEFAULT '',
	busy                INTEGER NOT NULL DEFAULT 0,
	connected_at        INTEGER NOT NULL DEFAULT 0,
	last_renewed_at     INTEGER NOT NULL DEFAULT 0,
	last_stream_close_json TEXT NOT NULL DEFAULT '',
	session_only        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cluster_node_capabilities (
	node_id    TEXT NOT NULL,
	capability TEXT NOT NULL,
	PRIMARY KEY (node_id, capability)
);
CREATE TABLE IF NOT EXISTS cluster_remote_device_cutover (
	id              INTEGER PRIMARY KEY CHECK (id = 1),
	cutover_id      TEXT NOT NULL,
	state           TEXT NOT NULL,
	preparing_index INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cluster_remote_device_coverage (
	node_id          TEXT NOT NULL,
	cutover_id       TEXT NOT NULL,
	covered_at_index INTEGER NOT NULL,
	PRIMARY KEY (node_id, cutover_id)
);`

// ClusterRemoteDevice is the replicated ownership row for one device key. Active false is a
// tombstone that keeps the last epoch. It is private coordination state: it is carried in Raft
// snapshots but never in the public ClusterStateSnapshot.
type ClusterRemoteDevice struct {
	DeviceKey          string          `json:"device_key"`
	DeviceID           string          `json:"device_id"`
	OwnerNodeID        string          `json:"owner_node_id"`
	SessionID          string          `json:"session_id"`
	RegistrationEpoch  uint64          `json:"registration_epoch"`
	Active             bool            `json:"active"`
	ProjectionRevision uint64          `json:"projection_revision"`
	Lease              json.RawMessage `json:"lease,omitempty"`
	LivenessExpiresAt  int64           `json:"liveness_expires_at,omitempty"`
	UpdatedAt          int64           `json:"updated_at,omitempty"`
	// Caller-safe registration fields, so GET /v1/remote-devices can answer from the FSM
	// without fanning out to peers.
	DeviceOwner     string          `json:"device_owner,omitempty"`
	Kind            string          `json:"kind,omitempty"`
	Serial          string          `json:"serial,omitempty"`
	Label           string          `json:"label,omitempty"`
	Busy            bool            `json:"busy,omitempty"`
	ConnectedAt     int64           `json:"connected_at,omitempty"`
	LastRenewedAt   int64           `json:"last_renewed_at,omitempty"`
	LastStreamClose json.RawMessage `json:"last_stream_close,omitempty"`
	// SessionOnly: who may use the device is in the owner node's memory only, which
	// other nodes ask; the list is never replicated. Every claim sets it again.
	SessionOnly bool `json:"session_only,omitempty"`
}

// LiveAt reports whether an active row's advisory liveness has not passed at nowMs. Rows never
// renewed (zero) count as live.
func (d ClusterRemoteDevice) LiveAt(nowMs int64) bool {
	return d.Active && (d.LivenessExpiresAt == 0 || d.LivenessExpiresAt > nowMs)
}

// RemoteDeviceCutover is the replicated cutover state.
type RemoteDeviceCutover struct {
	CutoverID      string `json:"cutover_id,omitempty"`
	State          string `json:"state,omitempty"`
	PreparingIndex uint64 `json:"preparing_index,omitempty"`
}

// RemoteDeviceCoverage is one node's coverage barrier for a cutover.
type RemoteDeviceCoverage struct {
	NodeID         string `json:"node_id"`
	CutoverID      string `json:"cutover_id"`
	CoveredAtIndex uint64 `json:"covered_at_index"`
}

// NodeCapability is one recorded node capability.
type NodeCapability struct {
	NodeID     string `json:"node_id"`
	Capability string `json:"capability"`
}

// remoteDeviceSnapshot is the private part of a Raft snapshot for remote-device ownership.
type remoteDeviceSnapshot struct {
	RemoteDevices       []ClusterRemoteDevice  `json:"remote_devices,omitempty"`
	NodeCapabilities    []NodeCapability       `json:"node_capabilities,omitempty"`
	RemoteDeviceCutover *RemoteDeviceCutover   `json:"remote_device_cutover,omitempty"`
	RemoteDeviceCover   []RemoteDeviceCoverage `json:"remote_device_coverage,omitempty"`
}

// RemoteDeviceClaim claims device_key for owner_node_id under session_id. ExpectedPrevEpoch is
// the epoch of the tombstone being superseded (0 for a key never claimed).
type RemoteDeviceClaim struct {
	DeviceKey         string `json:"device_key"`
	DeviceID          string `json:"device_id"`
	OwnerNodeID       string `json:"owner_node_id"`
	SessionID         string `json:"session_id"`
	ExpectedPrevEpoch uint64 `json:"expected_prev_epoch"`
	LivenessExpiresAt int64  `json:"liveness_expires_at,omitempty"`
	DeviceOwner       string `json:"device_owner,omitempty"`
	Kind              string `json:"kind,omitempty"`
	Serial            string `json:"serial,omitempty"`
	Label             string `json:"label,omitempty"`
	Busy              bool   `json:"busy,omitempty"`
	ConnectedAt       int64  `json:"connected_at,omitempty"`
	SessionOnly       bool   `json:"session_only,omitempty"`
}

// RemoteDeviceRef names one exact live incarnation of a device. Release, renew, and lease
// sync all require it to match the active row exactly.
type RemoteDeviceRef struct {
	DeviceKey                 string `json:"device_key"`
	DeviceID                  string `json:"device_id"`
	OwnerNodeID               string `json:"owner_node_id"`
	SessionID                 string `json:"session_id"`
	ExpectedRegistrationEpoch uint64 `json:"expected_registration_epoch"`
}

// RemoteDeviceRenew refreshes the advisory liveness of an active row.
type RemoteDeviceRenew struct {
	RemoteDeviceRef
	LivenessExpiresAt int64 `json:"liveness_expires_at"`
	// Label and Busy replace the stored values when Set is true (older proposers leave it out).
	Set   bool   `json:"set,omitempty"`
	Label string `json:"label,omitempty"`
	Busy  bool   `json:"busy,omitempty"`
}

// RemoteDeviceLeaseSync writes (or, with an empty Lease, clears) the lease projection of an
// active row, conditional on the exact projection revision the proposer read.
type RemoteDeviceLeaseSync struct {
	RemoteDeviceRef
	ExpectedProjectionRevision uint64          `json:"expected_projection_revision"`
	Lease                      json.RawMessage `json:"lease,omitempty"`
	// LastStreamClose, when set, replaces the stored last stream-close summary.
	LastStreamClose json.RawMessage `json:"last_stream_close,omitempty"`
}

// NodeCapabilityPayload records a capability for node_id.
type NodeCapabilityPayload struct {
	NodeID     string `json:"node_id"`
	Capability string `json:"capability"`
}

// RemoteDeviceCutoverPayload names a cutover for prepare and activate.
type RemoteDeviceCutoverPayload struct {
	CutoverID string `json:"cutover_id"`
}

func remoteDeviceConflict(check, key, detail string) error {
	return &ConflictError{Check: check, Detail: strings.TrimSpace(key + " " + detail)}
}

func decodeRemoteDevicePayload(cmd CoordinationCommand, v any) error {
	if len(cmd.Payload) == 0 {
		return invalidCommand("%s: payload is required", cmd.Op)
	}
	if err := json.Unmarshal(cmd.Payload, v); err != nil {
		return invalidCommand("decode %s payload: %v", cmd.Op, err)
	}
	return nil
}

// applyRemoteDeviceLocked applies the remote-device ops; handled is false for other ops.
// changed reports that which devices are connected or leased may have changed, which a plain
// renewal of a live row does not.
func (f *ClusterFSM) applyRemoteDeviceLocked(cmd CoordinationCommand) (handled, changed bool, err error) {
	ts := entryMillis(cmd)
	switch cmd.Op {
	case OpClaimRemoteDevice:
		var p RemoteDeviceClaim
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		return true, true, f.claimRemoteDeviceLocked(cmd, p, ts)
	case OpReleaseRemoteDevice:
		var p RemoteDeviceRef
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		cur, err := f.checkRemoteDeviceRefLocked(cmd, p)
		if err != nil {
			return true, false, err
		}
		_, err = f.x().Exec(
			`UPDATE cluster_remote_devices SET active = 0, lease_json = '', liveness_expires_at = 0,
			 projection_revision = ?, updated_at = ? WHERE device_key = ?`,
			int64(cur.ProjectionRevision+1), ts, p.DeviceKey,
		)
		return true, true, err
	case OpRenewRemoteDevice:
		var p RemoteDeviceRenew
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		cur, err := f.checkRemoteDeviceRefLocked(cmd, p.RemoteDeviceRef)
		if err != nil {
			return true, false, err
		}
		_, err = f.x().Exec(
			`UPDATE cluster_remote_devices SET liveness_expires_at = MAX(liveness_expires_at, ?), updated_at = ?,
			 last_renewed_at = ?,
			 label = CASE WHEN ? THEN ? ELSE label END, busy = CASE WHEN ? THEN ? ELSE busy END
			 WHERE device_key = ?`, p.LivenessExpiresAt, ts, ts,
			boolInt(p.Set), p.Label, boolInt(p.Set), boolInt(p.Busy), p.DeviceKey,
		)
		return true, !cur.LiveAt(ts), err
	case OpSyncRemoteDeviceLease:
		var p RemoteDeviceLeaseSync
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		cur, err := f.checkRemoteDeviceRefLocked(cmd, p.RemoteDeviceRef)
		if err != nil {
			return true, false, err
		}
		if cur.ProjectionRevision != p.ExpectedProjectionRevision {
			return true, false, &ConflictError{Check: CheckStaleProjectionRevision, Epoch: cur.RegistrationEpoch,
				Detail: p.DeviceKey + ": projection revision moved on"}
		}
		lease := strings.TrimSpace(string(p.Lease))
		if lease == "null" {
			lease = ""
		}
		closeJSON := strings.TrimSpace(string(p.LastStreamClose))
		if closeJSON == "null" {
			closeJSON = ""
		}
		_, err = f.x().Exec(
			`UPDATE cluster_remote_devices SET lease_json = ?, projection_revision = ?, updated_at = ?,
			 last_stream_close_json = CASE WHEN ? <> '' THEN ? ELSE last_stream_close_json END
			 WHERE device_key = ?`, lease, int64(cur.ProjectionRevision+1), ts, closeJSON, closeJSON, p.DeviceKey,
		)
		return true, true, err
	case OpRecordNodeCapability:
		var p NodeCapabilityPayload
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		if p.NodeID == "" || p.Capability == "" {
			return true, false, invalidCommand("record node capability: node_id and capability are required")
		}
		if cmd.NodeID != "" && cmd.NodeID != p.NodeID {
			return true, false, remoteDeviceConflict(CheckProposerMismatch, p.NodeID, "proposer is not the node")
		}
		_, err := f.x().Exec(
			`INSERT INTO cluster_node_capabilities(node_id, capability) VALUES (?, ?) ON CONFLICT DO NOTHING`,
			p.NodeID, p.Capability,
		)
		return true, false, err
	case OpPrepareRemoteDeviceCutover:
		var p RemoteDeviceCutoverPayload
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		return true, false, f.prepareCutoverLocked(p)
	case OpRecordRemoteDeviceCoverage:
		var p RemoteDeviceCoverage
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		return true, false, f.recordCoverageLocked(cmd, p)
	case OpActivateRemoteDeviceCutover:
		var p RemoteDeviceCutoverPayload
		if err := decodeRemoteDevicePayload(cmd, &p); err != nil {
			return true, false, err
		}
		return true, true, f.activateCutoverLocked(p)
	}
	return false, false, nil
}

// checkProposerLocked requires the proposing node to be the named owner and a live non-witness
// node. Commands without a NodeID are refused: ownership ops always name their proposer.
func (f *ClusterFSM) checkProposerLocked(cmd CoordinationCommand, owner, key string) error {
	if owner == "" {
		return invalidCommand("%s: owner_node_id is required", cmd.Op)
	}
	if cmd.NodeID != owner {
		return remoteDeviceConflict(CheckProposerMismatch, key, "proposer "+cmd.NodeID+" is not owner "+owner)
	}
	n, ok, err := f.nodeLocked(owner)
	if err != nil {
		return err
	}
	if !ok || n.Removed {
		return remoteDeviceConflict(CheckNotFound, key, "owner node "+owner+" is not a cluster node")
	}
	if n.Role == RoleWitness {
		return remoteDeviceConflict(CheckNotOwner, key, "witness nodes cannot own remote devices")
	}
	return nil
}

func (f *ClusterFSM) claimRemoteDeviceLocked(cmd CoordinationCommand, p RemoteDeviceClaim, ts int64) error {
	if p.DeviceKey == "" || p.DeviceID == "" || p.SessionID == "" {
		return invalidCommand("claim remote device: device_key, device_id and session_id are required")
	}
	if err := f.checkProposerLocked(cmd, p.OwnerNodeID, p.DeviceKey); err != nil {
		return err
	}
	cur, ok, err := f.remoteDeviceLocked(p.DeviceKey)
	if err != nil {
		return err
	}
	var next uint64 = 1
	deviceID := p.DeviceID
	if ok {
		if cur.Active {
			if cur.OwnerNodeID == p.OwnerNodeID && cur.SessionID == p.SessionID && cur.DeviceID == p.DeviceID {
				return nil // replay of the same claim
			}
			return &ConflictError{Check: CheckAlreadyOwned, Owner: cur.OwnerNodeID, Epoch: cur.RegistrationEpoch,
				Detail: p.DeviceKey + ": owned by an active registration"}
		}
		if p.ExpectedPrevEpoch != cur.RegistrationEpoch {
			return &ConflictError{Check: CheckEpochMismatch, Epoch: cur.RegistrationEpoch,
				Detail: p.DeviceKey + ": expected previous epoch differs"}
		}
		next = cur.RegistrationEpoch + 1
		deviceID = cur.DeviceID // stable across reconnects
	} else if p.ExpectedPrevEpoch != 0 {
		return &ConflictError{Check: CheckEpochMismatch, Detail: p.DeviceKey + ": device was never claimed"}
	}
	_, err = f.x().Exec(
		`INSERT INTO cluster_remote_devices(device_key, device_id, owner_node_id, session_id, registration_epoch,
		   active, projection_revision, lease_json, liveness_expires_at, updated_at,
		   device_owner, kind, serial, label, busy, connected_at, last_renewed_at, last_stream_close_json,
		   session_only)
		 VALUES (?, ?, ?, ?, ?, 1, 0, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
		 ON CONFLICT(device_key) DO UPDATE SET device_id=excluded.device_id, owner_node_id=excluded.owner_node_id,
		   session_id=excluded.session_id, registration_epoch=excluded.registration_epoch, active=1,
		   projection_revision=0, lease_json='', liveness_expires_at=excluded.liveness_expires_at,
		   updated_at=excluded.updated_at, device_owner=excluded.device_owner, kind=excluded.kind,
		   serial=excluded.serial, label=excluded.label, busy=excluded.busy, connected_at=excluded.connected_at,
		   last_renewed_at=excluded.last_renewed_at, last_stream_close_json='',
		   session_only=excluded.session_only`,
		p.DeviceKey, deviceID, p.OwnerNodeID, p.SessionID, int64(next), p.LivenessExpiresAt, ts,
		p.DeviceOwner, p.Kind, p.Serial, p.Label, boolInt(p.Busy), p.ConnectedAt, ts, boolInt(p.SessionOnly),
	)
	return err
}

// checkRemoteDeviceRefLocked requires ref to name the exact active incarnation of its device,
// proposed by its owner.
func (f *ClusterFSM) checkRemoteDeviceRefLocked(cmd CoordinationCommand, ref RemoteDeviceRef) (ClusterRemoteDevice, error) {
	if ref.DeviceKey == "" {
		return ClusterRemoteDevice{}, invalidCommand("%s: device_key is required", cmd.Op)
	}
	if ref.ExpectedRegistrationEpoch == 0 {
		return ClusterRemoteDevice{}, invalidCommand("%s: expected_registration_epoch is required", cmd.Op)
	}
	if cmd.NodeID != ref.OwnerNodeID || ref.OwnerNodeID == "" {
		return ClusterRemoteDevice{}, remoteDeviceConflict(CheckProposerMismatch, ref.DeviceKey, "proposer is not the owner")
	}
	cur, ok, err := f.remoteDeviceLocked(ref.DeviceKey)
	if err != nil {
		return ClusterRemoteDevice{}, err
	}
	if !ok {
		return ClusterRemoteDevice{}, remoteDeviceConflict(CheckNotFound, ref.DeviceKey, "")
	}
	if cur.RegistrationEpoch != ref.ExpectedRegistrationEpoch {
		return cur, &ConflictError{Check: CheckEpochMismatch, Epoch: cur.RegistrationEpoch, Detail: ref.DeviceKey}
	}
	if !cur.Active {
		return cur, remoteDeviceConflict(CheckNotActive, ref.DeviceKey, "")
	}
	if cur.OwnerNodeID != ref.OwnerNodeID {
		return cur, &ConflictError{Check: CheckNotOwner, Owner: cur.OwnerNodeID, Epoch: cur.RegistrationEpoch, Detail: ref.DeviceKey}
	}
	if cur.SessionID != ref.SessionID || cur.DeviceID != ref.DeviceID {
		return cur, remoteDeviceConflict(CheckSessionMismatch, ref.DeviceKey, "")
	}
	return cur, nil
}

func (f *ClusterFSM) prepareCutoverLocked(p RemoteDeviceCutoverPayload) error {
	if p.CutoverID == "" {
		return invalidCommand("prepare remote device cutover: cutover_id is required")
	}
	cur, err := f.remoteDeviceCutoverLocked()
	if err != nil {
		return err
	}
	switch cur.State {
	case RemoteDeviceCutoverNone:
	case RemoteDeviceCutoverPreparing:
		if cur.CutoverID == p.CutoverID {
			return nil
		}
		return remoteDeviceConflict(CheckCutoverState, p.CutoverID, "another cutover is preparing")
	default:
		return remoteDeviceConflict(CheckCutoverState, p.CutoverID, "cutover is already active")
	}
	_, err = f.x().Exec(
		`INSERT INTO cluster_remote_device_cutover(id, cutover_id, state, preparing_index) VALUES (1, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET cutover_id=excluded.cutover_id, state=excluded.state, preparing_index=excluded.preparing_index`,
		p.CutoverID, RemoteDeviceCutoverPreparing, int64(f.applyingIdx),
	)
	return err
}

func (f *ClusterFSM) recordCoverageLocked(cmd CoordinationCommand, p RemoteDeviceCoverage) error {
	if p.NodeID == "" || p.CutoverID == "" {
		return invalidCommand("record remote device coverage: node_id and cutover_id are required")
	}
	if cmd.NodeID != p.NodeID {
		return remoteDeviceConflict(CheckProposerMismatch, p.NodeID, "proposer is not the covered node")
	}
	cur, err := f.remoteDeviceCutoverLocked()
	if err != nil {
		return err
	}
	if cur.State != RemoteDeviceCutoverPreparing || cur.CutoverID != p.CutoverID {
		return remoteDeviceConflict(CheckCutoverState, p.CutoverID, "cutover is not preparing")
	}
	if p.CoveredAtIndex < cur.PreparingIndex {
		return remoteDeviceConflict(CheckCutoverNotReady, p.NodeID, "coverage precedes the preparing barrier")
	}
	if n, ok, err := f.nodeLocked(p.NodeID); err != nil {
		return err
	} else if !ok || n.Removed {
		return remoteDeviceConflict(CheckNotFound, p.NodeID, "not a cluster node")
	}
	_, err = f.x().Exec(
		`INSERT INTO cluster_remote_device_coverage(node_id, cutover_id, covered_at_index) VALUES (?, ?, ?)
		 ON CONFLICT(node_id, cutover_id) DO UPDATE SET covered_at_index=MAX(covered_at_index, excluded.covered_at_index)`,
		p.NodeID, p.CutoverID, int64(p.CoveredAtIndex),
	)
	return err
}

func (f *ClusterFSM) activateCutoverLocked(p RemoteDeviceCutoverPayload) error {
	cur, err := f.remoteDeviceCutoverLocked()
	if err != nil {
		return err
	}
	if cur.State == RemoteDeviceCutoverActive && cur.CutoverID == p.CutoverID {
		return nil
	}
	if cur.State != RemoteDeviceCutoverPreparing || cur.CutoverID != p.CutoverID {
		return remoteDeviceConflict(CheckCutoverState, p.CutoverID, "cutover is not preparing")
	}
	nodes, err := f.nodesLocked()
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if n.Removed {
			continue
		}
		has, err := f.hasCapabilityLocked(n.ID, RemoteDeviceOwnershipCapability)
		if err != nil {
			return err
		}
		if !has {
			return remoteDeviceConflict(CheckMissingCapability, n.ID, "has not recorded "+RemoteDeviceOwnershipCapability)
		}
		if n.Role == RoleWitness {
			continue
		}
		var covered int64
		err = f.x().QueryRow(
			`SELECT covered_at_index FROM cluster_remote_device_coverage WHERE node_id = ? AND cutover_id = ?`,
			n.ID, p.CutoverID,
		).Scan(&covered)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && uint64(covered) < cur.PreparingIndex) {
			return remoteDeviceConflict(CheckCutoverNotReady, n.ID, "has no coverage barrier for the cutover")
		}
		if err != nil {
			return err
		}
	}
	_, err = f.x().Exec(`UPDATE cluster_remote_device_cutover SET state = ? WHERE id = 1`, RemoteDeviceCutoverActive)
	return err
}

// checkNodeAdmissionLocked refuses directory writes for a node lacking the ownership capability
// once the cutover is active, so a returning legacy node cannot rejoin.
func (f *ClusterFSM) checkNodeAdmissionLocked(nodeID string) error {
	if nodeID == "" {
		return nil
	}
	cur, err := f.remoteDeviceCutoverLocked()
	if err != nil || cur.State != RemoteDeviceCutoverActive {
		return err
	}
	has, err := f.hasCapabilityLocked(nodeID, RemoteDeviceOwnershipCapability)
	if err != nil {
		return err
	}
	if !has {
		return remoteDeviceConflict(CheckMissingCapability, nodeID, "remote-device ownership cutover is active")
	}
	return nil
}

func (f *ClusterFSM) hasCapabilityLocked(nodeID, capability string) (bool, error) {
	var one int
	err := f.x().QueryRow(
		`SELECT 1 FROM cluster_node_capabilities WHERE node_id = ? AND capability = ?`, nodeID, capability,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// --- reads ---

const remoteDeviceColumns = `device_key, device_id, owner_node_id, session_id, registration_epoch, active,
	projection_revision, lease_json, liveness_expires_at, updated_at, device_owner, kind, serial, label, busy,
	connected_at, last_renewed_at, last_stream_close_json, session_only`

func scanRemoteDevice(sc interface{ Scan(...any) error }) (ClusterRemoteDevice, error) {
	var d ClusterRemoteDevice
	var epoch, rev, active, busy, sessionOnly int64
	var lease, closeJSON string
	if err := sc.Scan(&d.DeviceKey, &d.DeviceID, &d.OwnerNodeID, &d.SessionID, &epoch, &active, &rev, &lease,
		&d.LivenessExpiresAt, &d.UpdatedAt, &d.DeviceOwner, &d.Kind, &d.Serial, &d.Label, &busy,
		&d.ConnectedAt, &d.LastRenewedAt, &closeJSON, &sessionOnly); err != nil {
		return d, err
	}
	d.Busy, d.SessionOnly = busy != 0, sessionOnly != 0
	if closeJSON != "" {
		d.LastStreamClose = json.RawMessage(closeJSON)
	}
	d.RegistrationEpoch, d.ProjectionRevision, d.Active = uint64(epoch), uint64(rev), active != 0
	if lease != "" {
		d.Lease = json.RawMessage(lease)
	}
	return d, nil
}

func (f *ClusterFSM) remoteDeviceLocked(key string) (ClusterRemoteDevice, bool, error) {
	d, err := scanRemoteDevice(f.x().QueryRow(`SELECT `+remoteDeviceColumns+` FROM cluster_remote_devices WHERE device_key = ?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterRemoteDevice{}, false, nil
	}
	if err != nil {
		return ClusterRemoteDevice{}, false, err
	}
	return d, true, nil
}

// RemoteDevice returns the ownership row (active or tombstone) for device key.
func (f *ClusterFSM) RemoteDevice(key string) (ClusterRemoteDevice, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.remoteDeviceLocked(key)
}

// RemoteDevices returns every ownership row, tombstones included, sorted by device key.
func (f *ClusterFSM) RemoteDevices() ([]ClusterRemoteDevice, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.remoteDevicesLocked()
}

// LiveRemoteDevices returns active rows whose advisory liveness has not passed at nowMs: the
// rows a public listing shows. Lease mutations must use RemoteDevice instead, so a stale
// registration still blocks takeover.
func (f *ClusterFSM) LiveRemoteDevices(nowMs int64) ([]ClusterRemoteDevice, error) {
	all, err := f.RemoteDevices()
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, d := range all {
		if d.LiveAt(nowMs) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *ClusterFSM) remoteDevicesLocked() ([]ClusterRemoteDevice, error) {
	rows, err := f.x().Query(`SELECT ` + remoteDeviceColumns + ` FROM cluster_remote_devices ORDER BY device_key ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterRemoteDevice
	for rows.Next() {
		d, err := scanRemoteDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RemoteDeviceCutoverState returns the replicated cutover state.
func (f *ClusterFSM) RemoteDeviceCutoverState() (RemoteDeviceCutover, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.remoteDeviceCutoverLocked()
}

func (f *ClusterFSM) remoteDeviceCutoverLocked() (RemoteDeviceCutover, error) {
	var c RemoteDeviceCutover
	var idx int64
	err := f.x().QueryRow(`SELECT cutover_id, state, preparing_index FROM cluster_remote_device_cutover WHERE id = 1`).
		Scan(&c.CutoverID, &c.State, &idx)
	if errors.Is(err, sql.ErrNoRows) {
		return RemoteDeviceCutover{}, nil
	}
	c.PreparingIndex = uint64(idx)
	return c, err
}

// NodeHasCapability reports whether node recorded capability.
func (f *ClusterFSM) NodeHasCapability(nodeID, capability string) (bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.hasCapabilityLocked(nodeID, capability)
}

func (f *ClusterFSM) remoteDeviceSnapshotLocked() (remoteDeviceSnapshot, error) {
	var s remoteDeviceSnapshot
	var err error
	if s.RemoteDevices, err = f.remoteDevicesLocked(); err != nil {
		return s, err
	}
	rows, err := f.x().Query(`SELECT node_id, capability FROM cluster_node_capabilities ORDER BY node_id, capability`)
	if err != nil {
		return s, err
	}
	for rows.Next() {
		var c NodeCapability
		if err := rows.Scan(&c.NodeID, &c.Capability); err != nil {
			_ = rows.Close()
			return s, err
		}
		s.NodeCapabilities = append(s.NodeCapabilities, c)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return s, err
	}
	c, err := f.remoteDeviceCutoverLocked()
	if err != nil {
		return s, err
	}
	if c.State != "" {
		s.RemoteDeviceCutover = &c
	}
	rows, err = f.x().Query(`SELECT node_id, cutover_id, covered_at_index FROM cluster_remote_device_coverage ORDER BY node_id, cutover_id`)
	if err != nil {
		return s, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cv RemoteDeviceCoverage
		var idx int64
		if err := rows.Scan(&cv.NodeID, &cv.CutoverID, &idx); err != nil {
			return s, err
		}
		cv.CoveredAtIndex = uint64(idx)
		s.RemoteDeviceCover = append(s.RemoteDeviceCover, cv)
	}
	return s, rows.Err()
}

var remoteDeviceTables = []string{"cluster_remote_devices", "cluster_node_capabilities", "cluster_remote_device_cutover", "cluster_remote_device_coverage"}

func restoreRemoteDevicesTx(tx *sql.Tx, s remoteDeviceSnapshot) error {
	for _, tbl := range remoteDeviceTables {
		if _, err := tx.Exec("DELETE FROM " + tbl); err != nil {
			return err
		}
	}
	for _, d := range s.RemoteDevices {
		if _, err := tx.Exec(
			`INSERT INTO cluster_remote_devices(`+remoteDeviceColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.DeviceKey, d.DeviceID, d.OwnerNodeID, d.SessionID, int64(d.RegistrationEpoch), boolInt(d.Active),
			int64(d.ProjectionRevision), string(d.Lease), d.LivenessExpiresAt, d.UpdatedAt,
			d.DeviceOwner, d.Kind, d.Serial, d.Label, boolInt(d.Busy), d.ConnectedAt, d.LastRenewedAt,
			string(d.LastStreamClose), boolInt(d.SessionOnly),
		); err != nil {
			return err
		}
	}
	for _, c := range s.NodeCapabilities {
		if _, err := tx.Exec(`INSERT INTO cluster_node_capabilities(node_id, capability) VALUES (?, ?)`, c.NodeID, c.Capability); err != nil {
			return err
		}
	}
	if c := s.RemoteDeviceCutover; c != nil && c.State != "" {
		if _, err := tx.Exec(`INSERT INTO cluster_remote_device_cutover(id, cutover_id, state, preparing_index) VALUES (1, ?, ?, ?)`,
			c.CutoverID, c.State, int64(c.PreparingIndex)); err != nil {
			return err
		}
	}
	for _, cv := range s.RemoteDeviceCover {
		if _, err := tx.Exec(`INSERT INTO cluster_remote_device_coverage(node_id, cutover_id, covered_at_index) VALUES (?, ?, ?)`,
			cv.NodeID, cv.CutoverID, int64(cv.CoveredAtIndex)); err != nil {
			return err
		}
	}
	return nil
}

// RemoteDeviceCutoverReadiness reports, read-only, whether the leader may propose the next
// cutover step: prepare (every non-removed node, witnesses included, recorded
// RemoteDeviceOwnershipCapability) and activate (additionally every non-removed non-witness node
// has a coverage barrier for cutoverID at or after the preparing index). The state machine
// enforces the same rules when the step applies; this only avoids proposing refused steps.
func (f *ClusterFSM) RemoteDeviceCutoverReadiness(cutoverID string) (prepare, activate bool, err error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cur, err := f.remoteDeviceCutoverLocked()
	if err != nil {
		return false, false, err
	}
	nodes, err := f.nodesLocked()
	if err != nil {
		return false, false, err
	}
	prepare, activate = len(nodes) > 0, cur.State == RemoteDeviceCutoverPreparing && cur.CutoverID == cutoverID
	for _, n := range nodes {
		if n.Removed {
			continue
		}
		has, err := f.hasCapabilityLocked(n.ID, RemoteDeviceOwnershipCapability)
		if err != nil {
			return false, false, err
		}
		if !has {
			return false, false, nil
		}
		if n.Role == RoleWitness || !activate {
			continue
		}
		var covered int64
		err = f.x().QueryRow(
			`SELECT covered_at_index FROM cluster_remote_device_coverage WHERE node_id = ? AND cutover_id = ?`,
			n.ID, cutoverID,
		).Scan(&covered)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			activate = false
		case err != nil:
			return false, false, err
		case uint64(covered) < cur.PreparingIndex:
			activate = false
		}
	}
	return prepare, activate, nil
}

// RemoteDeviceCoverageRecorded reports whether nodeID has a coverage barrier for cutoverID.
func (f *ClusterFSM) RemoteDeviceCoverageRecorded(nodeID, cutoverID string) (bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var covered int64
	err := f.x().QueryRow(
		`SELECT covered_at_index FROM cluster_remote_device_coverage WHERE node_id = ? AND cutover_id = ?`,
		nodeID, cutoverID,
	).Scan(&covered)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SetRemoteDeviceObserver registers fn (nil removes it), which is told, after the entry commits,
// that devices may have been connected, disconnected, leased or freed anywhere in the cluster,
// and after a snapshot restore. It runs on the apply path, without the FSM lock: it must not
// block.
func (f *ClusterFSM) SetRemoteDeviceObserver(fn func()) {
	f.observerMu.Lock()
	f.remoteDevObs = fn
	f.observerMu.Unlock()
}

func (f *ClusterFSM) notifyRemoteDevices() {
	f.observerMu.RLock()
	fn := f.remoteDevObs
	f.observerMu.RUnlock()
	if fn != nil {
		fn()
	}
}
