// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The VM record in Raft is the authority on where a VM lives; the node's own database stays the
// authority on what the VM is.
//
//	vm:    id, name, owner_node, epoch, state (copy), move_id
//	move:  id, vm_id, from, to, epoch, phase, started_at, decided (none|committed|aborted)
//
// owner_node changes in exactly two ways, commit_move and force_owner; both check the epoch and
// raise it. A VM has at most one open move. commit_move and abort_move are compare-and-swaps on
// the same decided field, so exactly one of them wins.

// Move decisions.
const (
	MoveUndecided = "none"
	MoveCommitted = "committed"
	MoveAborted   = "aborted"
)

// MovePhaseBegun is the phase a move is recorded with by begin_move. Later phases are reported by
// the move sessions that drive them.
const MovePhaseBegun = "begun"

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

// OwnershipPayload is the payload of every ownership command; each reads the fields it needs.
//
//   - reserve_vm: VMID, Name, Node. Reserves Name for VMID and records the VM as owned by Node
//     at epoch 1. A name held by another VM is refused with name_exists and that VM's ID.
//   - begin_move: MoveID, VMID, From, To, Epoch, StartedAt. Needs From to own the VM at Epoch
//     and no other open move. Repeating it for the move already open succeeds.
//   - commit_move / abort_move: MoveID. Needs the move undecided; repeating the decision that
//     already won succeeds, the other one is refused with move_decided. A commit makes To the
//     owner with the move's epoch + 1.
//   - force_owner: VMID, Node, Epoch. Needs the current Epoch; makes Node the owner, raises the
//     epoch and aborts an open move.
type OwnershipPayload struct {
	VMID      string `json:"vm_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Node      string `json:"node,omitempty"`
	MoveID    string `json:"move_id,omitempty"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Epoch     uint64 `json:"epoch,omitempty"`
	StartedAt int64  `json:"started_at,omitempty"`
}

const clusterOwnershipSchema = `
CREATE TABLE IF NOT EXISTS cluster_vm_names (
	name  TEXT PRIMARY KEY,
	vm_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cluster_vm_names_vm ON cluster_vm_names(vm_id);
CREATE TABLE IF NOT EXISTS cluster_vm_moves (
	id         TEXT PRIMARY KEY,
	vm_id      TEXT NOT NULL,
	from_node  TEXT NOT NULL,
	to_node    TEXT NOT NULL,
	epoch      INTEGER NOT NULL DEFAULT 0,
	phase      TEXT NOT NULL DEFAULT 'begun',
	started_at INTEGER NOT NULL DEFAULT 0,
	decided    TEXT NOT NULL DEFAULT 'none',
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cluster_vm_moves_vm ON cluster_vm_moves(vm_id);`

func initOwnershipSchema(db *sql.DB) error {
	_, err := db.Exec(clusterOwnershipSchema)
	return err
}

func (f *ClusterFSM) vmNameLocked(name string) (string, bool, error) {
	var id string
	err := f.x().QueryRow(`SELECT vm_id FROM cluster_vm_names WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

// VMName returns the VM ID that holds the cluster-unique name.
func (f *ClusterFSM) VMName(name string) (string, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.vmNameLocked(name)
}

func (f *ClusterFSM) vmNamesLocked() ([]ClusterVMNameRecord, error) {
	rows, err := f.x().Query(`SELECT name, vm_id FROM cluster_vm_names ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterVMNameRecord
	for rows.Next() {
		var r ClusterVMNameRecord
		if err := rows.Scan(&r.Name, &r.VMID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const moveColumns = `id, vm_id, from_node, to_node, epoch, phase, started_at, decided, updated_at`

func scanMove(sc interface{ Scan(...any) error }) (ClusterMoveRecord, error) {
	var m ClusterMoveRecord
	var epoch int64
	if err := sc.Scan(&m.ID, &m.VMID, &m.From, &m.To, &epoch, &m.Phase, &m.StartedAt, &m.Decided, &m.UpdatedAt); err != nil {
		return ClusterMoveRecord{}, err
	}
	m.Epoch = uint64(epoch)
	return m, nil
}

func (f *ClusterFSM) moveLocked(id string) (ClusterMoveRecord, bool, error) {
	m, err := scanMove(f.x().QueryRow(`SELECT `+moveColumns+` FROM cluster_vm_moves WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterMoveRecord{}, false, nil
	}
	if err != nil {
		return ClusterMoveRecord{}, false, err
	}
	return m, true, nil
}

// Move returns one move record.
func (f *ClusterFSM) Move(id string) (ClusterMoveRecord, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.moveLocked(id)
}

// Moves returns the moves of vmID (all moves when empty), oldest first.
func (f *ClusterFSM) Moves(vmID string) ([]ClusterMoveRecord, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.movesLocked(vmID)
}

func (f *ClusterFSM) movesLocked(vmID string) ([]ClusterMoveRecord, error) {
	q := `SELECT ` + moveColumns + ` FROM cluster_vm_moves`
	var args []any
	if vmID != "" {
		q += ` WHERE vm_id = ?`
		args = append(args, vmID)
	}
	q += ` ORDER BY started_at ASC, id ASC`
	rows, err := f.x().Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterMoveRecord
	for rows.Next() {
		m, err := scanMove(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// reserveNameLocked gives name to vmID when nobody holds it. It reports the holder otherwise.
func (f *ClusterFSM) reserveNameLocked(name, vmID string) (holder string, err error) {
	if name == "" {
		return "", nil
	}
	cur, ok, err := f.vmNameLocked(name)
	if err != nil {
		return "", err
	}
	if ok {
		return cur, nil
	}
	_, err = f.x().Exec(`INSERT INTO cluster_vm_names(name, vm_id) VALUES (?, ?)`, name, vmID)
	return vmID, err
}

// upsertVMLocked is OpUpsertVM: the owning node's copy of what its VM is. A record from a node
// that doesn't own the VM is refused (not_owner), so a stale copy can't move the VM back. A new
// record, or one from before ownership, is owned by the reporting node at epoch 1 and takes its
// name when the name is free. Ownership fields are never changed here.
func (f *ClusterFSM) upsertVMLocked(rec ClusterVMRecord, ts int64) error {
	cur, exists, err := f.vmLocked(rec.ID)
	if err != nil {
		return err
	}
	owner, epoch, moveID := rec.NodeID, uint64(1), ""
	if exists {
		if cur.OwnerNode != "" && rec.NodeID != "" && rec.NodeID != cur.OwnerNode {
			return &ConflictError{Check: CheckNotOwner, VMID: rec.ID, Owner: cur.OwnerNode, Epoch: cur.Epoch,
				Detail: fmt.Sprintf("vm %s is owned by %s, not %s", rec.ID, cur.OwnerNode, rec.NodeID)}
		}
		if cur.OwnerNode != "" {
			owner = cur.OwnerNode
		}
		epoch = max(cur.Epoch, 1)
		moveID = cur.MoveID
	}
	if owner == "" {
		epoch = 0
	}
	if _, err := f.reserveNameLocked(rec.Name, rec.ID); err != nil {
		return err
	}
	nodeID := rec.NodeID
	if owner != "" {
		nodeID = owner
	}
	_, err = f.x().Exec(
		`INSERT INTO cluster_vms(id, node_id, name, state, image, runtime, ip, network_id, meta_json, updated_at, owner_node, epoch, move_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   node_id=excluded.node_id,
		   name=excluded.name,
		   state=excluded.state,
		   image=excluded.image,
		   runtime=excluded.runtime,
		   ip=excluded.ip,
		   network_id=excluded.network_id,
		   meta_json=excluded.meta_json,
		   updated_at=excluded.updated_at,
		   owner_node=excluded.owner_node,
		   epoch=excluded.epoch,
		   move_id=excluded.move_id`,
		rec.ID, nodeID, rec.Name, rec.State, rec.Image, rec.Runtime, rec.IP, rec.NetworkID, rawOrDefault(rec.Meta, "{}"), ts,
		owner, int64(epoch), moveID,
	)
	return err
}

// deleteVMLocked is OpDeleteVM. With node set, only the owner may delete, and not while a move
// is open; without it (callers from before ownership) the record goes unconditionally. The
// VM's name is released; its moves are kept, so a node that comes back can still read how a
// move it took part in was decided.
func (f *ClusterFSM) deleteVMLocked(id, node string) error {
	cur, exists, err := f.vmLocked(id)
	if err != nil {
		return err
	}
	if exists && node != "" {
		if cur.OwnerNode != "" && cur.OwnerNode != node {
			return &ConflictError{Check: CheckNotOwner, VMID: id, Owner: cur.OwnerNode, Epoch: cur.Epoch,
				Detail: fmt.Sprintf("vm %s is owned by %s, not %s", id, cur.OwnerNode, node)}
		}
		if cur.MoveID != "" {
			return &ConflictError{Check: CheckMoveOpen, VMID: id, MoveID: cur.MoveID, Detail: "vm has an open move"}
		}
	}
	if _, err := f.x().Exec("DELETE FROM cluster_vms WHERE id = ?", id); err != nil {
		return err
	}
	_, err = f.x().Exec("DELETE FROM cluster_vm_names WHERE vm_id = ?", id)
	return err
}

func (f *ClusterFSM) applyOwnershipLocked(op CoordinationOp, p OwnershipPayload, ts int64) error {
	switch op {
	case OpReserveVM:
		return f.reserveVMLocked(p, ts)
	case OpBeginMove:
		return f.beginMoveLocked(p, ts)
	case OpCommitMove:
		return f.decideMoveLocked(p.MoveID, MoveCommitted, ts)
	case OpAbortMove:
		return f.decideMoveLocked(p.MoveID, MoveAborted, ts)
	case OpForceOwner:
		return f.forceOwnerLocked(p, ts)
	}
	return invalidCommand("unknown ownership op %q", op)
}

func (f *ClusterFSM) reserveVMLocked(p OwnershipPayload, ts int64) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.VMID == "" || p.Name == "" || p.Node == "" {
		return &ConflictError{Check: CheckInvalid, VMID: p.VMID, Detail: "vm_id, name and node are required"}
	}
	holder, ok, err := f.vmNameLocked(p.Name)
	if err != nil {
		return err
	}
	if ok && holder != p.VMID {
		return &ConflictError{Check: CheckNameExists, VMID: holder, Detail: fmt.Sprintf("a vm named %q already exists", p.Name)}
	}
	cur, exists, err := f.vmLocked(p.VMID)
	if err != nil {
		return err
	}
	if exists && cur.Owner() != "" && cur.Owner() != p.Node {
		return &ConflictError{Check: CheckNotOwner, VMID: p.VMID, Owner: cur.Owner(), Epoch: cur.Epoch}
	}
	if !ok {
		if _, err := f.x().Exec(`INSERT INTO cluster_vm_names(name, vm_id) VALUES (?, ?)`, p.Name, p.VMID); err != nil {
			return err
		}
	}
	if exists {
		return nil // repeated reservation: nothing to change
	}
	_, err = f.x().Exec(
		`INSERT INTO cluster_vms(id, node_id, name, state, updated_at, owner_node, epoch, move_id)
		 VALUES (?, ?, ?, 'creating', ?, ?, 1, '')`,
		p.VMID, p.Node, p.Name, ts, p.Node,
	)
	return err
}

func (f *ClusterFSM) beginMoveLocked(p OwnershipPayload, ts int64) error {
	if p.MoveID == "" || p.VMID == "" || p.From == "" || p.To == "" || p.From == p.To {
		return &ConflictError{Check: CheckInvalid, VMID: p.VMID, MoveID: p.MoveID, Detail: "move_id, vm_id and distinct from/to are required"}
	}
	vm, ok, err := f.vmLocked(p.VMID)
	if err != nil {
		return err
	}
	if !ok {
		return &ConflictError{Check: CheckNotFound, VMID: p.VMID}
	}
	if vm.MoveID == p.MoveID {
		if m, ok, err := f.moveLocked(p.MoveID); err == nil && ok && m.From == p.From && m.To == p.To && m.Epoch == p.Epoch {
			return nil // the same begin again (a retried proposal)
		}
	}
	if existing, ok, err := f.moveLocked(p.MoveID); err != nil {
		return err
	} else if ok {
		return &ConflictError{Check: CheckMoveDecided, VMID: existing.VMID, MoveID: p.MoveID, Detail: "move id already used; decided " + existing.Decided}
	}
	if vm.Owner() != p.From {
		return &ConflictError{Check: CheckNotOwner, VMID: p.VMID, Owner: vm.Owner(), Epoch: vm.Epoch,
			Detail: fmt.Sprintf("vm is owned by %s, not %s", vm.Owner(), p.From)}
	}
	if vm.Epoch != p.Epoch {
		return &ConflictError{Check: CheckEpochMismatch, VMID: p.VMID, Owner: vm.Owner(), Epoch: vm.Epoch,
			Detail: fmt.Sprintf("epoch is %d, not %d", vm.Epoch, p.Epoch)}
	}
	if vm.MoveID != "" {
		return &ConflictError{Check: CheckMoveOpen, VMID: p.VMID, MoveID: vm.MoveID, Detail: "the vm already has an open move"}
	}
	if _, err := f.x().Exec(
		`INSERT INTO cluster_vm_moves(id, vm_id, from_node, to_node, epoch, phase, started_at, decided, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.MoveID, p.VMID, p.From, p.To, int64(p.Epoch), MovePhaseBegun, p.StartedAt, MoveUndecided, ts,
	); err != nil {
		return err
	}
	// A record from before ownership gets its owner written down with the move.
	_, err = f.x().Exec(`UPDATE cluster_vms SET move_id = ?, owner_node = ?, updated_at = ? WHERE id = ?`, p.MoveID, vm.Owner(), ts, p.VMID)
	return err
}

func (f *ClusterFSM) decideMoveLocked(moveID, decision string, ts int64) error {
	if moveID == "" {
		return &ConflictError{Check: CheckInvalid, Detail: "move_id is required"}
	}
	m, ok, err := f.moveLocked(moveID)
	if err != nil {
		return err
	}
	if !ok {
		return &ConflictError{Check: CheckNotFound, MoveID: moveID}
	}
	if m.Decided == decision {
		return nil // the decision already won; repeating it is harmless
	}
	if m.Decided != MoveUndecided {
		return &ConflictError{Check: CheckMoveDecided, VMID: m.VMID, MoveID: moveID, Detail: "move is already " + m.Decided}
	}
	vm, vmOK, err := f.vmLocked(m.VMID)
	if err != nil {
		return err
	}
	if decision == MoveCommitted {
		if !vmOK || vm.MoveID != moveID || vm.Epoch != m.Epoch {
			// Can't happen while the move is undecided (delete and force_owner close it), but
			// a commit must never hand over a VM whose record moved on.
			return &ConflictError{Check: CheckEpochMismatch, VMID: m.VMID, MoveID: moveID, Epoch: vm.Epoch, Detail: "vm record no longer matches the move"}
		}
		if _, err := f.x().Exec(
			`UPDATE cluster_vms SET owner_node = ?, node_id = ?, epoch = ?, move_id = '', updated_at = ? WHERE id = ?`,
			m.To, m.To, int64(m.Epoch+1), ts, m.VMID,
		); err != nil {
			return err
		}
	} else if vmOK && vm.MoveID == moveID {
		if _, err := f.x().Exec(`UPDATE cluster_vms SET move_id = '', updated_at = ? WHERE id = ?`, ts, m.VMID); err != nil {
			return err
		}
	}
	_, err = f.x().Exec(`UPDATE cluster_vm_moves SET decided = ?, updated_at = ? WHERE id = ?`, decision, ts, moveID)
	return err
}

func (f *ClusterFSM) forceOwnerLocked(p OwnershipPayload, ts int64) error {
	if p.VMID == "" || p.Node == "" {
		return &ConflictError{Check: CheckInvalid, VMID: p.VMID, Detail: "vm_id and node are required"}
	}
	vm, ok, err := f.vmLocked(p.VMID)
	if err != nil {
		return err
	}
	if !ok {
		return &ConflictError{Check: CheckNotFound, VMID: p.VMID}
	}
	if vm.Epoch != p.Epoch {
		return &ConflictError{Check: CheckEpochMismatch, VMID: p.VMID, Owner: vm.Owner(), Epoch: vm.Epoch,
			Detail: fmt.Sprintf("epoch is %d, not %d", vm.Epoch, p.Epoch)}
	}
	if vm.MoveID != "" {
		if _, err := f.x().Exec(`UPDATE cluster_vm_moves SET decided = ?, updated_at = ? WHERE id = ? AND decided = ?`,
			MoveAborted, ts, vm.MoveID, MoveUndecided); err != nil {
			return err
		}
	}
	_, err = f.x().Exec(
		`UPDATE cluster_vms SET owner_node = ?, node_id = ?, epoch = ?, move_id = '', updated_at = ? WHERE id = ?`,
		p.Node, p.Node, int64(vm.Epoch+1), ts, p.VMID,
	)
	return err
}

// restoreOwnershipTx writes the name reservations and moves of snap. A snapshot from before
// names were reserved gets them derived from its VM records (first VM ID per name).
func restoreOwnershipTx(tx *sql.Tx, snap ClusterStateSnapshot) error {
	names := snap.VMNames
	if names == nil {
		vms := append([]ClusterVMRecord(nil), snap.VMs...)
		sort.Slice(vms, func(i, j int) bool { return vms[i].ID < vms[j].ID })
		seen := map[string]bool{}
		for _, v := range vms {
			if v.Name != "" && !seen[v.Name] {
				seen[v.Name] = true
				names = append(names, ClusterVMNameRecord{Name: v.Name, VMID: v.ID})
			}
		}
	}
	for _, n := range names {
		if _, err := tx.Exec(`INSERT INTO cluster_vm_names(name, vm_id) VALUES (?, ?)`, n.Name, n.VMID); err != nil {
			return err
		}
	}
	for _, m := range snap.Moves {
		if _, err := tx.Exec(
			`INSERT INTO cluster_vm_moves(id, vm_id, from_node, to_node, epoch, phase, started_at, decided, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			m.ID, m.VMID, m.From, m.To, int64(m.Epoch), m.Phase, m.StartedAt, m.Decided, m.UpdatedAt,
		); err != nil {
			return err
		}
	}
	return nil
}
