// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// nodeColumns is the column list every cluster_nodes SELECT reads, in scanClusterNode's order.
const nodeColumns = `id, raft_id, addr, fallback_json, zone, role, ephemeral, labels_json, taints_json, cordoned, draining, updated_at, removed`

// metaRaftIDCounter is the cluster_meta key of the highest Raft ID ever handed out.
const metaRaftIDCounter = "raft_id_counter"

const clusterFSMMetaSchema = `
CREATE TABLE IF NOT EXISTS cluster_meta (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL DEFAULT 0
);`

// RegisterNodePayload is the OpRegisterNode payload.
//
// Node.ID is required. A node keeps its Raft ID until it is removed: when the record already has one, a
// different non-zero Node.RaftID is refused (raft_id_mismatch). When it has none, Node.RaftID is
// used if set (refused with raft_id_in_use when another node holds it), else the next ID is
// allocated from the counter: one more than the highest of the counter, every recorded Raft ID
// and MinRaftID. MinRaftID lets the proposer cover members that predate the directory.
//
// Raft IDs are never reused. A removed record counts as having no Raft ID, so registering its
// name again allocates a new one. An explicit Node.RaftID at or below the counter is refused
// (raft_id_in_use) unless the live record already has it, or Member is set: the proposer's Raft
// membership holds that ID under this name, as for members that predate the directory, which may
// be registered in any order.
//
// A non-empty Node.Addr replaces the address and the fallback addresses together; an empty one
// keeps both. A non-empty Zone or Role replaces the stored one. Labels, taints, cordon and drain
// are never touched.
type RegisterNodePayload struct {
	Node      ClusterNodeRecord `json:"node"`
	MinRaftID uint64            `json:"min_raft_id,omitempty"`
	Member    bool              `json:"member,omitempty"`
}

// deleteNodePayload is the optional OpDeleteNode payload. RaftID names the ID of a member that
// has no record yet, so it is retired all the same.
type deleteNodePayload struct {
	RaftID uint64 `json:"raft_id,omitempty"`
}

// clusterFSMLocalSchema holds this node's own bookkeeping about the tables. It is not
// replicated state and a restore does not clear it.
const clusterFSMLocalSchema = `
CREATE TABLE IF NOT EXISTS cluster_fsm_local (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
);`

const localAppliedIndex = "applied_index"

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// x is where table reads and writes go: the transaction of the entry being applied, else the DB.
func (f *ClusterFSM) x() sqlExecer {
	if f.tx != nil {
		return f.tx
	}
	return f.db
}

func readAppliedIndex(q sqlExecer) (uint64, error) {
	var v int64
	err := q.QueryRow(`SELECT value FROM cluster_fsm_local WHERE key = ?`, localAppliedIndex).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return uint64(v), nil
}

func writeAppliedIndex(q sqlExecer, idx uint64) error {
	_, err := q.Exec(`INSERT INTO cluster_fsm_local(key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, localAppliedIndex, int64(idx))
	return err
}

// initClusterFSMSchema creates the tables and adds the columns later releases introduced to
// tables an older release created.
func initClusterFSMSchema(db *sql.DB) error {
	if _, err := db.Exec(clusterFSMSchema); err != nil {
		return err
	}
	if _, err := db.Exec(clusterFSMMetaSchema); err != nil {
		return err
	}
	if _, err := db.Exec(clusterFSMLocalSchema); err != nil {
		return err
	}
	if _, err := db.Exec(clusterRemoteDeviceSchema); err != nil {
		return err
	}
	for _, c := range []struct{ table, column, ddl string }{
		{"cluster_nodes", "fallback_json", `ALTER TABLE cluster_nodes ADD COLUMN fallback_json TEXT NOT NULL DEFAULT '[]'`},
		{"cluster_nodes", "zone", `ALTER TABLE cluster_nodes ADD COLUMN zone TEXT NOT NULL DEFAULT ''`},
		{"cluster_nodes", "removed", `ALTER TABLE cluster_nodes ADD COLUMN removed INTEGER NOT NULL DEFAULT 0`},
		{"cluster_vms", "owner_node", `ALTER TABLE cluster_vms ADD COLUMN owner_node TEXT NOT NULL DEFAULT ''`},
		{"cluster_vms", "epoch", `ALTER TABLE cluster_vms ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0`},
		{"cluster_vms", "move_id", `ALTER TABLE cluster_vms ADD COLUMN move_id TEXT NOT NULL DEFAULT ''`},
		{"cluster_remote_devices", "session_only", `ALTER TABLE cluster_remote_devices ADD COLUMN session_only INTEGER NOT NULL DEFAULT 0`},
	} {
		if err := ensureColumn(db, c.table, c.column, c.ddl); err != nil {
			return err
		}
	}
	return initOwnershipSchema(db)
}

func ensureColumn(db *sql.DB, table, column, ddl string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = db.Exec(ddl)
	return err
}

func stringsJSON(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func cleanAddrs(addrs []string) []string {
	var out []string
	for _, a := range addrs {
		if a = strings.TrimRight(strings.TrimSpace(a), "/"); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// TakeNodesDirty reports whether the directory changed since the last call and clears the flag.
func (f *ClusterFSM) TakeNodesDirty() bool { return f.nodesDirty.Swap(false) }

// RaftIDCounter returns the highest Raft ID ever handed out (0 when none was recorded).
func (f *ClusterFSM) RaftIDCounter() (uint64, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.raftIDCounterLocked()
}

func (f *ClusterFSM) raftIDCounterLocked() (uint64, error) {
	var v int64
	err := f.x().QueryRow(`SELECT value FROM cluster_meta WHERE key = ?`, metaRaftIDCounter).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return uint64(v), nil
}

func (f *ClusterFSM) setRaftIDCounterLocked(v uint64) error {
	_, err := f.x().Exec(
		`INSERT INTO cluster_meta(key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = MAX(cluster_meta.value, excluded.value)`,
		metaRaftIDCounter, int64(v),
	)
	return err
}

// raftIDOwnerLocked returns the node holding Raft ID rid ("" when none).
func (f *ClusterFSM) raftIDOwnerLocked(rid uint64) (string, error) {
	var id string
	err := f.x().QueryRow(`SELECT id FROM cluster_nodes WHERE raft_id = ? ORDER BY id LIMIT 1`, int64(rid)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (f *ClusterFSM) maxNodeRaftIDLocked() (uint64, error) {
	var v sql.NullInt64
	if err := f.x().QueryRow(`SELECT MAX(raft_id) FROM cluster_nodes`).Scan(&v); err != nil {
		return 0, err
	}
	if !v.Valid || v.Int64 < 0 {
		return 0, nil
	}
	return uint64(v.Int64), nil
}

func (f *ClusterFSM) registerNodeLocked(p RegisterNodePayload, ts int64) error {
	in := p.Node
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return &ConflictError{Check: CheckInvalid, Detail: "node id is required"}
	}
	existing, exists, err := f.nodeLocked(in.ID)
	if err != nil {
		return err
	}
	var rid uint64
	if !existing.Removed {
		rid = existing.RaftID
	}
	switch {
	case rid != 0 && in.RaftID != 0 && in.RaftID != rid:
		return &ConflictError{Check: CheckRaftIDMismatch, Detail: fmt.Sprintf("node %s has raft id %d, not %d", in.ID, rid, in.RaftID)}
	case rid == 0 && in.RaftID != 0:
		holder, err := f.raftIDOwnerLocked(in.RaftID)
		if err != nil {
			return err
		}
		if holder != "" && holder != in.ID {
			return &ConflictError{Check: CheckRaftIDInUse, Detail: fmt.Sprintf("raft id %d belongs to node %s", in.RaftID, holder)}
		}
		if err := f.checkNewRaftIDLocked(existing, in.RaftID, p.Member); err != nil {
			return err
		}
		rid = in.RaftID
	case rid == 0:
		counter, err := f.raftIDCounterLocked()
		if err != nil {
			return err
		}
		maxRec, err := f.maxNodeRaftIDLocked()
		if err != nil {
			return err
		}
		rid = max(counter, maxRec, p.MinRaftID) + 1
	}
	if err := f.setRaftIDCounterLocked(rid); err != nil {
		return err
	}

	rec := existing
	if !exists {
		rec = ClusterNodeRecord{ID: in.ID, Role: RoleVoter}
	}
	rec.Removed = false
	rec.RaftID = rid
	if addr := strings.TrimRight(strings.TrimSpace(in.Addr), "/"); addr != "" {
		rec.Addr = addr
		rec.FallbackAddrs = cleanAddrs(in.FallbackAddrs)
	}
	if z := strings.TrimSpace(in.Zone); z != "" {
		rec.Zone = z
	}
	if in.Role != "" {
		rec.Role = in.Role
	}
	if in.Ephemeral {
		rec.Ephemeral = true
	}
	return f.writeNodeLocked(rec, ts)
}

// checkNewRaftIDLocked refuses giving a record that has no live Raft ID one that was already
// handed out. See RegisterNodePayload for member.
func (f *ClusterFSM) checkNewRaftIDLocked(existing ClusterNodeRecord, rid uint64, member bool) error {
	counter, err := f.raftIDCounterLocked()
	if err != nil {
		return err
	}
	retired := existing.Removed && existing.RaftID == rid
	if retired || (rid <= counter && !member) {
		return &ConflictError{Check: CheckRaftIDInUse, Detail: fmt.Sprintf("raft id %d was already handed out", rid)}
	}
	return nil
}

// deleteNodeLocked is OpDeleteNode: it clears the record and marks it removed, keeping its Raft
// ID so the ID stays known. raftID is used when the record has none.
func (f *ClusterFSM) deleteNodeLocked(id string, raftID uint64, ts int64) error {
	if id == "" {
		return nil
	}
	existing, exists, err := f.nodeLocked(id)
	if err != nil {
		return err
	}
	rid := existing.RaftID
	if rid == 0 && raftID != 0 {
		holder, err := f.raftIDOwnerLocked(raftID)
		if err != nil {
			return err
		}
		if holder == "" || holder == id {
			rid = raftID
		}
	}
	if !exists && rid == 0 {
		return nil
	}
	if rid != 0 {
		if err := f.setRaftIDCounterLocked(rid); err != nil {
			return err
		}
	}
	return f.writeNodeLocked(ClusterNodeRecord{ID: id, RaftID: rid, Role: RoleVoter, Removed: true}, ts)
}

// upsertNodeLocked is OpUpsertNode: it replaces the record but keeps a stored Raft ID, address
// and fallback addresses the payload leaves empty, and refuses a Raft ID held by another node or
// already handed out. Upserting a removed node brings it back with a new Raft ID.
func (f *ClusterFSM) upsertNodeLocked(rec ClusterNodeRecord, ts int64) error {
	if rec.Role == "" {
		rec.Role = RoleVoter
	}
	existing, exists, err := f.nodeLocked(rec.ID)
	if err != nil {
		return err
	}
	rec.Removed = false
	if exists && !existing.Removed {
		if rec.RaftID == 0 {
			rec.RaftID = existing.RaftID
		} else if existing.RaftID != 0 && existing.RaftID != rec.RaftID {
			return &ConflictError{Check: CheckRaftIDMismatch, Detail: fmt.Sprintf("node %s has raft id %d, not %d", rec.ID, existing.RaftID, rec.RaftID)}
		}
		if rec.Addr == "" {
			rec.Addr = existing.Addr
			if len(rec.FallbackAddrs) == 0 {
				rec.FallbackAddrs = existing.FallbackAddrs
			}
		}
		if rec.Zone == "" {
			rec.Zone = existing.Zone
		}
	}
	if existing.Removed && rec.RaftID == 0 {
		counter, err := f.raftIDCounterLocked()
		if err != nil {
			return err
		}
		maxRec, err := f.maxNodeRaftIDLocked()
		if err != nil {
			return err
		}
		rec.RaftID = max(counter, maxRec) + 1
		if err := f.setRaftIDCounterLocked(rec.RaftID); err != nil {
			return err
		}
	} else if rec.RaftID != 0 {
		holder, err := f.raftIDOwnerLocked(rec.RaftID)
		if err != nil {
			return err
		}
		if holder != "" && holder != rec.ID {
			return &ConflictError{Check: CheckRaftIDInUse, Detail: fmt.Sprintf("raft id %d belongs to node %s", rec.RaftID, holder)}
		}
		if existing.Removed || existing.RaftID != rec.RaftID {
			if err := f.checkNewRaftIDLocked(existing, rec.RaftID, false); err != nil {
				return err
			}
		}
		if err := f.setRaftIDCounterLocked(rec.RaftID); err != nil {
			return err
		}
	}
	return f.writeNodeLocked(rec, ts)
}

func (f *ClusterFSM) writeNodeLocked(rec ClusterNodeRecord, ts int64) error {
	labelsJSON := "{}"
	if len(rec.Labels) > 0 {
		if b, err := json.Marshal(rec.Labels); err == nil {
			labelsJSON = string(b)
		}
	}
	taintsJSON := "[]"
	if len(rec.Taints) > 0 {
		if b, err := json.Marshal(rec.Taints); err == nil {
			taintsJSON = string(b)
		}
	}
	_, err := f.x().Exec(
		`INSERT INTO cluster_nodes(id, raft_id, addr, fallback_json, zone, role, ephemeral, labels_json, taints_json, cordoned, draining, updated_at, removed)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   raft_id=excluded.raft_id,
		   addr=excluded.addr,
		   fallback_json=excluded.fallback_json,
		   zone=excluded.zone,
		   role=excluded.role,
		   ephemeral=excluded.ephemeral,
		   labels_json=excluded.labels_json,
		   taints_json=excluded.taints_json,
		   cordoned=excluded.cordoned,
		   draining=excluded.draining,
		   updated_at=excluded.updated_at,
		   removed=excluded.removed`,
		rec.ID, int64(rec.RaftID), rec.Addr, stringsJSON(rec.FallbackAddrs), rec.Zone, string(rec.Role), boolInt(rec.Ephemeral),
		labelsJSON, taintsJSON, boolInt(rec.Cordoned), boolInt(rec.Draining), ts, boolInt(rec.Removed),
	)
	if err == nil {
		f.nodesDirty.Store(true)
	}
	return err
}
