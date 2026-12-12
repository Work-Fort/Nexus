// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"go.etcd.io/raft/v3"
	"go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"
	_ "modernc.org/sqlite"
)

const (
	metaKeyHardState   = "hard_state"
	metaKeyConfState   = "conf_state"
	metaKeySnapshot    = "snapshot"
	metaKeyLastApplied = "last_applied"
	metaKeyPeers       = "peers"
)

// SQLiteRaftStorage persists Raft HardState, ConfState, Snapshot, dynamic peers, last_applied,
// and log entries atomically in SQLite (WAL + synchronous=FULL), fronting etcd/raft MemoryStorage.
type SQLiteRaftStorage struct {
	mu  sync.Mutex
	db  *sql.DB
	mem *raft.MemoryStorage
}

// OpenSQLiteRaftStorage opens (or creates in-memory when path == "") a durable Raft WAL SQLite DB.
func OpenSQLiteRaftStorage(dbPath string) (*SQLiteRaftStorage, error) {
	dsn := dbPath
	if dsn == "" {
		dsn = ":memory:"
	} else {
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, fmt.Errorf("create raft db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open raft sqlite %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=FULL",
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("raft sqlite %s: %w", pragma, err)
		}
	}

	const schema = `
CREATE TABLE IF NOT EXISTS raft_meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS raft_entries (
	idx  INTEGER PRIMARY KEY,
	data BLOB NOT NULL
);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init raft schema: %w", err)
	}

	return &SQLiteRaftStorage{
		db:  db,
		mem: raft.NewMemoryStorage(),
	}, nil
}

// DB exposes the underlying SQLite connection so ClusterFSM can share the same database file.
func (s *SQLiteRaftStorage) DB() *sql.DB { return s.db }

// Mem exposes the wrapped raft.MemoryStorage required by raft.Config.Storage.
func (s *SQLiteRaftStorage) Mem() *raft.MemoryStorage { return s.mem }

// ResetMem clears the in-memory MemoryStorage view before reloading or migrating state.
func (s *SQLiteRaftStorage) ResetMem() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mem = raft.NewMemoryStorage()
}

// Close closes the underlying SQLite database.
func (s *SQLiteRaftStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// Load replays saved snapshot, HardState, ConfState, peers, and WAL entries into MemoryStorage
// and returns committed entries that still need FSM application after restoring the snapshot.
func (s *SQLiteRaftStorage) Load() (
	loaded bool,
	snap *raftpb.Snapshot,
	cs *raftpb.ConfState,
	peers []PeerConfig,
	lastApplied uint64,
	replay []*raftpb.Entry,
	err error,
) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if csBytes, ok, err := s.readMetaLocked(metaKeyConfState); err != nil {
		return false, nil, nil, nil, 0, nil, err
	} else if ok {
		var c raftpb.ConfState
		if err := proto.Unmarshal(csBytes, &c); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("decode raft conf_state: %w", err)
		}
		cs = &c
	}

	if snapBytes, ok, err := s.readMetaLocked(metaKeySnapshot); err != nil {
		return false, nil, nil, nil, 0, nil, err
	} else if ok {
		var sp raftpb.Snapshot
		if err := proto.Unmarshal(snapBytes, &sp); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("decode raft snapshot: %w", err)
		}
		if !raft.IsEmptySnap(&sp) {
			if cs != nil {
				if sp.Metadata == nil {
					sp.Metadata = &raftpb.SnapshotMetadata{}
				}
				sp.Metadata.ConfState = cs
			}
			if err := s.mem.ApplySnapshot(&sp); err != nil {
				return false, nil, nil, nil, 0, nil, fmt.Errorf("apply stored snapshot: %w", err)
			}
			snap = &sp
			loaded = true
		}
	}

	var hs raftpb.HardState
	var hasHS bool
	if hsBytes, ok, err := s.readMetaLocked(metaKeyHardState); err != nil {
		return false, nil, nil, nil, 0, nil, err
	} else if ok {
		if err := proto.Unmarshal(hsBytes, &hs); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("decode raft hard_state: %w", err)
		}
		hasHS = true
		loaded = true
	}

	if pBytes, ok, err := s.readMetaLocked(metaKeyPeers); err != nil {
		return false, nil, nil, nil, 0, nil, err
	} else if ok {
		if err := json.Unmarshal(pBytes, &peers); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("decode raft peers: %w", err)
		}
	}

	if laBytes, ok, err := s.readMetaLocked(metaKeyLastApplied); err != nil {
		return false, nil, nil, nil, 0, nil, err
	} else if ok && len(laBytes) == 8 {
		lastApplied = binary.BigEndian.Uint64(laBytes)
	}

	rows, err := s.db.Query("SELECT idx, data FROM raft_entries ORDER BY idx ASC")
	if err != nil {
		return false, nil, nil, nil, 0, nil, fmt.Errorf("query raft_entries: %w", err)
	}
	var entries []*raftpb.Entry
	snapIdx := snap.GetMetadata().GetIndex()
	for rows.Next() {
		var idx uint64
		var data []byte
		if err := rows.Scan(&idx, &data); err != nil {
			_ = rows.Close()
			return false, nil, nil, nil, 0, nil, fmt.Errorf("scan raft_entries: %w", err)
		}
		var e raftpb.Entry
		if err := proto.Unmarshal(data, &e); err != nil {
			_ = rows.Close()
			return false, nil, nil, nil, 0, nil, fmt.Errorf("decode raft entry %d: %w", idx, err)
		}
		if e.GetIndex() > snapIdx {
			entries = append(entries, &e)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, nil, nil, nil, 0, nil, err
	}
	_ = rows.Close()

	if len(entries) > 0 {
		if err := s.mem.Append(entries); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("replay raft entries into memory storage: %w", err)
		}
		loaded = true
	}

	if hasHS {
		lastIdx, _ := s.mem.LastIndex()
		if lastIdx < snapIdx {
			lastIdx = snapIdx
		}
		commitIdx := hs.GetCommit()
		if commitIdx > lastIdx {
			hs.Commit = u64(lastIdx)
		} else if commitIdx < snapIdx {
			hs.Commit = u64(snapIdx)
		}
		if err := s.mem.SetHardState(&hs); err != nil {
			return false, nil, nil, nil, 0, nil, fmt.Errorf("restore hard_state: %w", err)
		}
		commitIdx = hs.GetCommit()
		for _, e := range entries {
			if e.GetIndex() > snapIdx && e.GetIndex() <= commitIdx {
				replay = append(replay, e)
			}
		}
	}

	return loaded, snap, cs, peers, lastApplied, replay, nil
}

func (s *SQLiteRaftStorage) readMetaLocked(key string) ([]byte, bool, error) {
	var val []byte
	err := s.db.QueryRow("SELECT value FROM raft_meta WHERE key = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read raft_meta[%s]: %w", key, err)
	}
	return val, true, nil
}

// PersistBatch atomically writes snapshot, HardState, ConfState, peers, WAL entries, and lastApplied.
func (s *SQLiteRaftStorage) PersistBatch(
	snap *raftpb.Snapshot,
	hs *raftpb.HardState,
	cs *raftpb.ConfState,
	peers []PeerConfig,
	entries []*raftpb.Entry,
	lastApplied uint64,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin raft persist tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if snap != nil && !raft.IsEmptySnap(snap) {
		b, err := proto.Marshal(snap)
		if err != nil {
			return fmt.Errorf("marshal raft snapshot: %w", err)
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeySnapshot, b); err != nil {
			return fmt.Errorf("save raft snapshot: %w", err)
		}
		if _, err := tx.Exec("DELETE FROM raft_entries WHERE idx <= ?", snap.GetMetadata().GetIndex()); err != nil {
			return fmt.Errorf("trim entries below snapshot: %w", err)
		}
	}

	if hs != nil && !raft.IsEmptyHardState(hs) {
		b, err := proto.Marshal(hs)
		if err != nil {
			return fmt.Errorf("marshal raft hard_state: %w", err)
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeyHardState, b); err != nil {
			return fmt.Errorf("save raft hard_state: %w", err)
		}
	}

	if cs != nil {
		b, err := proto.Marshal(cs)
		if err != nil {
			return fmt.Errorf("marshal raft conf_state: %w", err)
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeyConfState, b); err != nil {
			return fmt.Errorf("save raft conf_state: %w", err)
		}
	}

	if len(peers) > 0 {
		b, err := json.Marshal(peers)
		if err != nil {
			return fmt.Errorf("marshal raft peers: %w", err)
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeyPeers, b); err != nil {
			return fmt.Errorf("save raft peers: %w", err)
		}
	}

	if len(entries) > 0 {
		// Drop any conflicting suffix before inserting the authoritative entries batch.
		if _, err := tx.Exec("DELETE FROM raft_entries WHERE idx >= ?", entries[0].GetIndex()); err != nil {
			return fmt.Errorf("truncate raft suffix: %w", err)
		}
		stmt, err := tx.Prepare("INSERT OR REPLACE INTO raft_entries(idx, data) VALUES (?, ?)")
		if err != nil {
			return fmt.Errorf("prepare raft entry insert: %w", err)
		}
		for _, e := range entries {
			b, err := proto.Marshal(e)
			if err != nil {
				_ = stmt.Close()
				return fmt.Errorf("marshal raft entry %d: %w", e.GetIndex(), err)
			}
			if _, err := stmt.Exec(e.GetIndex(), b); err != nil {
				_ = stmt.Close()
				return fmt.Errorf("insert raft entry %d: %w", e.GetIndex(), err)
			}
		}
		_ = stmt.Close()
	}

	if lastApplied > 0 {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], lastApplied)
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeyLastApplied, buf[:]); err != nil {
			return fmt.Errorf("save last_applied: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit raft persist tx: %w", err)
	}
	return nil
}

// Compact snapshots MemoryStorage at index, compacts in-memory entries, and deletes older WAL rows.
func (s *SQLiteRaftStorage) Compact(index uint64, cs *raftpb.ConfState, snapData []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}

	snap, err := s.mem.CreateSnapshot(index, cs, snapData)
	if err != nil {
		if errors.Is(err, raft.ErrSnapOutOfDate) {
			return nil
		}
		return fmt.Errorf("create raft snapshot at %d: %w", index, err)
	}
	if err := s.mem.Compact(index); err != nil && !errors.Is(err, raft.ErrCompacted) {
		return fmt.Errorf("compact raft memory storage at %d: %w", index, err)
	}

	snapBytes, err := proto.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal compacted snapshot: %w", err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin raft compact tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeySnapshot, snapBytes); err != nil {
		return err
	}
	if cs != nil {
		csBytes, err := proto.Marshal(cs)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO raft_meta(key, value) VALUES (?, ?)", metaKeyConfState, csBytes); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM raft_entries WHERE idx <= ?", index); err != nil {
		return err
	}
	return tx.Commit()
}
