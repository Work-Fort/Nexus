// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "modernc.org/sqlite"
)

// ReadPersistedConfigSection reads one replicated configuration section straight from an
// existing ClusterFSM SQLite file (the consensus state_dir's raft.db) before the Raft node
// is opened. It lets a daemon validate its startup config against sections that live only
// in Raft. A missing file or a file without the cluster_config table reports found=false;
// the file is never created.
func ReadPersistedConfigSection(dbPath, section string) (json.RawMessage, bool, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, false, nil
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat raft db %q: %w", dbPath, err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, false, fmt.Errorf("open raft sqlite %q: %w", dbPath, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		return nil, false, fmt.Errorf("raft sqlite busy_timeout: %w", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cluster_config'`).Scan(&n); err != nil {
		return nil, false, fmt.Errorf("read raft sqlite schema: %w", err)
	}
	if n == 0 {
		return nil, false, nil
	}
	var body string
	err = db.QueryRow(`SELECT body_json FROM cluster_config WHERE section = ?`, section).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read replicated config section %q: %w", section, err)
	}
	return json.RawMessage(body), true, nil
}
