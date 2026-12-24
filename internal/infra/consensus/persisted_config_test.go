// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadPersistedConfigSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "raft.db")

	if _, found, err := ReadPersistedConfigSection(path, "cloud_pools"); err != nil || found {
		t.Fatalf("missing file: found=%v err=%v", found, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("reading a missing raft.db must not create it")
	}

	st, err := OpenSQLiteRaftStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := ReadPersistedConfigSection(path, "cloud_pools"); err != nil || found {
		t.Fatalf("no cluster_config table: found=%v err=%v", found, err)
	}
	if _, err := NewClusterFSM(st.DB()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO cluster_config(section, body_json, updated_at) VALUES ('cloud_pools', '{"burst":{}}', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	raw, found, err := ReadPersistedConfigSection(path, "cloud_pools")
	if err != nil || !found || string(raw) != `{"burst":{}}` {
		t.Fatalf("cloud_pools: %s found=%v err=%v", raw, found, err)
	}
	if _, found, err := ReadPersistedConfigSection(path, "other"); err != nil || found {
		t.Fatalf("absent section: found=%v err=%v", found, err)
	}
}
