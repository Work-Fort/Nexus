// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestLiveBtrfsStreamRunner_IncrementalPersistenceAndSecurity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	allowedRoot := filepath.Join(dir, "replicas")
	if err := os.MkdirAll(allowedRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var received []struct {
		dest string
		body string
	}
	srv := httptest.NewServer(ReceiveHandler([]string{allowedRoot}, func(_ context.Context, destDir string, r io.Reader) error {
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		mu.Lock()
		received = append(received, struct {
			dest string
			body string
		}{dest: destDir, body: string(b)})
		mu.Unlock()
		return nil
	}))
	t.Cleanup(srv.Close)

	// Path traversal / outside root must be rejected with 403.
	resp, err := http.Post(srv.URL+"/v1/storage/receive?dest="+filepath.Join(allowedRoot, "..", "escape"), "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("traversal status = %d, want 403", resp.StatusCode)
	}

	var sendCalls []string
	runner := &LiveBtrfsStreamRunner{
		HTTPClient: srv.Client(),
		SnapshotFn: func(_ context.Context, _, _ string) error { return nil },
		DeleteFn:   func(_ context.Context, _ string) error { return nil },
		SendFn: func(_ context.Context, snapPath, parentPath string, w io.Writer) error {
			sendCalls = append(sendCalls, snapPath+"<-"+parentPath)
			payload := "FULL:" + filepath.Base(snapPath)
			if parentPath != "" {
				payload = "INCR:" + filepath.Base(snapPath) + "<-" + filepath.Base(parentPath)
			}
			_, err := io.WriteString(w, payload)
			return err
		},
	}

	statePath := filepath.Join(dir, "repl-state.json")
	policy := domain.ReplicationPolicy{
		DriveID:         "drv-live",
		PrimaryNode:     "node-1",
		RetainSnapshots: 2,
		Targets: []domain.ReplicationTarget{
			{NodeName: "node-2", Address: srv.URL, DestRoot: filepath.Join(allowedRoot, "drv-live")},
		},
	}

	// Cycle 1: full stream.
	rep1 := &BtrfsReplicator{Runner: runner, StatePath: statePath}
	res1, err := rep1.SyncDrive(context.Background(), policy, "/src", "/snaps", "s1")
	if err != nil {
		t.Fatalf("SyncDrive s1: %v", err)
	}
	if res1.ParentSnapshot != "" || res1.BytesSent["node-2"] == 0 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Simulate daemon restart by creating a new BtrfsReplicator pointing at the same StatePath.
	rep2 := &BtrfsReplicator{Runner: runner, StatePath: statePath}
	res2, err := rep2.SyncDrive(context.Background(), policy, "/src", "/snaps", "s2")
	if err != nil {
		t.Fatalf("SyncDrive s2: %v", err)
	}
	if res2.ParentSnapshot != "/snaps/s1" {
		t.Fatalf("expected persisted parent /snaps/s1 after restart, got %q", res2.ParentSnapshot)
	}

	if len(received) != 2 || received[0].body != "FULL:s1" || received[1].body != "INCR:s2<-s1" {
		t.Fatalf("unexpected received streams: %+v", received)
	}
}
