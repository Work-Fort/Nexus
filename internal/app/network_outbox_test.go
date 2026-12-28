// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// newClusterNetEnv is a cluster ownership env whose service also manages virtual networks.
func newClusterNetEnv(t *testing.T) (*stopEnv, ownStore, *fakeOwnCluster, *fakeNetStore) {
	t.Helper()
	e := newStopEnv(t)
	st := openOwnStore(t)
	ns := newFakeNetStore(e.store)
	e.opts = append(ownershipOpts(st), app.WithNetworkStore(ns), app.WithFirewall(&fakeFirewall{}))
	e.boot()
	fc := newFakeOwnCluster()
	fc.now = e.clock.now
	e.svc.SetClusterSync(fc, "node-a")
	return e, st, fc, ns
}

func TestOwnership_NetworkDeleteRetriesThroughOutbox(t *testing.T) {
	ctx := context.Background()
	e, st, fc, _ := newClusterNetEnv(t)
	n, err := e.svc.CreateNetwork(ctx, domain.CreateNetworkParams{Name: "check", CIDR: "10.89.3.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.FlushClusterOutbox(ctx, e.clock.now())
	fc.mu.Lock()
	owner := fc.nets[n.ID]
	fc.mu.Unlock()
	if owner != "node-a" {
		t.Fatalf("network record owner = %q, want node-a", owner)
	}

	// The leader is unreachable when the network is deleted: the delete stays queued.
	fc.set(func() { fc.down = true })
	if err := e.svc.DeleteNetwork(ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	now := e.clock.now()
	if sent, failed := e.svc.FlushClusterOutbox(ctx, now); sent != 0 || failed != 1 {
		t.Fatalf("flush while down: %d sent, %d failed", sent, failed)
	}
	if entries, _ := st.ListOutbox(ctx); len(entries) != 1 || entries[0].Key != "net:"+n.ID {
		t.Fatalf("outbox = %+v", entries)
	}

	// Once the leader is back, the retry removes the record.
	fc.set(func() { fc.down = false })
	if sent, _ := e.svc.FlushClusterOutbox(ctx, now.Add(time.Minute)); sent != 1 {
		t.Fatalf("retry sent %d", sent)
	}
	fc.mu.Lock()
	_, kept := fc.nets[n.ID]
	fc.mu.Unlock()
	if kept {
		t.Fatal("network record kept after the retried delete")
	}
	if got := fc.calls(); got[len(got)-1] != "delnet:"+n.ID {
		t.Fatalf("calls = %v, want the delete last", got)
	}
	if entries, _ := st.ListOutbox(ctx); len(entries) != 0 {
		t.Fatalf("outbox not drained: %+v", entries)
	}
}

func TestOwnership_ResyncReportsNetworksAndPrunesStale(t *testing.T) {
	ctx := context.Background()
	e, _, fc, _ := newClusterNetEnv(t)
	n, err := e.svc.CreateNetwork(ctx, domain.CreateNetworkParams{Name: "live", CIDR: "10.89.4.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.FlushClusterOutbox(ctx, e.clock.now())
	fc.set(func() {
		delete(fc.nets, n.ID)               // a lost record
		fc.nets["net-stale"] = "node-a"     // a record this node no longer has
		fc.nets["net-elsewhere"] = "node-b" // another node's record
		fc.syncs = nil
	})
	if err := e.svc.ResyncCluster(ctx); err != nil {
		t.Fatal(err)
	}
	e.svc.FlushClusterOutbox(ctx, e.clock.now())
	got := fc.calls()
	if !slices.Contains(got, "net:"+n.ID) || !slices.Contains(got, "delnet:net-stale") || slices.Contains(got, "delnet:net-elsewhere") {
		t.Fatalf("resync calls = %v", got)
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if _, ok := fc.nets["net-stale"]; ok {
		t.Fatal("stale network record kept")
	}
	if fc.nets[n.ID] != "node-a" || fc.nets["net-elsewhere"] != "node-b" {
		t.Fatalf("records = %v", fc.nets)
	}
}
