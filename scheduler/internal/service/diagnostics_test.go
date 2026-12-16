// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

type fakeLogReader struct {
	daemon []string
	kernel []string
}

func (f fakeLogReader) DaemonLogs(context.Context, string, int) ([]string, error) {
	return append([]string(nil), f.daemon...), nil
}

func (f fakeLogReader) KernelLogs(context.Context, string, int) ([]string, error) {
	return append([]string(nil), f.kernel...), nil
}

func TestDiagnostics_NodeLogsTelemetryAndRestart(t *testing.T) {
	ctx := context.Background()
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.Bundles = bundles.New(filepath.Join(t.TempDir(), "bundles"), 1<<20)
		d.LogReader = fakeLogReader{
			daemon: []string{"2026-12-11T00:00:00Z nexus started"},
			kernel: []string{"2026-12-11T00:00:01Z kernel: usb0 link down"},
		}
	})

	logs, err := svc.NodeLogs(ctx, "all", "nexus.service", "warning", 50)
	if err != nil {
		t.Fatalf("NodeLogs: %v", err)
	}
	if len(logs.Daemon) != 1 || len(logs.Kernel) != 1 || logs.Unit != "nexus.service" {
		t.Fatalf("unexpected NodeLogs: %+v", logs)
	}
	if _, err := svc.NodeLogs(ctx, "invalid", "", "", 10); err == nil {
		t.Fatal("expected error on invalid log source")
	}

	telem := svc.HostTelemetry(ctx)
	if telem.Node != "node-a" || len(telem.Filesystems) == 0 {
		t.Fatalf("unexpected HostTelemetry: %+v", telem)
	}

	restarted := make(chan struct{}, 1)
	svc.SetRestartHook(func() { restarted <- struct{}{} })
	svc.RestartDaemon(true)
	select {
	case <-restarted:
	case <-time.After(time.Second):
		t.Fatal("expected RestartDaemon to trigger restart hook")
	}
}

func TestBundles_StageAndSyncToPeer(t *testing.T) {
	ctx := context.Background()
	peerStore := bundles.New(filepath.Join(t.TempDir(), "peer-bundles"), 1<<20)

	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/v1/bundles/") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/v1/bundles/")
		info, err := peerStore.PutArchive(name, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	}))
	defer peerSrv.Close()

	pool := transport.NewEndpointPool(map[string][]string{"node-b": {peerSrv.URL}})
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.Bundles = bundles.New(filepath.Join(t.TempDir(), "head-bundles"), 1<<20)
		d.PeerPool = pool
		d.PeerURLs = map[string]string{"node-b": peerSrv.URL}
	})

	if _, err := svc.PutBundleFile(ctx, "wrappers", "bin/cc-dist.sh", 0o755, strings.NewReader("#!/bin/sh\necho ok\n")); err != nil {
		t.Fatalf("PutBundleFile: %v", err)
	}
	syncRes, err := svc.SyncBundle(ctx, "wrappers", nil)
	if err != nil {
		t.Fatalf("SyncBundle: %v", err)
	}
	if len(syncRes) != 1 || !syncRes[0].OK || syncRes[0].Peer != "node-b" {
		t.Fatalf("unexpected SyncBundle result: %+v", syncRes)
	}
	peerGot, err := peerStore.Get("wrappers")
	if err != nil || len(peerGot.Files) != 1 || peerGot.Files[0] != "bin/cc-dist.sh" {
		t.Fatalf("peer bundle after sync: %+v, err=%v", peerGot, err)
	}
}

func TestDBConfig_ClusterPeersAndListenOverlay(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cfg.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	rawYAML := "scheduler:\n  enabled: true\n  listen: 127.0.0.1:8377\n  results_root: /var/tmp/nexus-results\n  ntfy: {topic: nexus}\n  machine: {name: node-a}\n"
	if err := os.WriteFile(yamlPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	boot, err := config.Load(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	boot.Baseline.Manage = ptrBool(false)

	svc := newTestServicePhase62(t, func(d *Deps) {
		d.Store = st
		d.ValidateDBConfig = func(snap domain.DBConfigSnapshot) error {
			return config.ValidateSnapshot(boot, snap)
		}
	})

	if err := svc.PutConfigSection(ctx, domain.ConfigSectionListen, json.RawMessage(`["127.0.0.1:8377","100.64.0.1:8377"]`)); err != nil {
		t.Fatalf("PutConfigSection listen: %v", err)
	}
	if err := svc.PutConfigSection(ctx, domain.ConfigSectionPeers, json.RawMessage(`{"list":[{"name":"peer-b","url":"http://100.64.0.2:8377","fallback_urls":["http://100.64.1.2:8377"]}]}`)); err != nil {
		t.Fatalf("PutConfigSection peers: %v", err)
	}
	if err := svc.PutConfigSection(ctx, domain.ConfigSectionCluster, json.RawMessage(`{"role":"auto","consensus":{"enabled":true,"node_id":"node-a","tick_ms":100}}`)); err != nil {
		t.Fatalf("PutConfigSection cluster: %v", err)
	}

	reloaded := *boot
	overlaid, err := config.OverlayDB(ctx, st, &reloaded)
	if err != nil {
		t.Fatalf("OverlayDB: %v", err)
	}
	if len(overlaid) < 3 || len(reloaded.Listen) != 2 || len(reloaded.Peers.List) != 1 || reloaded.Cluster == nil || !reloaded.Cluster.Consensus.Enabled {
		t.Fatalf("OverlayDB incomplete: overlaid=%v cfg=%+v", overlaid, reloaded)
	}
}

func ptrBool(v bool) *bool { return &v }
