// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

func readEndpoints(t *testing.T, w *remotedev.EndpointWriter, vmID string) *nexusv1.RemoteDeviceEndpointSnapshot {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.Dir(vmID), domain.RemoteDeviceEndpointsFile))
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var s nexusv1.RemoteDeviceEndpointSnapshot
	if err := wire.Unmarshal(b, &s); err != nil {
		t.Fatalf("unmarshal snapshot %q: %v", b, err)
	}
	return &s
}

// The VM host (B) publishes a cross-node lease only on the device node's (A)
// commit, never on its own bind and confirm.
func TestRemoteDeviceEndpointsPublishedOnVMHostAfterCommit(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "bob"}
	w := remotedev.NewEndpointWriter(t.TempDir(), nil)
	b.host.SetEndpointWriter(w)
	if _, err := w.Prepare("vm-b", "inst-1"); err != nil {
		t.Fatal(err)
	}
	// Ends the run before its directory is removed and the nodes close.
	t.Cleanup(func() { w.Remove("vm-b") })
	_, id := connectDevice(t, a, "SER-EP")

	// What B shows the VM when A's commit arrives, before B handles it.
	var mu sync.Mutex
	var atCommit []*nexusv1.RemoteDeviceEndpointSnapshot
	var bridgeBound []bool
	b.setIntercept(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/peer/remote-devices/bridges/") {
			_, _, bound := b.host.Get(strings.TrimPrefix(r.URL.Path, "/v1/peer/remote-devices/bridges/"))
			s := readEndpoints(t, w, "vm-b")
			mu.Lock()
			atCommit = append(atCommit, s)
			bridgeBound = append(bridgeBound, bound)
			mu.Unlock()
		}
		return false
	})
	code, l := doJSON(t, http.MethodPost, a.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "vm-b", "ttl_sec": 60})
	if code != http.StatusOK {
		t.Fatalf("lease: %d %v", code, l)
	}
	mu.Lock()
	if len(atCommit) != 1 || !bridgeBound[0] || atCommit[0].GetRevision() != 1 || len(atCommit[0].GetEndpoints()) != 0 {
		mu.Unlock()
		t.Fatalf("bind and confirm alone published or no commit was sent: %v bound=%v", atCommit, bridgeBound)
	}
	mu.Unlock()
	s := readEndpoints(t, w, "vm-b")
	if s.GetRevision() != 2 || len(s.GetEndpoints()) != 1 || s.GetEndpoints()[0].GetLeaseId() != l["lease_id"] ||
		s.GetEndpoints()[0].GetEndpoint() != l["endpoint"] || s.GetEndpoints()[0].GetKind() != "adb" {
		t.Fatalf("after commit: %v (lease %v)", s, l)
	}
	b.setIntercept(nil)

	// The lease ends on A: B's snapshot empties.
	if code, body := doJSON(t, http.MethodDelete, a.srv.URL+"/v1/remote-devices/"+id+"/lease", nil); code != http.StatusNoContent {
		t.Fatalf("unlease: %d %v", code, body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := readEndpoints(t, w, "vm-b")
		if s.GetRevision() == 3 && len(s.GetEndpoints()) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("snapshot after unlease: %v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A bridge whose commit fails is rolled back and never published.
func TestRemoteDeviceEndpointsFailedCommitNeverPublished(t *testing.T) {
	nodes := newTestCluster(t, "a", "b")
	a, b := nodes["a"], nodes["b"]
	b.vms.vms["vm-b"] = remotedev.BridgeVM{ID: "vm-b", InstanceID: "inst-1", IP: "127.0.0.1", Gateway: "127.0.0.1", Owner: "bob"}
	w := remotedev.NewEndpointWriter(t.TempDir(), nil)
	b.host.SetEndpointWriter(w)
	if _, err := w.Prepare("vm-b", "inst-1"); err != nil {
		t.Fatal(err)
	}
	// Ends the run before its directory is removed and the nodes close.
	t.Cleanup(func() { w.Remove("vm-b") })
	_, id := connectDevice(t, a, "SER-EP2")
	var mu sync.Mutex
	var leaseID string
	b.setIntercept(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/peer/remote-devices/bridges/") {
			mu.Lock()
			leaseID = strings.TrimPrefix(r.URL.Path, "/v1/peer/remote-devices/bridges/")
			mu.Unlock()
			http.Error(rw, "unavailable", http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	if code, l := doJSON(t, http.MethodPost, a.srv.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"vm_id": "vm-b", "ttl_sec": 60}); code == http.StatusOK {
		t.Fatalf("lease succeeded though its commit failed: %v", l)
	}
	mu.Lock()
	lid := leaseID
	mu.Unlock()
	if lid == "" {
		t.Fatal("no commit was sent")
	}
	// A rolled the lease back with a fenced delete: B tears the bridge down.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, ok := b.host.Get(lid); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("B bridge not torn down after a failed commit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s := readEndpoints(t, w, "vm-b"); s.GetRevision() != 1 || len(s.GetEndpoints()) != 0 {
		t.Fatalf("failed commit published: %v", s)
	}
	if _, _, ok := a.mgr.RemoteBindOf(lid); ok {
		t.Fatal("A kept the lease after its commit failed")
	}
}
