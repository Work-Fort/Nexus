// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)


// A cordoned or tainted node answers POST /v1/vms and POST
// /v1/vms/{id}/start with 503 and says why.
func TestNodeScheduleRefusalIs503(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})
	health := app.NewHealthService()
	health.Start(context.Background())
	defer health.Stop()
	h := httpapi.NewHandler(svc, health)

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "before"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create before taint: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	peer := domain.EvictionPeer{Name: "n1", Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}}
	svc.SetNodeScheduleProvider(func() domain.EvictionPeer { return peer })

	rec = doRequest(h, "POST", "/v1/vms", map[string]any{"name": "refused"})
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "inference=true:NoSchedule") {
		t.Fatalf("create on tainted node: %d %s", rec.Code, rec.Body)
	}
	peer = domain.EvictionPeer{Name: "n1", Cordoned: true}
	rec = doRequest(h, "POST", "/v1/vms/"+created.ID+"/start", nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "cordoned") {
		t.Fatalf("start on cordoned node: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "POST", "/v1/vms", map[string]any{"name": "tolerant", "tags": []string{"tolerate-any"}})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cordon is not tolerable: %d %s", rec.Code, rec.Body)
	}
}

// A cordoned node still forwards a start of a VM that lives on an
// untainted peer: the peer decides, not the forwarding node.
func TestCordonedNodeForwardsStartToPeer(t *testing.T) {
	localSvc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	localSvc.SetNodeScheduleProvider(func() domain.EvictionPeer {
		return domain.EvictionPeer{Name: "node-a", Cordoned: true,
			Taints: []domain.EvictionTaint{{Key: "maint", Effect: "NoExecute"}}}
	})
	health := app.NewHealthService()
	defer health.Stop()

	var started bool
	remoteMux := http.NewServeMux()
	remoteMux.HandleFunc("POST /v1/vms/remote-vm/start", func(w http.ResponseWriter, r *http.Request) {
		started = true
		w.WriteHeader(http.StatusNoContent)
	})
	remote := httptest.NewServer(remoteMux)
	defer remote.Close()

	fwd := &stubForwarder{
		selfID:    "node-a",
		transport: remote.Client().Transport,
		resolveFn: func(_ context.Context, ref string) (string, error) {
			if ref == "remote-vm" {
				return remote.URL, nil
			}
			return "", nil
		},
	}
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, localSvc, health, fwd)
	front := httptest.NewServer(mux)
	defer front.Close()

	resp, err := front.Client().Post(front.URL+"/v1/vms/remote-vm/start", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || !started {
		t.Fatalf("forwarded start: status %d, peer started=%v", resp.StatusCode, started)
	}
}
