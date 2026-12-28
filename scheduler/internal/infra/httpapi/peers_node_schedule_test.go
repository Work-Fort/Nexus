// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	vmhttp "github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// A cordoned, tainted node refuses its own POST /v1/vms with 503, yet still
// forwards POST /v1/peers/{peer}/v1/vms to an untainted peer.
func TestCordonedNodeStillForwardsVMCreateToPeer(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := app.NewVMService(store, nil, &cni.NoopNetwork{})
	svc.SetNodeScheduleProvider(func() domain.EvictionPeer {
		return domain.EvictionPeer{Name: "head", Cordoned: true,
			Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}}
	})
	health := app.NewHealthService()
	health.Start(context.Background())
	t.Cleanup(health.Stop)

	peer, seen := peerDaemon(t, "periph")
	mux := http.NewServeMux()
	vmhttp.RegisterVMRoutes(mux, svc, health)
	RegisterPeers(mux, []Peer{{Name: "periph", URL: peer.URL}}, true, nil, "head")
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)

	resp, err := http.Post(front.URL+"/v1/vms", "application/json", strings.NewReader(`{"name":"refused"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	code, body := resp.StatusCode, string(b)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "cordoned") {
		t.Fatalf("local create on cordoned node: %d %s", code, body)
	}
	code, _ = get(t, "POST", front.URL+"/v1/peers/periph/v1/vms", nil)
	if code != http.StatusOK {
		t.Fatalf("forwarded create: %d", code)
	}
	if last := (*seen)[len(*seen)-1]; !strings.HasPrefix(last, "POST /v1/vms") {
		t.Fatalf("the peer saw %q", last)
	}
}
