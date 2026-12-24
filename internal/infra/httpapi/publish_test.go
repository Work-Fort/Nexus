// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

type okPublisher struct{ rules []domain.PublishRule }

func (p *okPublisher) SyncNetworks(context.Context, []*domain.VirtualNetwork, []*domain.VM, []string) error {
	return nil
}
func (p *okPublisher) Teardown(context.Context) error { return nil }
func (p *okPublisher) SetPublishedPorts(_ context.Context, r []domain.PublishRule, _ []string) error {
	p.rules = r
	return nil
}

func TestNodePublishRoutes(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithFirewall(&okPublisher{}), app.WithPublishStore(store))
	svc.SetAdvertisedAddress("192.0.2.10:8377")
	health := app.NewHealthService()
	health.Start(context.Background())
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)

	rec := doRequest(mux, http.MethodPut, "/v1/node/publish", map[string]any{
		"addresses": []string{"192.0.2.10"}, "port_min": 30000, "port_max": 30010, "allowed_sources": []string{"198.51.100.7"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"port_min":30000`) {
		t.Fatalf("PUT = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRequest(mux, http.MethodPut, "/v1/node/publish", map[string]any{
		"addresses": []string{"192.0.2.99"}, "port_min": 30000, "port_max": 30010,
	})
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT with the advertised address missing = %d: %s", rec.Code, rec.Body.String())
	}
	// Empty settings stop publishing.
	rec = doRequest(mux, http.MethodPut, "/v1/node/publish", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT {} = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRequest(mux, http.MethodGet, "/v1/node/publish", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ports":[]`) {
		t.Fatalf("GET = %d: %s", rec.Code, rec.Body.String())
	}
}
