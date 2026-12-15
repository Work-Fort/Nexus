// SPDX-License-Identifier: Apache-2.0
package vmmetrics_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/vmmetrics"
)

type source struct {
	vms    []*domain.VM
	counts map[string]app.RestartCounts
	err    error
}

func (s source) ListVMs(context.Context, domain.VMFilter) ([]*domain.VM, error) { return s.vms, s.err }
func (s source) VMRestartCounts(id string) app.RestartCounts                    { return s.counts[id] }

func TestCollector(t *testing.T) {
	check := &domain.HealthCheck{Command: []string{"true"}}
	src := source{
		vms: []*domain.VM{
			{ID: "1", Name: "plain", State: domain.VMStateRunning},
			{ID: "2", Name: "bad", State: domain.VMStateRunning, HealthCheck: check,
				Health: domain.HealthStatus{State: domain.HealthStateUnhealthy, GaveUp: true}},
			{ID: "3", Name: "off", State: domain.VMStateStopped, HealthCheck: check,
				RestartPolicy: domain.RestartPolicyAlways, RestartMaxTries: 2, RestartGaveUp: true},
		},
		counts: map[string]app.RestartCounts{"2": {Health: 3}, "3": {Exit: 2}},
	}
	lines := []string{
		`nexus_vm_gave_up{cause="health",vm="bad",vm_id="2"} 1`,
		`nexus_vm_gave_up{cause="health",vm="off",vm_id="3"} 0`,
		`nexus_vm_gave_up{cause="exits",vm="off",vm_id="3"} 1`,
		`nexus_vm_health{state="unhealthy",vm="bad",vm_id="2"} 1`,
		`nexus_vm_restarts_total{cause="health",vm="bad",vm_id="2"} 3`,
		`nexus_vm_restarts_total{cause="health",vm="off",vm_id="3"} 0`,
		`nexus_vm_restarts_total{cause="exits",vm="off",vm_id="3"} 2`,
	}
	out := scrape(t, src)
	if n := strings.Count(out, "\nnexus_vm_"); n != len(lines) {
		t.Errorf("%d series, want %d", n, len(lines))
	}
	for _, l := range lines {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %s in\n%s", l, out)
		}
	}
	if out := scrape(t, source{err: errors.New("down")}); strings.Contains(out, "nexus_vm_") {
		t.Errorf("series without a store: %s", out)
	}
}

func scrape(t *testing.T, src source) string {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(vmmetrics.New(src)); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape = %d %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}
