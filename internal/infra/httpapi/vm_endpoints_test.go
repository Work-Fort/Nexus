// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestPromSDTargets(t *testing.T) {
	metrics := domain.VMEndpoint{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}}
	ui := domain.VMEndpoint{Name: "ui", Port: 8080, Protocol: "http", Roles: []string{"ui"}}
	vms := []*domain.VM{
		{ID: "vm-run", Name: "run", NodeID: "n1", State: domain.VMStateRunning, ProjectID: "prj_1",
			Labels: map[string]string{"example.org/team": "build"}, Endpoints: []domain.VMEndpoint{metrics, ui}},
		{ID: "vm-stopped", Name: "stopped", State: domain.VMStateStopped, Endpoints: []domain.VMEndpoint{metrics}},
		{ID: "vm-ui", Name: "uionly", State: domain.VMStateRunning, Endpoints: []domain.VMEndpoint{ui}},
		{ID: "vm-none", Name: "none", State: domain.VMStateRunning},
	}
	got := promSDTargets(vms, "node.example:8443")
	if len(got) != 1 {
		t.Fatalf("targets %+v, want one (running and opted in)", got)
	}
	g := got[0]
	if len(g.Targets) != 1 || g.Targets[0] != "node.example:8443" {
		t.Fatalf("targets %v", g.Targets)
	}
	want := map[string]string{
		"__meta_nexus_project_id":                "prj_1",
		"__meta_nexus_vm_id":                     "vm-run",
		"__meta_nexus_vm_name":                   "run",
		"__meta_nexus_endpoint_name":             "metrics",
		"__meta_nexus_node_id":                   "n1",
		"__meta_nexus_vm_label_example_org_team": "build",
		"__metrics_path__":                       "/v1/vms/vm-run/endpoints/metrics/metrics",
	}
	for k, v := range want {
		if g.Labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, g.Labels[k], v)
		}
	}
	if empty := promSDTargets(nil, "x:1"); empty == nil || len(empty) != 0 {
		t.Fatalf("no VMs: %#v, want empty list", empty)
	}
}

func TestForwardMetrics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/custom":
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte("up 1\n"))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("a", metricsBodyLimit+1)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	ep := domain.VMEndpoint{Name: "m", Port: port, Protocol: "http", Roles: []string{"metrics"}, Path: "/custom"}
	status, hdr, body, err := forwardMetrics(context.Background(), host, ep, "")
	if err != nil || status != 200 || string(body) != "up 1\n" || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") {
		t.Fatalf("status %d body %q err %v", status, body, err)
	}
	ep.Path = "/big"
	if _, _, _, err := forwardMetrics(context.Background(), host, ep, ""); !errors.Is(err, errMetricsTooLarge) {
		t.Fatalf("big body: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ep.Path = "/custom"
	if _, _, _, err := forwardMetrics(ctx, host, ep, ""); err == nil {
		t.Fatal("cancelled context: no error")
	}
}
