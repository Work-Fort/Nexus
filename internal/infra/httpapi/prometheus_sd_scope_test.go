// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const metricsScopePolicy = `{
	"nexus": [
		{"principals": ["scraper"], "capabilities": ["vm:metrics"], "limits": {}, "vm_scope": {"tags": ["agent"]}},
		{"principals": ["allscraper"], "capabilities": ["vm:metrics"], "limits": {}},
		{"principals": ["root"], "capabilities": ["*"], "limits": {}}
	]
}`

type sdGroup struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

func sdTargets(t *testing.T, n *scopeNode, as string) (vmIDs, targets []string) {
	t.Helper()
	status, body := request(t, n, as, http.MethodGet, "/v1/sd/prometheus", "")
	if status != http.StatusOK {
		t.Fatalf("%s: GET /v1/sd/prometheus = %d %s", as, status, body)
	}
	var groups []sdGroup
	if err := json.Unmarshal([]byte(body), &groups); err != nil {
		t.Fatalf("%s: decode %q: %v", as, body, err)
	}
	for _, g := range groups {
		vmIDs = append(vmIDs, g.Labels["__meta_nexus_vm_id"])
		targets = append(targets, g.Targets...)
	}
	slices.Sort(vmIDs)
	return vmIDs, targets
}

func addMetricsVM(t *testing.T, n *scopeNode, name string, tags ...string) *domain.VM {
	t.Helper()
	ctx := context.Background()
	vm, err := n.svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Owner: "someone", Tags: tags, RootSize: 1 << 30,
		Endpoints: []domain.VMEndpoint{{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	return vm
}

// A scoped scraper discovers only the VMs its vm:metrics rule covers, and a
// scrape of any other VM is refused; unscoped vm:metrics and node:admin see
// every VM.
func TestPrometheusSDFollowsVMScope(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, metricsScopePolicy, nil)
	inScope := addMetricsVM(t, n, "in-scope", "agent")
	outScope := addMetricsVM(t, n, "out-of-scope", "web")
	all := []string{inScope.ID, outScope.ID}
	slices.Sort(all)

	if ids, _ := sdTargets(t, n, "scraper"); !slices.Equal(ids, []string{inScope.ID}) {
		t.Errorf("scoped scraper discovers %v, want only %s", ids, inScope.ID)
	}
	for _, as := range []string{"allscraper", "root"} {
		if ids, _ := sdTargets(t, n, as); !slices.Equal(ids, all) {
			t.Errorf("%s discovers %v, want %v", as, ids, all)
		}
	}

	path := func(vm *domain.VM) string {
		return "/v1/vms/" + url.PathEscape(vm.ID) + "/endpoints/metrics/metrics"
	}
	if status, body := request(t, n, "scraper", http.MethodGet, path(outScope), ""); status != http.StatusForbidden {
		t.Errorf("scoped scrape of an out-of-scope VM = %d %s, want 403", status, body)
	}
	// In scope, the scrape gets past the scope check (the mock VM has no
	// reachable address, so the forward itself fails).
	if status, body := request(t, n, "scraper", http.MethodGet, path(inScope), ""); status == http.StatusForbidden {
		t.Errorf("scoped scrape of an in-scope VM refused: %s", body)
	}
}

// Targets name the advertised address when one is set, else the address the
// request reached.
func TestPrometheusSDUsesAdvertisedAddress(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, "", nil)
	addMetricsVM(t, n, "vm")
	host := n.srv.Listener.Addr().String()
	if _, targets := sdTargets(t, n, ""); !slices.Equal(targets, []string{host}) {
		t.Errorf("without advertise_address: targets %v, want the request's host %s", targets, host)
	}
	n.svc.SetAdvertisedAddress("node-a.example.net:8443")
	if _, targets := sdTargets(t, n, ""); !slices.Equal(targets, []string{"node-a.example.net:8443"}) {
		t.Errorf("with advertise_address: targets %v", targets)
	}
	n.svc.SetAdvertisedAddress("")
	if _, targets := sdTargets(t, n, ""); !slices.Equal(targets, []string{host}) {
		t.Errorf("unset again: targets %v, want %s", targets, host)
	}
}
