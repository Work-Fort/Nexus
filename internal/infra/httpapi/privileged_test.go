// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const privilegedPolicy = `{
	"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
	"nexus": [
		{"principals": ["plain", "full", "boxes"], "capabilities": ["vm:launch"]},
		{"principals": ["full"], "capabilities": ["vm:privileged"]},
		{"principals": ["boxes"], "capabilities": ["vm:privileged"], "vm_scope": {"tags": ["boxes"]}}
	]
}`

const kata = "io.containerd.kata.v2"

func TestPrivilegedOverHTTPAndMCP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		settings string // of the VM, after its name
		plain    int
		full     int
	}{
		{`"runtime":"io.containerd.kata.v2"`, 201, 201},
		{`"runtime":"io.containerd.kata.v2","nested_containers":true`, 403, 201},
		{`"runtime":"io.containerd.runc.v2","nested_containers":true`, 400, 400},
		{`"nested_containers":true`, 400, 400}, // the default here is not Kata
		{`"runtime":"io.containerd.kata.v2","template":"alpine-openrc"`, 201, 201},
		{`"runtime":"io.containerd.runc.v2","template":"alpine-openrc"`, 403, 201},
		{`"template":"alpine-openrc"`, 403, 201},
		{`"runtime":"io.containerd.kata.v2","template":"nope"`, 400, 400},
	} {
		for as, want := range map[string]int{"plain": tc.plain, "full": tc.full} {
			n := newScopeNode(t, privilegedPolicy, nil)
			code, out := request(t, n, as, "POST", "/v1/vms", `{"name":"web",`+tc.settings+`}`)
			if code != want {
				t.Errorf("%s creates %s: %d %s", as, tc.settings, code, out)
			}
			nested := strings.Contains(tc.settings, "nested")
			init := strings.Contains(tc.settings, "template")
			unknown := strings.Contains(tc.settings, "nope")
			if unknown && !strings.Contains(out, `unknown template \"nope\"`) {
				t.Errorf("%s creates %s: the answer does not name the template: %s", as, tc.settings, out)
			}
			if code == 201 {
				_, got := request(t, n, as, "GET", "/v1/vms/web", "")
				var vm struct {
					Nested *bool `json:"nested_containers"`
					Init   bool  `json:"init"`
				}
				if err := json.Unmarshal([]byte(got), &vm); err != nil || vm.Nested == nil || *vm.Nested != nested {
					t.Errorf("response does not show nested_containers = %v: %s", nested, got)
				}
				if vm.Init != init {
					t.Errorf("%s creates %s: init = %v", as, tc.settings, vm.Init)
				}
			}
			out = mcpCall(t, n, as, "tools/call", `{"name":"vm_create","arguments":{"name":"by-mcp",`+tc.settings+`}}`)
			made, err := n.store.GetByName(context.Background(), "by-mcp")
			if (err == nil) != (want == 201) || strings.Contains(out, "forbidden") != (want == 403) {
				t.Errorf("%s creates %s by MCP: %s", as, tc.settings, out)
			}
			if err == nil && made.Init != init {
				t.Errorf("%s creates %s by MCP: init = %v", as, tc.settings, made.Init)
			}
			if unknown && !strings.Contains(out, "unknown template") {
				t.Errorf("%s creates %s by MCP: %s", as, tc.settings, out)
			}
		}
	}
}

// The VM's host takes a forwarded request for this host's own, so the caller
// has to be checked before.
func TestPrivilegedOnForwardedRequests(t *testing.T) {
	t.Parallel()
	for _, r := range []scopeRoute{
		{method: "PUT", path: "/v1/vms/box/image", body: `{"image":"other"}`},
		{method: "POST", path: "/v1/vms/box/migrate", body: `{"target_node":"nowhere"}`},
		{method: "POST", path: "/v1/vms/box/snapshots/s/clone", body: `{"name":"copy"}`, cloned: true},
		{method: "POST", path: "/v1/vms/box/start", running: true},
	} {
		for name, vm := range map[string]domain.CreateVMParams{
			"nested": {Runtime: kata, NestedContainers: true},
			"init":   {Runtime: "io.containerd.runc.v2"},
			"plain":  {Runtime: "io.containerd.runc.v2"},
		} {
			for _, as := range []string{"plain", "boxes", "full"} {
				host := newScopeNode(t, "", nil)
				vm.Name, vm.Owner, vm.Tags = "box", "someone", []string{"boxes"}
				made, err := host.svc.CreateVM(context.Background(), vm)
				if err != nil {
					t.Fatal(err)
				}
				if name == "init" {
					// This host's fake runtime can't detect a distribution.
					if err := host.store.Delete(context.Background(), made.ID); err != nil {
						t.Fatal(err)
					}
					made.Init = true
					if err := host.store.Create(context.Background(), made); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := host.svc.CreateSnapshot(context.Background(), made.ID, "s"); err != nil {
					t.Fatal(err)
				}
				front := newScopeNode(t, privilegedPolicy, peerAt(host))
				code, out := request(t, front, as, r.method, r.path, r.body)
				allowed := name == "plain" || r.running || as == "full" || (as == "boxes" && !r.cloned)
				if (code != http.StatusForbidden) != allowed {
					t.Errorf("%s: %s %s as %s: %d %s", name, r.method, r.path, as, code, out)
				}
			}
		}
	}
}

// A host whose answer can't be read gets no request that depends on it.
func TestPrivilegedRefusedWhenVMUnreadable(t *testing.T) {
	t.Parallel()
	var acted []string
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			acted = append(acted, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x1"}`)
	}))
	defer peer.Close()
	front := newScopeNode(t, privilegedPolicy, peerAt(&scopeNode{srv: peer}))
	if code, out := request(t, front, "plain", "PUT", "/v1/vms/far/image", `{"image":"x"}`); code != http.StatusBadGateway || len(acted) != 0 {
		t.Errorf("%d %s, forwarded %v", code, out, acted)
	}
}
