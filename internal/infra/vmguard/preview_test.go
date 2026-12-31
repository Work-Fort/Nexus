// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"net/http"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// A request forwarded to a preview endpoint needs vm:preview itself: a caller
// whose request was admitted as another path (GET /v1/peers/...) has no grant.
func TestPreviewRouteNeedsGrant(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["reader"], "capabilities": ["vm:read"]},
		{"principals": ["viewer"], "capabilities": ["vm:preview"], "vm_scope": {"tags": ["in"]}},
		{"principals": ["admin"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete, http.MethodOptions} {
		for _, path := range []string{"", "/", "/logs", "/a/exec", "/endpoints/x/metrics"} {
			route := ParseRoute(method, "/v1/vms/vm-1/endpoints/app/proxy"+path)
			for who, want := range map[string][2]bool{"reader": {false, false}, "viewer": {true, false}, "admin": {true, true}} {
				access, ok := route.Access(pe, auth.Principal{Subject: who, AuthMethod: "apikey"})
				if got := [2]bool{access.Allows("", []string{"in"}), access.Allows("", []string{"out"})}; !ok || got != want {
					t.Errorf("%s %s %q: allows in, out = %v (%v), want %v", who, method, path, got, ok, want)
				}
			}
			if !route.opaque || route.changes {
				t.Errorf("%s %q: opaque %v, changes %v", method, path, route.opaque, route.changes)
			}
		}
	}
}
