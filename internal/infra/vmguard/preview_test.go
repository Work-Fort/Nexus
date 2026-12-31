// SPDX-License-Identifier: Apache-2.0
package vmguard

import (
	"net/http"
	"net/http/httptest"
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

// The peer takes a forwarded request as this host's own, so a person is refused
// here, whatever they are granted and also when no policy is set.
func TestPreviewRouteRefusesPeople(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["oidc:root", "root"], "capabilities": ["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1/vms/vm-1/endpoints/app/proxy/"
	for name, policy := range map[string]*auth.PolicyEngine{"policy": pe, "no policy": nil} {
		for method, refused := range map[string]bool{"oidc": true, "mtls": false, "apikey": false, "peer_token": false} {
			p := auth.Principal{Subject: "root", AuthMethod: method}
			for _, dest := range []string{"", "document"} {
				r := httptest.NewRequest(http.MethodGet, path, nil)
				if dest != "" {
					r.Header.Set("Sec-Fetch-Dest", dest)
				}
				_, refusal := Authorize(r, Caller{Principal: p, Policy: policy}, Peer{}, path)
				if got := refusal != nil && refusal.Status == http.StatusForbidden; got != refused || (refusal != nil) != refused {
					t.Errorf("%s, %s, Sec-Fetch-Dest %q: refusal %+v, want refused %v", name, method, dest, refusal, refused)
				}
			}
			access, _ := ParseRoute(http.MethodGet, path).Access(policy, p)
			if access.All() == refused {
				t.Errorf("%s, %s: access to all VMs = %v", name, method, access.All())
			}
		}
	}
}
