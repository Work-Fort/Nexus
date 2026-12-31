// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"net/http"
	"testing"
)

// node:operate allows the routine node operations (restart, reload, cordon, drain) and nothing
// else node:admin guards; node:admin keeps every route.
func TestNodeOperateRoutes(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["operator"], "capabilities": ["node:operate"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["keyadmin"], "capabilities": ["key:admin"]},
		{"principals": ["builder"], "capabilities": ["build:submit"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	operate := []string{"/v1/daemon/restart", "/v1/admin/reload", "/v1/node/cordon", "/v1/node/drain"}
	adminOnly := []struct{ method, path string }{
		{http.MethodPost, "/v1/daemon/stop"},
		{http.MethodPut, "/v1/config/engines/e1"},
		{http.MethodPost, "/v1/config/tools"},
		{http.MethodDelete, "/v1/config/engines/e1"},
		{http.MethodPost, "/v1/node/taints"},
		{http.MethodPost, "/v1/node/evacuate"},
		{http.MethodPost, "/v1/node/lend"},
		{http.MethodPost, "/v1/node/reclaim"},
		{http.MethodPost, "/v1/node/link-mode"},
		{http.MethodPost, "/v1/rdma/gangs"},
		{http.MethodPost, "/v1/storage/nfs/mount"},
		{http.MethodPost, "/v1/cluster/members"},
		{http.MethodGet, "/v1/admin/webhooks"},
		{http.MethodPost, "/v1/admin/webhooks"},
		// lookalikes of the operate routes
		{http.MethodPost, "/v1/node/cordon/x"},
		{http.MethodPost, "/v1/daemon/restartx"},
	}
	who := func(s string) Principal { return Principal{Subject: s, AuthMethod: "apikey"} }

	for _, path := range operate {
		for _, s := range []string{"operator", "admin"} {
			if ok, why := pe.Evaluate(who(s), http.MethodPost, path); !ok {
				t.Errorf("%s POST %s refused: %s", s, path, why)
			}
		}
		if ok, _ := pe.Evaluate(who("builder"), http.MethodPost, path); ok {
			t.Errorf("builder POST %s allowed", path)
		}
	}
	// admins of either tier may reload, and only that
	for _, path := range operate {
		if ok, _ := pe.Evaluate(who("keyadmin"), http.MethodPost, path); ok != (path == "/v1/admin/reload") {
			t.Errorf("keyadmin POST %s allowed = %v", path, ok)
		}
	}
	// a node:operate route under another method stays node:admin
	if ok, _ := pe.Evaluate(who("operator"), http.MethodDelete, "/v1/node/cordon"); ok {
		t.Error("operator DELETE /v1/node/cordon allowed")
	}
	for _, tc := range adminOnly {
		if ok, _ := pe.Evaluate(who("operator"), tc.method, tc.path); ok {
			t.Errorf("operator %s %s allowed", tc.method, tc.path)
		}
		if ok, why := pe.Evaluate(who("admin"), tc.method, tc.path); !ok {
			t.Errorf("admin %s %s refused: %s", tc.method, tc.path, why)
		}
	}
}
