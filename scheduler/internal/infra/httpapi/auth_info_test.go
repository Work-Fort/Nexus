// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

const authInfoPolicy = `{
	"groups": {"root": ["kaz"], "snapadmin": ["backupbot"], "agents": ["builder"]},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:snapadmin"], "capabilities": ["drive:snapshot-admin"], "vm_scope": {"tags": ["agent-state"]}},
		{"principals": ["group:agents"], "capabilities": ["drive:create"], "vm_scope": {"owner": "self"}},
	],
}`

func TestAuthMeSnapshotAdmin(t *testing.T) {
	engine, err := auth.ParsePolicy([]byte(authInfoPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		policy *auth.PolicyEngine
		who    string
		want   bool
	}{
		{"no policy", nil, "", true},
		{"root", engine, "kaz", true},
		{"scoped snapshot admin", engine, "backupbot", true},
		{"agent", engine, "builder", false},
	} {
		mux := http.NewServeMux()
		RegisterAuthInfo(mux, func() *auth.PolicyEngine { return tt.policy })
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		if tt.who != "" {
			req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Subject: tt.who, AuthMethod: "apikey"}))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var resp AuthMeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: %v (%s)", tt.name, err, rec.Body)
		}
		if resp.CanSnapshotAdmin != tt.want {
			t.Errorf("%s: can_snapshot_admin = %v, want %v", tt.name, resp.CanSnapshotAdmin, tt.want)
		}
	}
}

// Only an operator ("*" or node:admin) may reassign a VM's owner: neither launching VMs nor
// issuing API keys (is_admin) is enough.
func TestAuthMeSetVMOwner(t *testing.T) {
	engine, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["root"], "capabilities": ["*"]},
			{"principals": ["operator"], "capabilities": ["node:admin"]},
			{"principals": ["keys"], "capabilities": ["key:admin"]},
			{"principals": ["builder"], "capabilities": ["vm:launch", "vm:delete"]},
		],
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		policy *auth.PolicyEngine
		who    string
		want   bool
	}{
		{"no policy", nil, "", true},
		{"no caller", engine, "", false},
		{"root", engine, "root", true},
		{"operator", engine, "operator", true},
		{"key admin", engine, "keys", false},
		{"launcher", engine, "builder", false},
	} {
		mux := http.NewServeMux()
		RegisterAuthInfo(mux, func() *auth.PolicyEngine { return tt.policy })
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		if tt.who != "" {
			req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Subject: tt.who, AuthMethod: "apikey"}))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var resp AuthMeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: %v (%s)", tt.name, err, rec.Body)
		}
		if resp.CanSetVMOwner != tt.want {
			t.Errorf("%s: can_set_vm_owner = %v, want %v", tt.name, resp.CanSetVMOwner, tt.want)
		}
	}
}
