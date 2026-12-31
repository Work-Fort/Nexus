// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
)

// POST /v1/admin/reload applies a good config (engines, tools, accept_workers_from, here the
// live allowlist), answers 400 for a bad one and keeps the old config, and is admin-only.
func TestAdminReload(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}

	accept, err := domain.NewAllowlist([]string{"192.0.2.1"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engines := 1
	next := func(entries []string, bad bool) httpapi.ReloadFunc {
		return func(context.Context) (any, error) {
			if bad {
				return nil, errors.New("config: machine.kind must be local, ssh or fake")
			}
			l, err := domain.NewAllowlist(entries, nil, nil, nil)
			if err != nil {
				return nil, err
			}
			accept.Replace(l)
			engines++
			return map[string]any{"engines": engines, "tools": 2, "accept_workers_from": len(entries)}, nil
		}
	}
	var fn httpapi.ReloadFunc
	mux := http.NewServeMux()
	httpapi.RegisterAdminReload(mux, func(ctx context.Context) (any, error) { return fn(ctx) }, authority)
	keys := testKeys{"nxk_bg": "breakglass", "nxk_builder": "builder"}
	srv := httptest.NewServer(auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap}, mux))
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}

	if code, _ := c.do("nxk_builder", http.MethodPost, "/v1/admin/reload", "", ""); code != http.StatusForbidden {
		t.Fatalf("non-admin reload = %d, want 403", code)
	}
	ctx := context.Background()
	if ok, _ := accept.Allowed(ctx, mustAddr(t, "192.0.2.1")); !ok {
		t.Fatal("192.0.2.1 must start allowed")
	}

	fn = next([]string{"192.0.2.9"}, false)
	code, body := c.do("nxk_bg", http.MethodPost, "/v1/admin/reload", "", "")
	if code != http.StatusOK || body["engines"] != float64(2) || body["accept_workers_from"] != float64(1) {
		t.Fatalf("reload = %d %v", code, body)
	}
	if ok, _ := accept.Allowed(ctx, mustAddr(t, "192.0.2.9")); !ok {
		t.Error("the reloaded entry must be allowed at once")
	}
	if ok, _ := accept.Allowed(ctx, mustAddr(t, "192.0.2.1")); ok {
		t.Error("the removed entry must be refused at once")
	}

	fn = next([]string{"192.0.2.77"}, true)
	if code, _ := c.do("nxk_bg", http.MethodPost, "/v1/admin/reload", "", ""); code != http.StatusBadRequest {
		t.Fatalf("bad config reload = %d, want 400", code)
	}
	if ok, _ := accept.Allowed(ctx, mustAddr(t, "192.0.2.9")); !ok {
		t.Error("a refused reload must keep the live allowlist")
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// A reload is a routine node operation: node:operate and node:admin may reload, so may
// admins of either tier (policy:admin, policy:delegate, key:admin, admin:keys), others may not.
func TestAdminReloadNodeOperate(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	if err := holder.SetRevision(1, []byte(`{"nexus": [
		{"principals": ["kaz"], "capabilities": ["policy:admin"]},
		{"principals": ["opsbot"], "capabilities": ["policy:delegate"]},
		{"principals": ["keybot"], "capabilities": ["key:admin"]},
		{"principals": ["oldkeybot"], "capabilities": ["admin:keys"]},
		{"principals": ["operator"], "capabilities": ["node:operate"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["builder"], "capabilities": ["build:submit"]}
	]}`)); err != nil {
		t.Fatal(err)
	}
	authority := &auth.AdminAuthority{Policy: holder.Engine}
	mux := http.NewServeMux()
	httpapi.RegisterAdminReload(mux, func(context.Context) (any, error) { return map[string]any{"ok": true}, nil }, authority)
	keys := testKeys{"nxk_kaz": "kaz", "nxk_ops": "opsbot", "nxk_key": "keybot", "nxk_oldkey": "oldkeybot", "nxk_op": "operator", "nxk_admin": "admin", "nxk_builder": "builder"}
	srv := httptest.NewServer(auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true}, mux))
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}

	for key, want := range map[string]int{
		"nxk_kaz":     http.StatusOK,
		"nxk_op":      http.StatusOK,
		"nxk_admin":   http.StatusOK,
		"nxk_ops":     http.StatusOK,
		"nxk_key":     http.StatusOK,
		"nxk_oldkey":  http.StatusOK,
		"nxk_builder": http.StatusForbidden,
	} {
		if code, body := c.do(key, http.MethodPost, "/v1/admin/reload", "", ""); code != want {
			t.Errorf("%s reload = %d %v, want %d", key, code, body, want)
		}
	}
}
