// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// Over HTTP, a delegated admin (opsbot) does everything a super-admin does except grant, change
// or revoke super-admin rights.
func TestAdminVsSuperAdminBoundary(t *testing.T) {
	const js = "application/json"
	const put, rollback, keys = "/v1/admin/policy", "/v1/admin/policy/rollback", "/v1/admin/keys"
	shared := httpapi.SharedPolicyPath
	want := func(t *testing.T, what string, got, code int, body map[string]any) {
		t.Helper()
		if got != code {
			t.Fatalf("%s = %d %v, want %d", what, got, body, code)
		}
	}

	t.Run("policy", func(t *testing.T) {
		e := newSharedEnv(t)
		code, body := e.c.do("nxk_bg", http.MethodPut, put, js, putEnvelope(adminTestPolicy, nil))
		want(t, "seed", code, http.StatusCreated, body)

		// revision 2: everything but "*" and policy:admin, unscoped, to the agents and itself
		granted := ""
		for _, c := range auth.KnownCapabilities() {
			if !auth.IsProtectedCapability(c) {
				granted += fmt.Sprintf("%q, ", c)
			}
		}
		grant := strings.Replace(adminTestPolicy, `{"principals": ["group:agents"]`,
			`{"principals": ["group:agents", "opsbot"], "capabilities": [`+granted+`], "limits": {"allow_root": true}}, {"principals": ["group:agents"]`, 1)
		code, body = e.c.do("nxk_ops", http.MethodPut, put, js, putEnvelope(grant, nil))
		want(t, "delegated grant of every other capability", code, http.StatusCreated, body)

		// it holds node:admin and the rest now, and still not super-admin rights
		escalate := strings.Replace(grant, `"root": ["kaz"]`, `"root": ["kaz", "opsbot"]`, 1)
		code, body = e.c.do("nxk_ops", http.MethodPut, put, js, putEnvelope(escalate, nil))
		want(t, "delegated escalation", code, http.StatusForbidden, body)

		code, body = e.c.do("nxk_ops", http.MethodPost, rollback, js, `{"revision":1}`)
		want(t, "delegated rollback", code, http.StatusCreated, body)
		code, body = e.c.do("nxk_ops", http.MethodPost, shared+"/rollback", js, `{"revision": "2"}`)
		want(t, "delegated shared rollback", code, http.StatusOK, body)

		// revision 5 changes who is super-admin: rolling back across it is refused both ways
		code, body = e.c.do("nxk_kaz", http.MethodPut, put, js, putEnvelope(strings.Replace(grant, `"root": ["kaz"]`, `"root": ["kaz", "root2"]`, 1), nil))
		want(t, "super-admin change", code, http.StatusCreated, body)
		code, body = e.c.do("nxk_ops", http.MethodPost, rollback, js, `{"revision":4}`)
		want(t, "delegated rollback revoking a super-admin", code, http.StatusForbidden, body)
		code, body = e.c.do("nxk_ops", http.MethodPost, shared+"/rollback", js, `{"revision": "4"}`)
		want(t, "delegated shared rollback revoking a super-admin", code, http.StatusForbidden, body)
		code, body = e.c.do("nxk_kaz", http.MethodPost, rollback, js, `{"revision":4}`)
		want(t, "super-admin rollback", code, http.StatusCreated, body)
		code, body = e.c.do("nxk_ops", http.MethodPost, shared+"/rollback", js, `{"revision": "5"}`)
		want(t, "delegated shared rollback granting super-admin", code, http.StatusForbidden, body)
	})

	t.Run("keys", func(t *testing.T) {
		e := newSharedEnv(t)
		rules, holders := "", map[string]string{"builder": "vm:launch", "opsbot": "policy:delegate", "stranger": "nothing"}
		for i, c := range auth.KnownCapabilities() {
			if auth.IsProtectedCapability(c) {
				continue
			}
			id := fmt.Sprintf("holder%d", i)
			holders[id] = c
			rules += fmt.Sprintf(`{"principals": [%q], "capabilities": [%q]}, `, id, c)
		}
		rules += `{"principals": ["root2"], "capabilities": ["policy:admin"]}, `
		policy := strings.Replace(adminTestPolicy, `{"principals": ["group:agents"]`, rules+`{"principals": ["group:agents"]`, 1)
		code, body := e.c.do("nxk_bg", http.MethodPut, put, js, putEnvelope(policy, nil))
		want(t, "seed", code, http.StatusCreated, body)

		n := 0
		register := func(id string) string {
			n++
			return fmt.Sprintf(`{"identity":%q,"sha256":"%012x%052x"}`, id, n, n)
		}
		for id, c := range holders {
			for path, payload := range map[string]string{keys: fmt.Sprintf(`{"identity":%q}`, id), keys + "/register": register(id)} {
				code, body := e.c.do("nxk_ops", http.MethodPost, path, js, payload)
				want(t, "delegated POST "+path+" for a holder of "+c, code, http.StatusCreated, body)
				keyID, _ := body["id"].(string)
				code, body = e.c.do("nxk_ops", http.MethodDelete, keys+"/"+keyID, "", "")
				want(t, "delegated revoke for a holder of "+c, code, http.StatusOK, body)
			}
		}
		for _, id := range []string{"kaz", "root2", "breakglass", " kaz "} {
			payload := fmt.Sprintf(`{"identity":%q}`, id)
			code, body := e.c.do("nxk_ops", http.MethodPost, keys, js, payload)
			want(t, "delegated key for super-admin "+id, code, http.StatusForbidden, body)
			code, body = e.c.do("nxk_ops", http.MethodPost, keys+"/register", js, register(id))
			want(t, "delegated register for super-admin "+id, code, http.StatusForbidden, body)
			code, body = e.c.do("nxk_kaz", http.MethodPost, keys, js, payload)
			want(t, "super-admin key for "+id, code, http.StatusCreated, body)
			keyID, _ := body["id"].(string)
			code, body = e.c.do("nxk_ops", http.MethodDelete, keys+"/"+keyID, "", "")
			want(t, "delegated revoke for super-admin "+id, code, http.StatusForbidden, body)
		}
	})
}

// While only the deprecated policy file is in force, the first stored revision replaces it: a
// delegated admin named there may seed one that keeps its super-admins, not one without them.
func TestAdminPolicy_DelegatedSeedOverLegacyPolicy(t *testing.T) {
	legacy, err := auth.ParsePolicy([]byte(adminTestPolicy))
	if err != nil {
		t.Fatal(err)
	}
	holder := &auth.StorePolicyHolder{Legacy: func() *auth.PolicyEngine { return legacy }}
	svc := newPolicyService(t, nil, holder, nil)
	seed := func(raw string) error {
		_, err := svc.SetPolicy(context.Background(), service.PolicyWrite{RawPolicy: raw, Tier: auth.TierDelegated, Actor: "opsbot"})
		return err
	}
	if err := seed(strings.Replace(adminTestPolicy, `{"principals": ["group:root"], "capabilities": ["*"]},`, ``, 1)); err == nil {
		t.Fatal("a delegated admin dropped the legacy policy's super-admins")
	}
	if err := seed(strings.Replace(adminTestPolicy, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)); err != nil {
		t.Fatalf("delegated seed keeping the super-admins: %v", err)
	}
	if holder.LegacyPolicy() != nil {
		t.Error("the legacy policy still counts after the first revision")
	}
}

// Over HTTP, a rule granting only policy:delegate opens every route that needs another
// capability, without naming it, and one granting only policy:admin is a super-admin's.
func TestAdminTierAutoAuthorizesAllNonSuperAdminCapabilities(t *testing.T) {
	const js, future = "application/json", "future:new_capability"
	const policy = `{"nexus": [
		{"principals": ["kaz"], "capabilities": ["*"]},
		{"principals": ["root2"], "capabilities": ["policy:admin"]},
		{"principals": ["opsbot"], "capabilities": ["policy:delegate"]},
		{"principals": ["builder"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}}]}`
	holder := &auth.StorePolicyHolder{}
	svc := newPolicyService(t, nil, holder, nil)
	if _, err := svc.SetPolicy(context.Background(), service.PolicyWrite{RawPolicy: policy, Tier: auth.TierSuper, Actor: "kaz"}); err != nil {
		t.Fatal(err)
	}
	authority := &auth.AdminAuthority{Policy: holder.Engine}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	httpapi.RegisterAdminReload(mux, func(context.Context) (any, error) { return map[string]any{"ok": true}, nil }, authority)
	routes := []string{"GET /v1/config", "PUT /v1/config/builds", "POST /v1/vms", "DELETE /v1/vms/x", "POST /v1/drives",
		"DELETE /v1/drive-snapshots/x", "GET /v1/admin/webhooks", "POST /v1/admin/webhooks", "POST /v1/images/import", "POST /v1/future/route"}
	keys := testKeys{"nxk_kaz": "kaz", "nxk_root2": "root2", "nxk_ops": "opsbot", "nxk_builder": "builder"}
	srv := httptest.NewServer(auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true}, mux))
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}

	for _, key := range []string{"nxk_ops", "nxk_root2"} {
		for _, r := range routes {
			method, path, _ := strings.Cut(r, " ")
			// past the capability check; what the handler, if any, makes of an empty body doesn't matter
			if code, body := c.do(key, method, path, "", ""); code == http.StatusForbidden || code == http.StatusUnauthorized {
				t.Errorf("%s %s = %d %v, want it authorized", key, r, code, body)
			}
		}
		if code, body := c.do(key, http.MethodPost, "/v1/admin/reload", "", ""); code != http.StatusOK {
			t.Errorf("%s reload = %d %v, want 200", key, code, body)
		}
	}
	for _, r := range routes {
		method, path, _ := strings.Cut(r, " ")
		if code, _ := c.do("nxk_builder", method, path, "", ""); code != http.StatusForbidden && r != "POST /v1/vms" {
			t.Errorf("ordinary caller's %s = %d, want 403", r, code)
		}
	}

	allowed := func(who, perm string) bool {
		t.Helper()
		code, body := c.do("nxk_ops", http.MethodPost, httpapi.SharedPolicyPath+"/eval", js, fmt.Sprintf(`{"principal": %q, "permission": %q}`, who, perm))
		decisions, _ := body["decisions"].([]any)
		if code != http.StatusOK || len(decisions) != 1 {
			t.Fatalf("eval %s %s = %d %v", who, perm, code, body)
		}
		ok, _ := decisions[0].(map[string]any)["allowed"].(bool)
		return ok
	}
	for _, perm := range append(auth.KnownCapabilities(), future) {
		if got, want := allowed("opsbot", perm), !auth.IsProtectedCapability(perm); got != want {
			t.Errorf("eval policy:delegate for %s = %v, want %v", perm, got, want)
		}
		if !allowed("root2", perm) {
			t.Errorf("eval policy:admin for %s is denied", perm)
		}
	}

	// super-admin rights stay out of a delegated admin's reach
	for name, edit := range map[string][2]string{
		"rule":      {`["policy:admin"]`, `["policy:admin", "vm:read"]`},
		"principal": {`["root2"]`, `["root2", "opsbot"]`},
		"own rule":  {`["policy:delegate"]`, `["policy:admin"]`},
		"group":     {`{"nexus"`, `{"groups": {"root2": ["opsbot"]}, "nexus"`},
	} {
		changed := strings.Replace(policy, edit[0], edit[1], 1)
		if changed == policy {
			t.Fatalf("%s: the edit changed nothing", name)
		}
		if code, body := c.do("nxk_ops", http.MethodPut, "/v1/admin/policy", js, putEnvelope(changed, nil)); code != http.StatusForbidden {
			t.Errorf("delegated change of a super-admin %s = %d %v, want 403", name, code, body)
		}
	}
	for _, id := range []string{"kaz", "root2"} {
		payload := fmt.Sprintf(`{"identity":%q}`, id)
		if code, body := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, payload); code != http.StatusForbidden {
			t.Errorf("delegated key for super-admin %s = %d %v, want 403", id, code, body)
		}
		code, body := c.do("nxk_root2", http.MethodPost, "/v1/admin/keys", js, payload)
		if code != http.StatusCreated {
			t.Fatalf("super-admin key for %s = %d %v, want 201", id, code, body)
		}
		if code, body := c.do("nxk_ops", http.MethodDelete, "/v1/admin/keys/"+body["id"].(string), "", ""); code != http.StatusForbidden {
			t.Errorf("delegated revoke for super-admin %s = %d %v, want 403", id, code, body)
		}
	}
}
