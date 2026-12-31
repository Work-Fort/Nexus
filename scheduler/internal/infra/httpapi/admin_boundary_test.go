// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"fmt"
	"net/http"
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
