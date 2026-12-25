// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
)

const sharedTestPolicy = `{
	"groups": {"root": ["kaz"], "ops": ["opsbot"], "agents": ["builder"], "crew": ["worker"]},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate", "key:admin"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},
		{"principals": ["group:crew"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 2}},
	],
}`

func sharedPut(raw string, base int64) string {
	b, _ := json.Marshal(map[string]any{"draft": map[string]any{"hujson": raw}, "base_revision": base})
	return string(b)
}

func TestSharedPolicy_DelegatedDiffChecksAndContract(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	keys := testKeys{"nxk_bg": "breakglass", "nxk_kaz": "kaz", "nxk_ops": "opsbot", "nxk_builder": "builder"}
	h := auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}
	const js = "application/json"
	base := httpapi.SharedPolicyPath

	// empty store: revision 0, seeding with base_revision 0
	if code, body := c.do("nxk_bg", http.MethodGet, base, "", ""); code != http.StatusOK || body["snapshot"] == nil {
		t.Fatalf("GET empty = %d %v", code, body)
	}
	if code, body := c.do("nxk_bg", http.MethodPut, base, js, sharedPut(sharedTestPolicy, 0)); code != http.StatusOK || body["saved"] != true {
		t.Fatalf("seed = %d %v", code, body)
	}
	code, body := c.do("nxk_ops", http.MethodGet, base, "", "")
	snap, _ := body["snapshot"].(map[string]any)
	if code != http.StatusOK || snap["hujson"] != sharedTestPolicy || snap["policy"] == nil {
		t.Fatalf("GET = %d %v", code, body)
	}
	if code, _ := c.do("nxk_builder", http.MethodGet, base, "", ""); code != http.StatusForbidden {
		t.Fatalf("non-admin GET = %d, want 403", code)
	}

	// stale base_revision
	if code, _ := c.do("nxk_kaz", http.MethodPut, base, js, sharedPut(sharedTestPolicy, 0)); code != http.StatusConflict {
		t.Fatalf("stale base_revision = %d, want 409", code)
	}
	// invalid draft
	if code, body := c.do("nxk_kaz", http.MethodPut, base, js, sharedPut(`{"nexus": [`, 1)); code != http.StatusUnprocessableEntity || body["saved"] == true {
		t.Fatalf("invalid draft = %d %v", code, body)
	}

	edit := func(old, new string) string {
		if !strings.Contains(sharedTestPolicy, old) {
			t.Fatalf("edit target %q missing", old)
		}
		return strings.Replace(sharedTestPolicy, old, new, 1)
	}
	refused := map[string]string{
		"grant device:attach": edit(`"capabilities": ["vm:launch"]},`, `"capabilities": ["vm:launch", "device:attach"]},`),
		"enable allow_root":   edit(`"limits": {"max_vms": 2}`, `"limits": {"max_vms": 2, "allow_root": true}`),
		"widen limits":        edit(`"limits": {"max_vms": 2}`, `"limits": {"max_vms": 5}`),
		"edit own rule":       edit(`"capabilities": ["policy:delegate", "key:admin"]`, `"capabilities": ["policy:delegate", "key:admin", "vm:launch"]`),
		"caller to group":     edit(`"agents": ["builder"]`, `"agents": ["builder", "opsbot"]`),
		"touch protected":     edit(`"root": ["kaz"]`, `"root": ["kaz", "builder"]`),
	}
	for name, draft := range refused {
		if code, body := c.do("nxk_ops", http.MethodPut, base, js, sharedPut(draft, 1)); code != http.StatusForbidden {
			t.Errorf("delegated %s = %d %v, want 403", name, code, body)
		}
		// validate reports the refusal without saving
		vb, _ := json.Marshal(map[string]any{"draft": map[string]any{"hujson": draft}})
		if code, body := c.do("nxk_ops", http.MethodPost, base+"/validate", js, string(vb)); code != http.StatusOK || body["report"].(map[string]any)["valid"] == true {
			t.Errorf("validate %s = %d %v, want invalid report", name, code, body)
		}
	}

	// routine edit succeeds
	routine := edit(`"agents": ["builder"]`, `"agents": ["builder", "agent2"]`)
	code, body = c.do("nxk_ops", http.MethodPut, base, js, sharedPut(routine, 1))
	if code != http.StatusOK || body["saved"] != true {
		t.Fatalf("routine delegated edit = %d %v", code, body)
	}
	if rev := body["revision"].(map[string]any); rev["revision"] != "2" && rev["revision"] != float64(2) {
		t.Fatalf("routine revision = %v", rev)
	}

	// rollback: super-admin only
	if code, _ := c.do("nxk_ops", http.MethodPost, base+"/rollback", js, `{"revision": "1", "base_revision": "2"}`); code != http.StatusForbidden {
		t.Fatalf("delegated rollback = %d, want 403", code)
	}
	if code, body := c.do("nxk_kaz", http.MethodPost, base+"/rollback", js, `{"revision": "1", "base_revision": "2"}`); code != http.StatusOK || body["saved"] != true {
		t.Fatalf("super rollback = %d %v", code, body)
	}

	// revisions, capabilities, eval
	if code, body := c.do("nxk_ops", http.MethodGet, base+"/revisions", "", ""); code != http.StatusOK || len(body["revisions"].([]any)) != 3 {
		t.Fatalf("revisions = %d %v", code, body)
	}
	if code, body := c.do("nxk_ops", http.MethodGet, base+"/revisions/1", "", ""); code != http.StatusOK || body["snapshot"] == nil {
		t.Fatalf("revision 1 = %d %v", code, body)
	}
	code, body = c.do("nxk_ops", http.MethodGet, base+"/capabilities", "", "")
	if code != http.StatusOK || body["service"] != "nexus" {
		t.Fatalf("capabilities = %d %v", code, body)
	}
	privileged := map[string]bool{}
	for _, raw := range body["capabilities"].([]any) {
		cp := raw.(map[string]any)
		privileged[cp["name"].(string)] = cp["privileged"] == true
	}
	if !privileged["device:attach"] || privileged["vm:launch"] {
		t.Fatalf("privileged flags = %v", privileged)
	}
	code, body = c.do("nxk_ops", http.MethodPost, base+"/eval", js, `{"principal": "builder", "permission": "vm:launch"}`)
	if code != http.StatusOK || body["decisions"].([]any)[0].(map[string]any)["allowed"] != true {
		t.Fatalf("eval = %d %v", code, body)
	}
	code, body = c.do("nxk_ops", http.MethodPost, base+"/eval", js, `{"principal": "builder", "permission": "node:admin"}`)
	if code != http.StatusOK || body["decisions"].([]any)[0].(map[string]any)["allowed"] == true {
		t.Fatalf("eval denied = %d %v", code, body)
	}
	if code, _ := c.do("nxk_ops", http.MethodPost, base+"/eval", js, `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty eval = %d, want 400", code)
	}
}
