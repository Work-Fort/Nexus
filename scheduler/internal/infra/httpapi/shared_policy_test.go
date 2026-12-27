// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// sharedEnv is a shared policy API over a fresh store, with super (kaz), delegated (opsbot)
// and non-admin (worker) keys.
type sharedEnv struct {
	t      *testing.T
	url    string
	holder *auth.StorePolicyHolder
	c      policyClient
}

func newSharedEnv(t *testing.T) *sharedEnv {
	t.Helper()
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	keys := testKeys{"nxk_bg": "breakglass", "nxk_kaz": "kaz", "nxk_ops": "opsbot", "nxk_worker": "worker"}
	h := auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &sharedEnv{t: t, url: srv.URL, holder: holder, c: policyClient{t: t, url: srv.URL}}
}

// raw sends one request with optional extra headers and returns status, response headers
// and the decoded JSON body.
func (e *sharedEnv) raw(key, method, path, body string, hdr map[string]string) (int, http.Header, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.url+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header, out
}

func (e *sharedEnv) revisionCount() int {
	e.t.Helper()
	code, body := e.c.do("nxk_bg", http.MethodGet, httpapi.SharedPolicyPath+"/revisions", "", "")
	if code != http.StatusOK {
		e.t.Fatalf("revisions = %d %v", code, body)
	}
	revs, _ := body["revisions"].([]any)
	return len(revs)
}

func revNumber(v any) string {
	switch n := v.(type) {
	case string:
		return n
	case float64:
		return strconv.FormatInt(int64(n), 10)
	}
	return ""
}

func firstIssueCode(body map[string]any) string {
	report, _ := body["report"].(map[string]any)
	issues, _ := report["issues"].([]any)
	if len(issues) == 0 {
		return ""
	}
	issue, _ := issues[0].(map[string]any)
	code, _ := issue["code"].(string)
	return code
}

func TestSharedPolicy_SnapshotPolicyAndHujsonShareTheActiveRevision(t *testing.T) {
	e := newSharedEnv(t)
	base := httpapi.SharedPolicyPath
	if code, body := e.c.do("nxk_bg", http.MethodPut, base, "application/json", sharedPut(sharedTestPolicy, 0)); code != http.StatusOK || body["saved"] != true {
		t.Fatalf("seed = %d %v", code, body)
	}
	second := strings.Replace(sharedTestPolicy, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)
	if code, body := e.c.do("nxk_kaz", http.MethodPut, base, "application/json", sharedPut(second, 1)); code != http.StatusOK || body["saved"] != true {
		t.Fatalf("second save = %d %v", code, body)
	}

	for _, tc := range []struct {
		key       string
		canWrite  bool
		wantRev   string
		wantRaw   string
		wantAgent int
	}{
		{"nxk_kaz", true, "2", second, 2},
		{"nxk_ops", true, "2", second, 2},
	} {
		code, hdr, body := e.raw(tc.key, http.MethodGet, base, "", nil)
		if code != http.StatusOK {
			t.Fatalf("%s GET = %d %v", tc.key, code, body)
		}
		snap := body["snapshot"].(map[string]any)
		rev := snap["revision"].(map[string]any)
		if got := revNumber(rev["revision"]); got != tc.wantRev || hdr.Get("ETag") != strconv.Quote(tc.wantRev) {
			t.Fatalf("%s revision = %q ETag = %q, want %q", tc.key, got, hdr.Get("ETag"), tc.wantRev)
		}
		if body["can_replace"] != tc.canWrite {
			t.Fatalf("%s can_replace = %v", tc.key, body["can_replace"])
		}
		if snap["hujson"] != tc.wantRaw {
			t.Fatalf("%s snapshot.hujson is not the active revision's document:\n%v", tc.key, snap["hujson"])
		}
		if rev["sha256"] != auth.PolicySHA256([]byte(tc.wantRaw)) {
			t.Fatalf("%s sha256 = %v, not the sha of snapshot.hujson", tc.key, rev["sha256"])
		}
		// snapshot.policy is derived from the same document: one rule per nexus rule, and the
		// edited group's members.
		pol := snap["policy"].(map[string]any)
		rules := pol["rules"].([]any)
		doc, err := auth.DecodePolicyDocument([]byte(tc.wantRaw))
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) != len(doc.Nexus) {
			t.Fatalf("%s policy.rules = %d, hujson has %d nexus rules", tc.key, len(rules), len(doc.Nexus))
		}
		for i, r := range rules {
			if id := r.(map[string]any)["id"]; id != "nexus["+strconv.Itoa(i)+"]" {
				t.Fatalf("%s rule %d id = %v", tc.key, i, id)
			}
		}
		agents := -1
		for _, g := range pol["groups"].([]any) {
			g := g.(map[string]any)
			if g["name"] == "agents" {
				agents = len(g["members"].([]any))
			}
		}
		if agents != tc.wantAgent {
			t.Fatalf("%s policy group agents has %d members, want %d (stale structured view)", tc.key, agents, tc.wantAgent)
		}
	}
	// a historical revision's snapshot carries its own document in both forms
	code, body := e.c.do("nxk_kaz", http.MethodGet, base+"/revisions/1", "", "")
	snap, _ := body["snapshot"].(map[string]any)
	if code != http.StatusOK || snap["hujson"] != sharedTestPolicy || revNumber(snap["revision"].(map[string]any)["revision"]) != "1" {
		t.Fatalf("revision 1 = %d %v", code, body)
	}
	if code, _, _ := e.raw("nxk_worker", http.MethodGet, base, "", nil); code != http.StatusForbidden {
		t.Fatalf("non-admin GET = %d, want 403", code)
	}
}

func TestSharedPolicy_StructuredDraftStaysRefused(t *testing.T) {
	e := newSharedEnv(t)
	base := httpapi.SharedPolicyPath
	if code, body := e.c.do("nxk_bg", http.MethodPut, base, "application/json", sharedPut(sharedTestPolicy, 0)); code != http.StatusOK || body["saved"] != true {
		t.Fatalf("seed = %d %v", code, body)
	}
	// A structured draft built from the current snapshot (rules nexus[i] with grants only):
	// accepting it would drop every limits and vm_scope.
	_, _, got := e.raw("nxk_kaz", http.MethodGet, base, "", nil)
	structured := got["snapshot"].(map[string]any)["policy"]
	drafts := map[string]map[string]any{
		"policy only":      {"policy": structured},
		"empty structured": {"policy": map[string]any{}},
	}
	for name, d := range drafts {
		vb, _ := json.Marshal(map[string]any{"draft": d})
		code, _, body := e.raw("nxk_kaz", http.MethodPost, base+"/validate", string(vb), nil)
		if code != http.StatusOK || firstIssueCode(body) != "structured_draft_unsupported" || body["report"].(map[string]any)["valid"] == true {
			t.Fatalf("%s validate = %d %v, want structured_draft_unsupported", name, code, body)
		}
		pb, _ := json.Marshal(map[string]any{"draft": d, "base_revision": "1"})
		code, _, body = e.raw("nxk_kaz", http.MethodPut, base, string(pb), nil)
		if code != http.StatusUnprocessableEntity || body["saved"] == true || firstIssueCode(body) != "structured_draft_unsupported" {
			t.Fatalf("%s PUT = %d %v, want 422 structured_draft_unsupported", name, code, body)
		}
	}
	if n := e.revisionCount(); n != 1 {
		t.Fatalf("revisions after refused structured drafts = %d, want 1", n)
	}
	_, hdr, body := e.raw("nxk_kaz", http.MethodGet, base, "", nil)
	if body["snapshot"].(map[string]any)["hujson"] != sharedTestPolicy || hdr.Get("ETag") != `"1"` {
		t.Fatalf("active policy changed after refused structured drafts: %v", body)
	}
}

// lifecyclePolicy scopes crew's vm:launch to its own VMs with a max_vms limit, and asserts
// that scope in its own tests.
const lifecyclePolicy = `{
	"groups": {"root": ["kaz"], "ops": ["opsbot"], "crew": ["worker"], "agents": ["builder"]},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:read"]},
		{"principals": ["group:crew"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"], "limits": {"max_vms": 2}},
	],
	"tests": [
		{"name": "crew launches its own VMs", "principal": "worker", "resource": {"owner": "worker"}, "allow": ["vm:launch"]},
		{"name": "crew stays off others' VMs", "principal": "worker", "resource": {"owner": "someone-else"}, "deny": ["vm:launch"]},
		{"principal": "worker", "deny": ["node:admin"]},
	],
}`

func TestSharedPolicy_HujsonLifecycleKeepsScopesAndLimits(t *testing.T) {
	e := newSharedEnv(t)
	base := httpapi.SharedPolicyPath
	worker := auth.Principal{Subject: "worker", AuthMethod: "apikey"}
	scopedDenyHolds := func(stage string) {
		t.Helper()
		eng := e.holder.Engine()
		access := eng.VMActionAccess(worker, "vm:launch")
		if !access.Allows("worker", nil) || access.Allows("someone-else", nil) || access.All() {
			t.Fatalf("%s: worker's vm:launch vm_scope lost (own=%v other=%v all=%v)", stage, access.Allows("worker", nil), access.Allows("someone-else", nil), access.All())
		}
		if lim, ok := eng.EffectiveLimits(worker); !ok || lim.MaxVMs != 2 {
			t.Fatalf("%s: worker's limits lost: %+v matched=%v", stage, lim, ok)
		}
	}
	validate := func(key, draft string) (int, map[string]any) {
		vb, _ := json.Marshal(map[string]any{"draft": map[string]any{"hujson": draft}})
		code, _, body := e.raw(key, http.MethodPost, base+"/validate", string(vb), nil)
		return code, body
	}
	putIfMatch := func(key, draft, etag string) (int, http.Header, map[string]any) {
		pb, _ := json.Marshal(map[string]any{"draft": map[string]any{"hujson": draft}})
		return e.raw(key, http.MethodPut, base, string(pb), map[string]string{"If-Match": etag})
	}

	// validate, then save with base_revision 0
	if code, body := validate("nxk_bg", lifecyclePolicy); code != http.StatusOK || body["report"].(map[string]any)["valid"] != true {
		t.Fatalf("validate = %d %v", code, body)
	}
	if n := e.revisionCount(); n != 0 {
		t.Fatalf("validate saved a revision (%d)", n)
	}
	code, hdr, body := e.raw("nxk_bg", http.MethodPut, base, sharedPut(lifecyclePolicy, 0), nil)
	if code != http.StatusOK || body["saved"] != true || hdr.Get("ETag") != `"1"` {
		t.Fatalf("save = %d %v ETag %q", code, body, hdr.Get("ETag"))
	}
	scopedDenyHolds("after save")

	// the embedded tests run: dropping the vm_scope fails "crew stays off others' VMs"
	unscoped := strings.Replace(lifecyclePolicy, `{"principals": ["group:crew"], "vm_scope": {"owner": "self"}, `, `{"principals": ["group:crew"], `, 1)
	if unscoped == lifecyclePolicy {
		t.Fatal("unscoped edit target missing")
	}
	if code, body := validate("nxk_kaz", unscoped); code != http.StatusOK || firstIssueCode(body) != "assertion_failed" {
		t.Fatalf("validate unscoped = %d %v, want assertion_failed", code, body)
	}
	if code, _, body := putIfMatch("nxk_kaz", unscoped, `"1"`); code != http.StatusUnprocessableEntity || body["saved"] == true || firstIssueCode(body) != "assertion_failed" {
		t.Fatalf("PUT unscoped = %d %v, want 422 assertion_failed", code, body)
	}
	// a delegated admin may not drop a stored test (two-tier boundary)
	noTests := strings.Replace(lifecyclePolicy, `{"principal": "worker", "deny": ["node:admin"]},`, ``, 1)
	if code, _, body := putIfMatch("nxk_ops", noTests, `"1"`); code != http.StatusForbidden {
		t.Fatalf("delegated test removal = %d %v, want 403", code, body)
	}
	if code, body := validate("nxk_ops", noTests); code != http.StatusOK || firstIssueCode(body) != "forbidden_change" {
		t.Fatalf("delegated validate test removal = %d %v, want forbidden_change", code, body)
	}
	if n := e.revisionCount(); n != 1 {
		t.Fatalf("refused writes saved revisions: %d", n)
	}
	scopedDenyHolds("after refused writes")

	// an unrelated edit by the delegated tier, via If-Match
	unrelated := strings.Replace(lifecyclePolicy, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)
	code, hdr, body = putIfMatch("nxk_ops", unrelated, `"1"`)
	if code != http.StatusOK || body["saved"] != true || hdr.Get("ETag") != `"2"` {
		t.Fatalf("unrelated edit = %d %v ETag %q", code, body, hdr.Get("ETag"))
	}
	scopedDenyHolds("after unrelated edit")

	// stale If-Match and stale base_revision are 409 and save nothing
	if code, hdr, _ := putIfMatch("nxk_kaz", lifecyclePolicy, `"1"`); code != http.StatusConflict || hdr.Get("ETag") != `"2"` {
		t.Fatalf("stale If-Match = %d ETag %q, want 409 \"2\"", code, hdr.Get("ETag"))
	}
	if code, _, _ := e.raw("nxk_kaz", http.MethodPut, base, sharedPut(lifecyclePolicy, 1), nil); code != http.StatusConflict {
		t.Fatalf("stale base_revision = %d, want 409", code)
	}
	if n := e.revisionCount(); n != 2 {
		t.Fatalf("stale writes saved revisions: %d", n)
	}

	// rollback: super-admin only, conflict-checked, and the scope survives it
	if code, _, _ := e.raw("nxk_ops", http.MethodPost, base+"/rollback", `{"revision": "1", "base_revision": "2"}`, nil); code != http.StatusForbidden {
		t.Fatalf("delegated rollback = %d, want 403", code)
	}
	if code, _, _ := e.raw("nxk_kaz", http.MethodPost, base+"/rollback", `{"revision": "1", "base_revision": "1"}`, nil); code != http.StatusConflict {
		t.Fatalf("stale rollback = %d, want 409", code)
	}
	code, _, body = e.raw("nxk_kaz", http.MethodPost, base+"/rollback", `{"revision": "1", "base_revision": "2"}`, nil)
	if code != http.StatusOK || body["saved"] != true {
		t.Fatalf("rollback = %d %v", code, body)
	}
	if rev := body["revision"].(map[string]any); revNumber(rev["revision"]) != "3" || revNumber(rev["rolled_back_from"]) != "1" {
		t.Fatalf("rollback revision = %v", rev)
	}
	_, hdr, body = e.raw("nxk_kaz", http.MethodGet, base, "", nil)
	if body["snapshot"].(map[string]any)["hujson"] != lifecyclePolicy || hdr.Get("ETag") != `"3"` {
		t.Fatalf("after rollback GET = %v ETag %q", body, hdr.Get("ETag"))
	}
	scopedDenyHolds("after rollback")
}
