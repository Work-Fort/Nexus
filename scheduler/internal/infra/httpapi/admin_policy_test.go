// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

type testKeys map[string]string

func (k testKeys) ValidateAPIKey(_ context.Context, raw string) (auth.Principal, error) {
	if s, ok := k[raw]; ok {
		return auth.Principal{Subject: s, AuthMethod: "apikey"}, nil
	}
	return auth.Principal{}, auth.ErrInvalidAPIKey
}

const adminTestPolicy = `{
	// super-admins, delegated operations admins and agents
	"groups": {"root": ["kaz"], "ops": ["opsbot"], "agents": ["builder"]},
	"nexus": [
		{"principals": ["group:root"], "capabilities": ["*"]},
		{"principals": ["group:ops"], "capabilities": ["policy:delegate", "key:admin"]},
		{"principals": ["group:agents"], "vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]},
	],
}`

func newPolicyService(t *testing.T, rn *consensus.RaftNode, holder *auth.StorePolicyHolder, bootstrap []string) *service.Service {
	t.Helper()
	dir := t.TempDir()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	deps := service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler),
		PolicyHolder: holder, PolicyRules: authz.Rules{}, BootstrapAdmins: bootstrap}
	if rn != nil { // a nil pointer in the port would not compare equal to nil
		deps.Raft = rn
	}
	svc, _ := service.New(service.Config{
		MachineName: "node", Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second,
	}, deps)
	return svc
}

type policyClient struct {
	t   *testing.T
	url string
}

func (c policyClient) do(key, method, path, contentType, body string) (int, map[string]any) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.url+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func putEnvelope(raw string, extra map[string]any) string {
	m := map[string]any{"raw_policy": raw}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestAdminPolicy_StandaloneLifecycleAndTiers(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}

	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	mux.HandleFunc("POST /v1/drives", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	keys := testKeys{"nxk_bg": "breakglass", "nxk_kaz": "kaz", "nxk_ops": "opsbot", "nxk_builder": "builder"}
	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap,
	}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}
	const js = "application/json"

	// empty database: no active policy; only the bootstrap admin may administer
	if code, _ := c.do("nxk_bg", http.MethodGet, "/v1/admin/policy", "", ""); code != http.StatusNotFound {
		t.Fatalf("GET empty policy = %d, want 404", code)
	}
	if code, _ := c.do("nxk_builder", http.MethodPut, "/v1/admin/policy", js, putEnvelope(adminTestPolicy, nil)); code != http.StatusForbidden {
		t.Fatalf("non-bootstrap seed = %d, want 403", code)
	}

	// invalid HuJSON and invalid policies are 400 and change nothing
	for _, bad := range []string{`{"nexus": [`, `{"groups": {}}`, `{"nexus": [{"principals": [], "capabilities": ["*"]}]}`} {
		if code, _ := c.do("nxk_bg", http.MethodPut, "/v1/admin/policy", js, putEnvelope(bad, nil)); code != http.StatusBadRequest {
			t.Fatalf("PUT invalid %q = %d, want 400", bad, code)
		}
	}
	// dry run validates without storing
	if code, body := c.do("nxk_bg", http.MethodPut, "/v1/admin/policy?dry_run=true", js, putEnvelope(adminTestPolicy, nil)); code != http.StatusOK || body["dry_run"] != true {
		t.Fatalf("dry run = %d %v", code, body)
	}
	if code, _ := c.do("nxk_bg", http.MethodGet, "/v1/admin/policy", "", ""); code != http.StatusNotFound {
		t.Fatalf("dry run stored a revision: GET = %d", code)
	}
	if holder.Engine() != nil {
		t.Fatal("dry run or invalid policy swapped the engine")
	}

	// seed (one-time import of a HuJSON file, sent raw)
	code, body := c.do("nxk_bg", http.MethodPut, "/v1/admin/policy?expected_revision=0&comment=import", "application/hujson", adminTestPolicy)
	if code != http.StatusCreated || body["revision"] != float64(1) || body["updated_by"] != "breakglass" || body["comment"] != "import" {
		t.Fatalf("seed = %d %v", code, body)
	}
	if rev, sha, ok := holder.Active(); !ok || rev != 1 || sha != auth.PolicySHA256([]byte(adminTestPolicy)) {
		t.Fatalf("holder after seed = %d %s %v", rev, sha, ok)
	}
	// the new policy applies at once: builder may not create drives
	if code, _ := c.do("nxk_builder", http.MethodPost, "/v1/drives", "", ""); code != http.StatusForbidden {
		t.Fatalf("builder drive create = %d, want 403", code)
	}
	if code, _ := c.do("nxk_builder", http.MethodGet, "/v1/admin/policy", "", ""); code != http.StatusForbidden {
		t.Fatalf("builder GET policy = %d, want 403", code)
	}

	// optimistic concurrency
	if code, _ := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(adminTestPolicy, map[string]any{"expected_revision": 0})); code != http.StatusConflict {
		t.Fatalf("stale expected_revision = %d, want 409", code)
	}

	// delegated operations admin: may onboard agents, may not touch the super-admin tier
	onboard := strings.Replace(adminTestPolicy, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)
	if code, body := c.do("nxk_ops", http.MethodPut, "/v1/admin/policy", js, putEnvelope(onboard, map[string]any{"expected_revision": 1})); code != http.StatusCreated || body["revision"] != float64(2) {
		t.Fatalf("delegated onboarding = %d %v", code, body)
	}
	escalate := strings.Replace(onboard, `"root": ["kaz"]`, `"root": ["kaz", "opsbot"]`, 1)
	if code, _ := c.do("nxk_ops", http.MethodPut, "/v1/admin/policy", js, putEnvelope(escalate, nil)); code != http.StatusForbidden {
		t.Fatalf("delegated escalation = %d, want 403", code)
	}
	// forwarding headers from a caller that is not a cluster peer are not trusted
	spoof, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/admin/policy", strings.NewReader(putEnvelope(escalate, nil)))
	spoof.Header.Set("Authorization", "Bearer nxk_ops")
	spoof.Header.Set("Content-Type", js)
	spoof.Header.Set(httpapi.HeaderAdminTier, "super")
	spoof.Header.Set(httpapi.HeaderAdminActor, "kaz")
	if resp, err := http.DefaultClient.Do(spoof); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("spoofed tier header = %v %v, want 403", respStatus(resp), err)
	} else {
		_ = resp.Body.Close()
	}
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, `{"identity":"kaz"}`); code != http.StatusForbidden {
		t.Fatalf("delegated key for super-admin = %d, want 403", code)
	}
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, `{"identity":"breakglass"}`); code != http.StatusForbidden {
		t.Fatalf("delegated key for bootstrap admin = %d, want 403", code)
	}
	// delegated admins may not issue keys for any other identity, ordinary agents included
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, `{"identity":"agent2"}`); code != http.StatusForbidden {
		t.Fatalf("delegated key for agent = %d, want 403", code)
	}
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys/register", js, `{"identity":"agent2","sha256":"`+strings.Repeat("ab", 32)+`"}`); code != http.StatusForbidden {
		t.Fatalf("delegated key register for agent = %d, want 403", code)
	}
	// ... but may revoke an ordinary agent's key
	code, agentKey := c.do("nxk_kaz", http.MethodPost, "/v1/admin/keys", js, `{"identity":"agent2"}`)
	if code != http.StatusCreated {
		t.Fatalf("super-admin key for agent = %d, want 201", code)
	}
	if code, _ := c.do("nxk_ops", http.MethodDelete, "/v1/admin/keys/"+agentKey["id"].(string), "", ""); code != http.StatusOK {
		t.Fatalf("delegated revoke of agent key = %d, want 200", code)
	}
	code, created := c.do("nxk_kaz", http.MethodPost, "/v1/admin/keys", js, `{"identity":"kaz"}`)
	if code != http.StatusCreated {
		t.Fatalf("super-admin key for itself = %d, want 201", code)
	}
	if code, _ := c.do("nxk_ops", http.MethodDelete, "/v1/admin/keys/"+created["id"].(string), "", ""); code != http.StatusForbidden {
		t.Fatalf("delegated revoke of super-admin key = %d, want 403", code)
	}
	// super-admin may change the super tier
	if code, _ := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(escalate, nil)); code != http.StatusCreated {
		t.Fatalf("super-admin change = %d, want 201", code)
	}

	// history and single revisions
	code, body = c.do("nxk_ops", http.MethodGet, "/v1/admin/policy/revisions", "", "")
	revs, _ := body["revisions"].([]any)
	if code != http.StatusOK || len(revs) != 3 || revs[0].(map[string]any)["revision"] != float64(3) {
		t.Fatalf("history = %d %v", code, body)
	}
	if _, has := revs[0].(map[string]any)["raw_policy"]; has {
		t.Fatal("history must not include raw policies unless asked")
	}
	code, body = c.do("nxk_kaz", http.MethodGet, "/v1/admin/policy/revisions/1", "", "")
	if code != http.StatusOK || body["raw_policy"] != adminTestPolicy {
		t.Fatalf("revision 1 = %d %v", code, body)
	}
	if code, _ := c.do("nxk_kaz", http.MethodGet, "/v1/admin/policy/revisions/99", "", ""); code != http.StatusNotFound {
		t.Fatalf("missing revision = %d, want 404", code)
	}

	// rollback appends a new revision with the old document
	code, body = c.do("nxk_kaz", http.MethodPost, "/v1/admin/policy/rollback", js, `{"revision":1}`)
	if code != http.StatusCreated || body["revision"] != float64(4) || body["comment"] != "rollback to revision 1" {
		t.Fatalf("rollback = %d %v", code, body)
	}
	code, body = c.do("nxk_kaz", http.MethodGet, "/v1/admin/policy", "", "")
	if code != http.StatusOK || body["raw_policy"] != adminTestPolicy || body["sha256"] != auth.PolicySHA256([]byte(adminTestPolicy)) {
		t.Fatalf("active after rollback = %d %v", code, body)
	}
	// a delegated rollback past a super-tier change is refused (revision 3 put opsbot in root)
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/policy/rollback", js, `{"revision":3}`); code != http.StatusForbidden {
		t.Fatalf("delegated rollback into super tier = %d, want 403", code)
	}

	// a policy that locks everybody out still leaves the bootstrap admin in
	lockout := `{"nexus": [{"principals": ["nobody"], "capabilities": ["*"]}]}`
	if code, _ := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(lockout, nil)); code != http.StatusCreated {
		t.Fatalf("lockout put = %d", code)
	}
	if code, _ := c.do("nxk_kaz", http.MethodGet, "/v1/admin/policy", "", ""); code != http.StatusForbidden {
		t.Fatalf("kaz after lockout = %d, want 403", code)
	}
	if code, _ := c.do("nxk_bg", http.MethodPost, "/v1/admin/policy/rollback", js, `{"revision":1}`); code != http.StatusCreated {
		t.Fatalf("bootstrap admin repair = %d, want 201", code)
	}
}

func TestAdminPolicy_RaftLeaderForwardAndReplication(t *testing.T) {
	dir := t.TempDir()
	muxLead, muxFol := http.NewServeMux(), http.NewServeMux()
	srvLead, srvFol := httptest.NewServer(muxLead), httptest.NewServer(muxFol)
	defer srvLead.Close()
	defer srvFol.Close()
	peers := []consensus.PeerConfig{
		{ID: "lead", Addr: srvLead.URL, Role: consensus.RoleVoter},
		{ID: "fol", Addr: srvFol.URL, Role: consensus.RoleVoter},
	}
	holders := map[string]*auth.StorePolicyHolder{}
	mkNode := func(id string, mux *http.ServeMux) *consensus.RaftNode {
		rn, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID: id, Role: consensus.RoleVoter, Peers: peers, DBPath: filepath.Join(dir, id+".db"), UseClusterFSM: true,
			Transport: &consensus.HTTPTransport{Client: &http.Client{Timeout: 3 * time.Second}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })
		holder := &auth.StorePolicyHolder{}
		holders[id] = holder
		rn.ClusterFSM().SetPolicyObserver(func(rev consensus.ClusterPolicyRevision, ok bool) {
			if ok {
				_ = holder.SetRevision(rev.Revision, []byte(rev.RawPolicy))
			} else {
				holder.Clear()
			}
		})
		svc := newPolicyService(t, rn, holder, nil)
		// nodes forward with the shared peer token; the leader keeps the tier and identity the
		// follower decided for the original (loopback) caller
		inner := http.NewServeMux()
		peerRT := auth.NewPeerTokenTransport(http.DefaultTransport, "peer-secret")
		httpapi.RegisterClusterControlWithAuthority(inner, svc, rn, nil, nil, peerRT, &auth.AdminAuthority{Policy: holder.Engine})
		mux.Handle("/v1/admin/", auth.Middleware(auth.MiddlewareConfig{
			PolicyProvider: holder.Engine, PeerToken: "peer-secret", AllowLoopback: true, RequireAuth: true,
		}, inner))
		mux.Handle("/", inner)
		return rn
	}
	rnLead := mkNode("lead", muxLead)
	rnFol := mkNode("fol", muxFol)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if won, err := rnLead.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	// Ticks start only once lead leads: the election needs none (StartElection waits for the
	// vote replies itself), and ticks running before it let fol's own election timer fire
	// first when this goroutine is delayed, making fol the leader.
	go func() {
		tk := time.NewTicker(40 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				rnLead.Tick(ctx)
				rnFol.Tick(ctx)
			}
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, addr, _ := rnFol.LeaderAddr(); addr == srvLead.URL || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	fol := policyClient{t: t, url: srvFol.URL}
	code, body := fol.do("", http.MethodPut, "/v1/admin/policy", "application/json", putEnvelope(adminTestPolicy, map[string]any{"expected_revision": 0, "comment": "seed"}))
	if code != http.StatusCreated || body["revision"] != float64(1) {
		t.Fatalf("forwarded PUT = %d %v", code, body)
	}
	if code, _ := fol.do("", http.MethodPut, "/v1/admin/policy", "application/json", putEnvelope(adminTestPolicy, map[string]any{"expected_revision": 0})); code != http.StatusConflict {
		t.Fatalf("forwarded stale PUT = %d, want 409", code)
	}
	if code, _ := fol.do("", http.MethodPut, "/v1/admin/policy", "application/json", putEnvelope(`{"nexus": [`, nil)); code != http.StatusBadRequest {
		t.Fatalf("forwarded invalid PUT = %d, want 400", code)
	}

	// the follower converges (heartbeats carry the commit index) and hot-swaps its engine
	deadline = time.Now().Add(3 * time.Second)
	for {
		rev, _, ok := holders["fol"].Active()
		if ok && rev == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("follower holder never reached revision 1 (rev=%d ok=%v)", rev, ok)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rev, _, ok := holders["lead"].Active(); !ok || rev != 1 {
		t.Fatalf("leader holder = %d %v", rev, ok)
	}
	code, body = fol.do("", http.MethodGet, "/v1/admin/policy", "", "")
	if code != http.StatusOK || body["revision"] != float64(1) || body["comment"] != "seed" || body["updated_by"] != "loopback" {
		t.Fatalf("follower GET = %d %v", code, body)
	}
	code, body = fol.do("", http.MethodPost, "/v1/admin/policy/rollback", "application/json", `{"revision":1,"comment":"again"}`)
	if code != http.StatusCreated || body["revision"] != float64(2) {
		t.Fatalf("forwarded rollback = %d %v", code, body)
	}
}

type principalKeys map[string]auth.Principal

func (k principalKeys) ValidateAPIKey(_ context.Context, raw string) (auth.Principal, error) {
	if p, ok := k[raw]; ok {
		return p, nil
	}
	return auth.Principal{}, auth.ErrInvalidAPIKey
}

// TestAdminPolicy_MTLSPeerForwardKeepsDelegatedTier covers leader forwards over mTLS: the
// leader sees the follower's node certificate (a super-admin in this policy), yet must keep
// the delegated tier and actor the follower decided. An agent mTLS certificate (no peer ID,
// no cluster:peers group) must not be able to claim a tier through the forwarding headers.
func TestAdminPolicy_MTLSPeerForwardKeepsDelegatedTier(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"kaz"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)

	policy := strings.Replace(adminTestPolicy, `"root": ["kaz"]`, `"root": ["kaz", "node-b"]`, 1)
	keys := principalKeys{
		"nxk_kaz":   {Subject: "kaz", AuthMethod: "apikey"},
		"nxk_node":  {Subject: "node-b", PeerID: "node-b", AuthMethod: "mtls", Groups: []string{"cluster:peers"}},
		"nxk_agent": {Subject: "opsbot", AuthMethod: "mtls"},
	}
	h := auth.Middleware(auth.MiddlewareConfig{APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}
	const js = "application/json"
	if code, body := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(policy, nil)); code != http.StatusCreated {
		t.Fatalf("seed = %d %v", code, body)
	}

	do := func(key, tier, actor, raw string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, srv.URL+"/v1/admin/policy", strings.NewReader(putEnvelope(raw, nil)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", js)
		req.Header.Set(httpapi.HeaderAdminTier, tier)
		req.Header.Set(httpapi.HeaderAdminActor, actor)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// (a) a node peer forwarding a delegated admin's write keeps tier and actor
	onboard := strings.Replace(policy, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)
	if code, body := do("nxk_node", "delegated", "ops", onboard); code != http.StatusCreated || body["updated_by"] != "ops" {
		t.Fatalf("forwarded delegated onboarding = %d %v, want 201 updated_by ops", code, body)
	}
	escalate := strings.Replace(onboard, `"ops": ["opsbot"]`, `"ops": ["opsbot"], "root ": ["opsbot"]`, 1)
	if code, body := do("nxk_node", "delegated", "ops", escalate); code != http.StatusForbidden {
		t.Fatalf("forwarded delegated escalation = %d %v, want 403", code, body)
	}

	// (b) an agent mTLS certificate cannot spoof the super tier or another actor
	if code, body := do("nxk_agent", "super", "kaz", escalate); code != http.StatusForbidden {
		t.Fatalf("agent cert spoofing super = %d %v, want 403", code, body)
	}
	onboard2 := strings.Replace(onboard, `"agent2"]`, `"agent2", "agent3"]`, 1)
	if code, body := do("nxk_agent", "super", "kaz", onboard2); code != http.StatusCreated || body["updated_by"] != "opsbot" {
		t.Fatalf("agent cert delegated write = %d %v, want 201 updated_by opsbot", code, body)
	}
}

func TestAdminPolicy_StrongCapabilitiesAreSuperTier(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	keys := testKeys{"nxk_bg": "breakglass", "nxk_kaz": "kaz", "nxk_ops": "opsbot"}
	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap,
	}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}
	const js = "application/json"

	if code, body := c.do("nxk_bg", http.MethodPut, "/v1/admin/policy", js, putEnvelope(adminTestPolicy, nil)); code != http.StatusCreated {
		t.Fatalf("seed = %d %v", code, body)
	}
	held := `"vm:launch"`
	for _, capability := range []string{"node:admin", "vm:privileged", "vm:nested-containers", "image:import", "build:profile", "node:operate", "key:admin", "admin:keys", "policy:delegate"} {
		held += `, "` + capability + `"`
		grant := strings.Replace(adminTestPolicy, `"vm_scope": {"owner": "self"}, "capabilities": ["vm:launch"]}`, `"capabilities": [`+held+`]}`, 1)
		if grant == adminTestPolicy {
			t.Fatal("grant edit did not apply")
		}
		if code, _ := c.do("nxk_ops", http.MethodPut, "/v1/admin/policy", js, putEnvelope(grant, nil)); code != http.StatusForbidden {
			t.Fatalf("delegated grant of %s = %d, want 403", capability, code)
		}
		// the super-admin tier may grant it ...
		if code, body := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(grant, nil)); code != http.StatusCreated {
			t.Fatalf("super-admin grant of %s = %d %v, want 201", capability, code, body)
		}
		// ... but a delegated admin may not widen who holds it
		widen := strings.Replace(grant, `"agents": ["builder"]`, `"agents": ["builder", "agent2"]`, 1)
		if code, _ := c.do("nxk_ops", http.MethodPut, "/v1/admin/policy", js, putEnvelope(widen, nil)); code != http.StatusForbidden {
			t.Fatalf("delegated widening of %s holders = %d, want 403", capability, code)
		}
	}
	// the super-admin tier still manages them: revoke all again
	if code, body := c.do("nxk_kaz", http.MethodPut, "/v1/admin/policy", js, putEnvelope(adminTestPolicy, nil)); code != http.StatusCreated {
		t.Fatalf("super-admin revoke = %d %v, want 201", code, body)
	}
}

func TestAdminPolicy_DelegatedKeysRefusedForStrongHolders(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	bootstrap := []string{"breakglass"}
	svc := newPolicyService(t, nil, holder, bootstrap)
	authority := &auth.AdminAuthority{Policy: holder.Engine, BootstrapAdmins: bootstrap}
	mux := http.NewServeMux()
	httpapi.RegisterClusterControlWithAuthority(mux, svc, nil, nil, nil, nil, authority)
	keys := testKeys{"nxk_bg": "breakglass", "nxk_kaz": "kaz", "nxk_ops": "opsbot"}
	h := auth.Middleware(auth.MiddlewareConfig{
		APIKeys: keys, PolicyProvider: holder.Engine, RequireAuth: true, BootstrapAdmins: bootstrap,
	}, mux)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := policyClient{t: t, url: srv.URL}
	const js = "application/json"

	strong := []string{"node:admin", "vm:privileged", "vm:nested-containers", "host-share:attach", "drive:snapshot-admin", "image:import", "build:profile", "node:operate", "key:admin", "admin:keys", "policy:delegate"}
	rules := ""
	for i, capability := range strong {
		rules += fmt.Sprintf(`{"principals": ["strong%d"], "capabilities": [%q]}, `, i, capability)
	}
	policy := strings.Replace(adminTestPolicy, `{"principals": ["group:agents"]`, rules+`{"principals": ["group:agents"]`, 1)
	if code, body := c.do("nxk_bg", http.MethodPut, "/v1/admin/policy", js, putEnvelope(policy, nil)); code != http.StatusCreated {
		t.Fatalf("seed = %d %v", code, body)
	}

	for i, capability := range strong {
		identity := fmt.Sprintf("strong%d", i)
		payload := fmt.Sprintf(`{"identity":%q}`, identity)
		if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, payload); code != http.StatusForbidden {
			t.Fatalf("delegated key for %s holder = %d, want 403", capability, code)
		}
		reg := fmt.Sprintf(`{"identity":%q,"sha256":"%064x"}`, identity, i+1)
		if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys/register", js, reg); code != http.StatusForbidden {
			t.Fatalf("delegated key register for %s holder = %d, want 403", capability, code)
		}
		// the super-admin tier manages them normally
		code, created := c.do("nxk_kaz", http.MethodPost, "/v1/admin/keys", js, payload)
		if code != http.StatusCreated {
			t.Fatalf("super-admin key for %s holder = %d %v, want 201", capability, code, created)
		}
		id, _ := created["id"].(string)
		if code, _ := c.do("nxk_ops", http.MethodDelete, "/v1/admin/keys/"+id, "", ""); code != http.StatusForbidden {
			t.Fatalf("delegated revoke of %s holder key = %d, want 403", capability, code)
		}
		if code, _ := c.do("nxk_kaz", http.MethodDelete, "/v1/admin/keys/"+id, "", ""); code >= 300 {
			t.Fatalf("super-admin revoke of %s holder key = %d", capability, code)
		}
	}
	// ordinary agents: only the super-admin issues their keys; a delegated admin may revoke them
	if code, _ := c.do("nxk_ops", http.MethodPost, "/v1/admin/keys", js, `{"identity":"builder"}`); code != http.StatusForbidden {
		t.Fatalf("delegated key for agent = %d, want 403", code)
	}
	code, created := c.do("nxk_kaz", http.MethodPost, "/v1/admin/keys", js, `{"identity":"builder"}`)
	if code != http.StatusCreated {
		t.Fatalf("super-admin key for agent = %d, want 201", code)
	}
	if code, _ := c.do("nxk_ops", http.MethodDelete, "/v1/admin/keys/"+created["id"].(string), "", ""); code != http.StatusOK {
		t.Fatalf("delegated revoke of agent key = %d, want 200", code)
	}
}
