// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

type keyNode struct {
	svc   *service.Service
	store domain.APIKeyStore
	srv   *httptest.Server
}

// newKeyNode serves the admin key routes plus a /probe endpoint behind API key sign-in.
func newKeyNode(t *testing.T, rn *consensus.RaftNode, mux *http.ServeMux) keyNode {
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
	svc, _ := service.New(service.Config{
		MachineName: "node", Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second,
	}, service.Deps{Store: store, Machine: mach, Log: slog.New(slog.DiscardHandler), Raft: rn})
	if rn != nil {
		// as the daemon wires it: applied and restored revocations mark local rows revoked
		rn.ClusterFSM().SetAPIKeyRevokeObserver(func(revs []consensus.ClusterAPIKeyRevocation) {
			for _, rev := range revs {
				_ = store.RevokeAPIKey(context.Background(), rev.ID, time.Now().UTC())
			}
		})
	}
	inner := http.NewServeMux()
	httpapi.RegisterAdminKeysWithTransport(inner, svc, rn, auth.NewPeerTokenTransport(http.DefaultTransport, "peer-secret"))
	inner.HandleFunc("GET /probe", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })
	// every route signs in: the test client is a loopback caller, forwards between nodes carry
	// the peer token, and /probe stands for any route signed in with an API key
	mux.Handle("/", auth.Middleware(auth.MiddlewareConfig{APIKeys: svc, AllowLoopback: true, RequireAuth: true, PeerToken: "peer-secret"}, inner))
	return keyNode{svc: svc, store: store}
}

func seedLocalKey(t *testing.T, store domain.APIKeyStore, identity string) (id, token string) {
	t.Helper()
	raw, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id = "key-" + hash[:12]
	if err := store.CreateAPIKey(context.Background(), domain.APIKeyRecord{
		APIKey:    domain.APIKey{ID: id, Identity: identity, Prefix: auth.KeyPrefix, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		TokenHash: hash,
	}); err != nil {
		t.Fatal(err)
	}
	return id, raw
}

func probe(t *testing.T, url, token string) int {
	t.Helper()
	code, _ := policyClient{t: t, url: url}.do(token, http.MethodGet, "/probe", "", "")
	return code
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second) // hang guard, not a timing claim
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func listedRevoked(t *testing.T, url, id string) bool {
	t.Helper()
	code, body := policyClient{t: t, url: url}.do("", http.MethodGet, "/v1/admin/keys", "", "")
	if code != http.StatusOK {
		t.Fatalf("list keys = %d", code)
	}
	keys, _ := body["keys"].([]any)
	for _, k := range keys {
		m, _ := k.(map[string]any)
		if m["id"] == id {
			return m["revoked_at"] != nil
		}
	}
	return false
}

func TestAdminKeys_StandaloneRevokeAndNotFound(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	n := newKeyNode(t, nil, mux)
	c := policyClient{t: t, url: srv.URL}

	if code, _ := c.do("", http.MethodDelete, "/v1/admin/keys/key-doesnotexist", "", ""); code != http.StatusNotFound {
		t.Fatalf("DELETE unknown = %d, want 404", code)
	}
	id, token := seedLocalKey(t, n.store, "agent-a")
	if code := probe(t, srv.URL, token); code != http.StatusOK {
		t.Fatalf("sign-in before revoke = %d, want 200", code)
	}
	if code, _ := c.do("", http.MethodDelete, "/v1/admin/keys/"+id, "", ""); code != http.StatusOK {
		t.Fatalf("DELETE = %d, want 200", code)
	}
	if code := probe(t, srv.URL, token); code != http.StatusUnauthorized {
		t.Fatalf("sign-in after revoke = %d, want 401", code)
	}
}

func TestAdminKeys_RaftRevocationReachesEveryStore(t *testing.T) {
	dir := t.TempDir()
	muxLead, muxFol := http.NewServeMux(), http.NewServeMux()
	srvLead, srvFol := httptest.NewServer(muxLead), httptest.NewServer(muxFol)
	defer srvLead.Close()
	defer srvFol.Close()
	peers := []consensus.PeerConfig{
		{ID: "lead", Addr: srvLead.URL, Role: consensus.RoleVoter},
		{ID: "fol", Addr: srvFol.URL, Role: consensus.RoleVoter},
	}
	mkRaft := func(id string) *consensus.RaftNode {
		rn, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID: id, Role: consensus.RoleVoter, Peers: peers, DBPath: filepath.Join(dir, id+".db"), UseClusterFSM: true,
			Transport: &consensus.HTTPTransport{Client: &http.Client{Timeout: 3 * time.Second}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })
		return rn
	}
	rnLead, rnFol := mkRaft("lead"), mkRaft("fol")
	lead := newKeyNode(t, rnLead, muxLead)
	fol := newKeyNode(t, rnFol, muxFol)
	muxLead.Handle("/v1/raft/", rnLead.Handler())
	muxFol.Handle("/v1/raft/", rnFol.Handler())

	// a pre-Raft key held only in the follower's local store, before the cluster is up: the
	// follower has not caught up with Raft, so it refuses the key
	folID, folToken := seedLocalKey(t, fol.store, "agent-legacy")
	if code := probe(t, srvFol.URL, folToken); code != http.StatusUnauthorized {
		t.Fatalf("sign-in before raft caught up = %d, want 401", code)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if won, err := rnLead.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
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
	waitFor(t, "follower to see the leader and catch up", func() bool {
		_, addr, _ := rnFol.LeaderAddr()
		return addr == srvLead.URL && rnFol.CaughtUp()
	})
	if code := probe(t, srvFol.URL, folToken); code != http.StatusOK {
		t.Fatalf("follower-local key sign-in = %d, want 200", code)
	}

	// revoke it on the follower: the request forwards to the leader, which has no row for it
	cf := policyClient{t: t, url: srvFol.URL}
	if code, body := cf.do("", http.MethodDelete, "/v1/admin/keys/"+folID, "", ""); code != http.StatusOK {
		t.Fatalf("DELETE follower-local key = %d %v, want 200", code, body)
	}
	if code := probe(t, srvFol.URL, folToken); code != http.StatusUnauthorized {
		t.Fatalf("sign-in after revoke = %d, want 401", code)
	}
	if !listedRevoked(t, srvFol.URL, folID) {
		t.Fatal("GET /v1/admin/keys does not report the revocation")
	}
	waitFor(t, "leader tombstone", func() bool {
		_, found, _ := rnLead.ClusterFSM().APIKeyRevocation(folID)
		return found
	})

	// a key created through the follower lives in Raft; revoking it on the leader refuses it
	// on the follower too
	code, created := cf.do("", http.MethodPost, "/v1/admin/keys", "application/json", `{"identity":"agent-new"}`)
	if code != http.StatusCreated {
		t.Fatalf("create = %d %v", code, created)
	}
	newID, newToken := created["id"].(string), created["token"].(string)
	waitFor(t, "follower to accept the new key", func() bool { return probe(t, srvFol.URL, newToken) == http.StatusOK })
	if _, found, _ := lead.svc.LocalAPIKey(context.Background(), newID); found {
		t.Fatal("replicated key was also written to the leader's local store")
	}
	cl := policyClient{t: t, url: srvLead.URL}
	if code, _ := cl.do("", http.MethodDelete, "/v1/admin/keys/"+newID, "", ""); code != http.StatusOK {
		t.Fatalf("DELETE on leader = %d, want 200", code)
	}
	if code := probe(t, srvLead.URL, newToken); code != http.StatusUnauthorized {
		t.Fatalf("leader sign-in after revoke = %d, want 401", code)
	}
	waitFor(t, "follower to refuse the revoked key", func() bool { return probe(t, srvFol.URL, newToken) == http.StatusUnauthorized })

	// a key held in both stores and revoked in Raft is refused, and the observer marks the
	// local row revoked on every node
	bothID, bothToken := seedLocalKey(t, lead.store, "agent-both")
	if code := probe(t, srvLead.URL, bothToken); code != http.StatusOK {
		t.Fatalf("leader-local key sign-in = %d, want 200", code)
	}
	if code, _ := cf.do("", http.MethodDelete, "/v1/admin/keys/"+bothID, "", ""); code != http.StatusOK {
		t.Fatalf("DELETE leader-local key via follower = %d, want 200", code)
	}
	if code := probe(t, srvLead.URL, bothToken); code != http.StatusUnauthorized {
		t.Fatalf("leader-local key after revoke = %d, want 401", code)
	}
	if k, found, _ := lead.svc.LocalAPIKey(context.Background(), bothID); !found || k.RevokedAt == nil {
		t.Fatalf("leader local row = %+v %v, want revoked", k, found)
	}

	// unknown keys are 404 on either node
	for _, c := range []policyClient{cf, cl} {
		if code, _ := c.do("", http.MethodDelete, "/v1/admin/keys/key-doesnotexist", "", ""); code != http.StatusNotFound {
			t.Fatalf("DELETE unknown on %s = %d, want 404", c.url, code)
		}
	}

	// a caller that is not a cluster peer cannot vouch for a follower-local revocation: forged
	// forwarding headers neither record a tombstone nor hide the 404
	req, _ := http.NewRequest(http.MethodDelete, srvLead.URL+"/v1/admin/keys/key-forged", nil)
	req.Header.Set(httpapi.HeaderForwardedBy, "fol")
	req.Header.Set(httpapi.HeaderLocalKeyRevoked, "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("forged local-revoked DELETE = %d, want 404", resp.StatusCode)
	}
	if _, found, _ := rnLead.ClusterFSM().APIKeyRevocation("key-forged"); found {
		t.Fatal("forged header recorded a cluster tombstone")
	}
}
