package httpapi_test

import (
	"context"
	"database/sql"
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

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// isoTestStore is what the isolated read tests need of the store: raw rows to seed.
type isoTestStore interface {
	DB() *sql.DB
	CreateIsolatedHeadJob(ctx context.Context, id string, raw []byte, iso domain.IsolationReq, in domain.IsolatedHeadIntent, submittedBy ...string) error
}

type isoReadAPI struct {
	t     *testing.T
	srv   *httptest.Server
	store isoTestStore
	svc   *service.Service
}

// newIsoReadAPI serves the API with a policy; the caller is the header As, authenticated by the
// method in the header Via ("apikey" by default, "peer_token" for a cluster peer), or loopback.
func newIsoReadAPI(t *testing.T) *isoReadAPI {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/v1/jobs"]}],
		"nexus": [
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["alice", "bob", "peer-1"], "capabilities": ["build:submit"]}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	policy := func() *auth.PolicyEngine { return pe }
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, _ := service.New(service.Config{Policy: testkit.Policy(1), BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800,
		ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: store, Machine: mach, Log: log, AuthPolicy: authz.Provider(policy)})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: r.Header.Get("Via")}
		if p.AuthMethod == "" {
			p.AuthMethod = "apikey"
		}
		if p.Subject == "" {
			p = auth.Principal{Subject: "loopback", AuthMethod: "loopback"}
		}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	return &isoReadAPI{t: t, srv: srv, store: store, svc: svc}
}

func (a *isoReadAPI) get(method, as, via, id string, hdr ...string) (int, []byte) {
	a.t.Helper()
	req, _ := http.NewRequest(method, a.srv.URL+"/v1/jobs/"+id, nil)
	req.Header.Set("As", as)
	req.Header.Set("Via", via)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// seedAttempt stores one attempt of head-a/job1 generation 1 directly: its ledger row and its job
// row with the given state, evidence (a JSON array), sink receipt and submitter.
func (a *isoReadAPI) seedAttempt(attempt uint32, state, evidence, receipt, submittedBy string) string {
	a.t.Helper()
	id := domain.IsolatedMemberJobID("head-a", "job1", 1, attempt)
	raw := `{"id":"` + id + `","isolation":{"profile":1},"build":{"repo":"/srv/host/secret.git"}}`
	db := a.store.DB()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.ExecContext(context.Background(), `INSERT INTO isolated_placement_attempts
	  (head, head_job, head_generation, attempt, member, member_job_id, job_digest, isolation_json, status, created_at)
	  VALUES ('head-a', 'job1', 1, ?, 'member-b', ?, ?, '{"profile":1}', 'admitted', ?)`,
		attempt, id, domain.JobDigest([]byte(raw)), now); err != nil {
		a.t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO isolated_jobs
	  (id, raw_job, job_digest, isolation_json, head_generation, state, isolation_evidence_json, sink_receipt_json,
	   submitted_by, cleanup_status, created_at, updated_at)
	  VALUES (?, ?, ?, '{"profile":1}', 1, ?, ?, ?, ?, 'pending', ?, ?)`,
		id, []byte(raw), domain.JobDigest([]byte(raw)), state, evidence, receipt, submittedBy, now, now); err != nil {
		a.t.Fatal(err)
	}
	return id
}

func evidenceJSON(t *testing.T, id string, attempt int32, gen string) string {
	t.Helper()
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&nexusv1.IsolationEvidence{
		JobId: id, Attempt: attempt, Step: "s", SandboxGeneration: gen,
		KernelIdentity: "host-kernel-6.18", VerificationDetail: "raw detail 10.0.0.7",
		EffectiveExports:          &nexusv1.ObservedStringList{Values: []string{"/srv/host/export"}},
		EnforcedInferenceEndpoint: "10.0.0.7:8080",
		ResolvedImageDigest:       "sha256:" + strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	return "[" + string(b) + "]"
}

func decodeStrictJob(t *testing.T, body []byte) *nexusv1.Job {
	t.Helper()
	var j nexusv1.Job
	if err := protojson.Unmarshal(body, &j); err != nil {
		t.Fatalf("not a Proto Job: %v\n%s", err, body)
	}
	return &j
}

// GET /v1/jobs/{id} on an isolated job is one snapshot: the current attempt, its own sink receipt,
// the isolation requirement as spec.isolation, and the evidence of every attempt (each bound to
// its own attempt) for audit. HEAD answers the same without a body.
func TestIsolatedJobGetServesConsistentSnapshot(t *testing.T) {
	a := newIsoReadAPI(t)
	id1 := domain.IsolatedMemberJobID("head-a", "job1", 1, 1)
	id2 := domain.IsolatedMemberJobID("head-a", "job1", 1, 2)
	a.seedAttempt(1, "failed", evidenceJSON(t, id1, 1, "g1"), "", "apikey:alice")
	a.seedAttempt(2, "done", evidenceJSON(t, id2, 2, "g2"), `{"digest":"sha256:`+strings.Repeat("b", 64)+`"}`, "apikey:alice")

	code, body := a.get("GET", "", "", id2)
	if code != http.StatusOK {
		t.Fatalf("GET = %d %s", code, body)
	}
	j := decodeStrictJob(t, body)
	if j.GetId() != id2 || j.GetAttempt() != 2 || j.GetState() != "done" || j.GetSpec().GetIsolation() == nil {
		t.Errorf("job = %v", j)
	}
	if j.GetSinkReceipt().GetDigest() != "sha256:"+strings.Repeat("b", 64) {
		t.Errorf("sink receipt = %v", j.GetSinkReceipt())
	}
	evs := j.GetIsolationEvidence()
	if len(evs) != 2 || evs[0].GetAttempt() != 1 || evs[0].GetJobId() != id1 || evs[1].GetAttempt() != 2 || evs[1].GetJobId() != id2 {
		t.Fatalf("evidence = %v, want both attempts, each bound to its own attempt", evs)
	}
	if evs[1].GetResolvedImageDigest() != "sha256:"+strings.Repeat("a", 64) || evs[1].GetKernelIdentity() == "" {
		t.Errorf("loopback (admin view) evidence = %v", evs[1])
	}
	// the earlier attempt is read with its own (empty) receipt, never the retry's
	if _, b1 := a.get("GET", "", "", id1); decodeStrictJob(t, b1).GetSinkReceipt() != nil {
		t.Errorf("attempt 1 shows a sink receipt: %s", b1)
	}
	if code, body := a.get("HEAD", "", "", id2); code != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD = %d %q", code, body)
	}
}

// Pending, failed and incomplete-cleanup isolated jobs with missing or unreadable evidence stay
// inspectable: never a 500.
func TestIsolatedJobGetWithoutEvidenceIsInspectable(t *testing.T) {
	a := newIsoReadAPI(t)
	for i, c := range []struct{ state, evidence string }{
		{"pending", "[]"}, {"failed", "[]"}, {"running", "not json"}, {"failed", `[{"bogus":1}]`},
	} {
		id := a.seedAttempt(uint32(i+1), c.state, c.evidence, "", "")
		if _, err := a.store.DB().Exec(`UPDATE isolated_jobs SET cleanup_status = 'cleanup_failed' WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
		code, body := a.get("GET", "", "", id)
		if code != http.StatusOK {
			t.Errorf("%s/%s: GET = %d %s", c.state, c.evidence, code, body)
			continue
		}
		if j := decodeStrictJob(t, body); j.GetState() != c.state {
			t.Errorf("state = %q, want %q", j.GetState(), c.state)
		}
	}
}

// Only node:admin (or loopback) and the job's recorded submitter read an isolated job. The
// free-form owner, another namespace's same name, a missing submitter and a cluster peer's
// certificate grant nothing.
func TestIsolatedJobGetReadBoundary(t *testing.T) {
	a := newIsoReadAPI(t)
	id := domain.IsolatedMemberJobID("head-a", "job1", 1, 1)
	a.seedAttempt(1, "done", evidenceJSON(t, id, 1, "g1"), "", "apikey:alice")
	unbound := a.seedAttempt(2, "done", "[]", "", "")
	for _, c := range []struct {
		as, via, id string
		want        int
	}{
		{"alice", "apikey", id, http.StatusOK},
		{"admin", "apikey", id, http.StatusOK},
		{"", "", id, http.StatusOK}, // loopback
		{"bob", "apikey", id, http.StatusForbidden},
		{"alice", "mtls", id, http.StatusForbidden}, // same name, another namespace
		{"peer-1", "peer_token", id, http.StatusForbidden},
		{"admin", "peer_token", id, http.StatusForbidden},
		{"alice", "apikey", unbound, http.StatusForbidden},
		{"admin", "apikey", unbound, http.StatusOK},
	} {
		for _, m := range []string{"GET", "HEAD"} {
			if code, body := a.get(m, c.as, c.via, c.id); code != c.want {
				t.Errorf("%s %s as %s/%s = %d %s, want %d", m, c.id, c.via, c.as, code, body, c.want)
			}
		}
	}
	// A forwarded request (X-Nexus-Via) never carries caller authority, whoever it claims to be.
	for _, as := range []string{"alice", "admin", ""} {
		for _, m := range []string{"GET", "HEAD"} {
			if code, body := a.get(m, as, "apikey", id, "X-Nexus-Via", "head"); code != http.StatusForbidden {
				t.Errorf("%s via X-Nexus-Via as %q = %d %s, want 403", m, as, code, body)
			}
		}
	}
}

// A submitter without node:admin never sees raw host details: kernel identity, exports, details
// and raw endpoint addresses are left out (lists absent, never []), and so is the job document
// beyond its isolation requirement.
func TestIsolatedJobGetRedactsForNonAdmin(t *testing.T) {
	a := newIsoReadAPI(t)
	id := domain.IsolatedMemberJobID("head-a", "job1", 1, 1)
	a.seedAttempt(1, "done", evidenceJSON(t, id, 1, "g1"), "", "apikey:alice")

	_, body := a.get("GET", "alice", "apikey", id)
	for _, leak := range []string{"host-kernel", "10.0.0.7", "/srv/host", "effective_exports", "kernel_identity", "verification_detail"} {
		if strings.Contains(string(body), leak) {
			t.Errorf("non-admin answer contains %q: %s", leak, body)
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	ev := doc["isolation_evidence"].([]any)[0].(map[string]any)
	if _, ok := ev["effective_exports"]; ok {
		t.Errorf("effective_exports present for non-admin: %v", ev)
	}
	j := decodeStrictJob(t, body)
	if j.GetSpec().GetIsolation() == nil || j.GetSpec().GetBuild() != nil {
		t.Errorf("non-admin spec = %v, want only isolation", j.GetSpec())
	}
	if j.GetIsolationEvidence()[0].GetResolvedImageDigest() == "" {
		t.Errorf("resolved image digest redacted: %v", j.GetIsolationEvidence()[0])
	}

	_, body = a.get("GET", "admin", "apikey", id)
	for _, want := range []string{"host-kernel", "/srv/host/export", "10.0.0.7"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("admin answer lacks %q: %s", want, body)
		}
	}
}

// Isolated jobs live outside the legacy jobs table: a mixed GET /v1/jobs list and its total never
// show or count them, for any caller; the legacy sub-reads of an isolated id find nothing.
func TestIsolatedJobsStayOutOfLegacyReads(t *testing.T) {
	a := newIsoReadAPI(t)
	id := a.seedAttempt(1, "done", "[]", "", "apikey:alice")
	for _, as := range []string{"alice", "bob", "admin"} {
		req, _ := http.NewRequest("GET", a.srv.URL+"/v1/jobs", nil)
		req.Header.Set("As", as)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var out struct {
			Jobs  []map[string]any `json:"jobs"`
			Total int              `json:"total"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.Total != 0 || len(out.Jobs) != 0 || strings.Contains(string(b), id) {
			t.Errorf("list as %s = %d %s (%v)", as, resp.StatusCode, b, err)
		}
	}
	for _, sub := range []string{"/render", "/artifacts", "/artifacts/content?path=a", "/steps/s/log", "/files",
		"/files/content?path=a", "/engine-log"} {
		for _, as := range []string{"bob", "alice", "admin"} {
			for _, m := range []string{"GET", "HEAD"} {
				code, b := a.get(m, as, "apikey", id+sub)
				if code != http.StatusForbidden {
					t.Errorf("%s %s as %s = %d %s, want 403", m, sub, as, code, b)
				}
			}
		}
	}
}

// A non-admin reader keeps a logical inference endpoint name but never a raw address, and the
// lists left out stay absent (never []); the raw job error is replaced for non-admin readers.
func TestIsolatedJobGetRedactsEndpointListsAndError(t *testing.T) {
	a := newIsoReadAPI(t)
	logical := domain.IsolatedMemberJobID("head-a", "job1", 1, 1)
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&nexusv1.IsolationEvidence{
		JobId: logical, Attempt: 1, Step: "s", SandboxGeneration: "g1", EnforcedInferenceEndpoint: "strata-local",
		ResolvedImageDigest: "sha256:" + strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	a.seedAttempt(1, "failed", "["+string(b)+"]", "", "apikey:alice")
	raw := domain.IsolatedMemberJobID("head-a", "job1", 1, 2)
	a.seedAttempt(2, "failed", evidenceJSON(t, raw, 2, "g2"), "", "apikey:alice")
	if _, err := a.store.DB().Exec(`UPDATE isolated_jobs SET error = ? WHERE id IN (?, ?)`,
		"qemu exited: /var/lib/nexus/kata/vm.sock unreachable at 10.9.8.7", logical, raw); err != nil {
		t.Fatal(err)
	}

	_, body := a.get("GET", "alice", "apikey", raw)
	for _, leak := range []string{"10.9.8.7", "/var/lib/nexus", "qemu", "10.0.0.7"} {
		if strings.Contains(string(body), leak) {
			t.Errorf("non-admin answer contains %q: %s", leak, body)
		}
	}
	j := decodeStrictJob(t, body)
	if j.GetError() != "isolated execution failed" {
		t.Errorf("non-admin error = %q", j.GetError())
	}
	var doc struct {
		Evidence []map[string]any `json:"isolation_evidence"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || len(doc.Evidence) != 2 {
		t.Fatalf("evidence = %v (%v)", doc.Evidence, err)
	}
	if got := doc.Evidence[0]["enforced_inference_endpoint"]; got != "strata-local" {
		t.Errorf("logical endpoint = %v, want strata-local", got)
	}
	for i, ev := range doc.Evidence {
		for _, k := range []string{"effective_exports", "guest_routes", "guest_interfaces"} {
			if v, ok := ev[k]; ok {
				t.Errorf("evidence %d: %s = %v for non-admin, want absent", i, k, v)
			}
		}
	}
	if _, ok := doc.Evidence[1]["enforced_inference_endpoint"]; ok {
		t.Errorf("raw endpoint kept for non-admin: %v", doc.Evidence[1])
	}

	_, body = a.get("GET", "admin", "apikey", raw)
	if !strings.Contains(string(body), "10.9.8.7") || !strings.Contains(string(body), "/var/lib/nexus/kata/vm.sock") {
		t.Errorf("admin error redacted: %s", body)
	}
}

// A head's own isolated job can have any id: it reads through the same boundary, its recorded
// submitter comes from the authenticated caller (never the raw job's "owner"), and every attempt
// of its generation shows with its own evidence while the receipt is the completing attempt's.
func TestIsolatedHeadJobGetBoundaryAndHistory(t *testing.T) {
	a := newIsoReadAPI(t)
	ctx := context.Background()
	const id = "eval-head-1"
	receipt := `{"digest":"sha256:` + strings.Repeat("c", 64) + `"}`
	in := domain.IsolatedHeadIntent{HeadJob: id, HeadGeneration: 1, Version: 1, Attempt: 2,
		Completed: true, CompletedAttempt: 2, SinkReceipt: receipt}
	raw := []byte(`{"id":"` + id + `","owner":"bob","isolation":{"profile":1}}`)
	if err := a.store.CreateIsolatedHeadJob(ctx, id, raw, domain.IsolationReq{Profile: 1}, in, "apikey:alice"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for attempt := uint32(1); attempt <= 2; attempt++ {
		ev := evidenceJSON(t, id, int32(attempt), fmt.Sprintf("g%d", attempt))
		e := domain.IsolatedHistoryEntry{Binding: domain.IsolatedBinding{HeadJob: id, HeadGeneration: 1, Attempt: attempt, Member: "m"},
			Resolved: &domain.StoredIsolatedAttempt{Status: domain.IsolatedAdmitted, IsolationEvidence: ev}}
		eb, _ := json.Marshal(e)
		if _, err := a.store.DB().Exec(`INSERT INTO isolated_head_history (head_job, head_generation, attempt, member, entry_json, updated_at)
		  VALUES (?, 1, ?, 'm', ?, ?)`, id, attempt, string(eb), now); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		as, via string
		want    int
	}{
		{"bob", "apikey", http.StatusForbidden}, // matches the raw job's owner label only
		{"alice", "mtls", http.StatusForbidden},
		{"alice", "apikey", http.StatusOK},
		{"admin", "apikey", http.StatusOK},
	} {
		if code, body := a.get("GET", c.as, c.via, id); code != c.want {
			t.Errorf("GET as %s/%s = %d %s, want %d", c.via, c.as, code, body, c.want)
		}
	}
	_, body := a.get("GET", "alice", "apikey", id)
	j := decodeStrictJob(t, body)
	if j.GetAttempt() != 2 || j.GetSinkReceipt() == nil || len(j.GetIsolationEvidence()) != 2 {
		t.Fatalf("head snapshot = %s", body)
	}
	for i, ev := range j.GetIsolationEvidence() {
		if ev.GetAttempt() != int32(i+1) || ev.GetJobId() != id || ev.GetSandboxGeneration() != fmt.Sprintf("g%d", i+1) {
			t.Errorf("evidence %d bound to %v", i, ev)
		}
	}
	// the current attempt not completed yet: no receipt, even though an earlier one may exist
	if _, err := a.store.DB().Exec(`UPDATE isolated_jobs SET cluster_run_json = json_set(cluster_run_json, '$.Attempt', 3) WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	_, body = a.get("GET", "admin", "apikey", id)
	if j := decodeStrictJob(t, body); j.GetSinkReceipt() != nil || j.GetAttempt() != 3 {
		t.Errorf("retry paired with an earlier attempt's receipt: %s", body)
	}
}

// POST /v1/jobs/{id}/cancel of an isolated job has the read's boundary: the recorded submitter or
// node:admin, never a forwarded request, and never the ordinary cancel.
func TestIsolatedHeadJobCancelBoundary(t *testing.T) {
	a := newIsoReadAPI(t)
	a.svc.SetIsolatedHead(service.NewIsolatedHeadCoordinator(a.store.(service.IsolatedHeadStore), nil, "head-a",
		func() string { return domain.ClusterHead }))
	create := func(id string) {
		t.Helper()
		in := domain.IsolatedHeadIntent{HeadJob: id, HeadGeneration: 1, Version: 1}
		raw := []byte(`{"id":"` + id + `","owner":"bob","isolation":{"profile":1}}`)
		if err := a.store.CreateIsolatedHeadJob(context.Background(), id, raw, domain.IsolationReq{Profile: 1}, in, "apikey:alice"); err != nil {
			t.Fatal(err)
		}
	}
	requested := func(id string) bool {
		t.Helper()
		in, err := a.store.(service.IsolatedHeadStore).IsolatedHeadIntent(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return in.CancelRequested
	}
	via := []string{"X-Nexus-Via", "other"}
	for i, c := range []struct {
		as, via string
		hdr     []string
		want    int
	}{
		{"bob", "apikey", nil, http.StatusForbidden}, // the raw job's owner label is no authority
		{"alice", "mtls", nil, http.StatusForbidden},
		{"peer-1", "peer_token", nil, http.StatusForbidden},
		{"alice", "apikey", via, http.StatusForbidden},
		{"admin", "apikey", via, http.StatusForbidden},
		{"", "", via, http.StatusForbidden},
		{"alice", "apikey", nil, http.StatusOK},
		{"admin", "apikey", nil, http.StatusOK},
	} {
		id := fmt.Sprintf("cancel-%d", i)
		create(id)
		code, body := a.get("POST", c.as, c.via, id+"/cancel", c.hdr...)
		if code != c.want {
			t.Errorf("cancel as %s/%s %v = %d %s, want %d", c.via, c.as, c.hdr, code, body, c.want)
		}
		if got := requested(id); got != (c.want == http.StatusOK) {
			t.Errorf("cancel as %s/%s %v recorded: %t", c.via, c.as, c.hdr, got)
		}
		if code == http.StatusOK && decodeStrictJob(t, body).GetId() != id {
			t.Errorf("answer %s", body)
		}
	}

	// An id that is not isolated is the ordinary cancel's.
	if code, body := a.get("POST", "alice", "apikey", "nope/cancel"); code != http.StatusNotFound {
		t.Errorf("unknown id = %d %s", code, body)
	}
	// A member's attempt is cancelled through its head only, a finished job not at all.
	member := a.seedAttempt(1, "running", "[]", "", "apikey:alice")
	if code, body := a.get("POST", "alice", "apikey", member+"/cancel"); code != http.StatusConflict {
		t.Errorf("member attempt = %d %s", code, body)
	}
	create("over")
	if _, err := a.store.DB().Exec(`UPDATE isolated_jobs SET state = 'done' WHERE id = 'over'`); err != nil {
		t.Fatal(err)
	}
	if code, body := a.get("POST", "alice", "apikey", "over/cancel"); code != http.StatusConflict || requested("over") {
		t.Errorf("finished job = %d %s", code, body)
	}
}
