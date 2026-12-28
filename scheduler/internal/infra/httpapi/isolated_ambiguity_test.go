package httpapi_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// TestLegacyRoutesFailClosedOnIsolatedCollision: an older binary created a legacy job whose id
// isolated storage also holds (a downgrade collision); GET, cancel, requeue and move on that id
// return 409 instead of reading or mutating either row.
func TestLegacyRoutesFailClosedOnIsolatedCollision(t *testing.T) {
	ctx := context.Background()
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
		ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: store, Machine: mach, Log: log})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewServer(httpapi.WithMiddleware(mux, log))
	t.Cleanup(func() { srv.Close(); _ = store.Close() })

	b := domain.IsolatedBinding{Head: "head-a", HeadJob: "job1", HeadGeneration: 1, Member: "member-b", Attempt: 1,
		Isolation: domain.IsolationReq{Profile: 1}}
	b.MemberJobID = domain.IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt)
	raw := []byte(`{"id":"` + b.MemberJobID + `","isolation":{"profile":1}}`)
	b.JobDigest = domain.JobDigest(raw)
	if res, err := store.AdmitIsolated(ctx, b, raw, false, nil); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %v %v", res, err)
	}
	// a failed legacy row so requeue would otherwise be allowed
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO jobs (id, owner, priority, attempt, state, server_key, submitted_at, spec, run, lane)
	  VALUES (?, 'o', 0, 1, ?, '', 1798416000, '{}', '{}', 'main')`, b.MemberJobID, int(domain.JobFailed)); err != nil {
		t.Fatal(err)
	}
	id := b.MemberJobID
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/jobs/" + id, ""},
		{"POST", "/v1/jobs/" + id + "/cancel", ""},
		{"POST", "/v1/jobs/" + id + "/requeue", ""},
		{"POST", "/v1/jobs/" + id + "/move", `{"to":"top"}`},
		{"PUT", "/v1/jobs/" + id + "/priority", `{"priority":5}`},
	} {
		if code, out := call(t, srv, c.method, c.path, c.body); code != http.StatusConflict {
			t.Errorf("%s %s = %d %v, want 409", c.method, c.path, code, out)
		}
	}
	var n int
	if err := store.DB().QueryRow("SELECT COUNT(*) FROM jobs").Scan(&n); err != nil || n != 1 {
		t.Errorf("legacy jobs = %d, %v; want only the colliding row (no requeue created)", n, err)
	}
}
