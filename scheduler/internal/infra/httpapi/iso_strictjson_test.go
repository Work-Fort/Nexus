package httpapi_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

func TestIsolatedAdmitRefusesAmbiguousDocuments(t *testing.T) {
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	policy := testkit.Policy(1)
	policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterMember}
	svc, _ := service.New(service.Config{MachineName: "member-a", Policy: policy, BaselineSHA: sha, BaselineSlots: 4,
		BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second},
		service.Deps{Store: store, Machine: mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	al, err := domain.NewAllowlist([]string{"10.0.0.9"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	httpapi.RegisterCluster(mux, svc, al)

	id := domain.IsolatedMemberJobID("head-1", "job-1", 1, 1)
	good := `{"id":"` + id + `","isolation":{"profile":1},"network":"none"}`
	with := func(extra string) string { return strings.TrimSuffix(good, "}") + "," + extra + "}" }
	// body builds an admission whose digest matches raw, so only the named fault refuses it.
	body := func(raw string) string {
		b, err := json.Marshal(map[string]any{
			"binding": map[string]any{"head": "head-1", "head_job": "job-1", "head_generation": "1", "member": "member-a",
				"member_job_id": id, "attempt": 1, "job_digest": domain.JobDigest([]byte(raw)),
				"isolation": map[string]any{"profile": 1}},
			"raw_job": base64.StdEncoding.EncodeToString([]byte(raw)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	post := func(body string) (int, string) {
		r := httptest.NewRequest(http.MethodPost, "/v1/cluster/placements/v2/isolated", strings.NewReader(body))
		r.RemoteAddr = "10.0.0.9:5555"
		leaf := &x509.Certificate{DNSNames: []string{"head-1"}}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	rows := func() (n int) {
		if err := store.DB().QueryRow("SELECT COUNT(*) FROM isolated_placement_attempts").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	ok := body(good)
	for name, c := range map[string]struct {
		body string
		code int
		want string
	}{
		"oversize body":             {ok + strings.Repeat(" ", 1<<20), 413, "too large"},
		"duplicate top-level key":   {strings.TrimSuffix(ok, "}") + `,"aged":false,"aged":true}`, 400, "duplicate JSON key"},
		"duplicate nested key":      {strings.Replace(ok, `"attempt":1`, `"attempt":2,"attempt":1`, 1), 400, "duplicate JSON key"},
		"outer alias collision":     {strings.Replace(ok, `"head_job":`, `"headJob":"job-1","head_job":`, 1), 400, "duplicate JSON key"},
		"raw duplicate key":         {body(with(`"id":"` + id + `"`)), 400, "duplicate JSON key"},
		"raw nested duplicate":      {body(with(`"guards":{"a":1,"a":2}`)), 400, "duplicate JSON key"},
		"raw alias collision":       {body(with(`"output_sink":{},"outputSink":{}`)), 400, "duplicate JSON key"},
		"raw nested alias":          {body(strings.Replace(good, `"profile":1`, `"profile":1,"required_vmm":"qemu","requiredVmm":"qemu"`, 1)), 400, "duplicate JSON key"},
		"raw unknown nested field":  {body(with(`"steps":[{"surprise":1}]`)), 400, "unknown field"},
		"raw undefined nested enum": {body(strings.Replace(good, `"profile":1`, `"profile":99`, 1)), 400, "99"},
		"raw host network":          {body(strings.Replace(good, `"none"`, `"host"`, 1)), 400, "network"},
		"raw null network":          {body(strings.Replace(good, `"none"`, `null`, 1)), 400, "network"},
		"raw trailing data":         {body(good + `{}`), 400, "after the JSON value"},
	} {
		if code, out := post(c.body); code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%s: %d %s, want %d %q", name, code, out, c.code, c.want)
		}
		if n := rows(); n != 0 {
			t.Fatalf("%s: %d ledger rows, want none", name, n)
		}
	}
	// the control: the same admission without a fault is admitted
	if code, out := post(ok); code != http.StatusOK || rows() != 1 {
		t.Fatalf("control: %d %s, rows %d", code, out, rows())
	}
}
