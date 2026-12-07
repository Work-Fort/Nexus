package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"

	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
)

// placeDaemon answers POST /v1/claims with claims (a JSON ClaimsView) and keeps the jobs
// submitted to it.
type placeDaemon struct {
	mu        sync.Mutex
	submitted []string
	asked     []string
}

func (d *placeDaemon) server(t *testing.T, claims string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/claims", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.asked = append(d.asked, string(b))
		d.mu.Unlock()
		_, _ = io.WriteString(w, claims)
	})
	mux.HandleFunc("POST /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.submitted = append(d.submitted, string(b))
		d.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"j1","priority":0,"state":"pending"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// nexus build --place and nexus add --place ask every machine, submit to the one with
// the most room for the job's claim and say which and why; a machine that does not answer is
// left out.
func TestPlaceSubmitsToTheMachineWithTheMostRoom(t *testing.T) {
	small, big := &placeDaemon{}, &placeDaemon{}
	ms := []api.Machine{
		{Name: "small", URL: small.server(t, `{"memory":{},"builds":{"free_gib":20},"builds_running":1,"build_slots":2,"pending":{},"job":{"lane":"build","pool":"builds","gib":24}}`).URL},
		{Name: "gone", URL: deadURL()},
		{Name: "big", URL: big.server(t, `{"memory":{},"builds":{"free_gib":40},"builds_running":1,"build_slots":2,"pending":{},"job":{"lane":"build","pool":"builds","gib":24}}`).URL},
	}
	out, err := runFleet(t, ms, "build", "app", "main", "--repo", "demo", "--owner", "o", "--place")
	if err != nil {
		t.Fatalf("build --place: %v\n%s", err, out)
	}
	if !strings.Contains(out, "placed on big: 40 GiB free in builds (claims 24), 1 of 2 build slots in use") || !strings.Contains(out, "gone (down:") || !strings.Contains(out, "queued build j1") {
		t.Errorf("build --place said:\n%s", out)
	}
	if len(big.submitted) != 1 || len(small.submitted) != 0 || !strings.Contains(big.submitted[0], `"profile":"app"`) {
		t.Errorf("submitted: big %v, small %v", big.submitted, small.submitted)
	}
	if len(small.asked) != 1 || small.asked[0] != big.submitted[0] {
		t.Errorf("the machines were not asked about the job as submitted: %v", small.asked)
	}

	// add --place with nothing that fits: the most room, and it waits there
	job := filepath.Join(t.TempDir(), "job.json")
	_ = os.WriteFile(job, []byte(`{"owner":"o","server":{"engine":"e","image_tag":"t","memory_gib":80},"steps":[{"tool":"fake"}]}`), 0o600)
	a, b := &placeDaemon{}, &placeDaemon{}
	ms = []api.Machine{
		{Name: "a", URL: a.server(t, `{"memory":{},"models":{"free_gib":30},"pending":{"main":0},"job":{"lane":"main","pool":"models","gib":80}}`).URL},
		{Name: "b", URL: b.server(t, `{"memory":{},"models":{"free_gib":50},"pending":{"main":2},"job":{"lane":"main","pool":"models","gib":80}}`).URL},
	}
	out, err = runFleet(t, ms, "add", job, "--place")
	if err != nil || !strings.Contains(out, "nothing has room for it now; placed on b: 50 GiB free in models (claims 80), 2 pending in the main lane, not enough room; it waits there") ||
		len(b.submitted) != 1 || len(a.submitted) != 0 {
		t.Errorf("add --place: %v\n%s", err, out)
	}

	// no machine answers
	if out, err := runFleet(t, []api.Machine{{Name: "gone", URL: deadURL()}}, "build", "app", "main", "--repo", "demo", "--place"); err == nil || !strings.Contains(err.Error(), "no machine can take the job") {
		t.Errorf("nothing to place on: %v\n%s", err, out)
	}
}

// list --cluster asks a head for its cluster lane and shows each job's member and state there,
// or why it waits.
func TestListCluster(t *testing.T) {
	var lane string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/queue" {
			_, _ = io.WriteString(w, `{"cluster":{"members":[],"unplaced":[],"placed":[],"job":{"id":"cj","state":"pending","hold":{"phase":"draining","members":[{"member":"m1","state":"waiting","waiting":"draining: build b1"}]}}}}`)
			return
		}
		lane = r.URL.Query().Get("lane")
		_, _ = io.WriteString(w, `{"total":2,"jobs":[`+
			`{"id":"b","owner":"o","priority":0,"state":"running","cluster":{"lane":"build","member":"m2","member_job":"b.p1","member_state":"running"}},`+
			`{"id":"w","owner":"o","priority":5,"state":"pending","cluster":{"lane":"main","waiting":"no member can start it now: m1 (main lane busy (job x runs))"}}]}`)
	}))
	t.Cleanup(srv.Close)
	root := &cobra.Command{Use: "nexus", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(Commands(func() string { return srv.URL }, func() ([]api.Machine, bool) { return nil, false }, func() *api.Machines { return &api.Machines{} })...)
	var out strings.Builder
	root.SetOut(&out)
	root.SetArgs([]string{"list", "--cluster"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "Cluster job cj: draining: m1 waiting (draining: build b1)\n") {
		t.Errorf("the cluster job first:\n%s", out.String())
	}
	if lane != "cluster" || !strings.Contains(out.String(), "MEMBER JOB") || !strings.Contains(out.String(), "b.p1") ||
		!strings.Contains(out.String(), "unplaced  5    w") || !strings.Contains(out.String(), "main lane busy") {
		t.Errorf("lane %q:\n%s", lane, out.String())
	}
}
