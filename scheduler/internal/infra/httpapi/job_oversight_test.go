// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	projA  = "prj_7d1e4c52-0b8f-4c57-9a34-2f6f1f0c9b11"
	projB  = "prj_c0a8e5d4-6f21-4b7e-8d13-5a9b7c3e2f40"
	issuer = "https://id.example.invalid/realms/fort"
)

// fakeDirectory is Hive's team directory; every Snapshot is a fresh reading.
type fakeDirectory struct {
	mu    sync.Mutex
	snap  domain.DirectorySnapshot
	down  bool
	reads int
	// onRead runs at every reading, before it answers (outside the lock)
	onRead func()
}

func (d *fakeDirectory) Snapshot(context.Context) (*domain.DirectorySnapshot, error) {
	d.mu.Lock()
	hook := d.onRead
	d.mu.Unlock()
	if hook != nil {
		hook()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	if d.down {
		return nil, domain.ErrDirectoryUnavailable
	}
	c := domain.DirectorySnapshot{Projects: map[string]domain.DirectoryProject{}, Unusable: map[string]bool{}}
	for k, v := range d.snap.Projects {
		c.Projects[k] = v
	}
	for k, v := range d.snap.Unusable {
		c.Unusable[k] = v
	}
	c.ActiveAgents = map[string]bool{}
	for k, v := range d.snap.ActiveAgents {
		c.ActiveAgents[k] = v
	}
	return &c, nil
}

func (d *fakeDirectory) set(f func(s *domain.DirectorySnapshot)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(&d.snap)
}

const oversightPolicy = `{
	"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
	"nexus": [
		{"principals": ["service-flow"], "capabilities": ["build:submit", "job:assert_project", "job:delegated_read"]},
		{"principals": ["dev"], "capabilities": ["build:submit", "job:submit:project:` + projA + `"]},
		{"principals": ["free"], "capabilities": ["build:submit"]},
		{"principals": ["peer", "lead-agent", "agt_lead", "agt_peer"], "capabilities": ["vm:read"]},
		{"principals": ["project-reader", "oidc:human-reader"], "capabilities": ["job:read:project:` + projA + `"]},
		{"principals": ["team-reader"], "capabilities": ["job:read:team:team-a"]},
		{"principals": ["auditor"], "capabilities": ["job:read_all"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]},
		{"principals": ["star"], "capabilities": ["*"]},
		{"principals": ["quarantined"], "capabilities": ["job:read:project:` + projA + `"]},
		{"principals": ["q-auditor"], "capabilities": ["job:read_all"]},
		{"principals": ["q-dev"], "capabilities": ["build:submit"]}
	]}`

func newOversightAPI(t *testing.T) (*scopeAPI, *fakeDirectory) {
	t.Helper()
	a := newScopeAPIPolicy(t, oversightPolicy)
	dir := &fakeDirectory{snap: domain.DirectorySnapshot{
		Projects: map[string]domain.DirectoryProject{
			projA: {ID: projA, TeamID: "team-a", TeamSlug: "alpha", LeadAgentIDs: []string{"lead-agent", "agt_lead"}},
			projB: {ID: projB, TeamID: "team-b"},
		},
		Unusable:     map[string]bool{"apikey:quarantined": true, "quarantined": true},
		ActiveAgents: map[string]bool{"lead-agent": true, "agt_lead": true, "agt_peer": true},
	}}
	a.svc.SetProjectDirectory(dir)
	a.svc.SetOIDCIssuer(issuer)
	return a, dir
}

func jobDoc(id, project string) string {
	p := ""
	if project != "" {
		p = `"hive_project_id":"` + project + `",`
	}
	return `{"id":"` + id + `","owner":"user:sam",` + p + appBuild + `}`
}

// Binding a job to a project needs a grant for it, a project-bound caller must name one, and
// the project must exist in Hive's directory now.
func TestSubmitBindsVerifiedProject(t *testing.T) {
	a, dir := newOversightAPI(t)
	for _, c := range []struct {
		as, doc string
		want    int
	}{
		{"dev", jobDoc("d1", projA), 201},
		{"dev", jobDoc("d2", ""), 403},     // project-bound: may not omit it
		{"dev", jobDoc("d3", projB), 403},  // not its project
		{"free", jobDoc("f1", ""), 201},    // unscoped: a job without a project
		{"free", jobDoc("f2", projA), 403}, // no grant for the project
		{"star", jobDoc("s1", projA), 403}, // "*" doesn't imply job:assert_project
		{"service-flow", jobDoc("sf1", projB), 201},
		{"service-flow", jobDoc("sf2", "prj_unknown"), 422}, // not in the directory
		{"service-flow", `{"id":"sf3","owner":"user:sam","labels":{"hive_project_id":"` + projA + `"},` + appBuild + `}`, 201},
	} {
		if code, body := a.do(c.as, "POST", "/v1/jobs", c.doc); code != c.want {
			t.Errorf("%s submits %s: %d %s; want %d", c.as, c.doc, code, body, c.want)
		}
	}
	// a label is never the project
	if _, body := a.do("admin", "GET", "/v1/jobs/sf3", ""); strings.Contains(body, `"hive_project_id":"`+projA+`","priority`) {
		t.Errorf("label inferred as the project: %s", body)
	}
	var job struct {
		HiveProjectID string `json:"hive_project_id"`
		SubmittedBy   string `json:"submitted_by"`
	}
	_, body := a.do("admin", "GET", "/v1/jobs/d1", "")
	_ = json.Unmarshal([]byte(body), &job)
	if job.HiveProjectID != projA || job.SubmittedBy != "apikey:dev" {
		t.Errorf("stored job: %+v", job)
	}
	// the directory can't be read: refused, never bound without checking
	dir.set(func(*domain.DirectorySnapshot) {})
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	if code, body := a.do("dev", "POST", "/v1/jobs", jobDoc("d4", projA)); code != 503 {
		t.Errorf("directory down: %d %s", code, body)
	}
}

// Who reads a project's job: its submitter, the project's Leads now, project and owning-team
// grants, job:read_all and node:admin. Read only: they can't cancel. Peers and quarantined
// principals are refused; legacy jobs stay admin-only.
func TestJobOversightReads(t *testing.T) {
	a, dir := newOversightAPI(t)
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pb", projB)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	if code, body := a.do("", "POST", "/v1/jobs", jobDoc("legacy", "")); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	for _, c := range []struct {
		as, id string
		want   int
	}{
		{"service-flow", "pa", 200},
		{"lead-agent", "pa", 200},
		{"lead-agent", "pb", 403},
		{"project-reader", "pa", 200},
		{"project-reader", "pb", 403},
		{"team-reader", "pa", 200},
		{"team-reader", "pb", 403},
		{"auditor", "pa", 200},
		{"admin", "pa", 200},
		{"peer", "pa", 403},
		{"quarantined", "pa", 403},
		{"lead-agent", "legacy", 403},
		{"project-reader", "legacy", 403},
		{"admin", "legacy", 200},
	} {
		for _, path := range []string{"/v1/jobs/" + c.id, "/v1/jobs/" + c.id + "/render"} {
			if code, body := a.do(c.as, "GET", path, ""); code != c.want {
				t.Errorf("%s GET %s: %d %s; want %d", c.as, path, code, body, c.want)
			}
		}
	}
	// read only
	for _, as := range []string{"lead-agent", "project-reader", "team-reader", "auditor"} {
		if code, _ := a.do(as, "POST", "/v1/jobs/pa/cancel", ""); code == 200 {
			t.Errorf("%s cancelled an overseen job", as)
		}
	}
	// listings filter before counting, with one directory reading
	list := func(as string) (ids []string, total int) {
		t.Helper()
		dir.mu.Lock()
		before := dir.reads
		dir.mu.Unlock()
		code, body := a.do(as, "GET", "/v1/jobs", "")
		if code != 200 {
			t.Fatalf("list as %s: %d %s", as, code, body)
		}
		dir.mu.Lock()
		if as != "admin" && dir.reads-before != 1 {
			t.Errorf("list as %s read the directory %d times", as, dir.reads-before)
		}
		dir.mu.Unlock()
		var out struct {
			Jobs  []struct{ ID string } `json:"jobs"`
			Total int                   `json:"total"`
		}
		_ = json.Unmarshal([]byte(body), &out)
		for _, j := range out.Jobs {
			ids = append(ids, j.ID)
		}
		return ids, out.Total
	}
	if ids, total := list("lead-agent"); total != 1 || fmt.Sprint(ids) != "[pa]" {
		t.Errorf("Lead's list: %v total %d", ids, total)
	}
	if ids, total := list("peer"); total != 0 || len(ids) != 0 {
		t.Errorf("peer's list: %v total %d", ids, total)
	}
	if _, total := list("admin"); total != 3 {
		t.Errorf("admin's list: total %d", total)
	}
	// a Lead removed in Hive loses the read at once; an unreachable directory refuses
	dir.set(func(s *domain.DirectorySnapshot) {
		p := s.Projects[projA]
		p.LeadAgentIDs = nil
		s.Projects[projA] = p
	})
	if code, _ := a.do("lead-agent", "GET", "/v1/jobs/pa", ""); code != 403 {
		t.Errorf("removed Lead still reads: %d", code)
	}
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	for _, as := range []string{"project-reader", "team-reader"} {
		if code, _ := a.do(as, "GET", "/v1/jobs/pa", ""); code != 403 {
			t.Errorf("%s reads with the directory down: %d", as, code)
		}
	}
	if code, _ := a.do("service-flow", "GET", "/v1/jobs/pa", ""); code != 200 {
		t.Errorf("the submitter needs no directory: %d", code)
	}
}

// A quarantined principal reads nothing, whatever grants it: not by job:read_all, not the
// jobs it submitted itself. job:read_all (unlike node:admin) needs the directory readable.
func TestQuarantineDeniesEveryReadPath(t *testing.T) {
	a, dir := newOversightAPI(t)
	if code, body := a.do("q-dev", "POST", "/v1/jobs", jobDoc("own", "")); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	listTotal := func(as string) (int, int) {
		t.Helper()
		code, body := a.do(as, "GET", "/v1/jobs", "")
		var out struct {
			Jobs  []json.RawMessage `json:"jobs"`
			Total int               `json:"total"`
		}
		_ = json.Unmarshal([]byte(body), &out)
		if code != 200 {
			t.Fatalf("list as %s: %d %s", as, code, body)
		}
		return len(out.Jobs), out.Total
	}
	// before quarantine both read
	if code, _ := a.do("q-auditor", "GET", "/v1/jobs/pa", ""); code != 200 {
		t.Fatalf("auditor reads: %d", code)
	}
	if code, _ := a.do("q-dev", "GET", "/v1/jobs/own", ""); code != 200 {
		t.Fatalf("submitter reads: %d", code)
	}
	dir.set(func(s *domain.DirectorySnapshot) {
		s.Unusable["apikey:q-auditor"] = true
		s.Unusable["q-dev"] = true // by agent ID
	})
	for _, c := range []struct{ as, id string }{{"q-auditor", "pa"}, {"q-auditor", "own"}, {"q-dev", "own"}} {
		for _, path := range []string{"/v1/jobs/" + c.id, "/v1/jobs/" + c.id + "/render", "/v1/jobs/" + c.id + "/artifacts"} {
			if code, body := a.do(c.as, "GET", path, ""); code != 403 {
				t.Errorf("quarantined %s GET %s: %d %s", c.as, path, code, body)
			}
		}
	}
	for _, as := range []string{"q-auditor", "q-dev"} {
		if n, total := listTotal(as); n != 0 || total != 0 {
			t.Errorf("quarantined %s lists %d jobs, total %d", as, n, total)
		}
	}
	// node:admin and the submitter are unaffected by others' quarantine
	if n, total := listTotal("admin"); n != 2 || total != 2 {
		t.Errorf("admin lists %d, total %d", n, total)
	}
	// directory unreachable: job:read_all fails closed, node:admin keeps reading
	dir.set(func(s *domain.DirectorySnapshot) { delete(s.Unusable, "apikey:q-auditor") })
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	if code, _ := a.do("auditor", "GET", "/v1/jobs/pa", ""); code != 403 {
		t.Errorf("job:read_all with the directory down: %d", code)
	}
	if n, total := listTotal("auditor"); n != 0 || total != 0 {
		t.Errorf("job:read_all lists %d, total %d with the directory down", n, total)
	}
	if code, _ := a.do("admin", "GET", "/v1/jobs/pa", ""); code != 200 {
		t.Errorf("node:admin with the directory down: %d", code)
	}
}
