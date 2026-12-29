// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
)

type delegatedVectors struct {
	Messages []struct {
		ID   string          `json:"id"`
		Type string          `json:"type"`
		Body json.RawMessage `json:"body"`
	} `json:"messages"`
	Calls []struct {
		ID      string          `json:"id"`
		Route   string          `json:"route"`
		PathID  string          `json:"path_id"`
		Type    string          `json:"type"`
		Refused string          `json:"refused"`
		Body    json.RawMessage `json:"body"`
	} `json:"calls"`
	UnknownNames []struct {
		ID      string          `json:"id"`
		Refused string          `json:"refused"`
		Body    json.RawMessage `json:"body"`
	} `json:"unknown_names"`
}

func loadDelegatedVectors(t *testing.T) delegatedVectors {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "nexus_delegated_job_read.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v delegatedVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The checks of the context refuse exactly the part the contract vectors name, in their order.
func TestDelegatedReadContractVectors(t *testing.T) {
	v := loadDelegatedVectors(t)
	jobs := map[string]*domain.Job{}
	for _, m := range v.Messages {
		if m.Type != "workfort.nexus.v1.Job" {
			continue
		}
		var j nexusv1.Job
		if err := protojson.Unmarshal(m.Body, &j); err != nil {
			t.Fatalf("message %s: %v", m.ID, err)
		}
		// the messages are written back unchanged, as Nexus's own Job answer is
		if b, err := json.Marshal(&domain.Job{ID: j.GetId(), HiveProjectID: j.GetHiveProjectId()}); err != nil || (j.GetHiveProjectId() != "" && !strings.Contains(string(b), j.GetHiveProjectId())) {
			t.Errorf("message %s: hive_project_id not on the job answer: %s", m.ID, b)
		}
		jobs[j.GetId()] = &domain.Job{ID: j.GetId(), Attempt: int(j.GetAttempt()), HiveProjectID: j.GetHiveProjectId()}
	}
	if len(jobs) != 2 {
		t.Fatalf("jobs in the vectors: %d", len(jobs))
	}
	for _, c := range v.Calls {
		var msg proto.Message
		switch c.Type {
		case "workfort.nexus.v1.DelegatedJobReadRequest":
			msg = &nexusv1.DelegatedJobReadRequest{}
		case "workfort.nexus.v1.DelegatedJobLogRequest":
			msg = &nexusv1.DelegatedJobLogRequest{}
		case "workfort.nexus.v1.DelegatedJobArtifactLinkRequest":
			msg = &nexusv1.DelegatedJobArtifactLinkRequest{}
		default:
			t.Fatalf("%s: type %s", c.ID, c.Type)
		}
		if err := protojson.Unmarshal(c.Body, msg); err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		got := refusalOf(c.Route, c.PathID, msg, jobs)
		if got != c.Refused {
			t.Errorf("%s: refused %q, want %q", c.ID, got, c.Refused)
		}
	}
	// an enum name that isn't defined is refused by the decoder
	for _, u := range v.UnknownNames {
		var m nexusv1.DelegatedJobReadRequest
		if err := protojson.Unmarshal(u.Body, &m); err == nil {
			if got := refusalOf("read", "job-4821", &m, jobs); got != u.Refused {
				t.Errorf("%s: refused %q, want %q", u.ID, got, u.Refused)
			}
		}
	}
}

func refusalOf(route, pathID string, msg proto.Message, jobs map[string]*domain.Job) string {
	var (
		c          *nexusv1.DelegatedJobReadContext
		step, name string
		tail       int32
	)
	switch m := msg.(type) {
	case *nexusv1.DelegatedJobReadRequest:
		c = m.GetContext()
	case *nexusv1.DelegatedJobLogRequest:
		c, step, tail = m.GetContext(), m.GetStep(), m.GetTail()
	case *nexusv1.DelegatedJobArtifactLinkRequest:
		c, name = m.GetContext(), m.GetName()
	}
	r := domain.DelegatedRoute(route)
	ctx := httpapi.DelegatedContextFromProto(c)
	if ref := domain.CheckDelegatedContext(r, pathID, ctx); ref != nil {
		return ref.Field
	}
	job, ok := jobs[pathID]
	if !ok {
		return "job_id"
	}
	if ref := domain.CheckDelegatedJob(ctx, job); ref != nil {
		return ref.Field
	}
	if ref := domain.CheckDelegatedExtras(r, step, tail, name); ref != nil {
		return ref.Field
	}
	return ""
}

func delegatedBody(kind, subject, op, project string, jobID string, attempt int, extra string) string {
	iss := issuer
	if kind == "ACTING_PRINCIPAL_KIND_AGENT" {
		iss = domain.HiveAgentsIssuer
	}
	return `{"context":{"acting_kind":"` + kind + `","actor_issuer":"` + iss + `","actor_subject":"` + subject + `","operation":"` + op +
		`","hive_project_id":"` + project + `","work_item_id":"wi_1","instance_id":"ins_1","job_id":"` + jobID + `","attempt":` + itoa(attempt) + `}` + extra + `}`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

const (
	opRead     = "DELEGATED_JOB_READ_OPERATION_READ_JOB"
	opLog      = "DELEGATED_JOB_READ_OPERATION_READ_LOG"
	opArtifact = "DELEGATED_JOB_READ_OPERATION_GET_ARTIFACT_LINK"
	human      = "ACTING_PRINCIPAL_KIND_HUMAN"
	agent      = "ACTING_PRINCIPAL_KIND_AGENT"
)

// The delegated routes read with the same evaluator as the direct ones, for the viewer.
func TestDelegatedReadRoutes(t *testing.T) {
	a, dir := newOversightAPI(t)
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pb", projB)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	read := func(as, body string) (int, string) {
		t.Helper()
		return a.do(as, "POST", "/v1/delegated/jobs/pa/read", body)
	}
	lead := delegatedBody(agent, "agt_lead", opRead, projA, "pa", 1, "")
	// the immediate caller needs job:delegated_read by name
	for _, as := range []string{"star", "admin", "dev"} {
		if code, body := read(as, lead); code != 401 && code != 403 {
			t.Errorf("%s calls the delegated route: %d %s", as, code, body)
		}
	}
	// who may read
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"project Lead (agent)", lead, 200},
		{"peer agent", delegatedBody(agent, "agt_peer", opRead, projA, "pa", 1, ""), 403},
		{"project-scoped person", delegatedBody(human, "human-reader", opRead, projA, "pa", 1, ""), 200},
		{"unknown person", delegatedBody(human, "nobody", opRead, projA, "pa", 1, ""), 403},
		{"other issuer", strings.Replace(delegatedBody(human, "human-reader", opRead, projA, "pa", 1, ""), issuer, "https://other.invalid", 1), 403},
		{"post-move project", delegatedBody(agent, "agt_lead", opRead, projB, "pa", 1, ""), 403},
		{"stale attempt", delegatedBody(agent, "agt_lead", opRead, projA, "pa", 2, ""), 409},
		{"path and body job differ", delegatedBody(agent, "agt_lead", opRead, projA, "pb", 1, ""), 400},
		{"operation of another route", delegatedBody(agent, "agt_lead", opLog, projA, "pa", 1, ""), 400},
		{"unknown kind number", strings.Replace(lead, `"`+agent+`"`, `99`, 1), 400},
		{"unknown operation name", strings.Replace(lead, opRead, "DELEGATED_JOB_READ_OPERATION_DELETE", 1), 400},
		{"unknown field", strings.Replace(lead, `{"context"`, `{"extra":1,"context"`, 1), 400},
	} {
		if code, body := read("service-flow", c.body); code != c.want {
			t.Errorf("%s: %d %s; want %d", c.name, code, body, c.want)
		}
	}
	// the delegated answer is the direct one for the viewer
	_, direct := a.do("lead-agent", "GET", "/v1/jobs/pa", "")
	_, delegated := read("service-flow", lead)
	if strip(direct) != strip(delegated) {
		t.Errorf("delegated answer differs from the direct one:\n%s\n%s", delegated, direct)
	}
	// the log route and the artifact route authorize first
	if code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/log", delegatedBody(agent, "agt_peer", opLog, projA, "pa", 1, `,"step":"1"`)); code != 403 {
		t.Errorf("peer's log: %d %s", code, body)
	}
	if code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_peer", opArtifact, projA, "pa", 1, `,"name":"x"`)); code != 403 {
		t.Errorf("peer's artifact: %d %s", code, body)
	}
	code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/artifact", delegatedBody(agent, "agt_lead", opArtifact, projA, "pa", 1, `,"name":"x"`))
	if code != 503 || strings.Contains(body, "/artifacts/content") || strings.Contains(body, `"url"`) {
		t.Errorf("Lead's artifact: %d %s; want a typed 503 without a link", code, body)
	}
	// a quarantined viewer, and an unreachable directory, are refused
	dir.set(func(s *domain.DirectorySnapshot) { delete(s.ActiveAgents, "agt_lead") })
	if code, _ := read("service-flow", lead); code != 403 {
		t.Errorf("Lead without an active access state: %d", code)
	}
	dir.set(func(s *domain.DirectorySnapshot) { s.ActiveAgents["agt_lead"] = true; s.Unusable["agt_lead"] = true })
	if code, _ := read("service-flow", lead); code != 403 {
		t.Errorf("quarantined Lead: %d", code)
	}
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	if code, _ := read("service-flow", lead); code != 503 && code != 403 {
		t.Errorf("directory down: %d", code)
	}
}

func strip(s string) string {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil {
		return s
	}
	delete(m, "$schema")
	b, _ := json.Marshal(m)
	return string(b)
}

// A delegated read is never taken from a cluster peer or through a peer proxy, and "*" or
// node:admin over HTTP don't stand in for job:delegated_read.
func TestDelegatedReadRefusesPeers(t *testing.T) {
	a, _ := newOversightAPI(t)
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	lead := delegatedBody(agent, "agt_lead", opRead, projA, "pa", 1, "")
	for _, c := range []struct {
		name, as string
		headers  map[string]string
	}{
		{"cluster peer with job:delegated_read", "service-flow", map[string]string{"Groups": "cluster:peers"}},
		{"through a peer proxy", "service-flow", map[string]string{"X-Nexus-Via": "head"}},
		{"*", "star", nil},
		{"node:admin", "admin", nil},
	} {
		for _, route := range []string{"read", "log", "artifact"} {
			if code, body := a.doWith(c.as, "POST", "/v1/delegated/jobs/pa/"+route, lead, c.headers); code != 403 && code != 401 {
				t.Errorf("%s on %s: %d %s", c.name, route, code, body)
			}
		}
	}
	if code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/read", lead); code != 200 {
		t.Errorf("service-flow itself: %d %s", code, body)
	}
}

// The read is made against the attempt it was authorized for: a job requeued meanwhile is
// refused, and the directory is read once per delegated read.
func TestDelegatedReadPinsAttemptAndDirectory(t *testing.T) {
	a, dir := newOversightAPI(t)
	if code, body := a.do("service-flow", "POST", "/v1/jobs", jobDoc("pa", projA)); code != 201 {
		t.Fatalf("submit: %d %s", code, body)
	}
	lead := delegatedBody(agent, "agt_lead", opRead, projA, "pa", 1, "")
	dir.mu.Lock()
	before := dir.reads
	dir.mu.Unlock()
	if code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/read", lead); code != 200 {
		t.Fatalf("read: %d %s", code, body)
	}
	dir.mu.Lock()
	if n := dir.reads - before; n != 1 {
		t.Errorf("one delegated read read the directory %d times", n)
	}
	dir.mu.Unlock()
	// direct and delegated answers are the same for the viewer
	_, direct := a.do("agt_lead", "GET", "/v1/jobs/pa", "")
	_, delegated := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/read", lead)
	if strip(direct) != strip(delegated) {
		t.Errorf("delegated answer differs from the direct one:\n%s\n%s", delegated, direct)
	}
	// the job's attempt changes after it was authorized (at the directory reading): the read
	// itself refuses it rather than answer another attempt
	sq, ok := a.store.(interface{ DB() *sql.DB })
	if !ok {
		t.Fatal("store has no DB")
	}
	dir.mu.Lock()
	dir.onRead = func() { _, _ = sq.DB().Exec(`UPDATE jobs SET attempt = 2 WHERE id = 'pa'`) }
	dir.mu.Unlock()
	if code, body := a.do("service-flow", "POST", "/v1/delegated/jobs/pa/read", lead); code != 409 {
		t.Errorf("attempt moved during the read: %d %s; want 409", code, body)
	}
}
