// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// Ordinary jobs are read by the authenticated identity that submitted them and by callers
// that read every job (node:admin, job:read_all). Neither the free-form owner nor build:submit
// grants reads.
func TestJobReadSubmitterScoped(t *testing.T) {
	a := newScopeAPIPolicy(t, `{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
		"nexus": [
			{"principals": ["service-flow", "ops"], "capabilities": ["build:submit"]},
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["auditor"], "capabilities": ["job:read_all"]},
			{"principals": ["alice"], "capabilities": ["vm:read"]}
		]}`)
	submit := func(as, doc string) {
		t.Helper()
		if code, body := a.do(as, "POST", "/v1/jobs", doc); code != 201 {
			t.Fatalf("submit as %q: %d %s", as, code, body)
		}
	}
	// Flow names the person it builds for as the owner, but submits as itself
	submit("service-flow", `{"id":"flow1","owner":"alice",`+appBuild+`}`)
	// another submitter names Flow as the owner: that grants Flow nothing
	submit("ops", `{"id":"ops1","owner":"service-flow",`+appBuild+`}`)
	// submitted without an authenticated caller: no recorded submitter, admins only
	submit("", `{"id":"legacy","owner":"ops",`+appBuild+`}`)

	cases := []struct {
		as, id string
		want   int
	}{
		{"service-flow", "flow1", 200},
		{"service-flow", "ops1", 403},
		{"service-flow", "legacy", 403},
		{"ops", "ops1", 200},
		{"ops", "flow1", 403},
		{"alice", "flow1", 403}, // the owner is not the submitter
		{"admin", "ops1", 200},
		{"admin", "legacy", 200},
		{"auditor", "flow1", 200},
		{"auditor", "legacy", 200},
	}
	for _, c := range cases {
		for _, sub := range []string{"", "/render"} {
			code, body := a.do(c.as, "GET", "/v1/jobs/"+c.id+sub, "")
			if c.want == 403 && code != 403 {
				t.Errorf("%s GET %s%s: %d %s, want 403", c.as, c.id, sub, code, body)
			}
			if c.want == 200 && code == 403 {
				t.Errorf("%s GET %s%s: refused: %s", c.as, c.id, sub, body)
			}
		}
		failed, text := a.tool(c.as, "job_get", map[string]any{"id": c.id})
		if (c.want == 403) != (failed && strings.Contains(text, "you may read only the jobs you submitted")) {
			t.Errorf("%s job_get %s: failed=%v %s", c.as, c.id, failed, text)
		}
	}

	// lists hold only the caller's own jobs, and the total counts only those
	list := func(as string) (ids []string, total int) {
		t.Helper()
		code, body := a.do(as, "GET", "/v1/jobs", "")
		if code != 200 {
			t.Fatalf("list as %q: %d %s", as, code, body)
		}
		var out struct {
			Jobs []struct {
				ID          string `json:"id"`
				SubmittedBy string `json:"submitted_by"`
			} `json:"jobs"`
			Total int `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		for _, j := range out.Jobs {
			ids = append(ids, j.ID+"="+j.SubmittedBy)
		}
		return ids, out.Total
	}
	if ids, total := list("service-flow"); total != 1 || len(ids) != 1 || ids[0] != "flow1=apikey:service-flow" {
		t.Errorf("Flow's list: %v (total %d)", ids, total)
	}
	if ids, total := list("alice"); total != 0 || len(ids) != 0 {
		t.Errorf("the owner's list: %v (total %d)", ids, total)
	}
	if _, total := list("admin"); total != 3 {
		t.Errorf("an admin's list: total %d, want 3", total)
	}
	if _, total := list("auditor"); total != 3 {
		t.Errorf("job:read_all list: total %d, want 3", total)
	}

	// a requeued job keeps its submitter, so Flow still reads its retry
	if code, body := a.do("service-flow", "POST", "/v1/jobs/flow1/cancel", ""); code != 200 {
		t.Fatalf("cancel: %d %s", code, body)
	}
	code, body := a.do("service-flow", "POST", "/v1/jobs/flow1/requeue", "")
	if code != 201 {
		t.Fatalf("requeue: %d %s", code, body)
	}
	var re struct {
		ID          string `json:"id"`
		SubmittedBy string `json:"submitted_by"`
	}
	_ = json.Unmarshal([]byte(body), &re)
	if re.SubmittedBy != "apikey:service-flow" {
		t.Errorf("requeued job's submitter: %q", re.SubmittedBy)
	}
	if code, body := a.do("service-flow", "GET", "/v1/jobs/"+re.ID, ""); code != 200 {
		t.Errorf("read own requeued job: %d %s", code, body)
	}
	if code, body := a.do("ops", "GET", "/v1/jobs/"+re.ID, ""); code != 403 {
		t.Errorf("another submitter reads the requeued job: %d %s", code, body)
	}
}
