// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func decodeCompletions(t *testing.T, code int, body string) []string {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("completions: %d %s", code, body)
	}
	var resp commonv1.SlashCommandCompletionsResponse
	if err := wire.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if again, err := wire.Marshal(&resp); err != nil || string(again) != strings.TrimSpace(body) {
		t.Fatalf("completions do not round-trip: %s vs %s (%v)", again, body, err)
	}
	var ids []string
	for _, it := range resp.GetItems() {
		if it.GetRoute() != "/jobs/"+it.GetId() {
			t.Errorf("item %s route %q", it.GetId(), it.GetRoute())
		}
		ids = append(ids, it.GetId())
	}
	return ids
}

// The /job completions suggest only the jobs the viewer may read, the exact match first.
func TestJobCompletionsSubmitterScoped(t *testing.T) {
	a := newScopeAPIPolicy(t, `{
		"acls": [{"action": "allow", "src": ["*"], "methods": ["*"], "paths": ["/mcp"]}],
		"nexus": [
			{"principals": ["ops", "dev"], "capabilities": ["build:submit"]},
			{"principals": ["admin"], "capabilities": ["node:admin"]},
			{"principals": ["alice"], "capabilities": ["vm:read"]}
		]}`)
	for _, s := range []struct{ as, id string }{{"ops", "build"}, {"ops", "build-2"}, {"dev", "build-dev"}, {"", "legacy-build"}} {
		if code, body := a.do(s.as, "POST", "/v1/jobs", `{"id":"`+s.id+`","owner":"ops",`+appBuild+`}`); code != 201 {
			t.Fatalf("submit %s: %d %s", s.id, code, body)
		}
	}
	get := func(as, q string) []string {
		t.Helper()
		code, body := a.do(as, "GET", "/v1/commands/completions/jobs"+q, "")
		return decodeCompletions(t, code, body)
	}
	cases := []struct {
		as, q string
		want  []string
	}{
		{"ops", "?q=build", []string{"build", "build-2"}},
		{"ops", "?q=build-dev", nil},
		{"dev", "?q=build", []string{"build-dev"}},
		{"alice", "?q=build", nil},
		{"admin", "?q=build", []string{"build", "build-2", "build-dev", "legacy-build"}},
	}
	for _, c := range cases {
		got := get(c.as, c.q)
		if c.q == "?q=build" && len(got) > 0 && slices.Contains(c.want, "build") && got[0] != "build" {
			t.Errorf("%s %s: exact match not first: %v", c.as, c.q, got)
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %s: got %v, want %v", c.as, c.q, got, c.want)
		}
	}
	if got := get("admin", "?q=build&limit=1"); !slices.Equal(got, []string{"build"}) {
		t.Errorf("limit 1: %v", got)
	}
	for _, q := range []string{"?limit=0", "?limit=16", "?limit=-1", "?q=" + strings.Repeat("x", 257), "?q=%c3"} {
		if code, body := a.do("admin", "GET", "/v1/commands/completions/jobs"+q, ""); code != http.StatusBadRequest {
			t.Errorf("%.30s: %d %s, want 400", q, code, body)
		}
	}
}

// Isolated jobs are never suggested, not even to their submitter or by their exact id.
func TestJobCompletionsOmitIsolatedJobs(t *testing.T) {
	a := newIsoReadAPI(t)
	const id = "iso-head-1"
	in := domain.IsolatedHeadIntent{HeadJob: id, HeadGeneration: 1, Version: 1, Attempt: 1}
	raw := []byte(`{"id":"` + id + `","owner":"alice","isolation":{"profile":1}}`)
	if err := a.store.CreateIsolatedHeadJob(context.Background(), id, raw, domain.IsolationReq{Profile: 1}, in, "apikey:alice"); err != nil {
		t.Fatal(err)
	}
	for _, as := range []string{"alice", "admin"} {
		req, _ := http.NewRequest(http.MethodGet, a.srv.URL+"/v1/commands/completions/jobs?q="+id, nil)
		req.Header.Set("As", as)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if got := decodeCompletions(t, resp.StatusCode, string(body)); len(got) != 0 {
			t.Errorf("%s: isolated job suggested: %v", as, got)
		}
	}
}
