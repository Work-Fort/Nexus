// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/tailscale/hujson"
)

// fakeSharedPolicy serves GET and PUT /v1/policy/shared with base_revision checks; conflicts
// makes the next n PUTs answer 409 after bumping the revision (another writer).
type fakeSharedPolicy struct {
	mu        sync.Mutex
	rev       int64
	hujson    string
	conflicts int
	puts      int
}

func (f *fakeSharedPolicy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != sharedPolicyPath {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		b, _ := json.Marshal(map[string]any{"snapshot": map[string]any{"revision": map[string]any{"revision": strconv.FormatInt(f.rev, 10)}, "hujson": f.hujson}})
		_, _ = w.Write(b)
	case http.MethodPut:
		f.puts++
		var req struct {
			Draft        struct{ Hujson string } `json:"draft"`
			BaseRevision string                  `json:"base_revision"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		if f.conflicts > 0 {
			f.conflicts--
			f.rev++
		}
		if req.BaseRevision != strconv.FormatInt(f.rev, 10) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"title":"policy revision conflict","status":409}`)
			return
		}
		f.rev++
		f.hujson = req.Draft.Hujson
		_, _ = io.WriteString(w, `{"saved":true,"revision":{"revision":"`+strconv.FormatInt(f.rev, 10)+`"}}`)
	}
}

func (f *fakeSharedPolicy) doc(t *testing.T) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	std, err := hujson.Standardize([]byte(f.hujson))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(std, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSharedPolicyGroupAndRuleCLI(t *testing.T) {
	f := &fakeSharedPolicy{rev: 1, hujson: `{
		// comment
		"groups": {"agents": ["builder"]},
		"nexus": [{"principals": ["group:agents"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}}],
		"tests": [{"principal": "builder", "allow": ["vm:launch"]}],
	}`}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	run := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmds := SharedPolicyCommands(func() string { return srv.URL })
		var cmd = cmds[0]
		if args[0] == "rule" {
			cmd = cmds[1]
		}
		cmd.SetOut(&out)
		cmd.SetArgs(args[1:])
		err := cmd.Execute()
		return out.String(), err
	}

	if out, err := run("group", "list"); err != nil || !strings.Contains(out, "agents") || !strings.Contains(out, "builder") {
		t.Fatalf("group list = %q %v", out, err)
	}
	// add a member, surviving one 409 from a concurrent writer
	f.conflicts = 1
	if out, err := run("group", "add-member", "agents", "agent2"); err != nil || !strings.Contains(out, "saved revision 3") {
		t.Fatalf("add-member = %q %v", out, err)
	}
	if f.puts != 2 {
		t.Fatalf("puts = %d, want a retry after 409", f.puts)
	}
	doc := f.doc(t)
	if got := doc["groups"].(map[string]any)["agents"].([]any); len(got) != 2 || got[1] != "agent2" {
		t.Fatalf("agents = %v", got)
	}
	if doc["tests"] == nil {
		t.Fatal("edit dropped the policy tests")
	}
	rule := doc["nexus"].([]any)[0].(map[string]any)
	if rule["vm_scope"] == nil {
		t.Fatalf("edit dropped the rule's vm_scope: %v", rule)
	}

	// rule round trip
	if out, err := run("rule", "add", "--principal", "group:agents", "--capability", "vm:logs", "--note", "logs"); err != nil || !strings.Contains(out, "saved revision") {
		t.Fatalf("rule add = %q %v", out, err)
	}
	if out, err := run("rule", "list"); err != nil || !strings.Contains(out, "vm:logs") {
		t.Fatalf("rule list = %q %v", out, err)
	}
	if _, err := run("rule", "delete", "1"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.doc(t)["nexus"].([]any)); n != 1 {
		t.Fatalf("rules after delete = %d", n)
	}

	// a policy that keeps changing gives up after the attempt cap
	f.conflicts = sharedPolicySaveAttempts
	if _, err := run("group", "set", "crew", "worker"); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Fatalf("persistent conflict = %v", err)
	}
}
