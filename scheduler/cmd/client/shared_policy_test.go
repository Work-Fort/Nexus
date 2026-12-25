// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bytes"
	"encoding/json"
	"errors"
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
	// writer, if set, is the concurrent writer's edit applied with each conflict
	writer func(string) string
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
			if f.writer != nil {
				f.hujson = f.writer(f.hujson)
			}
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

// TestSharedPolicyRuleRetryKeepsIndex checks that a 409 retry of rule set or delete INDEX
// refuses when the concurrent edit moved or changed the rule at INDEX, and goes ahead when
// the rule is still there.
func TestSharedPolicyRuleRetryKeepsIndex(t *testing.T) {
	const policy = `{"nexus": [
		{"principals": ["a"], "capabilities": ["vm:read"]},
		{"principals": ["b"], "capabilities": ["vm:read"]},
	]}`
	run := func(f *fakeSharedPolicy, args ...string) error {
		srv := httptest.NewServer(f)
		defer srv.Close()
		cmd := SharedPolicyCommands(func() string { return srv.URL })[1]
		cmd.SetOut(io.Discard)
		cmd.SetArgs(args)
		return cmd.Execute()
	}
	// the concurrent writer inserts a rule at the front, shifting "a" to index 1
	shift := func(s string) string {
		return strings.Replace(s, `{"principals": ["a"]`, `{"principals": ["z"], "capabilities": ["vm:read"]},
		{"principals": ["a"]`, 1)
	}
	for _, args := range [][]string{{"delete", "0"}, {"set", "0", "--capability", "vm:logs"}} {
		f := &fakeSharedPolicy{rev: 1, hujson: policy, conflicts: 1, writer: shift}
		if err := run(f, args...); !errors.Is(err, errRuleMoved) {
			t.Fatalf("%v after a shifting concurrent edit: err = %v, want errRuleMoved", args, err)
		}
		if f.puts != 1 {
			t.Fatalf("%v: puts = %d, want no second save", args, f.puts)
		}
		if !strings.Contains(f.hujson, `["z"]`) || !strings.Contains(f.hujson, `["a"]`) || strings.Contains(f.hujson, "vm:logs") {
			t.Fatalf("%v clobbered the concurrent edit: %s", args, f.hujson)
		}
	}
	// a concurrent edit elsewhere leaves rule 0 in place: the retry saves
	f := &fakeSharedPolicy{rev: 1, hujson: policy, conflicts: 1, writer: func(s string) string {
		return strings.Replace(s, `["b"]`, `["c"]`, 1)
	}}
	if err := run(f, "delete", "0"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.hujson, `"a"`) || !strings.Contains(f.hujson, `"c"`) {
		t.Fatalf("delete after unrelated edit = %s", f.hujson)
	}
}
