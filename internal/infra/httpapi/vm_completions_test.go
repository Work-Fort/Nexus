// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
)

// vmCompletionIDs asks the /vm completions as `as` and decodes the answer strictly.
func vmCompletionIDs(t *testing.T, n *scopeNode, as, query string) []*commonv1.SlashCommandCompletion {
	t.Helper()
	code, body := request(t, n, as, http.MethodGet, "/v1/commands/completions/vms"+query, "")
	if code != http.StatusOK {
		t.Fatalf("%s completions%s: %d %s", as, query, code, body)
	}
	var resp commonv1.SlashCommandCompletionsResponse
	if err := wire.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return resp.GetItems()
}

func completionIDs(items []*commonv1.SlashCommandCompletion) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.GetId())
	}
	return out
}

// The /vm completions list only the VMs inside the caller's vm_scope, the exact match first.
func TestVMCompletionsScoped(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	n.addVM(t, "agent-box", "someone", false, "agent")
	n.addVM(t, "agent", "someone", false, "agent")
	n.addVM(t, "owning-box", "owning", false, "web")
	outside := n.addVM(t, "outside-agent", "someone", false, "web")

	cases := []struct {
		as, q string
		want  []string
	}{
		{"tagged", "", []string{"agent", "agent-box"}},
		{"tagged", "agent", []string{"agent", "agent-box"}},
		{"owning", "", []string{"owning-box"}},
		{"owning", "agent", nil},
		{"unscoped", "agent", []string{"agent", "agent-box", "outside-agent"}},
	}
	for _, c := range cases {
		got := completionIDs(vmCompletionIDs(t, n, c.as, "?q="+c.q))
		if c.q == "agent" && len(got) > 0 && got[0] != "agent" {
			t.Errorf("%s q=%q: exact match not first: %v", c.as, c.q, got)
		}
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s q=%q: got %v, want %v", c.as, c.q, got, want)
		}
	}
	for _, as := range []string{"tagged", "owning"} {
		for _, it := range vmCompletionIDs(t, n, as, "?q="+outside.ID) {
			t.Errorf("%s: an out-of-scope VM was suggested by its id: %v", as, it)
		}
	}
	items := vmCompletionIDs(t, n, "tagged", "?q=agent&limit=1")
	if len(items) != 1 || items[0].GetId() != "agent" || !strings.HasPrefix(items[0].GetRoute(), "/vms/") {
		t.Errorf("limit 1: %v", items)
	}
}

func TestVMCompletionsQueryBounds(t *testing.T) {
	t.Parallel()
	n := newScopeNode(t, scopePolicy, nil)
	for _, q := range []string{"?limit=0", "?limit=16", "?limit=x", "?q=" + strings.Repeat("a", 257), "?q=%ff"} {
		if code, body := request(t, n, "root", http.MethodGet, "/v1/commands/completions/vms"+q, ""); code != http.StatusBadRequest {
			t.Errorf("%.40s: %d %s, want 400", q, code, body)
		}
	}
	if code, _ := request(t, n, "root", http.MethodGet, "/v1/commands/completions/vms?q="+strings.Repeat("é", 128), ""); code != http.StatusOK {
		t.Errorf("256 bytes of UTF-8 refused: %d", code)
	}
}
