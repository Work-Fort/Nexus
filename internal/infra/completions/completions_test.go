// SPDX-License-Identifier: Apache-2.0
package completions

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
)

func TestParseBounds(t *testing.T) {
	ok := []string{"", "?limit=1", "?limit=15", "?q=" + strings.Repeat("a", 256), "?q=" + strings.Repeat("%C3%A9", 128)}
	bad := []string{"?limit=0", "?limit=16", "?limit=1.5", "?q=" + strings.Repeat("a", 257), "?q=" + strings.Repeat("%C3%A9", 129), "?q=%FF"}
	for _, q := range ok {
		if _, err := Parse(httptest.NewRequest("GET", "/x"+q, nil)); err != nil {
			t.Errorf("%.30s refused: %v", q, err)
		}
	}
	for _, q := range bad {
		if _, err := Parse(httptest.NewRequest("GET", "/x"+q, nil)); err == nil {
			t.Errorf("%.30s accepted", q)
		}
	}
	if q, _ := Parse(httptest.NewRequest("GET", "/x", nil)); q.Limit != MaxLimit {
		t.Errorf("default limit %d", q.Limit)
	}
}

func TestRankExactFirst(t *testing.T) {
	c := func(id string) Candidate {
		return Candidate{Keys: []string{id}, Item: &commonv1.SlashCommandCompletion{Id: id}}
	}
	cands := []Candidate{c("my-web"), c("web-2"), c("Web"), c("web"), c("other"), c("web")}
	ids := func(items []*commonv1.SlashCommandCompletion) []string {
		var out []string
		for _, it := range items {
			out = append(out, it.GetId())
		}
		return out
	}
	if got := ids(Rank("web", cands, 15)); !slices.Equal(got, []string{"web", "Web", "web-2", "my-web"}) {
		t.Errorf("rank: %v", got)
	}
	if got := ids(Rank("web", cands, 2)); !slices.Equal(got, []string{"web", "Web"}) {
		t.Errorf("limit: %v", got)
	}
	if got := ids(Rank("", cands, 15)); len(got) != 5 {
		t.Errorf("empty query: %v", got)
	}
}

func TestCleanPlainText(t *testing.T) {
	if got := Clean(" a\nb\x00c ", 3); got != "a b" {
		t.Errorf("clean: %q", got)
	}
}
