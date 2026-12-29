// SPDX-License-Identifier: Apache-2.0
package hivedir

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Every Snapshot revalidates; a 304 reuses the copy, an error never answers an old copy.
func TestSnapshotRevalidatesAndFailsClosed(t *testing.T) {
	var down atomic.Bool
	var lead atomic.Value
	lead.Store("agt_1")
	var conditional atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/v1/directory/teams":
			etag := `"t-` + lead.Load().(string) + `"`
			if r.Header.Get("If-None-Match") == etag {
				conditional.Add(1)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			_, _ = w.Write([]byte(`{"etag":` + etag[0:0] + `"x","teams":[{"id":"team-a","slug":"alpha","projects":[{"id":"prj_a","lead_agent_ids":["` + lead.Load().(string) + `"]}]}],"future":1}`))
		case "/v1/directory/principals":
			_, _ = w.Write([]byte(`{"principals":[{"kind":"agent","principal":"agt_1","agent_access_state":"AGENT_ACCESS_STATE_ACTIVE"},{"kind":"agent","principal":"agt_2","agent_access_state":"AGENT_ACCESS_STATE_DISABLED"},{"kind":"agent","principal":"agt_3"},{"kind":"user","principal":"sub-1"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	d := &Directory{BaseURL: srv.URL, HTTP: srv.Client()}
	s, err := d.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := s.Projects["prj_a"]
	if p.TeamID != "team-a" || p.TeamSlug != "alpha" || len(p.LeadAgentIDs) != 1 || p.LeadAgentIDs[0] != "agt_1" {
		t.Errorf("project: %+v", p)
	}
	if !s.ActiveAgents["agt_1"] || s.ActiveAgents["agt_2"] || s.ActiveAgents["agt_3"] || !s.Unusable["agt_2"] || !s.Unusable["agt_3"] || s.Unusable["sub-1"] {
		t.Errorf("access: active %v unusable %v", s.ActiveAgents, s.Unusable)
	}
	if _, err := d.Snapshot(context.Background()); err != nil || conditional.Load() != 1 {
		t.Errorf("second reading: %v, conditional %d", err, conditional.Load())
	}
	lead.Store("agt_9") // the Lead changes: the next reading has it
	s, _ = d.Snapshot(context.Background())
	if got := s.Projects["prj_a"].LeadAgentIDs; len(got) != 1 || got[0] != "agt_9" {
		t.Errorf("new Lead not read: %v", got)
	}
	down.Store(true)
	if _, err := d.Snapshot(context.Background()); !errors.Is(err, domain.ErrDirectoryUnavailable) {
		t.Errorf("directory down: %v", err)
	}
}
