// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// The exec section behaves the same in this node's store and, with consensus, in the
// replicated state.
func TestExecConfigSection(t *testing.T) {
	for _, replicated := range []bool{false, true} {
		t.Run(map[bool]string{false: "store", true: "consensus"}[replicated], func(t *testing.T) {
			testExecConfigSection(t, replicated)
		})
	}
}

func testExecConfigSection(t *testing.T, replicated bool) {
	ctx := context.Background()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	deps := service.Deps{Store: st}
	if replicated {
		rn, err := consensus.NewRaftNode(consensus.RaftConfig{
			ID:            "node-a",
			Role:          consensus.RoleVoter,
			Peers:         []consensus.PeerConfig{{ID: "node-a", Addr: "http://127.0.0.1:8377", Role: consensus.RoleVoter}},
			DBPath:        filepath.Join(t.TempDir(), "raft.db"),
			UseClusterFSM: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rn.Close() })
		if won, err := rn.StartElection(ctx); err != nil || !won {
			t.Fatalf("StartElection = (%v, %v)", won, err)
		}
		deps.Raft = rn
	}
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, deps)
	mux := http.NewServeMux()
	httpapi.RegisterConfigStore(mux, svc)

	do := func(method, path, body string) (int, string) {
		t.Helper()
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rw.Code, rw.Body.String()
	}
	// check compares both what the API shows and what an exec gets.
	check := func(when string, want rootdomain.ExecLimits) {
		t.Helper()
		code, body := do(http.MethodGet, "/v1/config/exec", "")
		var shown rootdomain.ExecLimits
		if err := json.Unmarshal([]byte(body), &shown); code != http.StatusOK || err != nil || shown != want {
			t.Errorf("%s: GET = %d %s, want %+v", when, code, body, want)
		}
		if got, err := svc.ExecLimits(ctx); err != nil || got != want {
			t.Errorf("%s: ExecLimits = %+v, %v; want %+v", when, got, err, want)
		}
	}

	def := rootdomain.ExecLimits{MaxInputBytes: 1 << 30, MaxOutputBytes: 1 << 30, MaxMessageBytes: 4 << 20}
	check("unset", def)

	if code, body := do(http.MethodPut, "/v1/config/exec", `{"max_input_bytes":1,"max_output_bytes":2,"max_message_bytes":3}`); code != http.StatusOK ||
		!strings.Contains(body, `"restart_required":false`) {
		t.Fatalf("PUT = %d: %s", code, body)
	}
	set := rootdomain.ExecLimits{MaxInputBytes: 1, MaxOutputBytes: 2, MaxMessageBytes: 3}
	check("set", set)
	if _, inStore, err := st.GetConfigSection(ctx, domain.ConfigSectionExec); err != nil || inStore == replicated {
		t.Errorf("in this node's store: %v, %v; replicated %v", inStore, err, replicated)
	}

	for _, bad := range []string{`{"max_input_bytes":0}`, `{"max_output_bytes":-1}`, `{"max_message_bytes":"4"}`,
		`{"max_ouput_bytes":5}`, `[]`, `{`} {
		if code, body := do(http.MethodPut, "/v1/config/exec", bad); code != http.StatusUnprocessableEntity {
			t.Errorf("PUT %s = %d: %s, want 422", bad, code, body)
		}
	}
	check("after refused PUTs", set)

	if code, body := do(http.MethodGet, "/v1/config", ""); code != http.StatusOK || !strings.Contains(body, `"exec":{"max_input_bytes":1,`) {
		t.Errorf("GET /v1/config = %d: %s", code, body)
	}
	if code, body := do(http.MethodPost, "/v1/config/import", `{"exec":{"max_input_bytes":9}}`); code != http.StatusUnprocessableEntity {
		t.Errorf("import over a set section without overwrite = %d: %s", code, body)
	}
	if code, body := do(http.MethodPost, "/v1/config/import", `{"exec":{"max_input_bytes":0},"overwrite":true}`); code != http.StatusUnprocessableEntity {
		t.Errorf("import of a bad section = %d: %s", code, body)
	}
	check("after refused imports", set)

	if code, body := do(http.MethodPut, "/v1/config/exec", `{"max_output_bytes":5}`); code != http.StatusOK {
		t.Fatalf("partial PUT = %d: %s", code, body)
	}
	check("partial PUT", rootdomain.ExecLimits{MaxInputBytes: 1 << 30, MaxOutputBytes: 5, MaxMessageBytes: 4 << 20})
	if code, body := do(http.MethodPost, "/v1/config/import", `{"exec":{"max_input_bytes":9},"overwrite":true}`); code != http.StatusOK {
		t.Fatalf("import = %d: %s", code, body)
	}
	check("import", rootdomain.ExecLimits{MaxInputBytes: 9, MaxOutputBytes: 1 << 30, MaxMessageBytes: 4 << 20})
	if code, body := do(http.MethodPost, "/v1/config/import", `{"overwrite":true}`); code != http.StatusOK {
		t.Fatalf("import without exec = %d: %s", code, body)
	}
	check("import that drops the section", def)
}
