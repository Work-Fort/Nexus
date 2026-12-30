// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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

// execConfigNode serves the config routes, with or without consensus.
func execConfigNode(t *testing.T, replicated bool) (*service.Service, domain.Store, *http.ServeMux) {
	t.Helper()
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
	return svc, st, mux
}

func testExecConfigSection(t *testing.T, replicated bool) {
	ctx := context.Background()
	svc, st, mux := execConfigNode(t, replicated)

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

	for _, bad := range []string{`{"max_input_bytes":0}`, `{"max_output_bytes":-1}`, `{"max_message_bytes":"4x"}`,
		`{"max_ouput_bytes":5}`, `[]`, `{`} {
		if code, body := do(http.MethodPut, "/v1/config/exec", bad); code != http.StatusUnprocessableEntity {
			t.Errorf("PUT %s = %d: %s, want 422", bad, code, body)
		}
	}
	check("after refused PUTs", set)

	if code, body := do(http.MethodGet, "/v1/config", ""); code != http.StatusOK || !strings.Contains(body, `"exec":{"max_input_bytes":"1",`) {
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

// The exec section is workfort.nexus.v1.ExecConfig on every route that carries it: Proto's
// contract vectors are taken or refused as they say, and what the routes write is what Proto
// writes.
func TestExecConfigMatchesProto(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "nexus_exec_stream.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Configs []struct {
			ID      string          `json:"id"`
			Type    string          `json:"type"`
			Body    json.RawMessage `json:"body"`
			Limits  json.RawMessage `json:"limits"`
			Refused bool            `json:"refused"`
		} `json:"configs"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	decode := func(t *testing.T, raw []byte) *nexusv1.ExecConfig {
		t.Helper()
		m := &nexusv1.ExecConfig{}
		if err := protojson.Unmarshal(raw, m); err != nil { // refuses unknown fields
			t.Fatalf("%s is not an ExecConfig: %v", raw, err)
		}
		return m
	}

	ran := map[string]int{}
	for _, replicated := range []bool{false, true} {
		for _, c := range file.Configs {
			var method, path string
			body := c.Body
			switch c.Type {
			case "workfort.nexus.v1.ExecConfig":
				method, path = http.MethodPut, "/v1/config/exec"
			case "workfort.nexus.v1.ImportNexusConfigRequest":
				method, path = http.MethodPost, "/v1/config/import"
			default:
				continue // an answer: checked below, for every body that is taken
			}
			ran[c.Type]++
			t.Run(map[bool]string{false: "store/", true: "consensus/"}[replicated]+c.ID, func(t *testing.T) {
				svc, _, mux := execConfigNode(t, replicated)
				do := func(method, path, body string) (int, []byte) {
					rw := httptest.NewRecorder()
					mux.ServeHTTP(rw, httptest.NewRequest(method, path, strings.NewReader(body)))
					return rw.Code, rw.Body.Bytes()
				}
				code, answer := do(method, path, string(body))
				if c.Refused {
					if code != http.StatusUnprocessableEntity {
						t.Fatalf("%s %s = %d %s, want 422", method, body, code, answer)
					}
					var all struct {
						Exec, Listen json.RawMessage
					}
					if _, got := do(http.MethodGet, "/v1/config", ""); json.Unmarshal(got, &all) != nil || len(all.Exec)+len(all.Listen) > 0 {
						t.Errorf("a refused body changed the config: %s", got)
					}
					return
				}
				if code != http.StatusOK {
					t.Fatalf("%s %s = %d %s", method, body, code, answer)
				}
				want := decode(t, c.Limits)
				written, err := wire.Marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				if code, got := do(http.MethodGet, "/v1/config/exec", ""); code != http.StatusOK || strings.TrimSpace(string(got)) != string(written) {
					t.Errorf("GET /v1/config/exec = %d %s, want %s", code, got, written)
				}
				limits, err := svc.ExecLimits(context.Background())
				if err != nil || limits.MaxInputBytes != want.GetMaxInputBytes() || limits.MaxOutputBytes != want.GetMaxOutputBytes() || limits.MaxMessageBytes != want.GetMaxMessageBytes() {
					t.Errorf("limits in force = %+v, %v; want %v", limits, err, want)
				}
				// GET /v1/config and the import's answer carry the same section.
				var all nexusv1.NexusConfig
				_, got := do(http.MethodGet, "/v1/config", "")
				if err := wire.Unmarshal(got, &all); err != nil || !proto.Equal(all.GetExec(), want) {
					t.Errorf("GET /v1/config = %s, %v; want exec %v", got, err, want)
				}
				if method == http.MethodPost {
					var resp nexusv1.ImportNexusConfigResponse
					if err := wire.Unmarshal(answer, &resp); err != nil {
						t.Fatal(err)
					}
					if !proto.Equal(resp.GetConfig().GetExec(), want) {
						t.Errorf("import answered %s, want exec %v", answer, want)
					}
				}
			})
		}
	}
	if len(ran) != 2 {
		t.Errorf("vectors ran for %v, want both ExecConfig and ImportNexusConfigRequest", ran)
	}
}
