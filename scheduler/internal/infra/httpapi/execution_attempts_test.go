// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/execwire"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// Whoever reads a job with GET /v1/jobs/{id} reads its execution attempts, and nobody else:
// both routes answer every caller with the same status.
func TestJobAttemptsVisibilityMatchesJobRead(t *testing.T) {
	a, dir := newOversightAPI(t)
	for _, s := range []struct{ as, doc string }{
		{"dev", jobDoc("proj", projA)}, {"service-flow", jobDoc("other", projB)}, {"free", jobDoc("plain", "")}, {"", jobDoc("legacy", "")},
	} {
		if code, body := a.do(s.as, "POST", "/v1/jobs", s.doc); code != 201 {
			t.Fatalf("submit as %q: %d %s", s.as, code, body)
		}
	}
	now := time.Now().UTC()
	if err := a.store.SaveExecution(context.Background(), &domain.ExecutionAttempt{ID: "exa_secret", JobID: "proj", Attempt: 1, Role: domain.ExecutionWorker,
		NodeID: "node-a", State: domain.ExecutionRunning, StartedAt: &now, Evidence: domain.EvidenceUnknown, Reason: domain.ReasonStillRunning}); err != nil {
		t.Fatal(err)
	}
	callers := []string{"", "dev", "free", "service-flow", "peer", "lead-agent", "agt_lead", "agt_peer", "project-reader", "team-reader", "auditor", "admin", "star", "quarantined", "q-auditor"}
	compare := func(when string) (read, refused int) {
		t.Helper()
		for _, as := range callers {
			for _, id := range []string{"proj", "other", "plain", "legacy", "absent"} {
				want, _ := a.do(as, "GET", "/v1/jobs/"+id, "")
				code, body := a.do(as, "GET", "/v1/jobs/"+id+"/execution-attempts", "")
				if code != want {
					t.Errorf("%s: %q reads %s: %d, its attempts: %d %s", when, as, id, want, code, body)
				}
				if code == 200 {
					read++
				} else {
					refused++
				}
				if strings.Contains(body, "exa_secret") != (code == 200 && id == "proj") {
					t.Errorf("%s: %q, %s: %d %s", when, as, id, code, body)
				}
			}
		}
		return read, refused
	}
	if read, refused := compare("directory up"); read < 10 || refused < 10 {
		t.Errorf("the cases don't tell the callers apart: %d read, %d refused", read, refused)
	}
	for as, want := range map[string]int{"dev": 200, "lead-agent": 200, "project-reader": 200, "admin": 200, "peer": 403, "free": 403} {
		if code, body := a.do(as, "GET", "/v1/jobs/proj/execution-attempts", ""); code != want {
			t.Errorf("%s: %d %s, want %d", as, code, body, want)
		}
	}
	dir.mu.Lock()
	dir.down = true
	dir.mu.Unlock()
	compare("directory down")
}

type executionVectors struct {
	Answers []struct {
		ID              string          `json:"id"`
		Workers         int             `json:"workers"`
		CommandMs       int64           `json:"command_ms"`
		CommandComplete bool            `json:"command_complete"`
		Body            json.RawMessage `json:"body"`
	} `json:"answers"`
	Rereads []struct {
		ID            string          `json:"id"`
		Before        json.RawMessage `json:"before"`
		After         json.RawMessage `json:"after"`
		NewAttemptIDs []string        `json:"new_attempt_ids"`
	} `json:"rereads"`
	Invalid []struct {
		ID   string          `json:"id"`
		Body json.RawMessage `json:"body"`
	} `json:"invalid"`
}

func loadExecutionVectors(t *testing.T) executionVectors {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "nexus_job_execution_attempts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v executionVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Answers) == 0 || len(v.Rereads) == 0 || len(v.Invalid) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func decodeExecutions(t *testing.T, raw []byte) *nexusv1.ListJobExecutionAttemptsResponse {
	t.Helper()
	var m nexusv1.ListJobExecutionAttemptsResponse
	if err := wire.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return &m
}

// executionMembers answers a head for its members with the vectors' worker records.
type executionMembers struct {
	domain.ClusterPeers
	ran map[string][]*domain.ExecutionAttempt // by member job
}

func (m *executionMembers) MemberExecutions(_ context.Context, _, id string) ([]*domain.ExecutionAttempt, error) {
	if l, ok := m.ran[id]; ok {
		return l, nil
	}
	return nil, errors.New("peer unreachable")
}

// executionAPI is the live handler over a scratch store, of a daemon that is a cluster head.
type executionAPI struct {
	srv     *httptest.Server
	store   domain.Store
	members *executionMembers
}

func newExecutionAPI(t *testing.T) *executionAPI {
	t.Helper()
	store, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	unit, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(unit), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	pol := testkit.Policy(1)
	pol.Cluster = &domain.ClusterSettings{Role: domain.ClusterHead, Members: []string{"m1"}, Poll: time.Second}
	members := &executionMembers{ran: map[string][]*domain.ExecutionAttempt{}}
	svc, _ := service.New(service.Config{Policy: pol, BaselineSHA: sha, BaselineSlots: 4, BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second},
		service.Deps{Store: store, Machine: mach, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Cluster: members})
	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, "test")
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); _ = store.Close() })
	return &executionAPI{srv: srv, store: store, members: members}
}

// record stores what an answer says was recorded: here, or on the member the head placed the
// job on.
func (x *executionAPI) record(t *testing.T, m *nexusv1.ListJobExecutionAttemptsResponse) {
	t.Helper()
	ctx := context.Background()
	if _, err := x.store.GetJob(ctx, m.JobId); errors.Is(err, domain.ErrNotFound) {
		if err := x.store.CreateJob(ctx, &domain.Job{ID: m.JobId, Owner: "o", Attempt: 1, State: domain.JobPending}); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range execwire.Attempts(m) {
		if a.JobID != m.JobId {
			x.members.ran[a.JobID] = append(x.members.ran[a.JobID], a)
			continue
		}
		if a.Role == domain.ExecutionHead {
			a.Member = "m1"
		}
		if err := x.store.SaveExecution(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
}

func (x *executionAPI) get(t *testing.T, id string) (*nexusv1.ListJobExecutionAttemptsResponse, string) {
	t.Helper()
	res, err := http.Get(x.srv.URL + "/v1/jobs/" + id + "/execution-attempts")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s %s", res.StatusCode, res.Header.Get("Content-Type"), b)
	}
	return decodeExecutions(t, b), string(b)
}

// checkExecutionAnswer applies the rules of job_execution_attempts.proto.
func checkExecutionAnswer(r *nexusv1.ListJobExecutionAttemptsResponse) error {
	const (
		measured = nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_MEASURED
		approx   = nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_APPROXIMATE
		unknown  = nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_UNKNOWN
	)
	seen := map[string]bool{}
	for _, a := range r.Attempts {
		running := a.TerminalState == nexusv1.JobExecutionState_JOB_EXECUTION_STATE_RUNNING
		head := a.Role == nexusv1.JobExecutionRole_JOB_EXECUTION_ROLE_HEAD
		switch {
		case a.AttemptId == "" || seen[a.AttemptId]:
			return errors.New("attempt_id is empty or not unique")
		case a.JobId == "" || a.Attempt < 1 || a.NodeId == "" || (a.JobId != r.JobId && a.HeadJobId != r.JobId):
			return errors.New("not bound to the job, an attempt and a node")
		case a.TerminalState == 0 || a.Evidence == 0 || a.Role == 0:
			return errors.New("no state, evidence or role")
		case running && a.FinishedAt != "":
			return errors.New("running, but ended")
		case a.Evidence != measured && a.EvidenceReason == "":
			return errors.New("no evidence_reason")
		case a.Evidence == measured && (a.StartedAt == "" || a.FinishedAt == ""):
			return errors.New("measured without a start and an end")
		case head && (a.HeadJobId != "" || len(a.Phases) != 0 || a.AllocatedMemoryMib != nil || a.AllocatedVcpus != nil || a.AllocatedDeviceClasses != nil):
			return errors.New("a head that ran something")
		case !head && a.MemberJobId != "":
			return errors.New("a worker with a member")
		}
		seen[a.AttemptId] = true
		phases := map[string]bool{}
		for _, p := range a.Phases {
			unlaunched := p.EvidenceReason == domain.ReasonNotLaunched
			switch {
			case p.PhaseId == "" || phases[p.PhaseId]:
				return errors.New("phase_id is empty or not unique")
			case p.GetDurationMs() < 0:
				return errors.New("negative duration")
			case p.Evidence != measured && p.EvidenceReason == "":
				return errors.New("no evidence_reason")
			case p.Evidence != measured && p.Evidence != approx && p.Evidence != unknown:
				return errors.New("no evidence")
			case (p.Evidence == unknown) != (p.DurationMs == nil):
				return errors.New("a duration that is not known, or a known one that is missing")
			case p.Evidence == measured && unlaunched && (p.GetDurationMs() != 0 || p.StartedAt != "" || p.FinishedAt != ""):
				return errors.New("not launched, but it has a time")
			case p.Evidence == measured && !unlaunched && (p.StartedAt == "" || p.FinishedAt == ""):
				return errors.New("measured without a start and an end")
			}
			phases[p.PhaseId] = true
		}
	}
	return nil
}

// Every answer of Proto's shared vectors comes back unchanged from the live handler over a
// store (and members) that hold those records.
func TestJobAttemptsContractVectors(t *testing.T) {
	v := loadExecutionVectors(t)
	for _, c := range v.Answers {
		t.Run(c.ID, func(t *testing.T) {
			x, want := newExecutionAPI(t), decodeExecutions(t, c.Body)
			x.record(t, want)
			got, body := x.get(t, want.JobId)
			if !proto.Equal(got, want) {
				t.Errorf("got %s\nwant %s", body, c.Body)
			}
			if err := checkExecutionAnswer(got); err != nil {
				t.Error(err)
			}
			workers, ms := 0, int64(0)
			for _, a := range got.Attempts {
				if a.Role != nexusv1.JobExecutionRole_JOB_EXECUTION_ROLE_WORKER {
					continue
				}
				workers++
				for _, p := range a.Phases {
					if p.Phase == nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_COMMAND {
						ms += p.GetDurationMs()
					}
				}
			}
			if workers != c.Workers || ms != c.CommandMs {
				t.Errorf("%d workers, %d ms; want %d, %d", workers, ms, c.Workers, c.CommandMs)
			}
			if c.ID == "known-zero" && !strings.Contains(body, `"duration_ms"`) {
				t.Errorf("the known zero is not on the wire: %s", body)
			}
			if c.ID == "unknown-duration" && strings.Contains(body, `"duration_ms"`) {
				t.Errorf("an unknown duration is on the wire: %s", body)
			}
		})
	}
	for _, c := range v.Rereads {
		t.Run("reread "+c.ID, func(t *testing.T) {
			x, before, after := newExecutionAPI(t), decodeExecutions(t, c.Before), decodeExecutions(t, c.After)
			x.record(t, before)
			first, _ := x.get(t, before.JobId)
			x.record(t, after)
			second, body := x.get(t, after.JobId)
			if !proto.Equal(first, before) || !proto.Equal(second, after) {
				t.Errorf("second read: %s\nwant %s", body, c.After)
			}
			fresh := []string{}
			for _, a := range second.Attempts {
				if !slices.ContainsFunc(first.Attempts, func(o *nexusv1.JobExecutionAttempt) bool { return o.AttemptId == a.AttemptId }) {
					fresh = append(fresh, a.AttemptId)
				}
			}
			if fmt.Sprint(fresh) != fmt.Sprint(c.NewAttemptIDs) {
				t.Errorf("new attempts %v, want %v", fresh, c.NewAttemptIDs)
			}
		})
	}
	for _, c := range v.Invalid {
		t.Run("invalid "+c.ID, func(t *testing.T) {
			if checkExecutionAnswer(decodeExecutions(t, c.Body)) == nil {
				t.Error("the check of the live answers takes it")
			}
		})
	}
}
