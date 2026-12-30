// SPDX-License-Identifier: Apache-2.0
package sqlite_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestExecutionStore(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range []string{"a", "b"} {
		if err := s.CreateJob(ctx, &domain.Job{ID: id, Owner: "o", Attempt: 1, State: domain.JobPending}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.UnixMilli(1_700_000_000_000).UTC()
	end, mem, none := start.Add(time.Second), int32(512), []string{}
	a := &domain.ExecutionAttempt{ID: "x1", JobID: "a", Attempt: 2, RetryOf: "b", Role: domain.ExecutionWorker, HeadJobID: "h", NodeID: "n",
		State: domain.ExecutionRunning, StartedAt: &start, Evidence: domain.EvidenceUnknown, Reason: domain.ReasonStillRunning, MemoryMiB: &mem, DeviceClasses: &none}
	a.EnterPhase(domain.PhaseCommand, "step-1", "run", start)
	save := func(a *domain.ExecutionAttempt) {
		t.Helper()
		if err := s.SaveExecution(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	only := func(want *domain.ExecutionAttempt) {
		t.Helper()
		got, err := s.ListExecutions(ctx, "a")
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Fatalf("%v: %+v, want %+v", err, got, want)
		}
	}
	save(a)
	save(a)
	only(a)

	if err := s.SaveExecution(ctx, &domain.ExecutionAttempt{ID: "x2", JobID: "a", Attempt: 2, Role: domain.ExecutionWorker, NodeID: "n",
		State: domain.ExecutionRunning, Evidence: domain.EvidenceUnknown, Reason: domain.ReasonStillRunning}); err == nil {
		t.Error("a job has two running executions")
	}

	a.EndPhase(end)
	a.End(domain.ExecutionDone, &end, domain.EvidenceMeasured, "")
	moved := *a
	moved.NodeID, moved.JobID, moved.Attempt = "other", "b", 9
	save(&moved) // ends it; what identifies it stays
	only(a)

	later := *a
	later.State, later.FinishedAt, later.Evidence, later.Reason = domain.ExecutionLost, nil, domain.EvidenceUnknown, "x"
	save(&later) // an ended one never changes
	only(a)
	if l, err := s.ListExecutions(ctx, "b"); err != nil || len(l) != 0 {
		t.Errorf("another job's: %v %v", l, err)
	}
}
