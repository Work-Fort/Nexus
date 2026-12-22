package service_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A halt that concerns only the main lane (here the baseline's check, remote_error) holds
// the main lane alone: a background job, which never touches the model server, still
// starts and finishes, and the status names only the main lane as held.
func TestMainLaneHaltLeavesTheBackgroundLaneRunning(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	if err := e.store.SetSetting(ctx, "halted", domain.CodeRemoteError); err != nil {
		t.Fatal(err)
	}
	e.add("m1", ram16, 5, "--spans", "1")
	e.submit(e.bg("b1", 0, "--spans", "1"))
	e.run(e.is("b1", domain.JobDone), nil)
	eq(t, "main job", e.job("m1").State, domain.JobPending)
	eq(t, "background steps", outcomes(e.job("b1")), domain.OutcomeOK)
	q, err := e.svc.Queue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "halted", q.Halted, domain.CodeRemoteError)
	if !slices.Equal(q.HeldLanes, []string{domain.LaneMain}) {
		t.Errorf("held lanes %v, want [main]", q.HeldLanes)
	}
}

// A halt that concerns the whole machine holds the background lane too, and the status names
// every lane as held: a container that could not be removed, and any halt that may leave a
// server running and holding memory (an engine or model server that did not stop, a unit
// someone else installed), since jobs started beside it could overcommit unified memory.
func TestMachineHaltHoldsTheBackgroundLane(t *testing.T) {
	t.Parallel()
	for _, code := range []string{domain.CodeEngineStopFailed, domain.CodeEngineStop, domain.CodeServerNotStopped, domain.CodeForeignUnit} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.ledgerMachine("box")
			ctx := context.Background()
			if err := e.store.SetSetting(ctx, "halted", code); err != nil {
				t.Fatal(err)
			}
			e.submit(e.bg("b1", 0, "--spans", "1"))
			e.window(400 * time.Millisecond)
			eq(t, "background job", e.job("b1").State, domain.JobPending)
			if find(e.usage()["background/1"], domain.UsageIdleHalted, "") == nil {
				t.Errorf("the background slot is not recorded as halted: %v", usageKinds(e.usage()["background/1"]))
			}
			q, err := e.svc.Queue(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(q.HeldLanes, []string{domain.LaneMain, domain.LaneBackground}) {
				t.Errorf("held lanes %v, want [main background]", q.HeldLanes)
			}
			// cleared, the lane starts the job
			if err := e.store.DeleteSetting(ctx, "halted"); err != nil {
				t.Fatal(err)
			}
			e.run(e.is("b1", domain.JobDone), nil)
		})
	}
}
