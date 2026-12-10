// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// GangRankHandle controls and awaits a single launched RDMA rank container.
type GangRankHandle interface {
	Rank() int
	ID() string
	Wait(ctx context.Context) (rootdomain.ExitRecord, error)
}

// GangRankLauncher abstracts per-machine memory admission and WorkloadSpec launch/teardown.
type GangRankLauncher interface {
	CheckMemory(ctx context.Context, machine string, claimGiB int) error
	StartRank(ctx context.Context, machine string, spec rootdomain.WorkloadSpec) (GangRankHandle, error)
	TeardownRank(ctx context.Context, machine, workloadID string) error
}

// ActiveRDMAGang represents a running multi-rank RDMA gang and its rank 0 endpoint.
type ActiveRDMAGang struct {
	Spec     domain.RDMAGangSpec
	ServeURL string
	Handles  map[int]GangRankHandle
	Specs    map[int]rootdomain.WorkloadSpec
}

// RDMAGangCoordinator orchestrates atomic gang startup, memory claim enforcement, and
// coordinated teardown/restart across all RDMA ranks.
type RDMAGangCoordinator struct {
	Launcher GangRankLauncher
	TokenGen func() (string, error)
}

func defaultTokenGen() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func (c *RDMAGangCoordinator) nextToken() (string, error) {
	if c.TokenGen != nil {
		return c.TokenGen()
	}
	return defaultTokenGen()
}

// StartGang verifies every rank's declared memory claim before launching, resolves rank specs,
// starts all ranks together, and tears down every started rank if any rank fails to start.
func (c *RDMAGangCoordinator) StartGang(ctx context.Context, spec domain.RDMAGangSpec, invByMachine map[string]rootdomain.HostInventory) (*ActiveRDMAGang, error) {
	if c.Launcher == nil {
		return nil, errors.New("rdma gang launcher is required")
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.ControlToken == "" {
		tok, err := c.nextToken()
		if err != nil {
			return nil, fmt.Errorf("generate control token: %w", err)
		}
		spec.ControlToken = tok
	}

	// Verify declared memory claims across all ranks before touching any host runtime.
	for rank := 0; rank < spec.WorldSize; rank++ {
		assign, err := spec.RankAssignment(rank)
		if err != nil {
			return nil, err
		}
		if err := c.Launcher.CheckMemory(ctx, assign.Machine, assign.MemoryClaimGiB); err != nil {
			return nil, fmt.Errorf("rank %d (%s) memory claim rejected: %w", rank, assign.Machine, err)
		}
	}

	specs := make(map[int]rootdomain.WorkloadSpec, spec.WorldSize)
	for rank := 0; rank < spec.WorldSize; rank++ {
		assign, _ := spec.RankAssignment(rank)
		inv, ok := invByMachine[assign.Machine]
		if !ok {
			return nil, fmt.Errorf("missing host inventory for rank %d (%s): %w", rank, assign.Machine, rootdomain.ErrValidation)
		}
		ws, err := domain.BuildRDMARankWorkloadSpec(spec, rank, inv)
		if err != nil {
			return nil, err
		}
		specs[rank] = ws
	}

	type launched struct {
		rank    int
		machine string
		handle  GangRankHandle
		err     error
	}

	results := make(chan launched, spec.WorldSize)
	for rank := 0; rank < spec.WorldSize; rank++ {
		assign, _ := spec.RankAssignment(rank)
		ws := specs[rank]
		go func(r int, machine string, w rootdomain.WorkloadSpec) {
			h, err := c.Launcher.StartRank(ctx, machine, w)
			results <- launched{rank: r, machine: machine, handle: h, err: err}
		}(rank, assign.Machine, ws)
	}

	handles := make(map[int]GangRankHandle, spec.WorldSize)
	var firstErr error
	for range spec.WorldSize {
		res := <-results
		if res.err != nil && firstErr == nil {
			firstErr = fmt.Errorf("start rank %d (%s): %w", res.rank, res.machine, res.err)
		}
		if res.err == nil && res.handle != nil {
			handles[res.rank] = res.handle
		}
	}

	if firstErr != nil {
		// Roll back any rank that started before failure using an uncancelled context.
		rollbackCtx := context.WithoutCancel(ctx)
		_ = c.teardownHandles(rollbackCtx, spec, handles)
		return nil, firstErr
	}

	r0, _ := spec.RankAssignment(0)
	return &ActiveRDMAGang{
		Spec:     spec,
		ServeURL: fmt.Sprintf("http://%s:%d", r0.LinkAddress, spec.ServePortOrDefault()),
		Handles:  handles,
		Specs:    specs,
	}, nil
}

// TeardownGang stops and removes all rank workloads in an ActiveRDMAGang.
func (c *RDMAGangCoordinator) TeardownGang(ctx context.Context, active *ActiveRDMAGang) error {
	if active == nil {
		return nil
	}
	return c.teardownHandles(ctx, active.Spec, active.Handles)
}

func (c *RDMAGangCoordinator) teardownHandles(ctx context.Context, spec domain.RDMAGangSpec, handles map[int]GangRankHandle) error {
	if len(handles) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, len(handles))
	for rank := range handles {
		assign, err := spec.RankAssignment(rank)
		if err != nil {
			continue
		}
		id := domain.RankWorkloadID(spec.ID, rank)
		wg.Add(1)
		go func(machine, wid string) {
			defer wg.Done()
			if err := c.Launcher.TeardownRank(ctx, machine, wid); err != nil {
				errs <- fmt.Errorf("teardown %s (%s): %w", wid, machine, err)
			}
		}(assign.Machine, id)
	}
	wg.Wait()
	close(errs)

	var combined []error
	for err := range errs {
		combined = append(combined, err)
	}
	return errors.Join(combined...)
}

// SuperviseGang runs an RDMA gang until ctx is cancelled, restarting ALL ranks together
// (with a fresh control token) whenever any rank exits unexpectedly, up to maxRestarts times.
func (c *RDMAGangCoordinator) SuperviseGang(ctx context.Context, spec domain.RDMAGangSpec, invByMachine map[string]rootdomain.HostInventory, maxRestarts int) error {
	restarts := 0
	for {
		active, err := c.StartGang(ctx, spec, invByMachine)
		if err != nil {
			return err
		}

		exitErr := c.waitAnyRank(ctx, active)
		teardownErr := c.TeardownGang(context.WithoutCancel(ctx), active)
		if ctx.Err() != nil {
			return teardownErr
		}
		if restarts >= maxRestarts {
			if teardownErr != nil {
				return fmt.Errorf("gang failed after %d restart(s): %w (teardown: %v)", restarts, exitErr, teardownErr)
			}
			return fmt.Errorf("gang failed after %d restart(s): %w", restarts, exitErr)
		}

		restarts++
		// Rotate control token on each coordinated gang restart.
		spec.ControlToken = ""
	}
}

func (c *RDMAGangCoordinator) waitAnyRank(ctx context.Context, active *ActiveRDMAGang) error {
	type rankExit struct {
		rank int
		rec  rootdomain.ExitRecord
		err  error
	}
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan rankExit, len(active.Handles))
	for rank, h := range active.Handles {
		go func(r int, handle GangRankHandle) {
			rec, err := handle.Wait(waitCtx)
			ch <- rankExit{rank: r, rec: rec, err: err}
		}(rank, h)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case ev := <-ch:
		if ev.err != nil {
			return fmt.Errorf("rank %d exited with error: %w", ev.rank, ev.err)
		}
		if ev.rec.Error != "" {
			return fmt.Errorf("rank %d exited (%d): %s", ev.rank, ev.rec.ExitCode, ev.rec.Error)
		}
		return fmt.Errorf("rank %d exited unexpectedly with code %d", ev.rank, ev.rec.ExitCode)
	}
}
