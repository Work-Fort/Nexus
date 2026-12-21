// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

type routerRankHandle struct {
	rank   int
	id     string
	handle rootdomain.WorkloadHandle
}

func (h *routerRankHandle) Rank() int  { return h.rank }
func (h *routerRankHandle) ID() string { return h.id }
func (h *routerRankHandle) Wait(ctx context.Context) (rootdomain.ExitRecord, error) {
	return h.handle.Wait(ctx)
}

// RouterGangRankLauncher implements GangRankLauncher on top of RuntimeRouter.
type RouterGangRankLauncher struct {
	Router      *rootdomain.RuntimeRouter
	RuntimeKind rootdomain.RuntimeKind
	CheckMemFn  func(ctx context.Context, machine string, claimGiB int) error
	StopTimeout time.Duration

	mu      sync.Mutex
	started map[string]rootdomain.RuntimeKind
}

var _ GangRankLauncher = (*RouterGangRankLauncher)(nil)

// NewRouterGangRankLauncher constructs a RouterGangRankLauncher using router (defaulting to
// RuntimeContainerd when RuntimeKind is unset).
func NewRouterGangRankLauncher(router *rootdomain.RuntimeRouter, checkMemFn func(ctx context.Context, machine string, claimGiB int) error) *RouterGangRankLauncher {
	return &RouterGangRankLauncher{
		Router:      router,
		RuntimeKind: rootdomain.RuntimeContainerd,
		CheckMemFn:  checkMemFn,
		StopTimeout: 10 * time.Second,
		started:     make(map[string]rootdomain.RuntimeKind),
	}
}

// CheckMemory validates the rank's memory claim using CheckMemFn when provided.
func (l *RouterGangRankLauncher) CheckMemory(ctx context.Context, machine string, claimGiB int) error {
	if claimGiB < 0 {
		return fmt.Errorf("negative memory claim %d: %w", claimGiB, rootdomain.ErrValidation)
	}
	if l.CheckMemFn != nil {
		return l.CheckMemFn(ctx, machine, claimGiB)
	}
	return nil
}

// StartRank launches a rank workload via RuntimeRouter.
func (l *RouterGangRankLauncher) StartRank(ctx context.Context, _ string, spec rootdomain.WorkloadSpec) (GangRankHandle, error) {
	if l.Router == nil {
		return nil, errors.New("runtime router is required")
	}
	if spec.Runtime == "" {
		spec.Runtime = l.RuntimeKind
		if spec.Runtime == "" {
			spec.Runtime = rootdomain.RuntimeContainerd
		}
	}
	if spec.Runtime.IsCloud() {
		return nil, fmt.Errorf("rdma gang ranks cannot run on cloud runtime %q: %w", spec.Runtime, rootdomain.ErrValidation)
	}
	h, err := l.Router.Run(ctx, spec)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.started[spec.ID] = spec.Runtime
	l.mu.Unlock()
	rank := 0
	if spec.Labels != nil {
		_, _ = fmt.Sscanf(spec.Labels["nexus.rdma.rank"], "%d", &rank)
	}
	return &routerRankHandle{rank: rank, id: spec.ID, handle: h}, nil
}

// TeardownRank stops and removes a rank workload through RuntimeRouter.
func (l *RouterGangRankLauncher) TeardownRank(ctx context.Context, _ string, workloadID string) error {
	if l.Router == nil {
		return errors.New("runtime router is required")
	}
	l.mu.Lock()
	kind := l.started[workloadID]
	delete(l.started, workloadID)
	l.mu.Unlock()
	if kind == "" {
		kind = l.RuntimeKind
		if kind == "" {
			kind = rootdomain.RuntimeContainerd
		}
	}
	timeout := l.StopTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = l.Router.Stop(ctx, kind, workloadID, timeout)
	return l.Router.Teardown(ctx, kind, workloadID)
}
