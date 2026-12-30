// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	// isolatedCancelTries bounds the attempts to record a cancel against concurrent decisions of
	// the head loop, each of which wins the compare-and-set at most once per pass.
	isolatedCancelTries = 20
	// isolatedCancelSend bounds the immediate delivery to the member.
	isolatedCancelSend = 30 * time.Second
)

// CancelIsolatedJob cancels the isolated head job id for a caller who may read it (IsolatedJob's
// boundary; ErrNotFound when id is no isolated job). The cancel is durable before anything is sent.
// It is then delivered to the member at once, which revokes the inference channel and kills the
// running sandbox; a delivery that fails is repeated by the head loop, which also ends the job.
func (s *Service) CancelIsolatedJob(ctx context.Context, id string) error {
	snap, _, err := s.IsolatedJob(ctx, id)
	if err != nil {
		return err
	}
	c := s.isoHead
	if c == nil {
		return &domain.RefusedError{Reason: "this machine is not the head of the isolated job; cancel it there"}
	}
	in, err := c.store.IsolatedHeadIntent(ctx, id)
	if errors.Is(err, domain.ErrIsolatedNotHeadJob) {
		return &domain.RefusedError{Reason: "this is a member's attempt of an isolated job; cancel the job on its head"}
	}
	if err != nil {
		return err
	}
	if domain.IsolatedStateTerminal(strings.ToLower(snap.State)) {
		return domain.ErrAlreadyFinished
	}
	if err := c.static(); err != nil {
		return &domain.RefusedError{Reason: err.Error()}
	}
	// A client that goes away does not stop a cancel half-way.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), isolatedCancelSend)
	defer stop()
	for try := 1; ; try++ {
		in, err = c.Cancel(ctx, id)
		if !errors.Is(err, domain.ErrIsolatedCASConflict) || in.CancelRequested || try == isolatedCancelTries {
			break
		}
		time.Sleep(time.Duration(try) * time.Millisecond)
	}
	if err != nil && !in.CancelRequested {
		return err // not recorded
	}
	if err != nil {
		s.log.Warn("isolated job cancel recorded but not yet answered by the member", "job", id, "err", err)
	} else {
		s.log.Info("isolated job cancel requested", "job", id)
	}
	wake(s.isoHeadWake)
	return nil
}
