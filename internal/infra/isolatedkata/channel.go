// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// The single host vsock inference channel of a KATA_INFERENCE sandbox. These mirror the
// scheduler's domain constants, which this package cannot import.
const (
	// ProfileKataInference is ISOLATION_PROFILE_KATA_INFERENCE; every other profile
	// gets no channel.
	ProfileKataInference int32 = 2

	kataControlPort      uint32 = 1024
	minInferencePort     uint32 = kataControlPort + 1
	envVsockHostCID             = "NEXUS_VSOCK_HOST_CID"
	envVsockPort                = "NEXUS_VSOCK_INFERENCE_PORT"
	vsockHostCID                = "2"
	channelRevokeTimeout        = 10 * time.Second
)

// ErrChannelRefused refuses an inference channel request or configuration.
var ErrChannelRefused = errors.New("isolated kata: inference channel refused")

// InferenceChannel is one generation's bound host listener.
type InferenceChannel interface {
	// BindLiveTarget admits only the verified guest CID while vmmAlive holds.
	BindLiveTarget(cid uint32, vmmAlive func() bool) error
	// Revoke closes the listener and every stream; it must be idempotent.
	Revoke(ctx context.Context, reason string) error
	Revoked() bool
	ActiveConns() int
}

// InferenceBind is what a BindInferenceFunc binds.
type InferenceBind struct {
	MemberJobID, Generation string
	Attempt                 int
	Endpoint                string
	NetNSPath               string // child netns C, where the listener must be bound
	Port                    uint32
}

// BindInferenceFunc returns a channel already listening on Port inside NetNSPath. It
// returns only once the bind succeeded; until BindLiveTarget it must admit nothing.
type BindInferenceFunc func(ctx context.Context, b InferenceBind) (InferenceChannel, error)

// inferencePort is the port of s's channel, 0 for a sandbox without one.
func (s *Sandbox) inferencePort() uint32 {
	if s.step.Profile != ProfileKataInference {
		return 0
	}
	return s.l.cfg.InferencePort
}

// bindChannel binds the listener of an inference sandbox and returns the workload's
// channel environment; an offline sandbox gets neither.
func (s *Sandbox) bindChannel(ctx context.Context) ([]string, error) {
	port := s.inferencePort()
	if port == 0 {
		return nil, nil
	}
	ch, err := s.l.cfg.BindInference(ctx, InferenceBind{
		MemberJobID: s.memberJobID, Generation: s.gen, Attempt: s.step.Attempt,
		Endpoint: s.step.InferenceEndpoint, NetNSPath: s.ns.Path(), Port: port,
	})
	if err != nil {
		return nil, fmt.Errorf("isolated kata: bind inference channel: %w", err)
	}
	if ch == nil {
		return nil, fmt.Errorf("%w: no channel was bound", ErrChannelRefused)
	}
	s.mu.Lock()
	s.channel = ch
	s.mu.Unlock()
	return []string{envVsockHostCID + "=" + vsockHostCID, envVsockPort + "=" + strconv.FormatUint(uint64(port), 10)}, nil
}

func (s *Sandbox) inferenceChannel() InferenceChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.channel
}

// revokeChannel revokes the channel, if any, even when ctx is already done. Every
// path calls it before it kills the task.
func (s *Sandbox) revokeChannel(ctx context.Context, reason string) error {
	ch := s.inferenceChannel()
	if ch == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), channelRevokeTimeout)
	defer cancel()
	if err := ch.Revoke(ctx, reason); err != nil {
		return fmt.Errorf("isolated kata: revoke inference channel: %w", err)
	}
	return nil
}

// bindLiveTarget binds the channel to the verified guest CID and the exact VMM
// process instance.
func (s *Sandbox) bindLiveTarget(cid uint32, vmm int) error {
	ch := s.inferenceChannel()
	if ch == nil {
		return fmt.Errorf("%w: no channel was bound", ErrChannelRefused)
	}
	cfg := s.l.cfg
	start, err := cfg.StartTime(cfg.ProcRoot, vmm)
	if err != nil {
		return fmt.Errorf("isolated kata: VMM start time: %w", err)
	}
	alive := func() bool {
		now, err := cfg.StartTime(cfg.ProcRoot, vmm)
		return err == nil && now == start
	}
	if err := ch.BindLiveTarget(cid, alive); err != nil {
		return fmt.Errorf("isolated kata: bind live target: %w", err)
	}
	return nil
}
