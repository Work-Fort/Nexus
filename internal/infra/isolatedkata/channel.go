// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// The single host vsock inference channel of a KATA_INFERENCE sandbox. These mirror the
// scheduler's domain constants, which this package cannot import.
const (
	// ProfileKataInference is ISOLATION_PROFILE_KATA_INFERENCE; every other profile
	// gets no channel.
	ProfileKataInference int32 = 2

	minInferencePort     uint32 = vsockproof.MinListenerPort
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

// ListenerPermitter is a NetNS that transfers a listener only for a generation and port the
// launcher permitted, which it does for KATA_INFERENCE sandboxes alone.
type ListenerPermitter interface {
	PermitListener(gen string, port uint32)
}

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
	if p, ok := s.l.cfg.NetNS.(ListenerPermitter); ok {
		p.PermitListener(s.gen, port)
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

// bindLiveTarget binds the channel to the verified guest CID and the exact VMM instance that
// verification observed. A missing identity, or a pid that meanwhile names another process,
// refuses: nothing is ever bound to a bare pid.
func (s *Sandbox) bindLiveTarget(cid uint32, vmm procident.ProcRef) error {
	ch := s.inferenceChannel()
	if ch == nil {
		return fmt.Errorf("%w: no channel was bound", ErrChannelRefused)
	}
	if !vmm.Valid() {
		return fmt.Errorf("%w: no VMM instance to bind to", ErrProcessIdentity)
	}
	if err := s.sameInstance(vmm); err != nil {
		return fmt.Errorf("VMM: %w", err)
	}
	if err := ch.BindLiveTarget(cid, func() bool { return s.sameInstance(vmm) == nil }); err != nil {
		return fmt.Errorf("isolated kata: bind live target: %w", err)
	}
	return nil
}
