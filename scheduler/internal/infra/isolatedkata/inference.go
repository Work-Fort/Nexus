// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/vsockinference"
)

// InferenceBinder builds the host side of a KATA_INFERENCE channel for the Kata launcher
// (ik.Config.BindInference): it persists the durable per-generation grant within the endpoint's
// bootstrap ceiling, binds the AF_VSOCK listener inside child netns C before the sandbox starts,
// and serves the proxy unbound (denying everything) until verification binds the live target.
type InferenceBinder struct {
	Ceilings map[string]domain.InferenceCeiling
	Grants   domain.ChannelGrantStore
	// ReadFile and Getenv load the pinned CA and the host-side credential; defaults os.ReadFile
	// and os.Getenv. The credential never leaves the host.
	ReadFile func(string) ([]byte, error)
	Getenv   func(string) string
	// Listen binds inside the netns at nsPath; default opens it and calls ListenInNetNS.
	Listen func(nsPath string, port uint32) (net.Listener, error)
}

func listenAt(nsPath string, port uint32) (net.Listener, error) {
	f, err := os.Open(nsPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return vsockinference.ListenInNetNS(f, port)
}

// ListenVia adapts a function that returns an already bound and verified AF_VSOCK listener
// socket to InferenceBinder.Listen. Nil gives nil, the in-process default.
func ListenVia(bound func(nsPath string, port uint32) (*os.File, error)) func(string, uint32) (net.Listener, error) {
	if bound == nil {
		return nil
	}
	return func(nsPath string, port uint32) (net.Listener, error) {
		f, err := bound(nsPath, port)
		if err != nil {
			return nil, err
		}
		return vsockinference.ListenerFromFile(f, port)
	}
}

// GrantFor is the grant one generation receives: the ceiling's single exact route and its
// full model set and limits. A grant never exceeds its ceiling.
func GrantFor(c domain.InferenceCeiling, b ik.InferenceBind) domain.ChannelGrant {
	return domain.ChannelGrant{SandboxGeneration: b.Generation, MemberJobID: b.MemberJobID, Attempt: b.Attempt,
		Endpoint: c.Name, Route: c.Route, Models: append([]string(nil), c.Models...), MaxTokens: c.MaxTokens,
		RequestBudget: c.MaxRequests, TokenBudget: c.MaxTokenBudget, MaxConcurrency: c.MaxConcurrency}
}

// Bind implements ik.BindInferenceFunc.
func (b InferenceBinder) Bind(ctx context.Context, in ik.InferenceBind) (ik.InferenceChannel, error) {
	c, ok := b.Ceilings[in.Endpoint]
	if !ok {
		return nil, fmt.Errorf("%w: endpoint %q is not allowlisted", domain.ErrChannelRefused, in.Endpoint)
	}
	if c.Name == "" {
		c.Name = in.Endpoint
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := domain.ValidateInferencePort(in.Port); err != nil {
		return nil, err
	}
	if b.Grants == nil {
		return nil, fmt.Errorf("%w: no grant store", domain.ErrChannelRefused)
	}
	readFile, getenv, listen := b.ReadFile, b.Getenv, b.Listen
	if readFile == nil {
		readFile = os.ReadFile
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if listen == nil {
		listen = listenAt
	}
	ca, err := readFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: endpoint %q CA: %w", domain.ErrChannelRefused, c.Name, err)
	}
	client, err := vsockinference.NewUpstreamClient(ca, c)
	if err != nil {
		return nil, err
	}
	auth := getenv(c.AuthEnv)
	if auth == "" {
		return nil, fmt.Errorf("%w: endpoint %q: host credential %s is unset", domain.ErrChannelRefused, c.Name, c.AuthEnv)
	}
	g := GrantFor(c, in)
	if err := b.Grants.CreateChannelGrant(ctx, g); err != nil {
		return nil, err
	}
	sg := vsockinference.StoreGrant{Store: b.Grants, MemberJobID: in.MemberJobID, Generation: in.Generation, Attempt: in.Attempt}
	fail := func(err error) (ik.InferenceChannel, error) {
		return nil, errors.Join(err, sg.Revoke(context.WithoutCancel(ctx), "bind failed"))
	}
	ln, err := listen(in.NetNSPath, in.Port)
	if err != nil {
		return fail(fmt.Errorf("%w: bind vsock port %d: %w", domain.ErrChannelRefused, in.Port, err))
	}
	srv, err := vsockinference.New(vsockinference.Config{Ceiling: c, Grant: sg, Upstream: client,
		UpstreamAuth: "Bearer " + auth, JobID: in.MemberJobID, Generation: in.Generation, Attempt: in.Attempt}, ln)
	if err != nil {
		_ = ln.Close()
		return fail(err)
	}
	go func() { _ = srv.Serve() }()
	return srv, nil
}
