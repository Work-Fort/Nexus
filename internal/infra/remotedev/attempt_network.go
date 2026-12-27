// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// AttemptNetworkID is the network id a job attempt's own namespace is set up
// under. It never collides with a VM id (VM ids carry no "job-attempt-"
// prefix), so tearing an attempt down never touches a VM's network.
func AttemptNetworkID(attemptID string) string { return "job-attempt-" + attemptID }

// NetworkAttemptAllocator implements JobAttemptNetwork on the node's CNI
// network: every attempt gets a fresh network namespace with its own address
// on the node's bridge. A network that hands out no namespace, address or
// gateway (networking disabled) fails closed, and so does a namespace that
// is the host's own.
type NetworkAttemptAllocator struct {
	Net domain.Network
}

// AllocateAttempt implements JobAttemptNetwork.
func (a *NetworkAttemptAllocator) AllocateAttempt(ctx context.Context, jobID, attemptID string) (string, string, string, func(), error) {
	if a == nil || a.Net == nil {
		return "", "", "", nil, errors.New("no network")
	}
	if attemptID == "" {
		return "", "", "", nil, ErrBridgeValidation
	}
	id := AttemptNetworkID(attemptID)
	info, err := a.Net.Setup(ctx, id)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("set up attempt network: %w", err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() { _ = a.Net.Teardown(context.WithoutCancel(ctx), id) })
	}
	if info == nil || info.IP == "" || info.Gateway == "" || domain.IsHostNetNSPath(info.NetNSPath) {
		release()
		return "", "", "", nil, errors.New("network gave the attempt no isolated namespace")
	}
	return info.IP, info.Gateway, info.NetNSPath, release, nil
}

// AttemptNetNS reports the network namespace attempt attemptID of jobID
// runs in: set only while the attempt is prepared or running here and has
// at least one bridge to a device another node owns ("" otherwise, so an
// attempt with only local leases keeps its normal network). A job step that
// joins it reaches only its own bridges.
func (p *JobAttemptPreparer) AttemptNetNS(jobID, attemptID string) string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	ns := p.netns[jobID+"\x00"+attemptID]
	p.mu.Unlock()
	if ns == "" || p.Host == nil || !p.Host.HasJobBridges(jobID, attemptID) {
		return ""
	}
	return ns
}

func (p *JobAttemptPreparer) setNetNS(jobID, attemptID, ns string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.netns == nil {
		p.netns = map[string]string{}
	}
	if ns == "" {
		delete(p.netns, jobID+"\x00"+attemptID)
		return
	}
	p.netns[jobID+"\x00"+attemptID] = ns
}

// LazyAttemptPreparer forwards to a JobAttemptPreparer set once the bridge
// host exists (after the scheduler that needs it was built). Until then, and
// when none is ever set, it fails closed.
type LazyAttemptPreparer struct {
	p atomic.Pointer[JobAttemptPreparer]
}

// Set installs the preparer attempts use from now on.
func (l *LazyAttemptPreparer) Set(p *JobAttemptPreparer) { l.p.Store(p) }

// PrepareJobAttempt implements domain.RemoteDeviceAttemptPreparer.
func (l *LazyAttemptPreparer) PrepareJobAttempt(ctx context.Context, jobID, attemptID, owner string) (func() bool, func(string), error) {
	p := l.p.Load()
	if p == nil {
		return nil, nil, ErrBridgeJobIsolation
	}
	return p.PrepareJobAttempt(ctx, jobID, attemptID, owner)
}

// AttemptNetNS implements domain.RemoteDeviceAttemptNetNS.
func (l *LazyAttemptPreparer) AttemptNetNS(jobID, attemptID string) string {
	return l.p.Load().AttemptNetNS(jobID, attemptID)
}

var (
	_ domain.RemoteDeviceAttemptNetNS    = (*JobAttemptPreparer)(nil)
	_ domain.RemoteDeviceAttemptNetNS    = (*LazyAttemptPreparer)(nil)
	_ domain.RemoteDeviceAttemptPreparer = (*LazyAttemptPreparer)(nil)
	_ JobAttemptNetwork                  = (*NetworkAttemptAllocator)(nil)
)
