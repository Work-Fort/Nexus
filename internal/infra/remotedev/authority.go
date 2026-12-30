// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Authority-bound leases: a lease granted on the strength of an authorizer
// answer (POST /v1/authz/check) holds only while that answer holds. With the
// authorization feed attached (EnableAuthorityFeed), the manager fails closed:
//
//   - While the feed is down, every authority-bound lease is suspended: its
//     streams are closed and new stream opens are refused.
//   - An invalidation suspends the leases it matches and rechecks them.
//   - A lease resumes only when the feed is up, its last check began after
//     the last matching event (or outage), and that check allowed it.
//   - A denied lease ends for good. A failed check allows nothing.
//
// Without the feed, leases behave as before (checked once, at grant).

// leaseAuthority is how a lease was authorized. Guarded by Manager.mu.
type leaseAuthority struct {
	principal string
	// ownerLend: the lease was granted as an owner-lend with the owner's
	// recorded consent; rechecks keep that mode, and a standing-grant lease
	// is never rechecked as an owner-lend.
	ownerLend bool
	// checkedTick is the tick at which the last allowing check began;
	// dirtyTick the tick of the last matching event or outage.
	checkedTick uint64
	dirtyTick   uint64
	suspended   bool
	checking    bool
	again       bool
}

// authorityState is the feed state. Guarded by Manager.mu.
type authorityState struct {
	enabled bool
	up      bool
	// tick counts events and outages; it orders checks against them.
	tick uint64
}

// Recheck tuning: a check that fails is retried a few times, then the lease
// stays suspended until the next event or reconnect.
const (
	recheckTimeout  = 10 * time.Second
	recheckAttempts = 5
)

var recheckBackoff = func(attempt int) time.Duration { return time.Duration(1<<attempt) * time.Second }

// EnableAuthorityFeed makes authority-bound leases depend on the
// authorization feed. Until AuthorityUp they are suspended.
func (m *Manager) EnableAuthorityFeed() {
	m.mu.Lock()
	if m.auth.enabled {
		m.mu.Unlock()
		return
	}
	m.auth.enabled = true
	m.auth.up = false
	m.mu.Unlock()
	m.AuthorityDown("authorization feed not connected yet")
}

// AuthorityFeedUp reports whether the feed is connected (always true without a feed).
func (m *Manager) AuthorityFeedUp() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.auth.enabled || m.auth.up
}

func (m *Manager) authorityTick() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.auth.tick
}

// registerAuthorityLocked attaches a to the newly registered lease l. It
// reports whether l must be rechecked now (an event arrived during its
// grant check). m.mu is held.
func (m *Manager) registerAuthorityLocked(l *lease, a *leaseAuthority) bool {
	l.authority = a
	if a == nil || !m.auth.enabled {
		return false
	}
	if !m.auth.up {
		a.suspended = true
		a.dirtyTick = m.auth.tick
		return false // AuthorityUp rechecks it
	}
	if m.auth.tick > a.checkedTick {
		a.suspended = true
		a.dirtyTick = m.auth.tick
		return true
	}
	return false
}

// AuthorityDown records that the feed is lost (or authority can't be
// verified): every authority-bound lease is suspended at once.
func (m *Manager) AuthorityDown(reason string) {
	m.mu.Lock()
	if !m.auth.enabled {
		m.mu.Unlock()
		return
	}
	m.auth.up = false
	m.auth.tick++
	var cut []*stream
	for _, l := range m.leases {
		if l.authority == nil || l.closed {
			continue
		}
		cut = append(cut, m.suspendLocked(l)...)
	}
	m.mu.Unlock()
	m.closeSuspended(cut, reason)
}

// AuthorityUp records that the feed is connected again: every suspended
// lease is rechecked. Call it after the stream is open, before reading
// events, so a change during the recheck is in its answer or in the stream.
func (m *Manager) AuthorityUp() {
	m.mu.Lock()
	if !m.auth.enabled {
		m.mu.Unlock()
		return
	}
	m.auth.up = true
	var ls []*lease
	for _, l := range m.leases {
		if l.authority != nil && !l.closed && l.authority.suspended {
			ls = append(ls, l)
		}
	}
	m.mu.Unlock()
	for _, l := range ls {
		m.scheduleRecheck(l)
	}
}

// Invalidate applies one feed event: the leases it matches are suspended
// and rechecked. GAP and kinds the manager can't narrow match every lease.
func (m *Manager) Invalidate(ev *hivev1.AuthzInvalidationEvent) {
	m.mu.Lock()
	if !m.auth.enabled {
		m.mu.Unlock()
		return
	}
	m.auth.tick++
	var cut []*stream
	var ls []*lease
	for _, l := range m.leases {
		if l.authority == nil || l.closed || !invalidationMatches(ev, l) {
			continue
		}
		l.authority.dirtyTick = m.auth.tick
		cut = append(cut, m.suspendLocked(l)...)
		ls = append(ls, l)
	}
	m.mu.Unlock()
	m.closeSuspended(cut, "authorization changed: rechecking")
	for _, l := range ls {
		m.scheduleRecheck(l)
	}
}

func invalidationMatches(ev *hivev1.AuthzInvalidationEvent, l *lease) bool {
	eq := func(sel, v string) bool { return sel == "" || sel == v }
	switch ev.GetKind() {
	case hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_DEVICE_GRANT:
		return eq(ev.GetOwner(), l.dev.owner) && eq(ev.GetDeviceKind(), l.dev.kind) && eq(ev.GetDeviceSerial(), l.dev.serial)
	case hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_AGENT_ACCESS,
		hivev1.AuthzInvalidationKind_AUTHZ_INVALIDATION_KIND_TEAM_MEMBERSHIP:
		// A team change without an agent may concern anyone; the team
		// itself can't be compared with a lease.
		return eq(ev.GetAgentId(), l.authority.principal)
	default:
		// POLICY, GAP, UNSPECIFIED and unknown kinds: recheck all.
		return true
	}
}

// suspendLocked suspends l and returns its streams to close. m.mu is held.
func (m *Manager) suspendLocked(l *lease) []*stream {
	l.authority.suspended = true
	l.authority.dirtyTick = m.auth.tick
	out := make([]*stream, 0, len(l.streams))
	for _, s := range l.streams {
		out = append(out, s)
	}
	return out
}

func (m *Manager) closeSuspended(streams []*stream, reason string) {
	for _, s := range streams {
		s.close("authorization suspended: "+reason, sideBridge, true)
	}
}

// LeaseSuspended reports whether lease id is suspended pending a recheck.
func (m *Manager) LeaseSuspended(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[id]
	return ok && l.authority != nil && l.authority.suspended
}

// scheduleRecheck runs one recheck loop for l; a request while one runs
// makes it check again.
func (m *Manager) scheduleRecheck(l *lease) {
	m.mu.Lock()
	a := l.authority
	if a == nil || l.closed {
		m.mu.Unlock()
		return
	}
	if a.checking {
		a.again = true
		m.mu.Unlock()
		return
	}
	a.checking = true
	m.mu.Unlock()
	go m.recheckLoop(l)
}

func (m *Manager) recheckLoop(l *lease) {
	a := l.authority
	failures := 0
	for {
		m.mu.Lock()
		if l.closed || !m.auth.up || m.opts.Authz == nil {
			a.checking = false
			m.mu.Unlock()
			return // stays suspended; AuthorityUp reschedules
		}
		start := m.auth.tick
		a.again = false
		req := domain.RemoteDeviceAuthzRequest{Principal: a.principal, Kind: l.dev.kind, Serial: l.dev.serial, Owner: l.dev.owner, OwnerLend: a.ownerLend}
		m.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), recheckTimeout)
		allowed, reason, err := m.opts.Authz.CheckDeviceUse(ctx, req)
		cancel()

		m.mu.Lock()
		switch {
		case l.closed:
			a.checking = false
			m.mu.Unlock()
			return
		case a.again || a.dirtyTick > start:
			// An event arrived while the check was out: its answer is void.
			m.mu.Unlock()
			failures = 0
			continue
		case !m.auth.up:
			a.checking = false
			m.mu.Unlock()
			return
		case err != nil:
			failures++
			if failures >= recheckAttempts {
				a.checking = false
				m.mu.Unlock()
				m.opts.Log.Warn("remote device lease stays suspended: authorization recheck failed", "lease", l.id, "err", err)
				return
			}
			m.mu.Unlock()
			time.Sleep(recheckBackoff(failures - 1))
			continue
		case !allowed:
			a.checking = false
			m.mu.Unlock()
			m.opts.Log.Info("remote device lease revoked by the authorizer", "lease", l.id, "device", l.dev.id, "reason", reason)
			m.release(l, "authorization revoked: "+reason)
			return
		default:
			a.suspended = false
			a.checkedTick = start
			a.checking = false
			m.mu.Unlock()
			return
		}
	}
}
