// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Direct shares: when an owner shares a device with one agent, by lending it or
// by adding the agent to a session-only device's list with notify_direct, the
// agent is told once, so that it can start to use the device. The device's own
// node does this, since it holds every lease and list.
//
//   - An agent that runs is told once its VM has the endpoint. Until then the
//     share is pending.
//   - A dormant agent is told at once, which wakes it. Its VM then gets the
//     endpoint without another notice.
//   - When the share ends, the agent is told only if it was told of the share.
//
// This is a notice, never access: it runs beside the grant, and nothing waits for
// it or depends on its outcome. Whether the recipient is an ephemeral worker,
// which is never woken, only the receiver knows.

const (
	// maxDirectShares is how many agents one change of a list may tell. A
	// larger change is a bulk one, which tells nobody.
	maxDirectShares = 5
	// shareSenders bounds the notices sent at the same time.
	shareSenders = 8
	// shareAttempts bounds the tries of one notice.
	shareAttempts = 3
	// shareCloseWait is how long Close waits for the last notices.
	shareCloseWait = 2 * time.Second
)

// Variables for the tests.
var (
	// shareGrace is how long an agent that may run on another node has to get
	// its endpoint before it counts as dormant.
	shareGrace = 3 * time.Second
	// shareBridgeDelay passes between the answer to another node's attach and
	// the notice: that node publishes the endpoint when it has the answer.
	shareBridgeDelay  = time.Second
	shareRetryBackoff = time.Second
)

// shareKey is a device shared with an agent in one scope.
type shareKey struct{ deviceID, recipient, scope string }

// share is one direct share. Guarded by Manager.mu, except tried.
type share struct {
	ev    domain.RemoteDeviceShareEvent
	lease *lease // of a lent device
	// announced: the "shared" notice is on its way or done.
	announced bool
	ended     bool
	timer     *time.Timer
	// stop is closed when the share ends, done when the "shared" notice is
	// settled. tried may be read after that.
	stop, done chan struct{}
	tried      bool
}

// shareState belongs to the Manager; active and closed are guarded by Manager.mu.
type shareState struct {
	active map[shareKey]*share
	closed bool
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	wg     sync.WaitGroup // Add only under Manager.mu while not closed
}

func newShareState() shareState {
	ctx, cancel := context.WithCancel(context.Background())
	return shareState{active: make(map[shareKey]*share), ctx: ctx, cancel: cancel, slots: make(chan struct{}, shareSenders)}
}

// mayNotify reports whether recipient, with whom owner shares a device, is told.
// A person ("oidc:<subject>") is no agent.
func (m *Manager) mayNotify(owner, recipient string) bool {
	return m.opts.Shares != nil && recipient != "" && recipient != owner && !strings.HasPrefix(recipient, "oidc:")
}

// shareVersion names a share. The registration epoch grows when the device moves
// to another node, whose generations are its own.
func shareVersion(d *device, generation uint64) string {
	return fmt.Sprintf("%d-%d", d.epoch, generation)
}

// shareGeneration is the generation of a list's shares, 0 when nobody is to be
// told.
func (m *Manager) shareGeneration() uint64 {
	// Without an authorizer a list allows nobody.
	if m.opts.Shares == nil || m.opts.Authz == nil {
		return 0
	}
	gen, err := m.opts.Generations.Next()
	if err != nil {
		m.opts.Log.Warn("remote device share: nobody told", "err", err)
		return 0
	}
	return gen
}

func (m *Manager) openShareLocked(d *device, recipient, scope string, generation uint64) *share {
	s := &share{stop: make(chan struct{}), done: make(chan struct{}), ev: domain.RemoteDeviceShareEvent{
		Action: domain.RemoteDeviceShared, Kind: d.kind, DeviceID: d.id, Recipient: recipient, Sharer: d.owner, Scope: scope, Version: shareVersion(d, generation)}}
	m.shares.active[s.key()] = s
	return s
}

func (s *share) key() shareKey { return shareKey{s.ev.DeviceID, s.ev.Recipient, s.ev.Scope} }

// shareGrantsLocked ends the shares of d that list no longer has and opens one for
// each agent that it adds to old, unless generation is 0 or these are too many.
// The caller settles the new ones. m.mu is held.
func (m *Manager) shareGrantsLocked(d *device, old, list *sessionList, generation uint64) []*share {
	for k, s := range m.shares.active {
		if k.deviceID == d.id && k.scope == domain.RemoteDeviceShareSession && !slices.Contains(list.AgentIDs, k.recipient) {
			m.endShareLocked(s)
		}
	}
	if generation == 0 || m.shares.closed {
		return nil
	}
	had := make(map[string]bool, len(old.AgentIDs))
	for _, id := range old.AgentIDs {
		had[id] = true
	}
	var added []string
	for _, id := range list.AgentIDs {
		if !had[id] {
			added = append(added, id)
		}
	}
	if len(added) > maxDirectShares {
		return nil
	}
	var out []*share
	for _, id := range added {
		if m.mayNotify(d.owner, id) {
			out = append(out, m.openShareLocked(d, id, domain.RemoteDeviceShareSession, generation))
		}
	}
	return out
}

// settleShare announces the share s of a list if its agent has the endpoint or is
// dormant. Otherwise the publication of the endpoint does, or the end of the
// agent's VM. waited: an agent that may run elsewhere had its time.
func (m *Manager) settleShare(s *share, waited bool) {
	running, unsure := m.agentRuns(s.ev.Recipient)
	m.mu.Lock()
	defer m.mu.Unlock()
	if waited {
		s.timer = nil
	}
	if s.ended || s.announced || m.shares.closed {
		return
	}
	if d := m.devices[s.ev.DeviceID]; d != nil {
		for _, l := range d.leasesLocked() {
			if l.published && l.lessee == s.ev.Recipient {
				m.announceLocked(s)
				return
			}
		}
	}
	switch {
	case running:
	case unsure && !waited:
		if s.timer == nil {
			s.timer = time.AfterFunc(shareGrace, func() { m.settleShare(s, true) })
		}
	default:
		m.announceLocked(s)
	}
}

// agentRuns reports whether agent runs in a VM of this node that can be given a
// device, and, if not, whether that is unsure: it may run on another node, or a VM
// names its identity in another way than the list does.
func (m *Manager) agentRuns(agent string) (running, unsure bool) {
	m.mu.Lock()
	on := m.standing.vms != nil
	unsure = m.xattach != nil || m.bridge != nil || m.own != nil
	m.mu.Unlock()
	if !on {
		return false, unsure
	}
	runs, err := m.standingRuns(m.shares.ctx)
	if err != nil {
		return false, true
	}
	for _, r := range runs {
		if r.vm.RunsAs == agent {
			return true, false
		}
		if strings.HasPrefix(r.vm.RunsAs, hiveAgentIDPrefix) != strings.HasPrefix(agent, hiveAgentIDPrefix) {
			unsure = true
		}
	}
	return false, unsure
}

// recheckShares settles the pending shares of lists again after a VM ended: its
// agent may be dormant now.
func (m *Manager) recheckShares() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.shares.active {
		if s.lease == nil && !s.announced && s.timer == nil {
			go m.settleShare(s, false)
		}
	}
}

// shareLent opens the share of l, a granted and replicated lease, if its owner
// lent it to an agent. An agent that was told of the device by its list keeps that
// share: it can use the device with or without the lease.
func (m *Manager) shareLent(l *lease) {
	m.mu.Lock()
	published := l.published
	m.mu.Unlock()
	// The VM may have come up, or its snapshot failed, since the grant.
	if !published && m.notifyEndpoints(l) {
		m.sharePublished(l)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d := l.dev
	if l.closed || l.shared || l.lentBy == "" || !m.mayNotify(l.lentBy, l.lessee) || m.shares.closed {
		return
	}
	if s := m.shares.active[shareKey{d.id, l.lessee, domain.RemoteDeviceShareSession}]; s != nil {
		if l.published {
			m.announceLocked(s)
		}
		return
	}
	s := m.openShareLocked(d, l.lessee, domain.RemoteDeviceShareLease, l.generation)
	s.lease = l
	if l.expiresAt != nil {
		exp := *l.expiresAt
		s.ev.ExpiresAt = &exp
	}
	// Without a run the VM is not up, and its agent dormant.
	if l.published || (l.remote == nil && l.vmInstance == "") {
		m.announceLocked(s)
	}
}

// sharePublished records that the VM of l has its endpoint, and announces the
// share of a list that waited for it.
func (m *Manager) sharePublished(l *lease) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.closed {
		return
	}
	l.published = true
	if s := m.shares.active[shareKey{l.dev.id, l.lessee, domain.RemoteDeviceShareSession}]; s != nil {
		m.announceLocked(s)
	}
}

// shareBridged is sharePublished for l on a VM of another node, whose bridge was
// just committed. For a shared binding that node publishes the endpoint only once
// it has the answer.
func (m *Manager) shareBridged(l *lease) {
	if !l.shared {
		m.sharePublished(l)
		return
	}
	if m.opts.Shares != nil {
		time.AfterFunc(shareBridgeDelay, func() { m.sharePublished(l) })
	}
}

// endLentLocked ends the share of the lent lease l. m.mu is held.
func (m *Manager) endLentLocked(l *lease) {
	if s := m.shares.active[shareKey{l.dev.id, l.lessee, domain.RemoteDeviceShareLease}]; s != nil && s.lease == l {
		m.endShareLocked(s)
	}
}

// unregisterLocked takes d, whose leases the caller releases, out of the registry.
// Its list, and every share by it, is gone. m.mu is held.
func (m *Manager) unregisterLocked(d *device) {
	delete(m.devices, d.id)
	for k, s := range m.shares.active {
		if k.deviceID == d.id && k.scope == domain.RemoteDeviceShareSession {
			m.endShareLocked(s)
		}
	}
}

// announceLocked sends the "shared" notice of s, once. m.mu is held.
func (m *Manager) announceLocked(s *share) {
	if s.announced || s.ended || m.shares.closed {
		return
	}
	s.announced = true
	if s.timer != nil {
		s.timer.Stop()
	}
	m.shares.wg.Add(1)
	go func() {
		defer m.shares.wg.Done()
		defer close(s.done)
		m.sendShare(s.ev, s.stop, &s.tried)
	}()
}

// endShareLocked ends s. Its agent is told if it was told of the share, and after
// that. m.mu is held.
func (m *Manager) endShareLocked(s *share) {
	if s.ended {
		return
	}
	s.ended = true
	delete(m.shares.active, s.key())
	close(s.stop)
	if s.timer != nil {
		s.timer.Stop()
	}
	if !s.announced || m.shares.closed {
		return
	}
	ev := s.ev
	ev.Action, ev.ExpiresAt = domain.RemoteDeviceShareRevoked, nil
	m.shares.wg.Add(1)
	go func() {
		defer m.shares.wg.Done()
		<-s.done
		if s.tried {
			m.sendShare(ev, nil, new(bool))
		}
	}()
}

// sendShare sends ev, trying again a few times while the receiver is unavailable
// and stop is open. It sets tried when the receiver may know of ev.
func (m *Manager) sendShare(ev domain.RemoteDeviceShareEvent, stop <-chan struct{}, tried *bool) {
	ctx := m.shares.ctx
	var err error
	for i := range shareAttempts {
		if i > 0 {
			t := time.NewTimer(shareRetryBackoff << (i - 1))
			select {
			case <-t.C:
			case <-stop:
				t.Stop()
				return
			case <-ctx.Done():
				t.Stop()
				return
			}
		}
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case m.shares.slots <- struct{}{}:
		}
		*tried = true
		err = m.opts.Shares.NotifyRemoteDeviceShare(ctx, ev)
		<-m.shares.slots
		if err == nil || !errors.Is(err, domain.ErrUnavailable) {
			break
		}
	}
	if err != nil {
		m.opts.Log.Warn("remote device share: agent not told", "action", ev.Action, "device", ev.DeviceID, "recipient", ev.Recipient, "err", err)
	}
}

// closeShares ends every share and gives the last notices a moment.
func (m *Manager) closeShares() {
	m.mu.Lock()
	for _, s := range m.shares.active {
		m.endShareLocked(s)
	}
	m.shares.closed = true
	m.mu.Unlock()
	sent := make(chan struct{})
	go func() {
		m.shares.wg.Wait()
		close(sent)
	}()
	t := time.NewTimer(shareCloseWait)
	defer t.Stop()
	select {
	case <-sent:
	case <-t.C:
	}
	m.shares.cancel()
}
