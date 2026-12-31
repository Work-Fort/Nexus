// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"net"
	"sync"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Shared bindings: a standing grant advertises a device to every running VM
// it covers, each with its own lease (listener, firewall rule, authority),
// without holding the device. Such a lease is in Manager.leases and
// device.shared. It becomes device.lease, the exclusive holder, only while
// the VM has a live connection. Connections that find the device held wait in
// device.waiters, oldest first, and never take it from its holder.
//
// The device's own node does all of this, also for VMs on other nodes: their
// connections arrive as peer streams of their own shared lease.

const (
	// maxSharedWaiters bounds the waiting connections of one binding, and
	// waiterBuffer what one may send ahead: both are host memory a VM uses.
	maxSharedWaiters = 64
	waiterBuffer     = 64 << 10
)

// waiter is a connection waiting for its turn. Guarded by Manager.mu; ok may
// be read once done is closed.
type waiter struct {
	l       *lease
	decided bool
	ok      bool
	done    chan struct{}
}

// decideLocked settles w, once, and takes it out of the queue. m.mu is held.
func (m *Manager) decideLocked(w *waiter, ok bool) {
	if w.decided {
		return
	}
	w.decided, w.ok = true, ok
	d := w.l.dev
	for i, o := range d.waiters {
		if o == w {
			d.waiters = append(d.waiters[:i:i], d.waiters[i+1:]...)
			break
		}
	}
	close(w.done)
}

// dropWaitersLocked refuses every waiting connection of l. m.mu is held.
func (m *Manager) dropWaitersLocked(l *lease) {
	for _, w := range append([]*waiter(nil), l.dev.waiters...) {
		if w.l == l {
			m.decideLocked(w, false)
		}
	}
}

// leasesLocked returns every lease on d: its holder and the shared
// bindings. m.mu is held.
func (d *device) leasesLocked() []*lease {
	out := append([]*lease(nil), d.shared...)
	if d.lease != nil && !d.lease.shared {
		out = append(out, d.lease)
	}
	return out
}

// exclusiveForLocked reports whether vmID holds d by a lease of its own that
// is no shared binding. m.mu is held.
func (d *device) exclusiveForLocked(vmID string) bool {
	return vmID != "" && d.lease != nil && !d.lease.shared && d.lease.vmID == vmID
}

// releaseSharedOf ends the shared bindings of vmID on d other than keep: an
// exclusive lease or a newer binding of the VM replaces them.
func (m *Manager) releaseSharedOf(d *device, vmID string, keep *lease) {
	if vmID == "" {
		return
	}
	m.mu.Lock()
	var old []*lease
	for _, l := range d.shared {
		if l != keep && l.vmID == vmID {
			old = append(old, l)
		}
	}
	m.mu.Unlock()
	for _, l := range old {
		m.release(l, "replaced by another lease of the vm")
	}
}

// claimShared waits until connection c of the shared binding l holds the
// device. It returns the connection to use from now on and whether it does.
// A successful claim must be ended with endSession.
func (m *Manager) claimShared(l *lease, c net.Conn) (net.Conn, bool) {
	d := l.dev
	m.mu.Lock()
	if l.closed || m.devices[d.id] != d || m.unverifiableLocked(l) {
		m.mu.Unlock()
		return c, false
	}
	if d.lease == l && maxStreams(d.kind) == 0 {
		// The VM holds the device, which carries any number of streams.
		l.sessions++
		m.mu.Unlock()
		return c, true
	}
	n := 0
	for _, w := range d.waiters {
		if w.l == l {
			n++
		}
	}
	if n >= maxSharedWaiters {
		m.mu.Unlock()
		return c, false
	}
	w := &waiter{l: l, done: make(chan struct{})}
	d.waiters = append(d.waiters, w)
	m.mu.Unlock()
	m.handoff(d)
	select {
	case <-w.done:
		return c, w.ok
	default:
	}
	m.opts.Log.Info("remote device in use: connection waits", "lease", l.id, "device", d.id, "vm", l.vmID)
	q := newQueuedConn(c)
	go q.pump(func() {
		m.mu.Lock()
		m.decideLocked(w, false)
		m.mu.Unlock()
	})
	<-w.done
	return q, w.ok
}

// unverifiableLocked reports whether l depends on an authorization feed that
// is down. m.mu is held.
func (m *Manager) unverifiableLocked(l *lease) bool {
	return l.authority != nil && m.auth.enabled && !m.auth.up
}

// handoff gives d, if nobody holds it, to its oldest waiting connection that
// is still authorized. Any number may run at once.
func (m *Manager) handoff(d *device) {
	for m.handoffNext(d) {
	}
}

// handoffNext settles the oldest waiter of d; it reports whether another one
// may be tried.
func (m *Manager) handoffNext(d *device) bool {
	m.mu.Lock()
	if m.devices[d.id] != d {
		for len(d.waiters) > 0 {
			m.decideLocked(d.waiters[0], false)
		}
		m.mu.Unlock()
		return false
	}
	if d.lease != nil || d.reserved || d.ending > 0 || len(d.waiters) == 0 {
		m.mu.Unlock()
		return false // whoever holds it calls handoff when done
	}
	w := d.waiters[0]
	l, a := w.l, w.l.authority
	d.reserved = true
	tick := m.auth.tick
	// The feed vouches for a binding that is not suspended. Without it, or
	// after an event, only a fresh answer does.
	check := a != nil && m.opts.Authz != nil && (a.suspended || !m.auth.enabled)
	m.mu.Unlock()

	ok, denied, reason := true, false, ""
	if check {
		var err error
		ctx, cancel := context.WithTimeout(context.Background(), recheckTimeout)
		ok, reason, err = m.opts.Authz.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{Principal: a.principal, Kind: d.kind, Serial: d.serial, Owner: d.owner, OwnerLend: a.ownerLend})
		cancel()
		denied = err == nil && !ok
		if err != nil {
			ok, reason = false, err.Error()
		}
	}
	var gen uint64
	if ok {
		// Each session is a lease of its own to the client.
		var err error
		if gen, err = m.opts.Generations.Next(); err != nil {
			ok, reason = false, err.Error()
		}
	}

	m.mu.Lock()
	d.reserved = false
	if w.decided || l.closed || m.devices[d.id] != d {
		m.mu.Unlock()
		return true
	}
	if m.unverifiableLocked(l) {
		ok, denied, reason = false, false, "authorization feed down"
	} else if a != nil && m.auth.enabled && a.dirtyTick > tick {
		m.mu.Unlock()
		return true // changed meanwhile: the answer is void, ask again
	}
	if !ok {
		m.decideLocked(w, false)
		m.mu.Unlock()
		m.opts.Log.Info("remote device connection refused", "lease", l.id, "device", d.id, "vm", l.vmID, "reason", reason)
		if denied {
			m.release(l, "authorization revoked: "+reason)
		}
		return true
	}
	d.lease = l
	l.sessionID, l.generation, l.sessions, l.leasedAt = "rdl_"+nxid.New(), gen, 1, m.opts.Now().UTC()
	view := l.view()
	tun := d.tun
	seq := tun.queueLeaseUpdated(d.id, gen, &view)
	m.mu.Unlock()
	tun.flush(seq)
	// As for every lease: not used before the cluster knows its holder.
	err := m.syncProjection(context.Background(), d, l, &view)
	m.mu.Lock()
	m.decideLocked(w, err == nil)
	claimed := w.ok
	m.mu.Unlock()
	if err != nil {
		m.opts.Log.Warn("remote device connection refused", "lease", l.id, "device", d.id, "err", err)
	}
	if !claimed {
		m.endSession(l) // hands the device on
	}
	return false
}

// endSession ends one connection's hold of l on its device; with the last
// one the device goes to the next waiter.
func (m *Manager) endSession(l *lease) {
	d := l.dev
	m.mu.Lock()
	l.sessions--
	if l.sessions > 0 || d.lease != l {
		m.mu.Unlock()
		return
	}
	d.lease, l.sessionID = nil, ""
	tun := d.tun
	var seq uint64
	if m.devices[d.id] == d {
		seq = tun.queueLeaseUpdated(d.id, l.generation, nil)
	}
	m.mu.Unlock()
	tun.flush(seq)
	go m.clearProjection(d)
	go m.handoff(d)
}

// awaitAuthorized holds s's traffic while its shared binding is being
// rechecked; false means the stream ended. An authorization event names the
// device, not who lost it, so cutting every stream at once would end the
// sessions of VMs that are still allowed. Nothing passes meanwhile.
func (s *stream) awaitAuthorized() bool {
	if !s.l.shared {
		return true // cut on suspension instead
	}
	m := s.t.m
	for {
		m.mu.Lock()
		a := s.l.authority
		if a == nil || !a.suspended {
			m.mu.Unlock()
			return true
		}
		if a.resumed == nil {
			a.resumed = make(chan struct{})
		}
		ch := a.resumed
		m.mu.Unlock()
		select {
		case <-ch:
		case <-s.done:
			return false
		}
	}
}

// resumeLocked lifts a's suspension. m.mu is held.
func (a *leaseAuthority) resumeLocked() {
	a.suspended = false
	if a.resumed != nil {
		close(a.resumed)
		a.resumed = nil
	}
}

// queuedConn reads ahead of its user, so a peer that hangs up while it waits
// is noticed and what it already sent is kept.
type queuedConn struct {
	net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	err    error
	closed bool
}

func newQueuedConn(c net.Conn) *queuedConn {
	q := &queuedConn{Conn: c}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// pump reads until the connection ends, then calls ended.
func (q *queuedConn) pump(ended func()) {
	defer ended()
	p := make([]byte, 32<<10)
	for {
		n, err := q.Conn.Read(p)
		q.mu.Lock()
		q.buf = append(q.buf, p[:n]...)
		for err == nil && len(q.buf) >= waiterBuffer && !q.closed {
			q.cond.Broadcast()
			q.cond.Wait()
		}
		if err == nil && q.closed {
			err = net.ErrClosed
		}
		q.err = err
		q.cond.Broadcast()
		q.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (q *queuedConn) Read(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.buf) == 0 && q.err == nil {
		q.cond.Wait()
	}
	if len(q.buf) == 0 {
		return 0, q.err
	}
	n := copy(p, q.buf)
	q.buf = append(q.buf[:0], q.buf[n:]...)
	q.cond.Broadcast()
	return n, nil
}

func (q *queuedConn) Close() error {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
	return q.Conn.Close()
}
