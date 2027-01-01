// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Standing-grant attachment: a running VM whose verified runs_as identity
// holds a standing grant on a connected device is told of that device without
// anybody lending it. Every such VM is, also while the device is in use: the
// lease it gets is a shared binding, which holds the device only while the VM
// is connected to it (see shared.go). One worker reconciles the running VMs
// against the connected devices, here and on other nodes. It runs only when
// woken (a VM started, a device connected, an authorization changed, a lease
// ended, the replicated device view changed) or, after a failed attempt, once
// its backoff passed.
//
// A session-only device has no standing grants: it goes by the list its owner
// keeps for it instead (see session_grants.go), in every other way the same.
//
// The authorizer decides every attachment, for the VM's runs_as identity
// only: never for the VM's owner, never as an owner-lend. Without an external
// authorizer, or while its feed is down, nothing is attached.

// StandingVMSource lists this node's VMs, in any state.
type StandingVMSource func(ctx context.Context) ([]*domain.VM, error)

const (
	// standingCallTimeout bounds each call of a pass that leaves the process.
	standingCallTimeout = 30 * time.Second
	standingMaxBackoff  = time.Minute
	// standingRequestIDTries bounds how many used request_ids one pass skips.
	standingRequestIDTries = 8
	standingStopWait       = 5 * time.Second
)

// standingBackoff is the delay after the n-th consecutive failure (from 0).
var standingBackoff = func(n int) time.Duration {
	if n >= 6 {
		return standingMaxBackoff
	}
	return min(time.Duration(1<<n)*time.Second, standingMaxBackoff)
}

// standingKey is one device for one VM run. A zero key stands for a failure
// that concerns the whole pass, one with only a device for one that concerns the
// device.
type standingKey struct{ vmID, instance, deviceID string }

type standingRetry struct {
	failures int
	at       time.Time
}

// standingState belongs to the Manager; vms, cancel, done and ended are
// guarded by Manager.mu, the rest is the worker's own.
type standingState struct {
	trigger chan struct{} // buffered, size 1: wakes coalesce
	vms     StandingVMSource
	cancel  context.CancelFunc
	done    chan struct{}
	// ended is the last released run of each VM. The VM's record may still
	// say it runs while it is being stopped; such a run gets nothing.
	ended map[string]string
	// resetRetry: an authorization change voids every backoff.
	resetRetry bool

	retry map[standingKey]standingRetry
	// used counts the request_ids of a cross-node attachment that are spent.
	used map[standingKey]int
	// known are the authorizer's answers since the feed's knownTick. They
	// hold until its next event, so a pass that finds nothing new (one
	// follows every use of a device in the cluster) asks nothing.
	known     map[standingQuestion]bool
	knownTick uint64
}

// standingQuestion is one question to the authorizer. list is the digest of a
// session-only device's list, empty for any other device.
type standingQuestion struct{ principal, kind, serial, owner, list string }

// StartStandingGrants starts attaching devices to the VMs vms lists, on the
// strength of their standing grants. It stops when the manager closes.
func (m *Manager) StartStandingGrants(vms StandingVMSource) {
	if vms == nil || m.opts.Authz == nil {
		return // no external authorizer: there are no standing grants
	}
	m.mu.Lock()
	if m.closing || m.standing.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.standing.vms, m.standing.cancel, m.standing.done = vms, cancel, done
	m.mu.Unlock()
	go func() {
		defer close(done)
		m.standingLoop(ctx)
	}()
	m.WakeStandingGrants()
}

// WakeStandingGrants asks for a reconcile. It never blocks, may be called
// under any lock, and calls made while one is due coalesce.
func (m *Manager) WakeStandingGrants() {
	select {
	case m.standing.trigger <- struct{}{}:
	default:
	}
}

// authorityChanged wakes the reconciler and voids its backoffs.
func (m *Manager) authorityChanged() {
	m.mu.Lock()
	m.standing.resetRetry = true
	m.mu.Unlock()
	m.WakeStandingGrants()
}

// stopStanding stops the worker and waits for the pass in progress, so no
// lease is taken after it returns.
func (m *Manager) stopStanding() {
	m.mu.Lock()
	m.closing = true
	cancel, done := m.standing.cancel, m.standing.done
	m.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	t := time.NewTimer(standingStopWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		m.opts.Log.Warn("standing-grant attachment did not stop in time")
	}
}

func (m *Manager) standingLoop(ctx context.Context) {
	for {
		var timer *time.Timer
		var due <-chan time.Time
		if at := m.nextStandingRetry(); !at.IsZero() {
			timer = time.NewTimer(max(time.Until(at), 0))
			due = timer.C
		}
		select {
		case <-ctx.Done():
		case <-m.standing.trigger:
		case <-due:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
		m.reconcileStanding(ctx)
	}
}

func (m *Manager) nextStandingRetry() time.Time {
	var next time.Time
	for _, r := range m.standing.retry {
		if next.IsZero() || r.at.Before(next) {
			next = r.at
		}
	}
	return next
}

func (m *Manager) standingFailed(k standingKey, err error) {
	r := m.standing.retry[k]
	d := standingBackoff(r.failures)
	r.failures++
	r.at = time.Now().Add(d)
	m.standing.retry[k] = r
	m.opts.Log.Warn("standing-grant attachment failed", "vm", k.vmID, "device", k.deviceID, "err", err, "retry_in", d)
}

func (m *Manager) standingWaiting(k standingKey) bool {
	r, ok := m.standing.retry[k]
	return ok && time.Now().Before(r.at)
}

// standingRun is an eligible VM run.
type standingRun struct {
	vm       *domain.VM
	instance string
}

// standingRuns returns the eligible runs, oldest first.
func (m *Manager) standingRuns(ctx context.Context) ([]standingRun, error) {
	m.mu.Lock()
	src, w := m.standing.vms, m.epw
	fenced := make(map[string]string, len(m.standing.ended))
	for id, inst := range m.standing.ended {
		fenced[id] = inst
	}
	m.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, standingCallTimeout)
	defer cancel()
	vms, err := src(cctx)
	if err != nil {
		return nil, err
	}
	var out []standingRun
	running := map[string]bool{}
	for _, vm := range vms {
		if vm == nil || vm.State != domain.VMStateRunning || vm.StartedAt == nil {
			continue
		}
		running[vm.ID] = true
		if strings.TrimSpace(vm.RunsAs) == "" || vm.IP == "" || vm.Gateway == "" {
			continue
		}
		r := standingRun{vm: vm, instance: VMInstanceID(vm.ID, *vm.StartedAt)}
		// Without a live runtime directory the VM could not be told of the
		// device, and its record may be behind the run's end.
		if w.LiveInstance(vm.ID) != r.instance || m.standingRunEnded(vm.ID, r.instance) {
			continue
		}
		out = append(out, r)
	}
	// A fence set before the listing is no longer needed once the record
	// itself says the run ended.
	m.mu.Lock()
	for id, inst := range fenced {
		if !running[id] && m.standing.ended[id] == inst {
			delete(m.standing.ended, id)
		}
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].vm, out[j].vm
		if !a.StartedAt.Equal(*b.StartedAt) {
			return a.StartedAt.Before(*b.StartedAt)
		}
		return a.ID < b.ID
	})
	return out, nil
}

// fenceStandingRun keeps vmID's current run from getting any device again.
func (m *Manager) fenceStandingRun(vmID string) {
	inst := m.endpointWriter().LiveInstance(vmID)
	if inst == "" {
		return
	}
	m.mu.Lock()
	m.standing.ended[vmID] = inst
	m.mu.Unlock()
}

func (m *Manager) standingRunEnded(vmID, instance string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.standing.ended[vmID] == instance
}

// standingCheck asks the authorizer at most once per pass for each identity
// and device.
type standingCheck struct {
	m     *Manager
	known map[standingQuestion]standingAnswer
}

type standingAnswer struct {
	allowed bool
	err     error
}

func (c *standingCheck) allowed(ctx context.Context, principal string, d standingDevice) (bool, error) {
	req := standingQuestion{principal: principal, kind: d.kind, serial: d.serial, owner: d.owner}
	if d.session != nil {
		req.list = d.session.digest
	}
	if a, ok := c.known[req]; ok {
		return a.allowed, a.err
	}
	st := &c.m.standing
	c.m.mu.Lock()
	tick, feed := c.m.auth.tick, c.m.auth.enabled
	c.m.mu.Unlock()
	if st.known == nil || st.knownTick != tick || !feed {
		st.known, st.knownTick = map[standingQuestion]bool{}, tick
	}
	if ok, hit := st.known[req]; hit {
		c.known[req] = standingAnswer{allowed: ok}
		return ok, nil
	}
	cctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	var ok bool
	var err error
	if d.session != nil {
		ok, _, err = c.m.checkSessionUse(cctx, d.session, principal, d.kind, d.serial, d.owner)
	} else {
		ok, _, err = c.m.opts.Authz.CheckDeviceUse(cctx, domain.RemoteDeviceAuthzRequest{Principal: principal, Kind: d.kind, Serial: d.serial, Owner: d.owner})
	}
	cancel()
	c.known[req] = standingAnswer{allowed: ok && err == nil, err: err}
	if err == nil {
		st.known[req] = ok
	}
	return ok && err == nil, err
}

// reconcileStanding runs one pass.
func (m *Manager) reconcileStanding(ctx context.Context) {
	st := &m.standing
	defer m.expireStandingRetries(time.Now())
	m.mu.Lock()
	if st.resetRetry {
		st.resetRetry = false
		clear(st.retry)
	}
	m.mu.Unlock()
	if !m.StandingGrantsVerifiable() {
		clear(st.retry) // AuthorityUp wakes the worker
		return
	}
	pass := standingKey{}
	if m.standingWaiting(pass) {
		return
	}
	runs, err := m.standingRuns(ctx)
	if err != nil {
		if ctx.Err() == nil {
			m.standingFailed(pass, err)
		}
		return
	}
	m.pruneStanding(runs)
	if len(runs) == 0 {
		delete(st.retry, pass)
		return
	}
	check := &standingCheck{m: m, known: map[standingQuestion]standingAnswer{}}
	defer check.forgetLists()
	m.reconcileStandingLocal(ctx, runs, check)
	if err := m.reconcileStandingCross(ctx, runs, check); err != nil {
		if ctx.Err() == nil {
			m.standingFailed(pass, err)
		}
		return
	}
	delete(st.retry, pass)
}

// expireStandingRetries forgets the retries that were due before the pass that
// began at start and that it did not renew, such as those of a device that is
// gone: they would wake the worker again and again.
func (m *Manager) expireStandingRetries(start time.Time) {
	for k, r := range m.standing.retry {
		if r.at.Before(start) {
			delete(m.standing.retry, k)
		}
	}
}

// forgetLists drops the remembered answers about lists of session-only devices
// that this pass did not use: a changed list never comes back.
func (c *standingCheck) forgetLists() {
	for q := range c.m.standing.known {
		if _, used := c.known[q]; !used && q.list != "" {
			delete(c.m.standing.known, q)
		}
	}
}

// pruneStanding forgets what concerns runs that are gone.
func (m *Manager) pruneStanding(runs []standingRun) {
	live := make(map[string]string, len(runs))
	for _, r := range runs {
		live[r.vm.ID] = r.instance
	}
	gone := func(k standingKey) bool { return k != standingKey{} && live[k.vmID] != k.instance }
	for k := range m.standing.retry {
		if gone(k) {
			delete(m.standing.retry, k)
		}
	}
	for k := range m.standing.used {
		if gone(k) {
			delete(m.standing.used, k)
		}
	}
}

// standingTry settles whether run r may get the device now: not while an
// earlier failure backs off, and only with the authorizer's answer.
func (m *Manager) standingTry(ctx context.Context, k standingKey, r standingRun, check *standingCheck, d standingDevice) bool {
	if ctx.Err() != nil || m.standingWaiting(k) || m.standingRunEnded(r.vm.ID, r.instance) || !m.AuthorityFeedUp() {
		return false
	}
	ok, err := check.allowed(ctx, r.vm.RunsAs, d)
	if err != nil && ctx.Err() == nil {
		m.standingFailed(k, err)
	}
	if err == nil && !ok {
		delete(m.standing.retry, k)
	}
	return ok
}

// standingSettled handles the outcome of an attempt: a refusal, or a device
// the VM holds by a lease of its own, is no failure, since a later event wakes
// the worker.
func (m *Manager) standingSettled(ctx context.Context, k standingKey, err error) {
	var denied *domain.RemoteDeviceDeniedError
	switch {
	case err == nil, errors.Is(err, domain.ErrRemoteDeviceLeased), errors.Is(err, domain.ErrRemoteDeviceNotFound), errors.As(err, &denied):
		delete(m.standing.retry, k)
	case ctx.Err() == nil:
		m.standingFailed(k, err)
	}
}

func (m *Manager) reconcileStandingLocal(ctx context.Context, runs []standingRun, check *standingCheck) {
	for _, d := range m.List() {
		sd, ok := m.standingLocal(d.ID)
		if !ok {
			continue
		}
		for _, r := range runs {
			if m.standingBound(d.ID, r) {
				continue
			}
			k := standingKey{r.vm.ID, r.instance, d.ID}
			if !m.standingTry(ctx, k, r, check, sd) {
				continue
			}
			m.standingSettled(ctx, k, m.attachStandingLocal(ctx, r, d.ID))
		}
	}
}

// standingBound reports whether run r needs no binding on device id: it has
// one, holds the device by a lease of its own, or the device is gone.
func (m *Manager) standingBound(id string, r standingRun) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok || d.exclusiveForLocked(r.vm.ID) {
		return true
	}
	for _, l := range d.shared {
		if l.vmID == r.vm.ID && l.vmInstance == r.instance {
			return true
		}
	}
	return false
}

func (m *Manager) attachStandingLocal(ctx context.Context, r standingRun, deviceID string) error {
	cctx, cancel := context.WithTimeout(ctx, standingCallTimeout)
	defer cancel()
	l, err := m.acquire(cctx, grant{deviceID: deviceID, principal: r.vm.RunsAs, lessee: r.vm.RunsAs,
		vmID: r.vm.ID, vmInst: r.instance, bindIP: r.vm.Gateway, clientIP: r.vm.IP, untilRevoked: true, shared: true})
	if err != nil {
		return err
	}
	if m.standingRunEnded(r.vm.ID, r.instance) {
		// ReleaseVM fences the run before it collects the leases, so one it
		// missed is seen here.
		m.release(l, "vm stopped")
		return nil
	}
	m.opts.Log.Info("remote device attached by standing grant", "device", deviceID, "vm", r.vm.ID, "runs_as", r.vm.RunsAs)
	return nil
}

func (m *Manager) reconcileStandingCross(ctx context.Context, runs []standingRun, check *standingCheck) error {
	a := m.crossNodeAttacher()
	if a == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, standingCallTimeout)
	cands, err := a.Candidates(cctx, domain.RemoteDeviceSelector{})
	cancel()
	if err != nil {
		return err
	}
	m.mu.Lock()
	self := m.selfID
	m.mu.Unlock()
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].DeviceID != cands[j].DeviceID {
			return cands[i].DeviceID < cands[j].DeviceID
		}
		return cands[i].NodeID < cands[j].NodeID
	})
	for _, c := range cands {
		if c.NodeID == "" || c.NodeID == self {
			continue
		}
		// c.Leased does not matter: its node serializes the use.
		var sd standingDevice
		loaded := false
		for _, r := range runs {
			if len(m.crossWhere(func(x *crossLease) bool {
				return x.deviceID == c.DeviceID && x.vmID == r.vm.ID && x.vmInstance == r.instance
			})) > 0 {
				continue
			}
			k := standingKey{r.vm.ID, r.instance, c.DeviceID}
			if !loaded {
				dk := standingKey{deviceID: c.DeviceID}
				if m.standingWaiting(dk) {
					break
				}
				if sd, err = m.standingCross(ctx, a, c, r.vm.RunsAs); err != nil {
					if ctx.Err() == nil {
						m.standingFailed(dk, err)
					}
					break
				}
				delete(m.standing.retry, dk)
				loaded = true
			}
			if !m.standingTry(ctx, k, r, check, sd) {
				continue
			}
			err := m.attachStandingCross(ctx, a, r, c, k)
			m.standingSettled(ctx, k, err)
			if errors.Is(err, domain.ErrRemoteDeviceNotFound) {
				break
			}
		}
	}
	return nil
}

// standingRequestID is the stable request_id of a device on a VM run. used
// counts the earlier ones that are spent: the device's node never leases
// again under a request_id whose lease ended, so a device that was revoked or
// unplugged and came back within the run needs the next one.
func standingRequestID(k standingKey, used int) string {
	parts := []string{k.vmID, k.instance, k.deviceID}
	if used > 0 {
		parts = append(parts, strconv.Itoa(used))
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "auto_" + hex.EncodeToString(h[:16])
}

func (m *Manager) attachStandingCross(ctx context.Context, a CrossNodeAttacher, r standingRun, c CrossNodeCandidate, k standingKey) error {
	cctx, cancel := context.WithTimeout(ctx, standingCallTimeout)
	defer cancel()
	var xl CrossNodeLease
	var err error
	for range standingRequestIDTries {
		xl, err = a.Lease(cctx, c, CrossNodeLeaseRequest{Principal: r.vm.RunsAs, UntilRevoked: true, StandingGrant: true,
			VMID: r.vm.ID, VMInstanceID: r.instance, RequestID: standingRequestID(k, m.standing.used[k]),
			BindIP: r.vm.Gateway, ClientIP: r.vm.IP})
		// Without its bridge here (this node restarted) the lease of the
		// request_id is of no use; the next one replaces it.
		if !errors.Is(err, ErrRequestIDConflict) && !errors.Is(err, ErrBridgeLeaseNotFound) {
			break
		}
		m.standing.used[k]++
	}
	if err != nil {
		return err
	}
	release := func(reason string) {
		if xl.Release != nil {
			rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), standingCallTimeout)
			defer rcancel()
			xl.Release(rctx, reason)
		}
	}
	if xl.Endpoint == "" {
		release("cross-node lease returned no endpoint")
		return domain.ErrUnavailable
	}
	x := &crossLease{kind: c.Kind, vmID: r.vm.ID, vmInstance: r.instance, deviceID: c.DeviceID, leaseID: xl.LeaseID, endpoint: xl.Endpoint, release: xl.Release}
	m.addCrossLease(x)
	switch {
	case m.standingRunEnded(r.vm.ID, r.instance):
		m.releaseCross(ctx, x, "vm stopped")
		return nil
	case xl.Live != nil && !xl.Live():
		// It ended before it was recorded, so nobody dropped the record.
		m.releaseCross(ctx, x, "cross-node lease already ended")
		return nil
	}
	m.endpointWriter().Notify(r.vm.ID, r.instance)
	m.opts.Log.Info("remote device on another node attached by standing grant", "device", c.DeviceID, "node", c.NodeID, "vm", r.vm.ID, "runs_as", r.vm.RunsAs)
	return nil
}

// CrossLeaseEnded forgets the cross-node lease leaseID, whose bridge on this
// node was torn down, and looks for devices to attach.
func (m *Manager) CrossLeaseEnded(leaseID string) {
	if leaseID == "" {
		return
	}
	m.mu.Lock()
	for i, x := range m.xleases {
		if x.leaseID == leaseID {
			x.done = true
			m.xleases = append(m.xleases[:i:i], m.xleases[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	m.WakeStandingGrants()
}

// StandingGrantsVerifiable reports whether a standing grant can be checked
// now: there is an external authorizer and its feed, if used, is up.
func (m *Manager) StandingGrantsVerifiable() bool {
	return m.opts.Authz != nil && m.AuthorityFeedUp()
}
