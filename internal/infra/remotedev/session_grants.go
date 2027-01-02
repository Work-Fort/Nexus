// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Session grants: a device registered as session-only (a shared browser tab, a
// serial port without a hardware ID) has no standing grants. Its owner says who
// may use it in a list that exists only in the memory of the device's node, on
// the registration itself: a new registration starts with an empty list, which
// allows nobody, and the list is gone when the share ends.
//
// The authorizer still decides every use, but on that list alone
// (domain.RemoteDeviceAuthzRequest.SessionGrants). Every check goes through
// checkUse, so no path can ask about such a device in another mode. A change of
// the list acts as an authorization event for the device's leases (see
// authority.go), also when there is no feed.

// sessionList is one version of a device's list; it is never modified.
type sessionList struct {
	domain.SessionDeviceGrants
	// digest names the content, so an answer is never reused for another list.
	digest string
}

var emptySessionList = newSessionList(domain.SessionDeviceGrants{})

// newSessionList copies g without its duplicates.
func newSessionList(g domain.SessionDeviceGrants) *sessionList {
	h := sha256.New()
	uniq := func(kind string, ids []string) []string {
		seen := make(map[string]bool, len(ids))
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
			_, _ = fmt.Fprintf(h, "%s%d:%s", kind, len(id), id)
		}
		return out
	}
	l := &sessionList{}
	l.AgentIDs, l.TeamIDs = uniq("a", g.AgentIDs), uniq("t", g.TeamIDs)
	l.digest = hex.EncodeToString(h.Sum(nil))
	return l
}

// sessionListLocked is d's list, nil when d is not session-only. m.mu is held.
func (d *device) sessionListLocked() *sessionList {
	switch {
	case !d.sessionOnly:
		return nil
	case d.grants == nil:
		return emptySessionList
	}
	return d.grants
}

// checkUse asks the authorizer req about d: a session-only device is checked
// against its current list, whatever mode req names.
func (m *Manager) checkUse(ctx context.Context, d *device, req domain.RemoteDeviceAuthzRequest) (allowed bool, reason string, err error) {
	m.mu.Lock()
	list := d.sessionListLocked()
	m.mu.Unlock()
	if list == nil {
		return m.opts.Authz.CheckDeviceUse(ctx, req)
	}
	return m.checkSessionUse(ctx, list, req.Principal, req.Kind, req.Serial, req.Owner)
}

// recheckUse asks again whether l's principal may use its device, in the mode
// l was granted in.
func (m *Manager) recheckUse(ctx context.Context, l *lease) (bool, string, error) {
	d, a := l.dev, l.authority
	return m.checkUse(ctx, d, domain.RemoteDeviceAuthzRequest{Principal: a.principal, Kind: d.kind, Serial: d.serial, Owner: d.owner, OwnerLend: a.ownerLend})
}

// checkSessionUse is the check of a session-only device, here or on another
// node. It fails closed: without a verifiable authorizer, a principal or a
// reason that answers this very question, nobody is allowed.
func (m *Manager) checkSessionUse(ctx context.Context, list *sessionList, principal, kind, serial, owner string) (bool, string, error) {
	switch {
	case m.opts.Authz == nil:
		return false, "session grants can't be checked without an authorizer", nil
	case principal == "":
		return false, "a session-only device needs a known recipient", nil
	case list.Empty():
		return false, "not_granted", nil // no answer could allow it
	case !m.AuthorityFeedUp():
		return false, "", fmt.Errorf("session grants can't be verified (authorization feed down): %w", domain.ErrUnavailable)
	}
	ok, reason, err := m.opts.Authz.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{
		Principal: principal, Kind: kind, Serial: serial, Owner: owner, SessionGrants: &list.SessionDeviceGrants})
	if err != nil {
		return false, "", err
	}
	if ok && !domain.IsSessionGrantReason(reason) {
		return false, fmt.Sprintf("authorizer did not answer the session-grant check (reason %q)", reason), nil
	}
	return ok, reason, nil
}

// SessionGrants returns who may use the session-only device id, if may, given
// its owner, allows reading it (nil allows every caller). It reports
// ErrValidation for a device that is not session-only.
func (m *Manager) SessionGrants(id string, may func(owner string) bool) (domain.RemoteDevice, domain.SessionDeviceGrants, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, err := m.sessionDeviceLocked(id, may)
	if err != nil {
		return domain.RemoteDevice{}, domain.SessionDeviceGrants{}, err
	}
	return d.view(), d.sessionListLocked().SessionDeviceGrants, nil
}

func (m *Manager) sessionDeviceLocked(id string, may func(owner string) bool) (*device, error) {
	d, ok := m.devices[id]
	switch {
	case !ok:
		return nil, domain.ErrRemoteDeviceNotFound
	case may != nil && !may(d.owner):
		return nil, fmt.Errorf("only the device's owner may see or change who uses remote device %s: %w", id, domain.ErrForbidden)
	case !d.sessionOnly:
		return nil, fmt.Errorf("remote device %s is not session-only, so it has no session grants: %w", id, domain.ErrValidation)
	}
	return d, nil
}

// PutSessionGrants replaces who may use the session-only device id, checked as
// by SessionGrants. epoch, when set, must be the device's registration epoch
// (ErrStaleEpoch otherwise, see CheckRegistrationEpoch), so a delayed call never
// changes a later share. Every lease on the device is rechecked against the new
// list, and passes no data until that is done; VMs here and on the other nodes
// that the list now allows get the device. With notifyDirect the agents that the
// change adds are told of it (see shares.go); teams never are.
func (m *Manager) PutSessionGrants(id string, epoch uint64, g domain.SessionDeviceGrants, notifyDirect bool, may func(owner string) bool) (domain.RemoteDevice, domain.SessionDeviceGrants, error) {
	list := newSessionList(g)
	gen := uint64(0)
	if notifyDirect {
		gen = m.shareGeneration()
	}
	m.mu.Lock()
	d, err := m.sessionDeviceLocked(id, may)
	if err == nil && m.own != nil && epoch != 0 && epoch != d.epoch {
		err = ErrStaleEpoch
	}
	if err != nil {
		m.mu.Unlock()
		return domain.RemoteDevice{}, domain.SessionDeviceGrants{}, err
	}
	shares := m.shareGrantsLocked(d, d.sessionListLocked(), list, gen)
	d.grants = list
	// Checks that began before this one's list are void.
	m.auth.tick++
	var cut []*stream
	var ls []*lease
	for _, l := range d.leasesLocked() {
		if l.authority == nil || l.closed {
			continue // the owner's own use
		}
		if streams := m.suspendLocked(l); !l.shared {
			cut = append(cut, streams...)
		} // else they are held until the recheck (see awaitAuthorized)
		ls = append(ls, l)
	}
	view := d.view()
	m.mu.Unlock()
	m.closeSuspended(cut, "session grants changed: rechecking")
	for _, l := range ls {
		m.scheduleRecheck(l)
	}
	m.authorityChanged()
	go m.announceSessionGrants(d)
	for _, s := range shares {
		go m.settleShare(s, false)
	}
	m.opts.Log.Info("remote device session grants changed", "device", id, "agents", len(list.AgentIDs), "teams", len(list.TeamIDs))
	return view, list.SessionDeviceGrants, nil
}

// announceSessionGrants makes the other nodes look at d again: it commits d's
// lease projection once more, unchanged, which wakes their reconcilers as
// every use of a device does. The list itself is never replicated; they read it
// from here. Removals don't depend on it, since this node holds every lease.
func (m *Manager) announceSessionGrants(d *device) {
	backoff := 100 * time.Millisecond
	for range projectionClearAttempts {
		err := m.recommitProjection(d)
		if err == nil || errors.Is(err, ErrStaleEpoch) {
			return
		}
		time.Sleep(backoff)
		backoff = min(2*backoff, 5*time.Second)
	}
	m.opts.Log.Warn("other nodes not told of changed session grants", "device", d.id)
}

func (m *Manager) recommitProjection(d *device) error {
	own, self, _ := m.ownership()
	m.mu.Lock()
	gone := m.devices[d.id] != d || d.epoch == 0
	m.mu.Unlock()
	if own == nil || gone {
		return nil
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	return m.commitProjection(context.Background(), own, self, d, d.projLease)
}

// standingDevice is a device as the standing-grant reconciler checks it.
type standingDevice struct {
	kind, serial, owner string
	// session is the list of a session-only device, nil for any other.
	session *sessionList
}

// standingLocal returns connected device id for the reconciler.
func (m *Manager) standingLocal(id string) (standingDevice, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return standingDevice{}, false
	}
	return standingDevice{kind: d.kind, serial: d.serial, owner: d.owner, session: d.sessionListLocked()}, true
}

// standingCross returns c for the reconciler. The list of a session-only device
// is read from its node on every pass: nothing here says when it changed.
func (m *Manager) standingCross(ctx context.Context, a CrossNodeAttacher, c CrossNodeCandidate, principal string) (standingDevice, error) {
	d := standingDevice{kind: c.Kind, serial: c.Serial, owner: c.Owner}
	if !c.SessionOnly {
		return d, nil
	}
	d.session = emptySessionList
	r, ok := a.(SessionGrantReader)
	if !ok {
		return d, nil
	}
	cctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()
	g, err := r.SessionGrants(cctx, c, strings.TrimSpace(principal))
	if err != nil {
		return d, fmt.Errorf("read session grants: %w", err)
	}
	d.session = newSessionList(g)
	return d, nil
}
