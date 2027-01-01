// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// OwnershipRow is the replicated ownership row of one device key, read linearizably.
type OwnershipRow struct {
	Active      bool
	DeviceID    string
	OwnerNodeID string
	SessionID   string
	Epoch       uint64
	// ProjectionRevision is the committed lease projection revision.
	ProjectionRevision uint64
}

// Ownership is the cluster ownership port (the leader's /ownership/* routes behind a
// linearizable read). Every call either reports a committed outcome or an error; an
// indeterminate commit is reconciled by the implementation, never guessed.
type Ownership interface {
	// Enabled reports whether registrations are dual-written into the cluster now (the
	// cutover is preparing or active). While false the manager registers locally only.
	Enabled() bool
	Read(ctx context.Context, deviceKey string) (OwnershipRow, bool, error)
	Claim(ctx context.Context, req *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error)
	Release(ctx context.Context, req *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error
	Renew(ctx context.Context, req *nexusv1.RenewRemoteDeviceOwnershipRequest) error
	// SyncLeaseProjection commits the lease projection (nil Lease clears it) with
	// projection_revision CAS and returns the committed revision.
	SyncLeaseProjection(ctx context.Context, req *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error)
}

// ErrAlreadyOwned refuses a claim of a device another node owns.
var ErrAlreadyOwned = errors.New("already_owned")

// ErrStaleEpoch reports that the session no longer owns the device in the cluster.
var ErrStaleEpoch = errors.New("stale_epoch")

// ownershipCallBudget bounds one ownership call.
const ownershipCallBudget = 10 * time.Second

// quiesceWait bounds how long a reconnect waits for the old session's cleanup
// obligations (verified 204 teardown on VM hosts) before refusing the device.
const quiesceWait = 5 * time.Second

// SetOwnership turns on cluster ownership: every device is claimed in the
// cluster before "registered", renewed while connected, and released only after
// verified quiescence. selfID is this node's cluster ID.
func (m *Manager) SetOwnership(o Ownership, selfID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.own, m.selfID = o, selfID
}

func (m *Manager) ownership() (Ownership, string, *ObligationStore) {
	m.mu.Lock()
	own, self, obls := m.own, m.selfID, m.obligations
	m.mu.Unlock()
	if own == nil || !own.Enabled() {
		return nil, self, obls
	}
	return own, self, obls
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "rds_" + hex.EncodeToString(b[:])
}

// claimDevice claims rd of owner for session in the cluster and returns the device
// key, the authoritative device ID and the registration epoch. A stale incarnation owned by this
// node (an old tunnel or an earlier process run) is released first, but only once its cleanup
// obligations are verified clear.
func (m *Manager) claimDevice(ctx context.Context, owner string, rd RegisteredDevice, session, proposedID string) (string, string, uint64, error) {
	own, self, obls := m.ownership()
	key := DeviceKey(owner, rd.Kind, rd.Serial)
	if own == nil {
		return key, proposedID, 0, nil
	}
	cctx, cancel := context.WithTimeout(ctx, ownershipCallBudget)
	defer cancel()
	row, ok, err := own.Read(cctx, key)
	if err != nil {
		return "", "", 0, err
	}
	prev := uint64(0)
	if ok {
		prev = row.Epoch
		if row.Active && row.OwnerNodeID != self {
			return "", "", 0, ErrAlreadyOwned
		}
		if row.Active && row.SessionID != session {
			if err := m.releaseVerified(cctx, own, obls, self, key, row.DeviceID, row.SessionID, row.Epoch, "same-node reconnect"); err != nil {
				return "", "", 0, err
			}
		}
		if row.DeviceID != "" {
			proposedID = row.DeviceID
		}
	}
	resp, err := own.Claim(cctx, &nexusv1.ClaimRemoteDeviceOwnershipRequest{
		DeviceKey: key, DeviceId: proposedID, OwnerNodeId: self, SessionId: session, ExpectedPrevEpoch: prev,
		DeviceOwner: owner, Kind: rd.Kind, Serial: rd.Serial, Label: rd.Label, Busy: rd.Busy, SessionOnly: rd.SessionOnly,
	})
	if err != nil {
		return "", "", 0, err
	}
	id := resp.GetDeviceId()
	if id == "" {
		id = proposedID
	}
	return key, id, resp.GetRegistrationEpoch(), nil
}

// releaseVerified releases (key, session, epoch) in the cluster once no cleanup obligation for
// that session is outstanding (every VM host acknowledged teardown with 204). It waits up to
// quiesceWait; past that the session stays owned (fail closed).
func (m *Manager) releaseVerified(ctx context.Context, own Ownership, obls *ObligationStore, self, key, deviceID, session string, epoch uint64, reason string) error {
	if obls != nil {
		deadline := time.NewTimer(quiesceWait)
		defer deadline.Stop()
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for obls.Pending(key, session) {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: old session not quiesced: %w", domain.ErrUnavailable, ctx.Err())
			case <-deadline.C:
				return fmt.Errorf("%w: old session still has unverified bridge teardown", domain.ErrUnavailable)
			case <-tick.C:
			}
		}
	}
	return own.Release(ctx, &nexusv1.ReleaseRemoteDeviceOwnershipRequest{
		DeviceKey: key, DeviceId: deviceID, OwnerNodeId: self, SessionId: session,
		ExpectedRegistrationEpoch: epoch, Reason: reason,
	})
}

// releaseDevices releases each quiesced device of a closed session in the cluster. Devices whose
// teardown is not verified stay owned; the startup reconciler or a later reconnect releases them.
func (m *Manager) releaseDevices(devs []*device, reason string) {
	own, self, obls := m.ownership()
	if own == nil {
		return
	}
	for _, d := range devs {
		if d.key == "" || d.epoch == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), ownershipCallBudget)
		if err := m.releaseVerified(ctx, own, obls, self, d.key, d.id, d.session, d.epoch, reason); err != nil {
			m.opts.Log.Warn("remote device ownership kept: release not verified", "device", d.id, "err", err)
		}
		cancel()
	}
}

// renewDevices renews the advisory liveness of t's devices. A device the cluster no longer
// binds to this session (stale epoch) is torn down locally at once.
func (t *tunnel) renewDevices() {
	m := t.m
	own, self, _ := m.ownership()
	if own == nil {
		return
	}
	m.mu.Lock()
	devs := make([]*device, 0, len(t.devices))
	for _, d := range t.devices {
		if d.epoch != 0 {
			devs = append(devs, d)
		}
	}
	m.mu.Unlock()
	var stale []*device
	for _, d := range devs {
		ctx, cancel := context.WithTimeout(context.Background(), ownershipCallBudget)
		m.mu.Lock()
		label, busy := d.label, d.busy
		m.mu.Unlock()
		err := own.Renew(ctx, &nexusv1.RenewRemoteDeviceOwnershipRequest{
			DeviceKey: d.key, DeviceId: d.id, OwnerNodeId: self, SessionId: d.session,
			ExpectedRegistrationEpoch: d.epoch, Label: label, Busy: busy,
		})
		cancel()
		if errors.Is(err, ErrStaleEpoch) {
			stale = append(stale, d)
		}
	}
	if len(stale) == 0 {
		return
	}
	var ended []*lease
	m.mu.Lock()
	for _, d := range stale {
		if t.devices[devKey(d.kind, d.serial)] == d {
			delete(t.devices, devKey(d.kind, d.serial))
		}
		if m.devices[d.id] == d {
			delete(m.devices, d.id)
		}
		ended = append(ended, d.leasesLocked()...)
	}
	m.mu.Unlock()
	for _, l := range ended {
		m.release(l, "device ownership moved")
	}
	for _, d := range stale {
		t.sendError("stale_epoch", "device "+d.id+" is no longer owned by this session")
	}
}

// BackfillOwnership claims, in the cluster, every connected device registered before ownership
// was enabled (the cutover's preparing barrier). It blocks new registrations while it runs, so
// once it returns true every device of this node is covered. A device another node already owns
// is unregistered locally (it can never be dual-owned). It returns false when a claim could not
// be confirmed; the caller retries and records no coverage.
func (m *Manager) BackfillOwnership(ctx context.Context) bool {
	own, _, _ := m.ownership()
	if own == nil {
		return false
	}
	m.regMu.Lock()
	defer m.regMu.Unlock()
	m.mu.Lock()
	var pending, unsynced []*device
	for _, d := range m.devices {
		switch {
		case d.epoch == 0:
			pending = append(pending, d)
		case d.lease != nil && !d.lease.closed:
			// Claimed by an earlier backfill whose lease projection did not commit.
			unsynced = append(unsynced, d)
		}
	}
	m.mu.Unlock()
	ok := true
	for _, d := range unsynced {
		d.projMu.Lock()
		synced := d.projLease != nil
		d.projMu.Unlock()
		if synced {
			continue
		}
		m.mu.Lock()
		l := d.lease
		if l == nil || l.closed {
			m.mu.Unlock()
			continue
		}
		view := l.view()
		m.mu.Unlock()
		if err := m.syncProjection(ctx, d, l, &view); err != nil {
			m.opts.Log.Warn("remote device lease projection backfill pending", "device", d.id, "err", err)
			ok = false
		}
	}
	for _, d := range pending {
		m.mu.Lock()
		label, busy := d.label, d.busy
		m.mu.Unlock()
		key, id, epoch, err := m.claimDevice(ctx, d.owner,
			RegisteredDevice{Kind: d.kind, Serial: d.serial, Label: label, Busy: busy, SessionOnly: d.sessionOnly}, d.tun.session, d.id)
		switch {
		case err == nil && id == d.id:
			m.mu.Lock()
			d.key, d.session, d.epoch = key, d.tun.session, epoch
			l := d.lease
			var view domain.RemoteDeviceLease
			if l != nil && !l.closed {
				view = l.view()
			} else {
				l = nil
			}
			m.mu.Unlock()
			// A lease granted before the cutover is replicated before this node's
			// coverage counts: without it the listing would miss the lease.
			if l != nil {
				if perr := m.syncProjection(ctx, d, l, &view); perr != nil {
					m.opts.Log.Warn("remote device lease projection backfill pending", "device", d.id, "err", perr)
					ok = false
				}
			}
		case err == nil || errors.Is(err, ErrAlreadyOwned):
			// Owned elsewhere, or the cluster keeps another ID for this device:
			// drop the local registration; the client re-registers it.
			if err == nil {
				m.mu.Lock()
				d.key, d.session, d.epoch = key, d.tun.session, epoch
				m.mu.Unlock()
			}
			m.dropDevice(d, "device ownership moved at cutover")
		default:
			m.opts.Log.Warn("remote device ownership backfill pending", "device", d.id, "err", err)
			ok = false
		}
	}
	return ok
}

// dropDevice unregisters d locally, ends its lease and releases it in the cluster if this
// session claimed it.
func (m *Manager) dropDevice(d *device, reason string) {
	m.mu.Lock()
	t := d.tun
	if t != nil && t.devices[devKey(d.kind, d.serial)] == d {
		delete(t.devices, devKey(d.kind, d.serial))
	}
	if m.devices[d.id] == d {
		delete(m.devices, d.id)
	}
	ls := d.leasesLocked()
	m.mu.Unlock()
	for _, l := range ls {
		m.release(l, reason)
	}
	m.releaseDevices([]*device{d}, reason)
	if t != nil {
		t.sendError("unavailable", "device "+d.id+" unregistered: "+reason)
	}
}

// OwnedRow is one active ownership row recorded for this node.
type OwnedRow struct {
	DeviceKey string
	DeviceID  string
	SessionID string
	Epoch     uint64
}

// ReleaseStaleOwned releases rows this node owns in the cluster under a session that is not live
// here (a previous process run, or a tunnel that went away without a verified release). A row is
// released only once no cleanup obligation for its session is outstanding. It returns how many
// rows are left owned.
func (m *Manager) ReleaseStaleOwned(ctx context.Context, rows []OwnedRow) int {
	own, self, obls := m.ownership()
	if own == nil {
		return len(rows)
	}
	m.mu.Lock()
	live := map[string]bool{}
	for t := range m.conns {
		live[t.session] = true
	}
	m.mu.Unlock()
	left := 0
	for _, r := range rows {
		if live[r.SessionID] {
			continue
		}
		if obls != nil && obls.Pending(r.DeviceKey, r.SessionID) {
			left++
			continue
		}
		err := own.Release(ctx, &nexusv1.ReleaseRemoteDeviceOwnershipRequest{
			DeviceKey: r.DeviceKey, DeviceId: r.DeviceID, OwnerNodeId: self, SessionId: r.SessionID,
			ExpectedRegistrationEpoch: r.Epoch, Reason: "owner restarted",
		})
		if err != nil && !errors.Is(err, ErrStaleEpoch) {
			left++
		}
	}
	return left
}

// CutoverActiveReporter is optionally implemented by an Ownership that knows whether the
// replicated cutover is active (irreversible).
type CutoverActiveReporter interface {
	CutoverActive() bool
}

// CheckRegistrationEpoch enforces the targeted-call epoch rules on the device node: an epoch
// that does not match the device's live registration is stale (ErrStaleEpoch), and once the
// cutover is active a zero epoch is refused (ErrEpochRequired). Without ownership it allows all.
func (m *Manager) CheckRegistrationEpoch(deviceID string, epoch uint64) error {
	m.mu.Lock()
	own := m.own
	d, ok := m.devices[deviceID]
	cur := uint64(0)
	if ok {
		cur = d.epoch
	}
	m.mu.Unlock()
	if own == nil {
		return nil
	}
	active := false
	if r, ok := own.(CutoverActiveReporter); ok {
		active = r.CutoverActive()
	}
	if epoch == 0 {
		if active {
			return ErrEpochRequired
		}
		return nil
	}
	if ok && cur != epoch {
		return ErrStaleEpoch
	}
	return nil
}

// ErrEpochRequired refuses a targeted call without expected_registration_epoch after the cutover.
var ErrEpochRequired = errors.New("expected_registration_epoch is required")

// RegistrationEpoch is device id's live cluster registration epoch (0 without ownership).
func (m *Manager) RegistrationEpoch(id string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[id]; ok {
		return d.epoch
	}
	return 0
}

// ErrStaleProjection reports a lease projection CAS that lost to a newer revision.
var ErrStaleProjection = errors.New("stale_projection_revision")

// projectionClearAttempts bounds the retries of a lease projection clear.
const projectionClearAttempts = 8

// syncProjection commits the caller-safe projection of l (view) for d, serialized per device and
// ordered by projection_revision. Without ownership (or for an unclaimed device) it is a no-op. A
// CAS lost to a revision this node did not see is re-read once; anything not committed fails
// closed with ErrUnavailable.
func (m *Manager) syncProjection(ctx context.Context, d *device, l *lease, view *domain.RemoteDeviceLease) error {
	return m.syncProjectionWhile(ctx, d, view, nil)
}

// syncProjectionWhile is syncProjection that first checks still (when set) under the device's
// projection lock and does nothing when it is false.
func (m *Manager) syncProjectionWhile(ctx context.Context, d *device, view *domain.RemoteDeviceLease, still func() bool) error {
	own, self, _ := m.ownership()
	if own == nil || d.epoch == 0 {
		return nil
	}
	d.projMu.Lock()
	defer d.projMu.Unlock()
	if still != nil && !still() {
		return nil
	}
	var lp *nexusv1.RemoteDeviceLease
	if view != nil {
		lp = LeaseProto(*view)
		lp.Endpoint = "" // caller-safe: never the bridge endpoint
	}
	return m.commitProjection(ctx, own, self, d, lp)
}

// commitProjection commits lp as d's lease projection. d.projMu is held.
func (m *Manager) commitProjection(ctx context.Context, own Ownership, self string, d *device, lp *nexusv1.RemoteDeviceLease) error {
	cctx, cancel := context.WithTimeout(ctx, ownershipCallBudget)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		rev, err := own.SyncLeaseProjection(cctx, &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{
			DeviceKey: d.key, DeviceId: d.id, OwnerNodeId: self, SessionId: d.session,
			ExpectedRegistrationEpoch: d.epoch, ExpectedProjectionRevision: d.projRev, Lease: lp,
		})
		if err == nil {
			d.projRev, d.projLease = rev, lp
			return nil
		}
		if !errors.Is(err, ErrStaleProjection) || attempt > 0 {
			return fmt.Errorf("%w: lease projection not committed: %v", domain.ErrUnavailable, err)
		}
		row, ok, rerr := own.Read(cctx, d.key)
		if rerr != nil || !ok || !row.Active || row.SessionID != d.session {
			return fmt.Errorf("%w: lease projection not committed: %v", domain.ErrUnavailable, err)
		}
		d.projRev = row.ProjectionRevision
	}
	return fmt.Errorf("%w: lease projection not committed", domain.ErrUnavailable)
}

// clearProjection clears d's lease projection after its lease ended, retrying with backoff until
// it commits, a newer lease superseded it (that lease's sync owns the projection now), or the
// session no longer owns the device. Serialized with grants, so a delayed clear can never erase
// a newer lease.
func (m *Manager) clearProjection(d *device) {
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < projectionClearAttempts; attempt++ {
		m.mu.Lock()
		superseded := d.lease != nil
		m.mu.Unlock()
		if superseded {
			return
		}
		err := m.syncProjectionWhile(context.Background(), d, nil, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return d.lease == nil
		})
		if err == nil || errors.Is(err, ErrStaleEpoch) {
			return
		}
		time.Sleep(backoff)
		if backoff *= 2; backoff > 5*time.Second {
			backoff = 5 * time.Second
		}
	}
	m.opts.Log.Warn("remote device lease projection clear not committed", "device", d.id)
}
