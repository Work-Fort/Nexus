// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"fmt"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// AttachBindRequest is one admitted create-time attach on the device node:
// every check has passed and the request_id holds a fresh pending
// reservation. ExpiresAt is the first-write expiry; repeats never move it.
type AttachBindRequest struct {
	RequestID string
	Binding   AttachBinding
	ExpiresAt time.Time
	// UntilRevoked: no deadline (ExpiresAt is zero).
	UntilRevoked bool
	// Shared: a standing-grant attach (see LeaseRequest.Shared).
	Shared bool
}

// AttachBound is the outcome of a bind: the reserved lease and the endpoint
// the target node published for it.
type AttachBound struct {
	LeaseID    string
	Generation uint64
	Endpoint   string
	// Live, when set, reports whether the lease is still held; checked
	// after the commit so a lease released meanwhile never stays committed.
	Live func() bool
	// Release ends the lease (fenced to LeaseID and Generation) when it
	// must not survive, e.g. the reservation ended before the commit.
	Release func(ctx context.Context)
}

// AttachBinder reserves the device for an exact VM run or job attempt on the
// target node and binds its bridge there (cleanup obligation recorded before
// the bridge is created, confirm-before-bind, generation fencing and
// SyncLeaseProjection CAS, as for hot-lent cross-node leases). It must never
// lend through the owner-lend path. On error it leaves no lease behind.
type AttachBinder func(ctx context.Context, req AttachBindRequest) (AttachBound, error)

// SetAttachBinder installs the binder for create-time attaches. Without one,
// POST /v1/peer/remote-devices/{id}/attach fails closed with 503 and no
// side effect.
func (m *Manager) SetAttachBinder(b AttachBinder) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attachBinder = b
}

// AttachBinderSet returns the installed binder, or nil.
func (m *Manager) AttachBinderSet() AttachBinder {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attachBinder
}

// AttachLedger returns the device node's create-time attach ledger.
func (m *Manager) AttachLedger() *AttachLedger { return m.attachLedger }

// CheckDeviceUseFor asks the authorizer whether principal may use device id
// as it is registered now. It never takes the owner-lend shortcut: the
// check runs even when the caller or principal owns the device. Without an
// authorizer it allows (as Lease does), except a session-only device.
func (m *Manager) CheckDeviceUseFor(ctx context.Context, id, principal string) error {
	m.mu.Lock()
	d, ok := m.devices[id]
	m.mu.Unlock()
	if !ok {
		return domain.ErrRemoteDeviceNotFound
	}
	if m.opts.Authz == nil && !d.sessionOnly {
		return nil
	}
	allowed, reason, err := m.checkUse(ctx, d, domain.RemoteDeviceAuthzRequest{
		Principal: principal, Kind: d.kind, Serial: d.serial, Owner: d.owner,
	})
	if err != nil {
		return fmt.Errorf("device use check: %w: %w", err, domain.ErrUnavailable)
	}
	if !allowed {
		return &domain.RemoteDeviceDeniedError{Reason: reason}
	}
	return nil
}

// LeaseAttachBinder is the device node's binder for create-time attaches to
// a VM run on the target node: a standalone lease bound to that exact
// (vm_id, vm_instance_id) through the cross-node bridge path (cleanup
// obligation before POST /bridges, confirm-before-bind, generation fencing,
// SyncLeaseProjection CAS). The authorizer checks worker_principal; the
// owner-lend path is never used. Job-attempt targets (job_id, attempt_id)
// bind the same way through a typed job target on the target node.
func (m *Manager) LeaseAttachBinder(caller func(context.Context) *nexusv1.PeerCallerIdentity) AttachBinder {
	return func(ctx context.Context, req AttachBindRequest) (AttachBound, error) {
		b := req.Binding
		node := b.CallerOrigin
		if b.TransportPeer != "" {
			node = b.TransportPeer
		}
		if node == "" {
			return AttachBound{}, fmt.Errorf("attach names no target node: %w", domain.ErrValidation)
		}
		var ttl time.Duration
		if !req.UntilRevoked {
			ttl = req.ExpiresAt.Sub(m.opts.Now())
			if ttl <= 0 {
				return AttachBound{}, fmt.Errorf("attach reservation expired: %w", domain.ErrConflict)
			}
		}
		view, err := m.Lease(ctx, LeaseRequest{
			DeviceID:     b.DeviceID,
			TTL:          ttl,
			UntilRevoked: req.UntilRevoked,
			Shared:       req.Shared,
			Lessee:       b.WorkerPrincipal,
			Principal:    b.WorkerPrincipal,
			RemoteVM: &RemoteVMTarget{NodeID: node, VMID: b.Target.VMID, InstanceID: b.Target.VMInstanceID,
				JobID: b.Target.JobID, AttemptID: b.Target.AttemptID, Owner: b.WorkerPrincipal, Caller: caller(ctx)},
		})
		if err != nil {
			return AttachBound{}, err
		}
		m.mu.Lock()
		var gen uint64
		l, ok := m.leases[view.LeaseID]
		if ok {
			gen = l.remote.bind.Generation
		}
		m.mu.Unlock()
		id, dev := view.LeaseID, b.DeviceID
		return AttachBound{LeaseID: id, Generation: gen, Endpoint: view.Endpoint,
			Live: func() bool { return m.LeaseActive(id) },
			Release: func(ctx context.Context) {
				if ok && l.shared {
					m.release(l, "attach not committed")
					return
				}
				_ = m.UnleaseFenced(ctx, dev, id, gen, nil)
			}}, nil
	}
}

// LeaseActive reports whether leaseID is a live lease on this node.
func (m *Manager) LeaseActive(leaseID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[leaseID]
	return ok && !l.closed
}
