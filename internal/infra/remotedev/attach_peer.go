// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// AttachBindRequest is one admitted create-time attach on the device node:
// every check has passed and the request_id holds a fresh pending
// reservation. ExpiresAt is the first-write expiry; repeats never move it.
type AttachBindRequest struct {
	RequestID string
	Binding   AttachBinding
	ExpiresAt time.Time
}

// AttachBound is the outcome of a bind: the reserved lease and the endpoint
// the target node published for it.
type AttachBound struct {
	LeaseID    string
	Generation uint64
	Endpoint   string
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
// authorizer it allows (as Lease does).
func (m *Manager) CheckDeviceUseFor(ctx context.Context, id, principal string) error {
	d, ok := m.Get(id)
	if !ok {
		return domain.ErrRemoteDeviceNotFound
	}
	if m.opts.Authz == nil {
		return nil
	}
	allowed, reason, err := m.opts.Authz.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{
		Principal: principal, Kind: d.Kind, Serial: d.Serial, Owner: d.Owner,
	})
	if err != nil {
		return fmt.Errorf("device use check: %w: %w", err, domain.ErrUnavailable)
	}
	if !allowed {
		return &domain.RemoteDeviceDeniedError{Reason: reason}
	}
	return nil
}
