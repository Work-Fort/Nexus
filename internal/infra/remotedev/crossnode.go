// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// CrossNodeCandidate is a device matching a selector that another cluster
// node owns, as the cluster's linearizable view shows it.
type CrossNodeCandidate struct {
	NodeID   string
	DeviceID string
	Kind     string
	Serial   string
	Owner    string
	// RegistrationEpoch is the device's epoch in the replicated view, sent
	// as expected_registration_epoch so a stale view is refused (409).
	RegistrationEpoch uint64
	// Leased reports the view shows a lease on the device. It is only a
	// preference: the owner node decides.
	Leased bool
	// SessionOnly: only the device's session grants count, which its node
	// has (see SessionGrantReader).
	SessionOnly bool
}

// SessionGrantReader is optionally implemented by a CrossNodeAttacher that
// reads, for principal, who may use c, a session-only device, from c's node.
// Without it nobody is allowed from here.
type SessionGrantReader interface {
	SessionGrants(ctx context.Context, c CrossNodeCandidate, principal string) (domain.SessionDeviceGrants, error)
}

// CrossNodeLeaseRequest asks a device's owner node to lease it to a VM or job
// that runs on this node.
type CrossNodeLeaseRequest struct {
	// Principal is the worker principal; the owner node runs the same
	// CheckDeviceUse for it against the device's owner as a local attach.
	Principal string
	// At most one of TTL, ExpiresAt and UntilRevoked, from the selector;
	// none takes the attacher's finite default.
	TTL          time.Duration
	ExpiresAt    time.Time
	UntilRevoked bool
	// Target: exactly one of (VMID, VMInstanceID) or (JobID, AttemptID),
	// both fields set.
	VMID         string
	VMInstanceID string
	JobID        string
	AttemptID    string
	// RequestID is the stable request_id of this one device attachment
	// within the VM run or job attempt. A retry after a lost answer reuses
	// it, never a new one.
	RequestID string
	// BindIP and ClientIP are the VM's gateway and IP on this node, for this
	// node's own bridge. They stay on this node: no network address is ever
	// sent to the device's node.
	BindIP   string
	ClientIP string
	// StandingGrant: this node asks on its own for a running VM, on the
	// strength of Principal's standing grant; no caller stands behind it.
	StandingGrant bool
}

// crossNodeRequestID derives the stable request_id of one device
// attachment: the same target and selector index always give the same ID,
// so a retry within the attempt reuses it and another attempt never does.
func crossNodeRequestID(req domain.RemoteDeviceAttachRequest, index int) string {
	h := sha256.Sum256([]byte(strings.Join([]string{req.VMID, req.VMInstanceID, req.JobID, req.AttemptID, strconv.Itoa(index)}, "\x00")))
	return "att_" + hex.EncodeToString(h[:16])
}

// crossNodeTarget reports whether req names one complete target.
func crossNodeTarget(req domain.RemoteDeviceAttachRequest) bool {
	return AttachTarget{VMID: req.VMID, VMInstanceID: req.VMInstanceID, JobID: req.JobID, AttemptID: req.AttemptID}.Valid()
}

// CrossNodeLease is a lease another node granted for a VM or job on this
// node, with its bridge bound here.
type CrossNodeLease struct {
	// Endpoint is the bridge's address on this node, published as
	// NEXUS_DEVICE_<KIND>.
	Endpoint string
	// Release ends the owner node's lease and this node's bridge. It must be
	// idempotent and safe to call after the lease ended on its own.
	Release func(ctx context.Context, reason string)
	// LeaseID is the owner node's lease, if known, and Live, if set, reports
	// whether its bridge is still bound here.
	LeaseID string
	Live    func() bool
}

// CrossNodeAttacher attaches devices other cluster nodes own.
type CrossNodeAttacher interface {
	// Candidates lists the devices matching sel that other nodes own, from
	// the cluster's linearizable view (no peer fan-out).
	Candidates(ctx context.Context, sel domain.RemoteDeviceSelector) ([]CrossNodeCandidate, error)
	// Lease has c's owner node lease c for req. It reports
	// domain.ErrRemoteDeviceLeased when the device is busy, a
	// *domain.RemoteDeviceDeniedError when authorization refuses it and
	// domain.ErrRemoteDeviceNotFound when the device is gone.
	Lease(ctx context.Context, c CrossNodeCandidate, req CrossNodeLeaseRequest) (CrossNodeLease, error)
}

// crossLease is a cross-node lease this node holds for one of its VMs or jobs.
type crossLease struct {
	kind     string
	vmID     string
	jobID    string
	endpoint string
	leaseID  string
	// vmInstance and deviceID are set for standing-grant leases.
	vmInstance string
	deviceID   string
	release    func(ctx context.Context, reason string)
	done       bool
}

// SetCrossNodeAttacher enables attaching devices other nodes own; nil
// disables it.
func (m *Manager) SetCrossNodeAttacher(a CrossNodeAttacher) {
	m.mu.Lock()
	m.xattach = a
	m.mu.Unlock()
	m.WakeStandingGrants()
}

func (m *Manager) crossNodeAttacher() CrossNodeAttacher {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.xattach
}

// acquireCrossNode leases a device matching sel from another node. localErr
// is the local attempt's result, so the answer reflects the whole cluster:
// 403 when some matching device refused the principal, 409 when matching
// devices exist but are all taken, 404 only when none exists anywhere.
func (m *Manager) acquireCrossNode(ctx context.Context, a CrossNodeAttacher, sel domain.RemoteDeviceSelector, index int, req domain.RemoteDeviceAttachRequest, localErr error) (*crossLease, error) {
	if !crossNodeTarget(req) {
		// Fail closed: without the exact run or attempt the lease could not
		// be fenced to it.
		return nil, localErr
	}
	cands, err := a.Candidates(ctx, sel)
	if err != nil {
		return nil, fmt.Errorf("%w: cluster remote devices: %w", domain.ErrUnavailable, err)
	}
	// Free devices first, then by node and id for a stable order.
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Leased != cands[j].Leased {
			return !cands[i].Leased
		}
		if cands[i].NodeID != cands[j].NodeID {
			return cands[i].NodeID < cands[j].NodeID
		}
		return cands[i].DeviceID < cands[j].DeviceID
	})
	var denied *domain.RemoteDeviceDeniedError
	sawBusy := errors.Is(localErr, domain.ErrRemoteDeviceLeased)
	if d := (*domain.RemoteDeviceDeniedError)(nil); errors.As(localErr, &d) {
		denied = d
	}
	var other error
	for _, c := range cands {
		if c.NodeID == "" || c.NodeID == m.selfID {
			continue
		}
		xl, err := a.Lease(ctx, c, CrossNodeLeaseRequest{Principal: req.Principal,
			TTL: sel.TTL, ExpiresAt: sel.ExpiresAt, UntilRevoked: sel.UntilRevoked,
			VMID: req.VMID, VMInstanceID: req.VMInstanceID, JobID: req.JobID, AttemptID: req.AttemptID,
			RequestID: crossNodeRequestID(req, index), BindIP: req.BindIP, ClientIP: req.ClientIP})
		var d *domain.RemoteDeviceDeniedError
		switch {
		case err == nil:
			if xl.Endpoint == "" {
				if xl.Release != nil {
					xl.Release(context.WithoutCancel(ctx), "cross-node lease returned no endpoint")
				}
				other = fmt.Errorf("%w: cross-node lease on %s returned no endpoint", domain.ErrUnavailable, c.NodeID)
				continue
			}
			kind := c.Kind
			if kind == "" {
				kind = sel.Kind
			}
			return &crossLease{kind: kind, vmID: req.VMID, jobID: req.JobID, endpoint: xl.Endpoint, leaseID: xl.LeaseID, release: xl.Release}, nil
		case errors.As(err, &d):
			denied = d
		case errors.Is(err, domain.ErrRemoteDeviceLeased):
			sawBusy = true
		case errors.Is(err, domain.ErrRemoteDeviceNotFound):
			// gone meanwhile
		default:
			other = err
		}
	}
	switch {
	case denied != nil:
		return nil, denied
	case sawBusy:
		return nil, domain.ErrRemoteDeviceLeased
	case other != nil:
		return nil, other
	}
	return nil, domain.ErrRemoteDeviceNotFound
}

// crossNodeFallback reports whether a local attach result may be retried
// on another node: nothing matched here, every match here was taken, or
// authorization refused every match here.
func crossNodeFallback(err error) bool {
	var d *domain.RemoteDeviceDeniedError
	return errors.Is(err, domain.ErrRemoteDeviceNotFound) || errors.Is(err, domain.ErrRemoteDeviceLeased) || errors.As(err, &d)
}

func (m *Manager) addCrossLease(xl *crossLease) {
	m.mu.Lock()
	m.xleases = append(m.xleases, xl)
	m.mu.Unlock()
}

// releaseCross ends xl once.
func (m *Manager) releaseCross(ctx context.Context, xl *crossLease, reason string) {
	m.mu.Lock()
	if xl.done {
		m.mu.Unlock()
		return
	}
	xl.done = true
	for i, o := range m.xleases {
		if o == xl {
			m.xleases = append(m.xleases[:i], m.xleases[i+1:]...)
			break
		}
	}
	m.mu.Unlock()
	if xl.release != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		xl.release(ctx, reason)
		cancel()
	}
	m.opts.Log.Info("cross-node remote device lease ended", "kind", xl.kind, "vm", xl.vmID, "job", xl.jobID, "reason", reason)
}

func (m *Manager) crossWhere(match func(*crossLease) bool) []*crossLease {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*crossLease
	for _, xl := range m.xleases {
		if !xl.done && match(xl) {
			out = append(out, xl)
		}
	}
	return out
}
