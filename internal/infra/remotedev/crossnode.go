// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"fmt"
	"sort"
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
	// Leased reports the view shows a lease on the device. It is only a
	// preference: the owner node decides.
	Leased bool
}

// CrossNodeLeaseRequest asks a device's owner node to lease it to a VM or job
// that runs on this node.
type CrossNodeLeaseRequest struct {
	// Principal is the worker principal; the owner node runs the same
	// CheckDeviceUse for it against the device's owner as a local attach.
	Principal string
	VMID      string
	JobID     string
	// BindIP and ClientIP are the VM's gateway and IP on this node; empty
	// for a job, whose bridge binds loopback.
	BindIP   string
	ClientIP string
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
	release  func(ctx context.Context, reason string)
	done     bool
}

// SetCrossNodeAttacher enables attaching devices other nodes own; nil
// disables it.
func (m *Manager) SetCrossNodeAttacher(a CrossNodeAttacher) {
	m.mu.Lock()
	m.xattach = a
	m.mu.Unlock()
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
func (m *Manager) acquireCrossNode(ctx context.Context, a CrossNodeAttacher, sel domain.RemoteDeviceSelector, req domain.RemoteDeviceAttachRequest, localErr error) (*crossLease, error) {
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
		xl, err := a.Lease(ctx, c, CrossNodeLeaseRequest{Principal: req.Principal, VMID: req.VMID, JobID: req.JobID,
			BindIP: req.BindIP, ClientIP: req.ClientIP})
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
			return &crossLease{kind: kind, vmID: req.VMID, jobID: req.JobID, endpoint: xl.Endpoint, release: xl.Release}, nil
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
