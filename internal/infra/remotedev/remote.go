// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Errors of the device-node side of a cross-node lease.
var (
	ErrRemoteUnauthorizedPeer = errors.New("call not from the lease's pinned VM host")
	ErrRemoteInvalidToken     = errors.New("invalid bridge token")
	ErrRemotePending          = errors.New("lease bridge setup has not committed")
	ErrRemoteMismatch         = errors.New("lease does not match")
)

// RemoteVMTarget is a VM on another node, as its node resolved it.
type RemoteVMTarget struct {
	NodeID     string
	VMID       string
	InstanceID string
	Owner      string
	// RunsAs is the identity the target runs as, when its node knows it.
	RunsAs string
	// JobID and AttemptID, set instead of VMID and InstanceID, name the job
	// attempt of a create-time attach on NodeID. Never both.
	JobID     string
	AttemptID string
	// Caller is the sanitized caller sent to the VM host.
	Caller *nexusv1.PeerCallerIdentity
}

func (t *RemoteVMTarget) validate() error {
	if t.NodeID == "" {
		return fmt.Errorf("remote target: node is required: %w", domain.ErrValidation)
	}
	vm := t.VMID != "" || t.InstanceID != ""
	job := t.JobID != "" || t.AttemptID != ""
	switch {
	case vm && job:
		return fmt.Errorf("remote target: a vm run and a job attempt are exclusive: %w", domain.ErrValidation)
	case job:
		if t.JobID == "" || t.AttemptID == "" {
			return fmt.Errorf("remote job: job and attempt are required: %w", domain.ErrValidation)
		}
	default:
		if t.VMID == "" || t.InstanceID == "" {
			return fmt.Errorf("remote vm: node, vm and instance are required: %w", domain.ErrValidation)
		}
	}
	return nil
}

// RemoteBind is what the device node sends the VM host to bind a bridge.
type RemoteBind struct {
	LeaseID      string
	Generation   uint64
	DeviceID     string
	DeviceKind   string
	DeviceSerial string
	DeviceOwner  string
	VMNodeID     string
	VMID         string
	VMInstanceID string
	// JobID and AttemptID name the job attempt of a create-time attach;
	// empty for a VM run.
	JobID       string
	AttemptID   string
	BridgeToken string
	ExpiresAt   time.Time
	// UntilRevoked: no deadline by the lender's choice (ExpiresAt zero).
	UntilRevoked bool
	Caller       *nexusv1.PeerCallerIdentity
}

// RemoteBridge reaches VM hosts over the peer transport.
type RemoteBridge interface {
	// Bind asks the VM host to bind the bridge (POST /bridges) and returns
	// the endpoint inside the VM.
	Bind(ctx context.Context, b RemoteBind) (string, error)
	// Update moves the VM host's expiry (PATCH /bridges/{lease_id}).
	Update(ctx context.Context, b RemoteBind, expiresAt time.Time, caller *nexusv1.PeerCallerIdentity) error
	// Unbind tears the VM host's bridge down (fenced DELETE /bridges/{lease_id}).
	Unbind(ctx context.Context, b RemoteBind, reason string)
}

// SetRemoteBridge sets how cross-node leases reach VM hosts.
func (m *Manager) SetRemoteBridge(b RemoteBridge) {
	m.mu.Lock()
	m.bridge = b
	m.mu.Unlock()
}

type remoteBinding struct {
	bind    RemoteBind
	pending bool
	// committing: the commit is being sent to the VM host; extensions wait
	// so they never race it with an older expiry.
	committing bool
	peerEnded  bool // the VM host ended it: do not call it back
}

func newBridgeToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// grantRemote creates a pending lease on d for a VM on another node, then has
// the VM host bind its bridge. The device is held by the pending lease while
// the bridge is set up; a failed setup rolls the lease back and sends a
// best-effort fenced unbind.
func (m *Manager) grantRemote(ctx context.Context, d *device, g grant, unreserve func()) (*lease, error) {
	m.mu.Lock()
	br := m.bridge
	m.mu.Unlock()
	if br == nil {
		unreserve()
		return nil, fmt.Errorf("%w: cross-node remote device leases are not enabled", domain.ErrUnavailable)
	}
	gen, err := m.opts.Generations.Next()
	if err != nil {
		unreserve()
		return nil, fmt.Errorf("%w: lease generation: %w", domain.ErrUnavailable, err)
	}
	tok, err := newBridgeToken()
	if err != nil {
		unreserve()
		return nil, fmt.Errorf("%w: bridge token: %w", domain.ErrUnavailable, err)
	}
	now := m.opts.Now().UTC()
	l := &lease{id: "rdl_" + nxid.New(), generation: gen, dev: d, lessee: g.lessee, lentBy: g.ownerLend, vmID: g.vmID, jobID: g.jobID, leasedAt: now,
		streams: make(map[uint32]*stream), shared: g.shared}
	if g.ttl > 0 {
		exp := now.Add(g.ttl)
		if !g.expiresAt.IsZero() {
			exp = g.expiresAt.UTC()
		}
		l.expiresAt = &exp
	}
	l.untilRevoked = g.untilRevoked && g.ttl == 0
	rb := RemoteBind{LeaseID: l.id, Generation: gen, DeviceID: d.id, DeviceKind: d.kind, DeviceSerial: d.serial, DeviceOwner: d.owner,
		VMNodeID: g.remote.NodeID, VMID: g.remote.VMID, VMInstanceID: g.remote.InstanceID, JobID: g.remote.JobID, AttemptID: g.remote.AttemptID,
		BridgeToken: tok, Caller: g.remote.Caller, UntilRevoked: l.untilRevoked}
	if l.expiresAt != nil {
		rb.ExpiresAt = *l.expiresAt
	}
	l.remote = &remoteBinding{bind: rb, pending: true}

	// Record the cleanup obligation durably before asking the VM host, so a
	// restart mid-create still drives the VM host to verified teardown.
	m.mu.Lock()
	obls := m.obligations
	m.mu.Unlock()
	if obls != nil {
		if err := obls.Record(CleanupObligation{DeviceKey: d.key, SessionID: d.session, RegistrationEpoch: d.epoch, DeviceID: d.id, LeaseID: l.id, LeaseGeneration: gen,
			VMNodeID: rb.VMNodeID, VMID: rb.VMID, VMInstanceID: rb.VMInstanceID, JobID: rb.JobID, AttemptID: rb.AttemptID}); err != nil {
			unreserve()
			return nil, fmt.Errorf("%w: persist remote device cleanup obligation: %w", domain.ErrUnavailable, err)
		}
	}

	// Record the pending reservation before asking the VM host.
	m.mu.Lock()
	if !l.shared {
		d.reserved = false
	}
	if cur, ok := m.devices[d.id]; !ok || cur != d {
		m.mu.Unlock()
		return nil, domain.ErrRemoteDeviceNotFound
	}
	if l.shared && d.exclusiveForLocked(l.vmID) {
		m.mu.Unlock()
		if obls != nil {
			// The VM host was asked for nothing yet.
			if err := obls.Clear(l.id, gen); err != nil {
				m.opts.Log.Warn("remote device cleanup obligation not cleared", "lease", l.id, "err", err)
			}
		}
		return nil, errTaken
	}
	if l.shared {
		d.shared = append(d.shared, l)
	} else {
		d.lease = l
	}
	m.leases[l.id] = l
	recheck := m.registerAuthorityLocked(l, g.authority)
	if g.ttl > 0 {
		l.timer = time.AfterFunc(g.ttl, func() { m.release(l, "lease expired") })
	}
	m.mu.Unlock()
	if recheck {
		m.scheduleRecheck(l)
	}
	m.releaseSharedOf(d, l.vmID, l)

	endpoint, err := br.Bind(ctx, rb)
	if err != nil {
		m.release(l, "bridge setup failed") // unbinds best effort, fenced
		return nil, err
	}
	m.mu.Lock()
	if l.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("lease %s ended during bridge setup: %w", l.id, domain.ErrRemoteDeviceLeased)
	}
	l.remote.pending = false
	l.remote.committing = true
	l.endpoint = endpoint
	commit := l.remote.bind
	// Queued under m.mu as the lease stops being pending, before any
	// stream can open on it (AttachRemoteStream refuses pending leases),
	// so stream_open always follows it. A failed commit releases the
	// lease, whose ended frame follows this one. A shared binding is
	// reported when it takes the device.
	tun := d.tun
	view := l.view()
	var seq uint64
	if !l.shared {
		seq = tun.queueLeaseUpdated(d.id, l.generation, &view)
	}
	m.mu.Unlock()
	tun.flush(seq)

	// The commit evidence for the VM host: a PATCH it never gets for a
	// pending reservation. Only then does it publish the endpoint to the VM.
	if err := br.Update(ctx, commit, commit.ExpiresAt, commit.Caller); err != nil {
		m.release(l, "bridge commit failed") // unbinds best effort, fenced
		return nil, fmt.Errorf("commit remote device bridge: %w", err)
	}
	m.mu.Lock()
	l.remote.committing = false
	if l.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("lease %s ended during bridge commit: %w", l.id, domain.ErrRemoteDeviceLeased)
	}
	m.mu.Unlock()
	m.opts.Log.Info("remote device leased to a vm on another node", "device", d.id, "lease", l.id, "generation", gen, "vm", g.vmID, "vm_node", rb.VMNodeID, "endpoint", endpoint)
	m.shareBridged(l)
	return l, nil
}

// unbindRemote tells the VM host, best effort and fenced, that l ended,
// unless the VM host itself ended it.
func (m *Manager) unbindRemote(l *lease, reason string) {
	m.mu.Lock()
	r := l.remote
	br := m.bridge
	obls := m.obligations
	skip := r == nil || r.peerEnded || br == nil
	var rb RemoteBind
	if r != nil {
		rb = r.bind
	}
	m.mu.Unlock()
	vu, verified := br.(VerifiedUnbinder)
	if obls != nil && verified && r != nil && br != nil {
		// Even when the VM host ended it, only a verified teardown clears the
		// obligation.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			m.unbindVerified(ctx, obls, vu, rb, reason)
		}()
		return
	}
	if skip {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		br.Unbind(ctx, rb, reason)
	}()
}

func (m *Manager) updateRemote(ctx context.Context, l *lease, exp time.Time, caller *nexusv1.PeerCallerIdentity) error {
	m.mu.Lock()
	r := l.remote
	br := m.bridge
	if r == nil || br == nil {
		m.mu.Unlock()
		return nil
	}
	if r.pending || r.committing {
		m.mu.Unlock()
		return fmt.Errorf("lease %s: %w", l.id, ErrRemotePending)
	}
	rb := r.bind
	m.mu.Unlock()
	// A zero expiry on an extension is until_revoked.
	rb.UntilRevoked = exp.IsZero()
	if err := br.Update(ctx, rb, exp, caller); err != nil {
		return err
	}
	m.mu.Lock()
	l.remote.bind.ExpiresAt, l.remote.bind.UntilRevoked = exp, exp.IsZero()
	m.mu.Unlock()
	return nil
}

// RemoteCheck is a VM host's view of a lease, sent with /confirm, /stream and
// lease-ended calls.
type RemoteCheck struct {
	LeaseID      string
	Generation   uint64
	DeviceID     string // optional for lease-ended
	VMID         string
	VMInstanceID string
	JobID        string // job attempt leases only
	AttemptID    string // job attempt leases only
	VMNodeID     string // optional; checked when set
	BridgeToken  string
}

// remoteLease finds the lease and checks it against c and the transport peer.
// h.mu must not be held.
func (m *Manager) remoteLease(c RemoteCheck, transportPeer string) (*lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[c.LeaseID]
	if !ok || l.closed || l.remote == nil {
		return nil, fmt.Errorf("lease %s: %w", c.LeaseID, domain.ErrNotFound)
	}
	rb := l.remote.bind
	if transportPeer != "" && transportPeer != rb.VMNodeID {
		return nil, ErrRemoteUnauthorizedPeer
	}
	if subtle.ConstantTimeCompare([]byte(c.BridgeToken), []byte(rb.BridgeToken)) != 1 {
		return nil, ErrRemoteInvalidToken
	}
	if c.Generation != rb.Generation {
		return nil, fmt.Errorf("lease %s generation %d: %w", c.LeaseID, c.Generation, ErrStaleGeneration)
	}
	if (c.DeviceID != "" && c.DeviceID != rb.DeviceID) || c.VMID != rb.VMID || c.VMInstanceID != rb.VMInstanceID ||
		c.JobID != rb.JobID || c.AttemptID != rb.AttemptID ||
		(c.VMNodeID != "" && c.VMNodeID != rb.VMNodeID) {
		return nil, ErrRemoteMismatch
	}
	return l, nil
}

// ConfirmRemote answers a VM host's /confirm: whether c is still the pending
// or active reservation, and its expiry. Peer and token failures are errors;
// a negative lease decision is (false, err) with a lease-level error.
func (m *Manager) ConfirmRemote(c RemoteCheck, transportPeer string) (time.Time, error) {
	l, err := m.remoteLease(c, transportPeer)
	if err != nil {
		return time.Time{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if l.expiresAt != nil {
		if !l.expiresAt.After(m.opts.Now()) {
			return time.Time{}, fmt.Errorf("lease %s: %w", l.id, ErrRemoteExpired)
		}
		return *l.expiresAt, nil
	}
	return time.Time{}, nil
}

// ErrRemoteExpired is a lease past its expiry.
var ErrRemoteExpired = errors.New("lease expired")

// AttachRemoteStream carries conn (a VM host's lease-bound stream) to the
// device. It refuses pending reservations: streams open only after the
// bridge setup committed. It returns once the check passed; the stream runs
// in the background.
func (m *Manager) AttachRemoteStream(c RemoteCheck, transportPeer string) (func(conn net.Conn), error) {
	// A stream open names no job: vm_id and vm_instance_id are empty only for
	// the lease of a job attempt and never act as a wildcard.
	if err := m.checkStreamTarget(c, transportPeer); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if l, ok := m.leases[c.LeaseID]; ok && l.remote != nil {
		c.JobID, c.AttemptID = l.remote.bind.JobID, l.remote.bind.AttemptID
	}
	m.mu.Unlock()
	l, err := m.remoteLease(c, transportPeer)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	pending := l.remote.pending
	m.mu.Unlock()
	if pending {
		return nil, fmt.Errorf("lease %s: %w", l.id, ErrRemotePending)
	}
	return func(conn net.Conn) { m.handleConn(l, conn) }, nil
}

// checkStreamTarget applies the stream-open target rules: a VM lease needs
// vm_id and vm_instance_id, a job attempt lease needs both empty. Either
// violation is a validation error. Unknown leases and failed peer or token
// checks fall through to remoteLease, which answers them.
func (m *Manager) checkStreamTarget(c RemoteCheck, transportPeer string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[c.LeaseID]
	if !ok || l.closed || l.remote == nil {
		return nil
	}
	rb := l.remote.bind
	// Reveal nothing about the lease to a caller that is not its VM host.
	if (transportPeer != "" && transportPeer != rb.VMNodeID) ||
		subtle.ConstantTimeCompare([]byte(c.BridgeToken), []byte(rb.BridgeToken)) != 1 {
		return nil
	}
	if l.remote.bind.JobID != "" {
		if c.VMID != "" || c.VMInstanceID != "" {
			return fmt.Errorf("lease %s is a job attempt lease: vm_id and vm_instance_id must be empty: %w", c.LeaseID, domain.ErrValidation)
		}
		return nil
	}
	if c.VMID == "" || c.VMInstanceID == "" {
		return fmt.Errorf("lease %s is a vm lease: vm_id and vm_instance_id are required: %w", c.LeaseID, domain.ErrValidation)
	}
	return nil
}

// RemoteEnded ends a lease the VM host tore down on its own (expiry, VM
// stop), without calling the VM host back.
func (m *Manager) RemoteEnded(c RemoteCheck, transportPeer, reason string) error {
	l, err := m.remoteLease(c, transportPeer)
	if err != nil {
		return err
	}
	m.mu.Lock()
	l.remote.peerEnded = true
	m.mu.Unlock()
	if reason == "" {
		reason = "vm host ended the bridge"
	}
	m.release(l, reason)
	return nil
}

// RemoteBindOf returns the cross-node binding of lease id, if any.
func (m *Manager) RemoteBindOf(id string) (RemoteBind, bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.leases[id]
	if !ok || l.remote == nil {
		return RemoteBind{}, false, false
	}
	return l.remote.bind, l.remote.pending, true
}

// RemoteVMResolver finds a VM another node runs, for a lease whose vm_id is
// not a local VM. It answers domain.ErrNotFound when no node runs it.
type RemoteVMResolver func(ctx context.Context, ref string) (*RemoteVMTarget, error)

// SetRemoteVMResolver sets how leases find VMs on other nodes.
func (m *Manager) SetRemoteVMResolver(r RemoteVMResolver) {
	m.mu.Lock()
	m.remRes = r
	m.mu.Unlock()
}

func (m *Manager) remoteVMResolver() RemoteVMResolver {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remRes
}

// SetVMReleaseHook sets a function ReleaseVM also calls, so the VM host's
// cross-node bridges end when the VM stops, crashes or is deleted.
func (m *Manager) SetVMReleaseHook(f func(ctx context.Context, vmID string)) {
	m.mu.Lock()
	m.relHook = f
	m.mu.Unlock()
}

func (m *Manager) vmReleaseHook() func(ctx context.Context, vmID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.relHook
}
