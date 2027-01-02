// SPDX-License-Identifier: Apache-2.0

// Package remotedev bridges devices attached to client machines into Nexus
// over an outbound reverse WebSocket tunnel. It keeps the live registry of
// connected devices, grants exclusive ephemeral leases on them, and forwards
// each lease's TCP listener to the device through the tunnel.
package remotedev

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// Defaults of the tunnel protocol.
const (
	DefaultPingInterval = 15 * time.Second
	DefaultReadTimeout  = 45 * time.Second
	DefaultReadyTimeout = 5 * time.Second
	DefaultWriteTimeout = 10 * time.Second
	// MaxFramePayload is the largest data payload of one binary frame.
	MaxFramePayload = 256 << 10
	// DefaultStandaloneTTL is the TTL of a standalone lease that names none.
	DefaultStandaloneTTL = time.Hour
)

// VMNetwork is what a standalone lease for a VM needs to know about it.
type VMNetwork struct {
	ID      string
	IP      string
	Gateway string
	// Owner is the VM's owner, if known.
	Owner string
	// RunsAs is the identity that runs inside the VM, if known.
	RunsAs string
	// InstanceID is the VM's live run instance, empty when it is not
	// running.
	InstanceID string
}

// VMResolver resolves a VM reference for a standalone lease.
type VMResolver func(ctx context.Context, ref string) (VMNetwork, error)

// Options configures a Manager. Zero values take the defaults.
type Options struct {
	Authz domain.RemoteDeviceAuthzChecker
	// Shares, when set, is told when a device is shared with an agent directly
	// (see shares.go).
	Shares       domain.RemoteDeviceShareNotifier
	Firewall     domain.RemoteDeviceFirewall
	Listen       func(network, addr string) (net.Listener, error)
	Now          func() time.Time
	PingInterval time.Duration
	ReadTimeout  time.Duration
	ReadyTimeout time.Duration
	WriteTimeout time.Duration
	Log          *slog.Logger
	// Generations hands out lease generations. Nil uses an in-memory counter;
	// the daemon passes a durable one so generations never repeat across
	// restarts.
	Generations GenerationSource
}

// GenerationSource hands out strictly increasing lease generations.
type GenerationSource interface {
	Next() (uint64, error)
}

// memGenerations is an in-memory GenerationSource.
type memGenerations struct {
	mu sync.Mutex
	n  uint64
}

func (g *memGenerations) Next() (uint64, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return g.n, nil
}

// Manager implements domain.RemoteDeviceManager.
type Manager struct {
	opts Options

	mu      sync.Mutex
	devices map[string]*device // by id
	leases  map[string]*lease  // by lease id
	conns   map[*tunnel]struct{}
	vmRes   VMResolver
	bridge  RemoteBridge
	// obligations persists cross-node cleanup obligations (nil: best-effort unbinds).
	obligations *ObligationStore
	remRes      RemoteVMResolver
	relHook     func(ctx context.Context, vmID string)
	epw         *EndpointWriter
	// own, when set, replicates exclusive device ownership in the cluster.
	own    Ownership
	selfID string
	// xattach, when set, attaches devices other nodes own; xleases are the
	// cross-node leases held for this node's VMs and jobs.
	xattach CrossNodeAttacher
	xleases []*crossLease
	// attachLedger binds create-time attach request_ids (device node side).
	attachLedger *AttachLedger
	// attachBinder, when set, reserves and binds create-time attaches for
	// VMs and jobs other nodes run (POST /v1/peer/remote-devices/{id}/attach).
	attachBinder AttachBinder
	// regMu orders registrations against the cutover backfill: a register
	// holds it shared across its claims, the backfill exclusively, so no
	// registration lands unclaimed after a coverage barrier.
	regMu sync.RWMutex
	// auth is the authorization feed state (see authority.go).
	auth    authorityState
	onClose []func()
	// standing attaches devices by standing grant (see standing.go).
	standing standingState
	// shares are the direct shares in effect (see shares.go).
	shares  shareState
	closing bool
}

var _ domain.RemoteDeviceManager = (*Manager)(nil)

type device struct {
	id          string
	kind        string
	serial      string
	label       string
	localID     string
	owner       string
	connectedAt time.Time
	busy        bool // advisory: another process on the client host holds it
	// sessionOnly never changes; grants, the list of who may use such a
	// device, is replaced as a whole (see session_grants.go).
	sessionOnly bool
	grants      *sessionList
	tun         *tunnel
	lease       *lease // its exclusive holder
	reserved    bool   // a lease is being set up
	// shared are the standing-grant bindings that advertise the device,
	// waiters their connections waiting for it, and ending counts holders
	// whose streams are still being closed (see shared.go).
	shared  []*lease
	waiters []*waiter
	ending  int
	// cluster ownership incarnation (zero without ownership)
	key     string
	session string
	epoch   uint64
	// projMu serializes this device's lease projection updates; projRev is
	// the last committed projection_revision and projLease its lease (both
	// guarded by projMu).
	projMu    sync.Mutex
	projRev   uint64
	projLease *nexusv1.RemoteDeviceLease
	// streamWG counts this device's local stream goroutines (handleConn and
	// pumpToTCP); Add only under m.mu while the device is registered, so a
	// Wait after unregistering joins every one of them.
	streamWG sync.WaitGroup
}

type lease struct {
	id         string
	generation uint64
	dev        *device
	lessee     string
	lentBy     string
	vmID       string
	vmInstance string // the VM run the lease was granted to, if known
	jobID      string
	leasedAt   time.Time
	expiresAt  *time.Time
	// untilRevoked: the lender explicitly chose no deadline.
	untilRevoked bool
	endpoint     string
	clientIP     string
	ln           net.Listener
	fwd          *domain.RemoteDeviceForward
	timer        *time.Timer
	streams      map[uint32]*stream
	closed       bool
	lastClose    *domain.RemoteDeviceStreamClose
	// remote is set for a lease bound to a VM on another node.
	remote *remoteBinding
	// authority, when set, is how the lease was authorized: it is rechecked
	// on authorization invalidations (see authority.go).
	authority *leaseAuthority
	// published: the VM was told of the endpoint.
	published bool
	// shared: a standing-grant binding, which holds the device only while
	// sessions, its live connections, is not zero (see shared.go).
	shared   bool
	sessions int
	// sessionID is the lease ID of the session in progress (see leaseID).
	sessionID string
}

// leaseID is l's ID as the device's holder, for its client, the cluster and
// callers. A shared binding has another for each session: a client never
// takes back a lease that ended (see "Lease fence" in Proto's
// remote_device_tunnel.proto). Its own ID names it to its VM and VM host.
func (l *lease) leaseID() string {
	if l.sessionID != "" {
		return l.sessionID
	}
	return l.id
}

// New returns a Manager.
func New(opts Options) *Manager {
	if opts.Listen == nil {
		opts.Listen = net.Listen
	}
	if opts.Generations == nil {
		opts.Generations = &memGenerations{}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = DefaultPingInterval
	}
	if opts.ReadTimeout <= 0 {
		opts.ReadTimeout = DefaultReadTimeout
	}
	if opts.ReadyTimeout <= 0 {
		opts.ReadyTimeout = DefaultReadyTimeout
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = DefaultWriteTimeout
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Manager{
		opts:    opts,
		devices: make(map[string]*device),
		leases:  make(map[string]*lease),
		conns:   make(map[*tunnel]struct{}),

		attachLedger: NewAttachLedger(opts.Now),
		standing: standingState{trigger: make(chan struct{}, 1), ended: make(map[string]string),
			retry: make(map[standingKey]standingRetry), used: make(map[standingKey]int)},
		shares: newShareState(),
	}
}

// SetVMResolver sets how standalone leases resolve a vm_id.
func (m *Manager) SetVMResolver(r VMResolver) {
	m.mu.Lock()
	m.vmRes = r
	m.mu.Unlock()
}

// maxStreams is how many streams a device of kind may carry at once; 0 means
// no limit. An ADB device speaks to one adb server at a time.
func maxStreams(kind string) int {
	if kind == domain.RemoteDeviceKindADB {
		return 1
	}
	return 0
}

// List returns every connected device, sorted by id.
func (m *Manager) List() []domain.RemoteDevice {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.RemoteDevice, 0, len(m.devices))
	for _, d := range m.devices {
		out = append(out, d.view())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns a connected device by id.
func (m *Manager) Get(id string) (domain.RemoteDevice, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return domain.RemoteDevice{}, false
	}
	return d.view(), true
}

func (d *device) view() domain.RemoteDevice {
	v := domain.RemoteDevice{ID: d.id, Kind: d.kind, Serial: d.serial, Label: d.label, Owner: d.owner, ConnectedAt: d.connectedAt, Busy: d.busy, SessionOnly: d.sessionOnly}
	if d.lease != nil {
		l := d.lease.view()
		v.Lease = &l
	}
	return v
}

func (l *lease) view() domain.RemoteDeviceLease {
	v := domain.RemoteDeviceLease{LeaseID: l.leaseID(), DeviceID: l.dev.id, Kind: l.dev.kind, Lessee: l.lessee, LentBy: l.lentBy, VMID: l.vmID, JobID: l.jobID,
		LeasedAt: l.leasedAt, ExpiresAt: l.expiresAt, UntilRevoked: l.untilRevoked, Endpoint: l.endpoint}
	if l.lastClose != nil {
		c := *l.lastClose
		v.LastStreamClose = &c
	}
	return v
}

// recipientOf is the verified principal a target runs as: its runs_as
// identity when known, else its owner.
func recipientOf(runsAs, owner string) string {
	if runsAs != "" {
		return runsAs
	}
	return owner
}

// lentByOf is the lender of g's lease: its owner when it lends the device
// to somebody else, never the lessee itself.
func lentByOf(g grant) string {
	if g.ownerLend == g.lessee {
		return ""
	}
	return g.ownerLend
}

// grant is one lease request.
type grant struct {
	sel        domain.RemoteDeviceSelector
	deviceID   string // a standalone lease names its device
	principal  string // sent to the authorizer; empty: the caller
	callerAuth string
	lessee     string
	// ownerLend, when set, is a caller lending its own device: the lease
	// is granted only on a device it owns, without the authorizer.
	ownerLend string
	vmID      string
	vmInst    string
	jobID     string
	ttl       time.Duration
	expiresAt time.Time // when set, the exact expiry ttl was measured to
	// untilRevoked: no timer ends the lease (ttl is then 0).
	untilRevoked bool
	bindIP       string
	clientIP     string
	// remote, when set, binds the lease to a VM on another node: no local
	// listener, a pending reservation until the VM host's bridge commits.
	remote *RemoteVMTarget
	// authority is set by acquire when the authorizer allowed the grant.
	authority *leaseAuthority
	// shared: advertise the device to the VM without holding it.
	shared bool
}

// Attach implements domain.RemoteDeviceManager.
func (m *Manager) Attach(ctx context.Context, req domain.RemoteDeviceAttachRequest) (map[string]string, error) {
	if err := domain.ValidateRemoteDeviceSelectors(req.Selectors); err != nil {
		return nil, err
	}
	env := make(map[string]string, len(req.Selectors))
	var got []*lease
	var xgot []*crossLease
	rollback := func() {
		for _, g := range got {
			m.release(g, "attach rolled back")
		}
		for _, x := range xgot {
			m.releaseCross(ctx, x, "attach rolled back")
		}
	}
	for i, sel := range req.Selectors {
		g := grant{sel: sel, principal: req.Principal, lessee: req.Principal, vmID: req.VMID, jobID: req.JobID,
			bindIP: req.BindIP, clientIP: req.ClientIP, untilRevoked: sel.UntilRevoked, expiresAt: sel.ExpiresAt}
		if sel.TTL != 0 || !sel.ExpiresAt.IsZero() {
			// Without a duration a create-time lease stays bound to its run.
			ttl, terr := m.leaseTTL(sel.TTL, sel.ExpiresAt, sel.UntilRevoked, 0)
			if terr != nil {
				rollback()
				return nil, terr
			}
			g.ttl = ttl
		}
		l, err := m.acquire(ctx, g)
		if err != nil {
			a := m.crossNodeAttacher()
			if a == nil || !crossNodeFallback(err) {
				rollback()
				return nil, err
			}
			// No free, allowed match here: try the devices other nodes own.
			xl, xerr := m.acquireCrossNode(ctx, a, sel, i, req, err)
			if xerr != nil {
				rollback()
				return nil, xerr
			}
			xgot = append(xgot, xl)
			m.addCrossLease(xl)
			env[domain.RemoteDeviceEnvKey(xl.kind)] = xl.endpoint
			continue
		}
		// Replicate the caller-safe projection before answering; without a
		// committed projection the whole attach is rolled back (fail closed).
		m.mu.Lock()
		view := l.view()
		m.mu.Unlock()
		if err := m.syncProjection(ctx, l.dev, l, &view); err != nil {
			m.release(l, "lease projection not committed")
			rollback()
			return nil, err
		}
		got = append(got, l)
		env[domain.RemoteDeviceEnvKey(l.dev.kind)] = l.endpoint
	}
	return env, nil
}

// LeaseRequest is a standalone lease request.
type LeaseRequest struct {
	DeviceID string
	VMRef    string
	JobID    string
	TTL      time.Duration
	// Lessee is the authenticated caller, if any.
	Lessee string
	// Principal is the agent the authorizer checks. Empty means the caller
	// itself, identified by CallerAuthorization.
	Principal string
	// CallerAuthorization is forwarded to the authorizer so it checks the
	// caller itself.
	CallerAuthorization string
	// OwnerLend, when set, is the authenticated caller lending a device it
	// owns. The lease is then granted only if the device's owner is
	// OwnerLend, without the authorizer, and records LentBy = OwnerLend. Its
	// lessee is the VM's owner when the target is a VM whose owner is known,
	// else empty (Lessee is ignored): the lessee is who uses the device, not
	// who lent it.
	OwnerLend string
	// ExpiresAt is an alternative to TTL; at most one of the two is set.
	ExpiresAt time.Time
	// UntilRevoked lends the device without a deadline: the lease still
	// ends on unlease or revoke, when its VM run or job ends, or when the
	// tunnel disconnects. Exclusive with TTL and ExpiresAt. Never implied
	// by their absence, which takes DefaultStandaloneTTL.
	UntilRevoked bool
	// RemoteVM, when set, targets a VM another node runs (resolved by the
	// caller over the peer resolve-vm route); VMRef is then ignored.
	RemoteVM *RemoteVMTarget
	// Shared advertises the device to the VM, on the strength of a standing
	// grant, without holding it: only a live connection does.
	Shared bool
}

// leaseTTL resolves a duration into a TTL from now. At most one of ttl,
// expiresAt and untilRevoked may be set (400 otherwise); none takes def.
// untilRevoked returns a TTL of 0: no timer ends the lease. There is no
// maximum: a long deadline is the caller's choice.
func (m *Manager) leaseTTL(ttl time.Duration, expiresAt time.Time, untilRevoked bool, def time.Duration) (time.Duration, error) {
	set := 0
	if ttl != 0 {
		set++
	}
	if !expiresAt.IsZero() {
		set++
	}
	if untilRevoked {
		set++
	}
	if set > 1 {
		return 0, fmt.Errorf("ttl_sec, expires_at and until_revoked: give at most one: %w", domain.ErrValidation)
	}
	if untilRevoked {
		return 0, nil
	}
	if !expiresAt.IsZero() {
		ttl = expiresAt.Sub(m.opts.Now())
		if ttl <= 0 {
			return 0, fmt.Errorf("expires_at: must be in the future: %w", domain.ErrValidation)
		}
		return ttl, nil
	}
	if ttl == 0 {
		ttl = def
	}
	if ttl < 0 {
		return 0, fmt.Errorf("ttl_sec: must be positive: %w", domain.ErrValidation)
	}
	return ttl, nil
}

// Lease grants a standalone lease on one device.
func (m *Manager) Lease(ctx context.Context, req LeaseRequest) (domain.RemoteDeviceLease, error) {
	ttl, err := m.leaseTTL(req.TTL, req.ExpiresAt, req.UntilRevoked, DefaultStandaloneTTL)
	if err != nil {
		return domain.RemoteDeviceLease{}, err
	}
	g := grant{deviceID: req.DeviceID, principal: req.Principal, callerAuth: req.CallerAuthorization, lessee: req.Lessee, jobID: req.JobID, ttl: ttl,
		expiresAt: req.ExpiresAt, untilRevoked: req.UntilRevoked, shared: req.Shared}
	if req.OwnerLend != "" {
		g.ownerLend, g.lessee = req.OwnerLend, ""
	}
	if req.RemoteVM != nil {
		if err := req.RemoteVM.validate(); err != nil {
			return domain.RemoteDeviceLease{}, err
		}
		g.vmID, g.remote = req.RemoteVM.VMID, req.RemoteVM
		if req.RemoteVM.JobID != "" {
			g.jobID = req.RemoteVM.JobID
		}
		if g.ownerLend != "" {
			g.lessee = recipientOf(req.RemoteVM.RunsAs, req.RemoteVM.Owner)
		}
	} else if req.VMRef != "" {
		m.mu.Lock()
		res := m.vmRes
		m.mu.Unlock()
		if res == nil {
			return domain.RemoteDeviceLease{}, fmt.Errorf("vm_id: the VM service is not enabled: %w", domain.ErrValidation)
		}
		vm, err := res(ctx, req.VMRef)
		if errors.Is(err, domain.ErrNotFound) && m.remoteVMResolver() != nil {
			// Not here: ask the other nodes for the VM.
			t, rerr := m.remoteVMResolver()(ctx, req.VMRef)
			if rerr != nil {
				return domain.RemoteDeviceLease{}, rerr
			}
			if err := t.validate(); err != nil {
				return domain.RemoteDeviceLease{}, err
			}
			g.vmID, g.remote = t.VMID, t
			if g.ownerLend != "" {
				g.lessee = recipientOf(t.RunsAs, t.Owner)
			}
		} else if err != nil {
			return domain.RemoteDeviceLease{}, err
		} else {
			g.vmID, g.vmInst, g.bindIP, g.clientIP = vm.ID, vm.InstanceID, vm.Gateway, vm.IP
			if g.ownerLend != "" {
				g.lessee = recipientOf(vm.RunsAs, vm.Owner)
			}
		}
	}
	if g.ownerLend != "" && g.lessee == "" && g.vmID == "" && g.remote == nil && g.jobID == "" {
		// No target: the owner leases its own device for itself.
		g.lessee = g.ownerLend
	}
	if g.ownerLend != "" && g.lessee == "" {
		// The verified recipient can't be resolved: no lease, and never
		// the lender in its place.
		return domain.RemoteDeviceLease{}, &domain.RemoteDeviceDeniedError{Reason: "owner-lend: the recipient of the lease can't be resolved"}
	}
	l, err := m.acquire(ctx, g)
	if err != nil {
		return domain.RemoteDeviceLease{}, err
	}
	m.mu.Lock()
	view := l.view()
	m.mu.Unlock()
	if l.shared {
		return view, nil // nothing is held, so there is nothing to replicate
	}
	// Replicate the caller-safe projection before answering; without a
	// committed projection the grant is rolled back (fail closed).
	if err := m.syncProjection(ctx, l.dev, l, &view); err != nil {
		m.release(l, "lease projection not committed")
		return domain.RemoteDeviceLease{}, err
	}
	m.shareLent(l)
	return view, nil
}

// ExtendRequest moves the expiry of a device's lease.
type ExtendRequest struct {
	DeviceID string
	// LeaseID, when set, must name the device's current lease.
	LeaseID string
	// Generation, when set, must be the current lease's generation.
	Generation uint64
	// Exactly one of TTL, ExpiresAt and UntilRevoked is the new duration:
	// TTL from now, an absolute deadline, or no deadline from now on.
	TTL          time.Duration
	ExpiresAt    time.Time
	UntilRevoked bool
	// Caller is the sanitized caller, sent to the VM host of a lease bound
	// to a VM on another node so it rechecks live VM authorization.
	Caller *nexusv1.PeerCallerIdentity
}

// ExtendIf sets a new expiry on the lease of a device if may, given the
// device's owner, allows it; a nil may allows every caller. It reports
// ErrRemoteDeviceNotFound when the device is not connected, ErrNotFound when
// it holds no lease and ErrRemoteDeviceLeased when LeaseID no longer names
// its lease.
func (m *Manager) ExtendIf(ctx context.Context, req ExtendRequest, may func(owner string) bool) (domain.RemoteDeviceLease, error) {
	if req.TTL == 0 && req.ExpiresAt.IsZero() && !req.UntilRevoked {
		return domain.RemoteDeviceLease{}, fmt.Errorf("ttl_sec, expires_at or until_revoked: required: %w", domain.ErrValidation)
	}
	ttl, err := m.leaseTTL(req.TTL, req.ExpiresAt, req.UntilRevoked, 0)
	if err != nil {
		return domain.RemoteDeviceLease{}, err
	}
	m.mu.Lock()
	d, ok := m.devices[req.DeviceID]
	if !ok {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, domain.ErrRemoteDeviceNotFound
	}
	l, owner := d.lease, d.owner
	if l == nil || l.closed {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, fmt.Errorf("remote device %s holds no lease: %w", req.DeviceID, domain.ErrNotFound)
	}
	if req.LeaseID != "" && req.LeaseID != l.leaseID() {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, fmt.Errorf("lease %s is no longer the lease on %s: %w", req.LeaseID, req.DeviceID, domain.ErrRemoteDeviceLeased)
	}
	if req.Generation != 0 && req.Generation != l.generation {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, fmt.Errorf("lease %s generation %d is stale on %s: %w", req.LeaseID, req.Generation, req.DeviceID, ErrStaleGeneration)
	}
	if l.shared {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, fmt.Errorf("remote device %s is in use by a standing grant, which has no deadline to change: %w", req.DeviceID, domain.ErrValidation)
	}
	m.mu.Unlock()
	// may runs unlocked: it may consult the policy.
	if may != nil && !may(owner) {
		return domain.RemoteDeviceLease{}, fmt.Errorf("only the device's owner or an admin may extend the lease on %s: %w", req.DeviceID, domain.ErrForbidden)
	}
	// An authority-bound lease is renewed only on a fresh allowing answer.
	if err := m.revalidateRenewal(ctx, l); err != nil {
		return domain.RemoteDeviceLease{}, err
	}
	m.mu.Lock()
	var prevExp *time.Time
	if l.expiresAt != nil {
		pe := *l.expiresAt
		prevExp = &pe
	}
	m.mu.Unlock()
	// The new deadline is computed once, so the VM host's bridge and the
	// device node's lease end at the same instant. A zero expiry is
	// until_revoked on the wire.
	var exp time.Time
	var expP *time.Time
	if !req.UntilRevoked {
		exp = m.opts.Now().UTC().Add(ttl)
		if !req.ExpiresAt.IsZero() {
			exp = req.ExpiresAt.UTC()
		}
		expP = &exp
	}
	if l.remote != nil {
		// The VM host extends its own expiry first and rechecks the
		// caller's live VM authorization; a refusal leaves the lease as is.
		if err := m.updateRemote(ctx, l, exp, req.Caller); err != nil {
			return domain.RemoteDeviceLease{}, err
		}
	}
	// Replicate the extended projection first: an extension the cluster
	// did not commit is refused (503) and leaves the lease as is.
	m.mu.Lock()
	next := l.view()
	m.mu.Unlock()
	next.ExpiresAt, next.UntilRevoked = expP, req.UntilRevoked
	if err := m.syncProjection(ctx, d, l, &next); err != nil {
		if l.remote != nil {
			var pe time.Time // until_revoked before
			if prevExp != nil {
				pe = *prevExp
			}
			// Best effort: put the VM host's expiry back to the lease's
			// unchanged one, so it does not outlive the refused extension.
			if rerr := m.updateRemote(ctx, l, pe, req.Caller); rerr != nil {
				m.opts.Log.Warn("remote device: restore VM host expiry after refused extension", "device", req.DeviceID, "err", rerr)
			}
		}
		return domain.RemoteDeviceLease{}, err
	}
	m.mu.Lock()
	if d.lease != l || l.closed {
		m.mu.Unlock()
		return domain.RemoteDeviceLease{}, fmt.Errorf("lease %s is no longer the lease on %s: %w", l.id, req.DeviceID, domain.ErrRemoteDeviceLeased)
	}
	l.expiresAt, l.untilRevoked = expP, req.UntilRevoked
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	if expP != nil {
		l.timer = time.AfterFunc(max(exp.Sub(m.opts.Now()), 0), func() { m.release(l, "lease expired") })
	}
	tun := d.tun
	view := l.view()
	// Queued under m.mu, so concurrent extensions and the release reach
	// the client in commit order.
	seq := tun.queueLeaseUpdated(d.id, l.generation, &view)
	m.mu.Unlock()
	tun.flush(seq)
	m.notifyEndpoints(l)
	m.opts.Log.Info("remote device lease extended", "device", d.id, "lease", l.id, "expires_at", expP, "until_revoked", expP == nil)
	return view, nil
}

// Unlease ends the lease on device id. It reports ErrRemoteDeviceNotFound when
// the device is not connected and ErrNotFound when it holds no lease.
func (m *Manager) Unlease(ctx context.Context, id string) error {
	return m.UnleaseIf(ctx, id, nil)
}

// UnleaseIf ends the lease on device id if may, given the device's owner and
// the lease's lessee, allows it; a nil may allows every caller. The check and
// the release concern the same lease, so a lease granted meanwhile to someone
// else is never ended by the check of an earlier one.
func (m *Manager) UnleaseIf(ctx context.Context, id string, may func(owner, lessee string) bool) error {
	return m.UnleaseFenced(ctx, id, "", 0, may)
}

// ErrStaleGeneration reports a fenced lease mutation whose lease ID or
// generation no longer names the device's current lease.
var ErrStaleGeneration = errors.New("stale lease generation")

// UnleaseFenced is UnleaseIf for the lease named by leaseID and generation
// when set: a mismatch reports ErrStaleGeneration and leaves the current lease
// untouched (never retried against a replacement lease).
func (m *Manager) UnleaseFenced(_ context.Context, id, leaseID string, generation uint64, may func(owner, lessee string) bool) error {
	m.mu.Lock()
	d, ok := m.devices[id]
	var l *lease
	var owner, lessee string
	var cur uint64
	var curID string
	if ok {
		l, owner = d.lease, d.owner
		if l != nil {
			lessee, cur, curID = l.lessee, l.generation, l.leaseID()
		}
	}
	m.mu.Unlock()
	if !ok {
		return domain.ErrRemoteDeviceNotFound
	}
	if l == nil {
		return fmt.Errorf("remote device %s holds no lease: %w", id, domain.ErrNotFound)
	}
	if (leaseID != "" && leaseID != curID) || (generation != 0 && generation != cur) {
		return fmt.Errorf("lease %s generation %d is no longer the lease on %s: %w", leaseID, generation, id, ErrStaleGeneration)
	}
	if may != nil && !may(owner, lessee) {
		return fmt.Errorf("only the device's owner, the lease's lessee or an admin may end the lease on %s: %w", id, domain.ErrForbidden)
	}
	m.release(l, "released")
	return nil
}

// candidates returns the free devices matching g, ones not reported busy
// first, and whether any matched at all. Busy is only a preference: a busy
// device is still a candidate, since the report may be stale.
func (m *Manager) candidates(g grant) (free []*device, matched bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g.deviceID != "" {
		d, ok := m.devices[g.deviceID]
		if !ok {
			return nil, false
		}
		if g.shared || (d.lease == nil && !d.reserved) {
			free = append(free, d)
		}
		return free, true
	}
	var all []*device
	for _, d := range m.devices {
		if d.kind != g.sel.Kind || (g.sel.Owner != "" && d.owner != g.sel.Owner) || (g.sel.Serial != "" && d.serial != g.sel.Serial) {
			continue
		}
		all = append(all, d)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.busy != b.busy {
			return !a.busy
		}
		return a.connectedAt.Before(b.connectedAt) || (a.connectedAt.Equal(b.connectedAt) && a.id < b.id)
	})
	for _, d := range all {
		if d.lease == nil && !d.reserved {
			free = append(free, d)
		}
	}
	return free, len(all) > 0
}

func (m *Manager) acquire(ctx context.Context, g grant) (*lease, error) {
	free, matched := m.candidates(g)
	if !matched {
		return nil, domain.ErrRemoteDeviceNotFound
	}
	if len(free) == 0 {
		return nil, domain.ErrRemoteDeviceLeased
	}
	var denied *domain.RemoteDeviceDeniedError
	sawTaken := false
	for _, d := range free {
		if g.ownerLend != "" && d.owner != g.ownerLend {
			denied = &domain.RemoteDeviceDeniedError{Reason: "only the device's owner may lend it"}
			continue
		}
		// The owner using its own device has nobody else to check.
		selfUse := g.ownerLend != "" && g.lessee == g.ownerLend
		g.authority = nil
		// Without an authorizer every lease is allowed, but never one on a
		// session-only device: nobody could tell who is on its list.
		if (m.opts.Authz != nil || d.sessionOnly) && !selfUse {
			// Taken before the check: an invalidation after this point
			// makes the lease recheck once it is registered.
			tick := m.authorityTick()
			// An owner-lend checks the verified recipient's eligibility
			// (owner_lend), never the lender; the owner's consent is this
			// authenticated request. The mode is fixed here, before the
			// check: a denied standing check is never retried as owner_lend.
			areq := domain.RemoteDeviceAuthzRequest{
				Principal: g.principal, Kind: d.kind, Serial: d.serial, Owner: d.owner, CallerAuthorization: g.callerAuth,
			}
			if g.ownerLend != "" {
				areq = domain.RemoteDeviceAuthzRequest{Principal: g.lessee, Kind: d.kind, Serial: d.serial, Owner: d.owner, OwnerLend: true}
			}
			if d.sessionOnly {
				// The list decides, for the verified recipient only: lending
				// the device doesn't add to it.
				areq.OwnerLend = false
				if areq.Principal == "" {
					areq.Principal = g.lessee
				}
			}
			ok, reason, err := m.checkUse(ctx, d, areq)
			if err != nil {
				denied = &domain.RemoteDeviceDeniedError{Reason: err.Error()}
				continue
			}
			if !ok {
				denied = &domain.RemoteDeviceDeniedError{Reason: reason}
				continue
			}
			g.authority = &leaseAuthority{principal: areq.Principal, ownerLend: areq.OwnerLend, checkedTick: tick}
			if areq.Principal == "" {
				// Checked as the caller: later rechecks ask for the lessee.
				g.authority.principal = g.lessee
			}
		}
		l, err := m.grantOn(ctx, d, g)
		if errors.Is(err, errTaken) {
			sawTaken = true
			continue
		}
		return l, err
	}
	if denied != nil {
		return nil, denied
	}
	if sawTaken {
		return nil, domain.ErrRemoteDeviceLeased
	}
	return nil, domain.ErrRemoteDeviceNotFound
}

var errTaken = errors.New("device taken meanwhile")

// grantOn reserves d, binds the lease's listener and opens the firewall.
func (m *Manager) grantOn(ctx context.Context, d *device, g grant) (*lease, error) {
	m.mu.Lock()
	if cur, ok := m.devices[d.id]; !ok || cur != d || (!g.shared && (d.lease != nil || d.reserved)) || (g.shared && d.exclusiveForLocked(g.vmID)) {
		m.mu.Unlock()
		return nil, errTaken
	}
	if !g.shared {
		d.reserved = true
	}
	m.mu.Unlock()
	unreserve := func() {
		if g.shared {
			return
		}
		m.mu.Lock()
		d.reserved = false
		m.mu.Unlock()
		go m.handoff(d)
	}

	if g.remote != nil {
		return m.grantRemote(ctx, d, g, unreserve)
	}
	bindIP := g.bindIP
	if bindIP == "" {
		bindIP = "127.0.0.1"
	}
	w := m.endpointWriter()
	if w != nil && g.vmID != "" && g.vmInst == "" {
		// A VM whose run is prepared but not yet recorded as running.
		g.vmInst = w.LiveInstance(g.vmID)
	}
	var issued func(string) bool
	if w != nil && g.vmID != "" {
		issued = func(ep string) bool { return w.Issued(g.vmID, g.vmInst, ep) }
	}
	ln, err := listenFresh(m.opts.Listen, bindIP, issued)
	if err != nil {
		unreserve()
		return nil, fmt.Errorf("%w: listen for remote device: %w", domain.ErrUnavailable, err)
	}
	addr, _ := ln.Addr().(*net.TCPAddr)
	port := 0
	if addr != nil {
		port = addr.Port
	}
	if g.vmID != "" {
		// Bound is issued: never handed to another lease of this run, even
		// if this one rolls back or its snapshot is never written.
		w.MarkIssued(g.vmID, g.vmInst, net.JoinHostPort(bindIP, strconv.Itoa(port)))
	}
	gen, err := m.opts.Generations.Next()
	if err != nil {
		_ = ln.Close()
		unreserve()
		return nil, fmt.Errorf("%w: lease generation: %w", domain.ErrUnavailable, err)
	}
	now := m.opts.Now().UTC()
	l := &lease{id: "rdl_" + nxid.New(), generation: gen, dev: d, lessee: g.lessee, lentBy: lentByOf(g), vmID: g.vmID, vmInstance: g.vmInst, jobID: g.jobID, leasedAt: now,
		endpoint: net.JoinHostPort(bindIP, strconv.Itoa(port)), clientIP: g.clientIP, ln: ln, streams: make(map[uint32]*stream), shared: g.shared}
	if g.clientIP != "" && m.opts.Firewall != nil {
		fwd := domain.RemoteDeviceForward{LeaseID: l.id, SrcIP: g.clientIP, DstIP: bindIP, DstPort: port}
		if err := m.opts.Firewall.AllowRemoteDeviceForward(ctx, fwd); err != nil {
			_ = ln.Close()
			unreserve()
			return nil, fmt.Errorf("%w: remote device firewall: %w", domain.ErrUnavailable, err)
		}
		l.fwd = &fwd
	}
	if g.ttl > 0 {
		exp := now.Add(g.ttl)
		if !g.expiresAt.IsZero() {
			exp = g.expiresAt.UTC()
		}
		l.expiresAt = &exp
	}
	l.untilRevoked = g.untilRevoked && g.ttl == 0

	m.mu.Lock()
	if !g.shared {
		d.reserved = false
	} else if d.exclusiveForLocked(g.vmID) {
		m.mu.Unlock()
		m.teardown(l, "device leased to the vm meanwhile")
		return nil, errTaken
	}
	if cur, ok := m.devices[d.id]; !ok || cur != d {
		// the tunnel dropped while the lease was set up
		m.mu.Unlock()
		m.teardown(l, "device disconnected")
		return nil, domain.ErrRemoteDeviceNotFound
	}
	if w != nil && l.vmID != "" && l.vmInstance == "" {
		// Checked under m.mu, so a run prepared meanwhile either sees this
		// lease in its binder or is seen here.
		l.vmInstance = w.LiveInstance(l.vmID)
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
	tun := d.tun
	view := l.view()
	vmInst := l.vmInstance
	// Queued under m.mu before any connection can be accepted, so the
	// lease's stream_open frames always follow it. A shared binding is
	// reported to the client when it takes the device.
	var seq uint64
	if !l.shared {
		seq = tun.queueLeaseUpdated(d.id, l.generation, &view)
	}
	m.mu.Unlock()
	tun.flush(seq)
	if l.vmID != "" {
		// Not under m.mu: the writer calls its sources under its run lock.
		w.MarkIssued(l.vmID, vmInst, l.endpoint)
	}

	m.releaseSharedOf(d, l.vmID, l)
	go m.acceptLoop(l)
	if recheck {
		m.scheduleRecheck(l)
	}
	if m.notifyEndpoints(l) {
		m.sharePublished(l)
	}
	m.opts.Log.Info("remote device leased", "shared", l.shared, "device", d.id, "kind", d.kind, "lease", l.id, "vm", l.vmID, "job", l.jobID, "endpoint", l.endpoint)
	return l, nil
}

// release ends lease l, once.
func (m *Manager) release(l *lease, reason string) {
	m.mu.Lock()
	if l.closed {
		m.mu.Unlock()
		return
	}
	l.closed = true
	m.endLentLocked(l)
	l.authority.wake()
	delete(m.leases, l.id)
	d := l.dev
	held := d.lease == l
	if held {
		d.lease = nil
		// The next holder's stream opens after this one's are closed.
		d.ending++
	}
	if l.shared {
		for i, o := range d.shared {
			if o == l {
				d.shared = append(d.shared[:i:i], d.shared[i+1:]...)
				break
			}
		}
		m.dropWaitersLocked(l)
	}
	_, connected := m.devices[d.id]
	tun := d.tun
	// Queued under m.mu: the ended frame follows every update committed
	// before the release. It is written after the local teardown.
	var seq uint64
	if connected && (held || !l.shared) {
		seq = tun.queueLeaseUpdated(d.id, l.generation, nil)
	}
	m.mu.Unlock()
	// A create-time attach's request_id ends with its lease, so a repeat
	// conflicts instead of returning a lease that is gone.
	m.attachLedger.EndLease(l.id)
	m.teardown(l, reason)
	m.notifyEndpoints(l)
	tun.flush(seq)
	if held {
		m.mu.Lock()
		d.ending--
		m.mu.Unlock()
		go m.clearProjection(d)
		go m.handoff(d)
	}
	m.WakeStandingGrants()
	m.opts.Log.Info("remote device lease ended", "device", d.id, "lease", l.id, "reason", reason)
}

// teardown closes l's listener, streams and timer and removes its firewall
// rule. l must no longer be reachable from the registry.
func (m *Manager) teardown(l *lease, reason string) {
	if l.timer != nil {
		l.timer.Stop()
	}
	if l.ln != nil {
		_ = l.ln.Close()
	}
	m.mu.Lock()
	streams := make([]*stream, 0, len(l.streams))
	for _, s := range l.streams {
		streams = append(streams, s)
	}
	m.mu.Unlock()
	for _, s := range streams {
		s.close(reason, sideBridge, true)
	}
	m.unbindRemote(l, reason)
	if l.fwd != nil && m.opts.Firewall != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := m.opts.Firewall.RevokeRemoteDeviceForward(ctx, *l.fwd); err != nil {
			m.opts.Log.Warn("remote device firewall rule not removed", "lease", l.id, "err", err)
		}
		cancel()
	}
}

func (m *Manager) leasesWhere(match func(*lease) bool) []*lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*lease
	for _, l := range m.leases {
		if match(l) {
			out = append(out, l)
		}
	}
	return out
}

// ReleaseVM implements domain.RemoteDeviceManager.
func (m *Manager) ReleaseVM(ctx context.Context, vmID string) {
	if vmID == "" {
		return
	}
	// First, so a standing-grant attachment in progress sees the run ended.
	m.fenceStandingRun(vmID)
	defer m.WakeStandingGrants()
	defer m.recheckShares()
	if hook := m.vmReleaseHook(); hook != nil {
		// cross-node bridges this node hosts for the VM end with it
		hook(ctx, vmID)
	}
	for _, l := range m.leasesWhere(func(l *lease) bool { return l.vmID == vmID }) {
		m.release(l, "vm stopped")
	}
	for _, xl := range m.crossWhere(func(x *crossLease) bool { return x.vmID == vmID }) {
		m.releaseCross(ctx, xl, "vm stopped")
	}
}

// ReleaseJob implements domain.RemoteDeviceManager.
func (m *Manager) ReleaseJob(ctx context.Context, jobID string) {
	if jobID == "" {
		return
	}
	for _, l := range m.leasesWhere(func(l *lease) bool { return l.jobID == jobID }) {
		m.release(l, "job ended")
	}
	for _, xl := range m.crossWhere(func(x *crossLease) bool { return x.jobID == jobID }) {
		m.releaseCross(ctx, xl, "job ended")
	}
}

func (m *Manager) envWhere(match func(*lease) bool, xmatch func(*crossLease) bool) map[string]string {
	ls := m.leasesWhere(match)
	xls := m.crossWhere(xmatch)
	if len(ls) == 0 && len(xls) == 0 {
		return nil
	}
	env := make(map[string]string, len(ls)+len(xls))
	// A lease the VM asked for wins over an advertised device of the kind.
	sort.SliceStable(ls, func(i, j int) bool { return ls[i].shared && !ls[j].shared })
	for _, l := range ls {
		env[domain.RemoteDeviceEnvKey(l.dev.kind)] = l.endpoint
	}
	for _, xl := range xls {
		env[domain.RemoteDeviceEnvKey(xl.kind)] = xl.endpoint
	}
	return env
}

// EnvForVM implements domain.RemoteDeviceManager.
func (m *Manager) EnvForVM(vmID string) map[string]string {
	if vmID == "" {
		return nil
	}
	return m.envWhere(func(l *lease) bool { return l.vmID == vmID }, func(x *crossLease) bool { return x.vmID == vmID })
}

// EnvForJob implements domain.RemoteDeviceManager.
func (m *Manager) EnvForJob(jobID string) map[string]string {
	if jobID == "" {
		return nil
	}
	return m.envWhere(func(l *lease) bool { return l.jobID == jobID }, func(x *crossLease) bool { return x.jobID == jobID })
}

// OnClose registers fn to run when the manager closes.
func (m *Manager) OnClose(fn func()) {
	m.mu.Lock()
	m.onClose = append(m.onClose, fn)
	m.mu.Unlock()
}

// Close ends every tunnel and lease.
func (m *Manager) Close() {
	m.stopStanding()
	m.mu.Lock()
	for _, fn := range m.onClose {
		fn()
	}
	m.onClose = nil
	tuns := make([]*tunnel, 0, len(m.conns))
	for t := range m.conns {
		tuns = append(tuns, t)
	}
	m.mu.Unlock()
	for _, t := range tuns {
		t.shutdown("server shutting down")
	}
	for _, l := range m.leasesWhere(func(*lease) bool { return true }) {
		m.release(l, "server shutting down")
	}
	for _, xl := range m.crossWhere(func(*crossLease) bool { return true }) {
		m.releaseCross(context.Background(), xl, "server shutting down")
	}
	m.closeShares()
}

// ActiveLease returns the ID and generation of device id's current lease, or
// empty and zero when it holds none (or is not connected here).
func (m *Manager) ActiveLease(id string) (string, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok || d.lease == nil || d.lease.closed {
		return "", 0
	}
	return d.lease.leaseID(), d.lease.generation
}

// SetEndpointWriter makes w publish the endpoints of this node's committed
// leases on its own VMs, and is told of every grant, extension and end.
func (m *Manager) SetEndpointWriter(w *EndpointWriter) {
	m.mu.Lock()
	m.epw = w
	m.mu.Unlock()
	if w != nil {
		w.AddSource(m.vmEndpoints)
		w.AddRunBinder(m.BindVMInstance)
	}
}

// BindVMInstance binds the local leases on vmID that have no VM run yet
// (taken before the VM started) to the run instanceID, so every later
// callback of theirs names that run. Leases end when a VM stops, so such a
// lease always belongs to the VM's next run.
func (m *Manager) BindVMInstance(vmID, instanceID string) {
	if vmID == "" || instanceID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.leases {
		if !l.closed && l.remote == nil && l.vmID == vmID && l.vmInstance == "" {
			l.vmInstance = instanceID
		}
	}
}

func (m *Manager) endpointWriter() *EndpointWriter {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epw
}

// notifyEndpoints republishes the snapshot of l's VM, if l is a lease on a VM
// this node runs. It reports whether the VM's live run now has l's endpoint, or
// keeps no snapshot that could have it. m.mu must not be held.
func (m *Manager) notifyEndpoints(l *lease) bool {
	m.mu.Lock()
	w, vmID, inst, local := m.epw, l.vmID, l.vmInstance, l.remote == nil
	m.mu.Unlock()
	if vmID == "" || !local || inst == "" {
		return false
	}
	if w.LiveInstance(vmID) == "" {
		return true
	}
	return w.Notify(vmID, inst)
}

// vmEndpoints is the EndpointSource of committed local leases on a VM run.
// Leases granted before the run began are bound to it by BindVMInstance.
func (m *Manager) vmEndpoints(vmID, instanceID string) []*nexusv1.RemoteDeviceEndpoint {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*nexusv1.RemoteDeviceEndpoint
	for _, l := range m.leases {
		if l.closed || l.remote != nil || l.vmID != vmID || l.endpoint == "" || l.vmInstance != instanceID {
			continue
		}
		out = append(out, endpointView(l.id, l.dev.kind, l.endpoint, l.expiresAt, l.untilRevoked))
	}
	return out
}
