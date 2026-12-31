// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Errors of the VM-host side of a cross-node remote device bridge. The HTTP
// layer maps them to RemoteDevicePeerErrorCode values.
var (
	ErrBridgeUnauthorizedPeer  = errors.New("bridge call not from the pinned peer")
	ErrBridgeStaleGeneration   = errors.New("stale lease generation")
	ErrBridgeVMInstance        = errors.New("vm instance mismatch")
	ErrBridgeLeaseNotFound     = errors.New("bridge lease not found")
	ErrBridgeConfirmRefused    = errors.New("device node did not confirm the lease")
	ErrBridgeVMNotFound        = errors.New("vm not found or not running")
	ErrBridgeValidation        = errors.New("invalid bridge request")
	ErrBridgeInvalidToken      = errors.New("invalid bridge token")
	ErrBridgeExpired           = errors.New("bridge lease expired")
	defaultBridgeConfirmBudget = 10 * time.Second
)

// BridgeVM is a live VM as the VM host sees it now.
type BridgeVM struct {
	ID         string
	InstanceID string
	IP         string
	Gateway    string
	Owner      string
	// RunsAs is the identity that runs inside the VM, if known.
	RunsAs string
	// CallerSubject is, for a prepared VM run, the authenticated caller
	// that created it (empty when the create named none).
	CallerSubject string
}

// BridgeSpec identifies one cross-node bridge: a lease on the device node
// (DeviceNodeID) bound to one live VM instance on this node.
type BridgeSpec struct {
	LeaseID      string
	Generation   uint64
	DeviceID     string
	DeviceNodeID string
	VMID         string
	VMInstanceID string
	BridgeToken  string
	ExpiresAt    time.Time
	// UntilRevoked: the lease has no deadline (ExpiresAt is zero) by the
	// lender's explicit choice, so no expiry timer is armed.
	UntilRevoked bool
	// DeviceKind is the device's kind ("adb"), published to the VM.
	DeviceKind string
	// Shared: a standing-grant binding this node asked for. Several VMs
	// here may have one on the same device; its node serializes their use.
	Shared bool
}

// bindingKey is what at most one bridge is bound for: the device, or for a
// shared binding the device on one VM.
func (s BridgeSpec) bindingKey() string {
	k := fenceKey(s.DeviceNodeID, s.DeviceID)
	if s.Shared {
		k += "\x00" + s.VMID
	}
	return k
}

func (s BridgeSpec) sameBinding(o BridgeSpec) bool {
	return s.LeaseID == o.LeaseID && s.Generation == o.Generation && s.DeviceID == o.DeviceID &&
		s.DeviceNodeID == o.DeviceNodeID && s.VMID == o.VMID && s.VMInstanceID == o.VMInstanceID &&
		subtle.ConstantTimeCompare([]byte(s.BridgeToken), []byte(o.BridgeToken)) == 1
}

// BridgeHostOptions configures a BridgeHost.
type BridgeHostOptions struct {
	Listen   func(network, addr string) (net.Listener, error)
	Firewall domain.RemoteDeviceFirewall
	Now      func() time.Time
	Log      *slog.Logger
	// FencePath persists the per-(device node, device) generation fences so a
	// replayed create never binds after a restart. Empty keeps them in memory.
	FencePath string
	// LiveVM resolves a VM to its live running instance.
	LiveVM func(ctx context.Context, vmID string) (BridgeVM, error)
	// Confirm asks the device node whether the lease is still the pending or
	// active reservation for spec. It is called before every new bind.
	Confirm func(ctx context.Context, spec BridgeSpec) (active bool, expiresAt time.Time, err error)
	// ConfirmCommitted asks the device node whether it durably committed
	// the lease of spec: true only when the answer is active AND committed
	// (active alone proves a reservation, not a commit).
	ConfirmCommitted func(ctx context.Context, spec BridgeSpec) (committed bool, err error)
	// OpenStream opens a lease-bound stream to the device node.
	OpenStream func(ctx context.Context, spec BridgeSpec) (io.ReadWriteCloser, error)
	// NotifyEnded tells the device node, best effort, that this node tore the
	// bridge down on its own (expiry, VM stop).
	NotifyEnded func(ctx context.Context, spec BridgeSpec, reason string)
}

// BridgeHost is the VM-host half of cross-node remote device leases. It binds
// a listener on the VM's CNI gateway, checks every accepted socket against the
// live VM, and tears everything down on its own on expiry or VM release even
// when the device node is unreachable.
type BridgeHost struct {
	opts BridgeHostOptions

	mu       sync.Mutex
	bridges  map[string]*hostBridge // by lease id
	fences   map[string]uint64      // device node + device -> highest generation seen
	creating map[string]bool        // fence keys with a create in flight
	// deleted holds durable DELETE fences: a DELETE for a lease that is not
	// (or no longer) bound records its exact tuple here, so a create that
	// arrives later for that tuple never binds. Keyed by deleteKey.
	deleted map[string]deleteFence
	// inflight tracks creates in flight by deleteKey; the channel closes when
	// the create returned (bound, or rolled back and joined), so a DELETE for
	// that tuple waits for it before answering 204.
	inflight map[string]chan struct{}
	epw      *EndpointWriter
	// prepared holds VM runs being created, by VM id, and job attempts
	// being started, by JobBridgeKey(job id).
	prepared map[string]*preparedVM
	// activeJobs holds started job attempts, by JobBridgeKey(job id). A
	// job attempt is never a live VM: it is reachable only from here.
	activeJobs map[string]BridgeVM
	// standing holds the standing-grant attaches this node is asking for.
	standing map[StandingAttach]int
	onEnded  func(leaseID string)
}

// deleteFence is a persisted DELETE fence. Node B does not need to know the
// device id: the fence is keyed by the authenticated peer and the path lease
// id, and records the generation and VM instance the DELETE named.
type deleteFence struct {
	Peer         string `json:"peer"`
	LeaseID      string `json:"lease_id"`
	Generation   uint64 `json:"generation"`
	VMID         string `json:"vm_id"`
	VMInstanceID string `json:"vm_instance_id"`
	At           int64  `json:"at_unix_ms"`
}

// deleteFenceRetention bounds how long a DELETE fence is kept. A create for
// that lease delayed longer than this would also have to pass the device
// node's confirm, which refuses a lease it already ended.
const deleteFenceRetention = 7 * 24 * time.Hour

func deleteKey(peer, leaseID string) string { return peer + "\x00" + leaseID }

// createPeer is the peer a create's DELETE fence is keyed by.
func createPeer(spec BridgeSpec, transportPeer string) string {
	if transportPeer != "" {
		return transportPeer
	}
	return spec.DeviceNodeID
}

type hostBridge struct {
	spec     BridgeSpec
	vm       BridgeVM
	endpoint string
	ln       net.Listener
	fwd      *domain.RemoteDeviceForward
	timer    *time.Timer
	conns    map[net.Conn]struct{}
	// wg tracks the accept loop and every socket goroutine, so a verified
	// DELETE can join them before it answers 204.
	wg     sync.WaitGroup
	closed bool
	// committed: the device node committed the lease (its first PATCH after
	// the bind). Only committed bridges are published to the VM.
	committed bool
	// createTime: bound to a prepared (not yet running) VM for a create-time
	// attach. Its sockets are refused until the device node's commit is
	// learned (MarkAttachCommitted, never a PATCH) and the VM is activated.
	createTime      bool
	attachCommitted bool
}

// preparedVM is a VM run being created on this node: short-lived, usable
// only for create-time attaches (never for interactive hot-lend, which
// resolves running VMs only), dropped on expiry, cancel or activation.
type preparedVM struct {
	vm        BridgeVM
	expiresAt time.Time
	timer     *time.Timer
}

// NewBridgeHost returns a BridgeHost. It loads persisted fences.
func NewBridgeHost(opts BridgeHostOptions) (*BridgeHost, error) {
	if opts.Listen == nil {
		opts.Listen = net.Listen
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	h := &BridgeHost{opts: opts, bridges: map[string]*hostBridge{}, fences: map[string]uint64{}, creating: map[string]bool{}, deleted: map[string]deleteFence{}, inflight: map[string]chan struct{}{}, prepared: map[string]*preparedVM{}, activeJobs: map[string]BridgeVM{}, standing: map[StandingAttach]int{}}
	if opts.FencePath != "" {
		b, err := os.ReadFile(opts.FencePath)
		switch {
		case err == nil:
			if err := json.Unmarshal(b, &h.fences); err != nil {
				return nil, fmt.Errorf("remote device bridge fences: %w", err)
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("remote device bridge fences: %w", err)
		}
		b, err = os.ReadFile(h.deletedPath())
		switch {
		case err == nil:
			var list []deleteFence
			if err := json.Unmarshal(b, &list); err != nil {
				return nil, fmt.Errorf("remote device bridge delete fences: %w", err)
			}
			for _, d := range list {
				h.deleted[deleteKey(d.Peer, d.LeaseID)] = d
			}
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("remote device bridge delete fences: %w", err)
		}
	}
	return h, nil
}

func (h *BridgeHost) deletedPath() string {
	if h.opts.FencePath == "" {
		return ""
	}
	return strings.TrimSuffix(h.opts.FencePath, ".json") + "-deleted.json"
}

// saveDeletedLocked persists the DELETE fences atomically, pruning expired
// ones. h.mu must be held.
func (h *BridgeHost) saveDeletedLocked() error {
	cutoff := h.opts.Now().Add(-deleteFenceRetention).UnixMilli()
	list := make([]deleteFence, 0, len(h.deleted))
	for k, d := range h.deleted {
		if d.At < cutoff {
			delete(h.deleted, k)
			continue
		}
		list = append(list, d)
	}
	path := h.deletedPath()
	if path == "" {
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// deleteFencedLocked reports whether a DELETE fence refuses spec from
// transportPeer. h.mu must be held.
func (h *BridgeHost) deleteFencedLocked(spec BridgeSpec, transportPeer string) bool {
	peer := transportPeer
	if peer == "" {
		peer = spec.DeviceNodeID
	}
	d, ok := h.deleted[deleteKey(peer, spec.LeaseID)]
	return ok && spec.Generation <= d.Generation
}

func fenceKey(node, device string) string { return node + "\x00" + device }

// saveFencesLocked persists the fences atomically. h.mu must be held.
func (h *BridgeHost) saveFencesLocked() error {
	if h.opts.FencePath == "" {
		return nil
	}
	b, err := json.Marshal(h.fences)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.opts.FencePath), 0o700); err != nil {
		return err
	}
	tmp := h.opts.FencePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.opts.FencePath)
}

// Create binds a bridge for spec. transportPeer is the authenticated peer the
// call came from ("" when the transport names none); it must be the device
// node. A duplicate create is idempotent only for an identical live binding.
func (h *BridgeHost) Create(ctx context.Context, spec BridgeSpec, transportPeer string) (string, error) {
	if spec.LeaseID == "" || spec.Generation == 0 || spec.DeviceID == "" || spec.DeviceNodeID == "" ||
		spec.VMID == "" || spec.VMInstanceID == "" || spec.BridgeToken == "" {
		return "", ErrBridgeValidation
	}
	if transportPeer != "" && transportPeer != spec.DeviceNodeID {
		return "", ErrBridgeUnauthorizedPeer
	}
	if !spec.ExpiresAt.IsZero() && !spec.ExpiresAt.After(h.opts.Now()) {
		return "", ErrBridgeExpired
	}
	key := spec.bindingKey()
	// A shared bridge has no generation fence: those of other VMs overtake
	// it. It is bound only while this node asks for it, the device node
	// confirms that very lease, and no DELETE named it.
	stale := func() bool {
		return (!spec.Shared && spec.Generation <= h.fences[key]) || h.deleteFencedLocked(spec, transportPeer)
	}

	h.mu.Lock()
	if b, ok := h.bridges[spec.LeaseID]; ok && !b.closed {
		if b.spec.sameBinding(spec) {
			endpoint := b.endpoint
			h.mu.Unlock()
			// identical active binding: still require the VM instance to be live
			// (or the same prepared run)
			if vm, _, err := h.resolveVM(ctx, spec.VMID); err != nil || vm.InstanceID != spec.VMInstanceID {
				return "", ErrBridgeVMInstance
			}
			return endpoint, nil
		}
		if b.spec.DeviceNodeID != spec.DeviceNodeID {
			h.mu.Unlock()
			return "", ErrBridgeUnauthorizedPeer
		}
	}
	if stale() {
		h.mu.Unlock()
		return "", ErrBridgeStaleGeneration
	}
	if h.creating[key] {
		h.mu.Unlock()
		return "", fmt.Errorf("%w: another bridge create for this device is in flight", domain.ErrUnavailable)
	}
	h.creating[key] = true
	ikey := deleteKey(createPeer(spec, transportPeer), spec.LeaseID)
	done := make(chan struct{})
	h.inflight[ikey] = done
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.creating, key)
		if h.inflight[ikey] == done {
			delete(h.inflight, ikey)
		}
		h.mu.Unlock()
		close(done)
	}()

	vm, prepared, err := h.resolveVM(ctx, spec.VMID)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBridgeVMNotFound, err)
	}
	if vm.InstanceID != spec.VMInstanceID {
		return "", ErrBridgeVMInstance
	}
	if IsJobBridgeKey(spec.VMID) && (!prepared || h.opts.Firewall == nil) {
		// A job attempt is bridged only at create time, into the attempt's
		// own network namespace behind a per-lease firewall rule.
		return "", fmt.Errorf("%w: job attempt is not prepared for a create-time attach", ErrBridgeVMNotFound)
	}

	// Ask the device node before every new bind, so a delayed create it
	// already rolled back can never bind.
	if h.opts.Confirm == nil {
		return "", ErrBridgeConfirmRefused
	}
	cctx, cancel := context.WithTimeout(ctx, defaultBridgeConfirmBudget)
	active, exp, err := h.opts.Confirm(cctx, spec)
	cancel()
	if err != nil || !active {
		return "", fmt.Errorf("%w: %v", ErrBridgeConfirmRefused, err)
	}
	if !exp.IsZero() {
		if !exp.After(h.opts.Now()) {
			return "", ErrBridgeExpired
		}
		spec.ExpiresAt = exp
	}

	// Fence first: once this generation is seen, no older or equal create
	// may bind, even after this bridge is torn down.
	h.mu.Lock()
	if stale() {
		h.mu.Unlock()
		return "", ErrBridgeStaleGeneration
	}
	if !spec.Shared {
		h.fences[key] = spec.Generation
		if err := h.saveFencesLocked(); err != nil {
			h.mu.Unlock()
			return "", fmt.Errorf("%w: persist bridge fence: %w", domain.ErrUnavailable, err)
		}
	}
	var older []*hostBridge
	for _, b := range h.bridges {
		if !b.closed && b.spec.bindingKey() == key {
			older = append(older, b)
		}
	}
	h.mu.Unlock()
	for _, b := range older {
		h.teardown(b, "superseded by a newer lease generation", false)
	}

	var issued func(string) bool
	if w := h.endpointWriter(); w != nil && !IsJobBridgeKey(spec.VMID) {
		issued = func(ep string) bool { return w.Issued(spec.VMID, spec.VMInstanceID, ep) }
	}
	ln, err := listenFresh(h.opts.Listen, vm.Gateway, issued)
	if err != nil {
		return "", fmt.Errorf("%w: listen for remote device bridge: %w", domain.ErrUnavailable, err)
	}
	port := 0
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		port = a.Port
	}
	b := &hostBridge{spec: spec, vm: vm, endpoint: net.JoinHostPort(vm.Gateway, strconv.Itoa(port)), ln: ln, conns: map[net.Conn]struct{}{}, createTime: prepared}
	// Bound is issued: never handed to another lease of this run, even if
	// this bridge rolls back before its commit.
	if !IsJobBridgeKey(spec.VMID) {
		h.endpointWriter().MarkIssued(spec.VMID, spec.VMInstanceID, b.endpoint)
	}
	if h.opts.Firewall != nil {
		fwd := domain.RemoteDeviceForward{LeaseID: spec.LeaseID, SrcIP: vm.IP, DstIP: vm.Gateway, DstPort: port}
		if err := h.opts.Firewall.AllowRemoteDeviceForward(ctx, fwd); err != nil {
			_ = ln.Close()
			return "", fmt.Errorf("%w: remote device firewall: %w", domain.ErrUnavailable, err)
		}
		b.fwd = &fwd
	}

	h.mu.Lock()
	if h.deleteFencedLocked(spec, transportPeer) {
		// A DELETE overtook this create while it was binding: it never binds.
		h.bridges[spec.LeaseID] = b
		b.wg.Add(1)
		h.mu.Unlock()
		go h.acceptLoop(b)
		h.teardown(b, "deleted before the bind completed", false)
		b.wg.Wait()
		return "", ErrBridgeStaleGeneration
	}
	h.bridges[spec.LeaseID] = b
	h.armTimerLocked(b)
	b.wg.Add(1)
	h.mu.Unlock()
	go h.acceptLoop(b)
	// Not published yet: the bind precedes the device node's commit, which
	// arrives as Update.
	h.opts.Log.Info("remote device bridge bound", "lease", spec.LeaseID, "generation", spec.Generation, "device", spec.DeviceID, "vm", spec.VMID, "endpoint", b.endpoint)
	return b.endpoint, nil
}

// armTimerLocked (re)starts b's local expiry timer. h.mu must be held.
func (h *BridgeHost) armTimerLocked(b *hostBridge) {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	if b.spec.ExpiresAt.IsZero() {
		return
	}
	d := b.spec.ExpiresAt.Sub(h.opts.Now())
	if d < 0 {
		d = 0
	}
	b.timer = time.AfterFunc(d, func() { h.teardown(b, "lease expired", true) })
}

// lookupPinned finds the bridge for leaseID and checks the caller, generation
// and VM instance against it.
func (h *BridgeHost) lookupPinned(leaseID string, gen uint64, vmID, instance, transportPeer string) (*hostBridge, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.bridges[leaseID]
	if !ok || b.closed {
		return nil, ErrBridgeLeaseNotFound
	}
	if transportPeer != "" && transportPeer != b.spec.DeviceNodeID {
		return nil, ErrBridgeUnauthorizedPeer
	}
	if gen != b.spec.Generation {
		return nil, ErrBridgeStaleGeneration
	}
	if vmID == "" || instance == "" {
		return nil, ErrBridgeValidation
	}
	if vmID != b.spec.VMID || instance != b.spec.VMInstanceID {
		return nil, ErrBridgeVMInstance
	}
	return b, nil
}

// Update extends a bridge's local expiry. Only the stored device node may
// call it; the caller's live VM authorization is rechecked by the HTTP layer.
// The device node's first Update after the bind is its commit evidence: from
// then on the bridge is published to the VM.
func (h *BridgeHost) Update(ctx context.Context, leaseID string, gen uint64, vmID, instance string, expiresAt time.Time, transportPeer string) (BridgeSpec, error) {
	return h.UpdateDuration(ctx, leaseID, gen, vmID, instance, expiresAt, false, transportPeer)
}

// UpdateDuration is Update with an explicit until_revoked: true clears the
// deadline (expiresAt must then be zero) and arms no expiry timer; false
// with a deadline ends until_revoked; false without one keeps the duration.
func (h *BridgeHost) UpdateDuration(ctx context.Context, leaseID string, gen uint64, vmID, instance string, expiresAt time.Time, untilRevoked bool, transportPeer string) (BridgeSpec, error) {
	if untilRevoked && !expiresAt.IsZero() {
		return BridgeSpec{}, ErrBridgeValidation
	}
	b, err := h.lookupPinned(leaseID, gen, vmID, instance, transportPeer)
	if err != nil {
		return BridgeSpec{}, err
	}
	vm, _, err := h.resolveVM(ctx, b.spec.VMID)
	if err != nil || vm.InstanceID != b.spec.VMInstanceID {
		h.teardown(b, "vm instance changed", true)
		return BridgeSpec{}, ErrBridgeVMInstance
	}
	if !expiresAt.IsZero() && !expiresAt.After(h.opts.Now()) {
		return BridgeSpec{}, ErrBridgeExpired
	}
	h.mu.Lock()
	if b.closed {
		h.mu.Unlock()
		return BridgeSpec{}, ErrBridgeLeaseNotFound
	}
	switch {
	case untilRevoked:
		b.spec.ExpiresAt = time.Time{}
		b.spec.UntilRevoked = true
	case !expiresAt.IsZero():
		b.spec.ExpiresAt = expiresAt
		b.spec.UntilRevoked = false
	}
	// A PATCH extends a lease; for a create-time bind it never proves the
	// device node's commit (see MarkAttachCommitted).
	publish := !b.createTime || b.attachCommitted
	if publish {
		b.committed = true
	}
	h.armTimerLocked(b)
	spec := b.spec
	h.mu.Unlock()
	if publish {
		h.notifyEndpoints(spec)
	}
	return spec, nil
}

// Delete tears a bridge down on the device node's request and answers only
// once teardown is verified: it is serialized with Create, it durably fences
// the exact (peer, lease id, generation, VM instance) tuple so a create that
// arrives later (or is still in flight) never binds, and it joins every
// stream goroutine of the bridge before returning nil (204 No Content). It is
// idempotent: a repeated DELETE, or one that arrives before the create,
// returns nil too once the fence is persisted.
func (h *BridgeHost) Delete(ctx context.Context, leaseID string, gen uint64, vmID, instance, transportPeer, reason string) error {
	if leaseID == "" || gen == 0 || vmID == "" || instance == "" {
		return ErrBridgeValidation
	}
	h.mu.Lock()
	b, ok := h.bridges[leaseID]
	if ok && !b.closed {
		if transportPeer != "" && transportPeer != b.spec.DeviceNodeID {
			h.mu.Unlock()
			return ErrBridgeUnauthorizedPeer
		}
		if gen != b.spec.Generation {
			// Only the exact generation tears a live bridge down.
			h.mu.Unlock()
			return ErrBridgeStaleGeneration
		}
		if vmID != b.spec.VMID || instance != b.spec.VMInstanceID {
			h.mu.Unlock()
			return ErrBridgeVMInstance
		}
	} else {
		b = nil
	}
	peer := transportPeer
	if peer == "" && b != nil {
		peer = b.spec.DeviceNodeID
	}
	dk := deleteKey(peer, leaseID)
	prev, had := h.deleted[dk]
	if !had || gen >= prev.Generation {
		h.deleted[dk] = deleteFence{Peer: peer, LeaseID: leaseID, Generation: gen, VMID: vmID, VMInstanceID: instance, At: h.opts.Now().UnixMilli()}
		if err := h.saveDeletedLocked(); err != nil {
			if had {
				h.deleted[dk] = prev
			} else {
				delete(h.deleted, dk)
			}
			h.mu.Unlock()
			return fmt.Errorf("%w: persist bridge delete fence: %w", domain.ErrUnavailable, err)
		}
	}
	wait := h.inflight[dk]
	h.mu.Unlock()
	if b == nil {
		// A create for this tuple may be binding: it sees the fence before it
		// publishes, rolls back and joins its streams. Answer only after it
		// returned, so 204 means nothing is or will be bound.
		if wait != nil {
			select {
			case <-wait:
			case <-ctx.Done():
				return fmt.Errorf("%w: waiting for an in-flight bridge create: %w", domain.ErrUnavailable, ctx.Err())
			}
		}
		return nil
	}
	if reason == "" {
		reason = "lease ended on the device node"
	}
	h.teardown(b, reason, false)
	b.wg.Wait()
	return nil
}

// Get returns the bridge for leaseID, if bound.
func (h *BridgeHost) Get(leaseID string) (BridgeSpec, BridgeVM, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.bridges[leaseID]
	if !ok || b.closed {
		return BridgeSpec{}, BridgeVM{}, false
	}
	return b.spec, b.vm, true
}

// Active counts the bridges bound here and not torn down.
func (h *BridgeHost) Active() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, b := range h.bridges {
		if !b.closed {
			n++
		}
	}
	return n
}

// ReleaseVM tears down every bridge of vmID (VM stop, crash, delete) and
// tells the device nodes, best effort. It does not depend on them answering.
func (h *BridgeHost) ReleaseVM(_ context.Context, vmID string) {
	if vmID == "" {
		return
	}
	h.mu.Lock()
	var hit []*hostBridge
	for _, b := range h.bridges {
		if !b.closed && b.spec.VMID == vmID {
			hit = append(hit, b)
		}
	}
	h.mu.Unlock()
	for _, b := range hit {
		h.teardown(b, "vm stopped", true)
	}
}

// Close tears down every bridge without notifying device nodes.
func (h *BridgeHost) Close() {
	h.mu.Lock()
	all := make([]*hostBridge, 0, len(h.bridges))
	for _, b := range h.bridges {
		all = append(all, b)
	}
	h.mu.Unlock()
	for _, b := range all {
		h.teardown(b, "daemon shutting down", false)
	}
}

// teardown closes b's listener, sockets and timer and removes its firewall
// rule, once. notify tells the device node, best effort and asynchronously.
func (h *BridgeHost) teardown(b *hostBridge, reason string, notify bool) {
	h.mu.Lock()
	if b.closed {
		h.mu.Unlock()
		return
	}
	b.closed = true
	if cur, ok := h.bridges[b.spec.LeaseID]; ok && cur == b {
		delete(h.bridges, b.spec.LeaseID)
	}
	if b.timer != nil {
		b.timer.Stop()
	}
	onEnded := h.onEnded
	conns := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		conns = append(conns, c)
	}
	h.mu.Unlock()
	_ = b.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	if b.fwd != nil && h.opts.Firewall != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := h.opts.Firewall.RevokeRemoteDeviceForward(ctx, *b.fwd); err != nil {
			h.opts.Log.Warn("remote device bridge firewall rule not removed", "lease", b.spec.LeaseID, "err", err)
		}
		cancel()
	}
	h.notifyEndpoints(b.spec)
	if onEnded != nil {
		onEnded(b.spec.LeaseID)
	}
	h.opts.Log.Info("remote device bridge torn down", "lease", b.spec.LeaseID, "generation", b.spec.Generation, "reason", reason)
	if notify && h.opts.NotifyEnded != nil {
		spec := b.spec
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			h.opts.NotifyEnded(ctx, spec, reason)
		}()
	}
}

func (h *BridgeHost) acceptLoop(b *hostBridge) {
	defer b.wg.Done()
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			h.serveConn(b, c)
		}()
	}
}

// serveConn checks one accepted socket against the bridge's live VM before
// opening a peer stream: its source IP must be the VM's IP and the VM must
// still be the same instance. Anything else is closed immediately.
func (h *BridgeHost) serveConn(b *hostBridge, c net.Conn) {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil || !sameIP(host, b.vm.IP) {
		h.opts.Log.Warn("remote device bridge refused a socket from another address", "lease", b.spec.LeaseID, "remote", c.RemoteAddr().String())
		_ = c.Close()
		return
	}
	// Create-time binds: no stream before both the device node's commit and
	// the VM's activation. Refusing here is not a teardown.
	h.mu.Lock()
	gated := b.createTime && (!b.attachCommitted || h.prepared[b.spec.VMID] != nil)
	h.mu.Unlock()
	if gated {
		h.opts.Log.Warn("remote device bridge refused a socket before commit and activation", "lease", b.spec.LeaseID)
		_ = c.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultBridgeConfirmBudget)
	// A started job attempt resolves from this node's own attempt records,
	// never from the VMs.
	var vm BridgeVM
	if IsJobBridgeKey(b.spec.VMID) {
		vm, _, err = h.resolveVM(ctx, b.spec.VMID)
	} else {
		vm, err = h.opts.LiveVM(ctx, b.spec.VMID)
	}
	cancel()
	if err != nil || vm.InstanceID != b.spec.VMInstanceID || !sameIP(vm.IP, b.vm.IP) {
		_ = c.Close()
		if err == nil || errors.Is(err, ErrBridgeVMNotFound) {
			h.teardown(b, "vm instance changed", true)
		}
		return
	}
	h.mu.Lock()
	if b.closed {
		h.mu.Unlock()
		_ = c.Close()
		return
	}
	b.conns[c] = struct{}{}
	spec := b.spec
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(b.conns, c)
		h.mu.Unlock()
		_ = c.Close()
	}()
	if h.opts.OpenStream == nil {
		return
	}
	sctx, scancel := context.WithTimeout(context.Background(), defaultBridgeConfirmBudget)
	s, err := h.opts.OpenStream(sctx, spec)
	scancel()
	if err != nil {
		h.opts.Log.Warn("remote device bridge stream not opened", "lease", spec.LeaseID, "err", err)
		return
	}
	defer s.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(s, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, s); done <- struct{}{} }()
	<-done
}

func sameIP(a, b string) bool {
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	return ia != nil && ib != nil && ia.Equal(ib)
}

// SetEndpointWriter makes w publish the endpoints of the bridges bound on
// this node, and is told of every bind, update and teardown.
func (h *BridgeHost) SetEndpointWriter(w *EndpointWriter) {
	h.mu.Lock()
	h.epw = w
	h.mu.Unlock()
	if w != nil {
		w.AddSource(h.vmEndpoints)
	}
}

func (h *BridgeHost) endpointWriter() *EndpointWriter {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.epw
}

// notifyEndpoints republishes the snapshot of spec's VM run; a callback for
// an earlier run is dropped. h.mu must not be held.
func (h *BridgeHost) notifyEndpoints(spec BridgeSpec) {
	if IsJobBridgeKey(spec.VMID) {
		// A job attempt reads its endpoints from its environment.
		return
	}
	h.endpointWriter().Notify(spec.VMID, spec.VMInstanceID)
}

// vmEndpoints is the EndpointSource of committed bridges: only bridges this
// node bound and the device node then committed, never a create in flight or
// a bound bridge awaiting its commit.
func (h *BridgeHost) vmEndpoints(vmID, instanceID string) []*nexusv1.RemoteDeviceEndpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*nexusv1.RemoteDeviceEndpoint
	for _, b := range h.bridges {
		if b.closed || !b.committed || b.spec.VMID != vmID || b.spec.VMInstanceID != instanceID {
			continue
		}
		var exp *time.Time
		if !b.spec.ExpiresAt.IsZero() {
			e := b.spec.ExpiresAt
			exp = &e
		}
		out = append(out, endpointView(b.spec.LeaseID, b.spec.DeviceKind, b.endpoint, exp, b.spec.UntilRevoked))
	}
	return out
}

// VMInstanceID derives a live VM instance ID from the VM's ID and the start
// time of its current run, so every start, restart or recreate changes it.
func VMInstanceID(vmID string, startedAt time.Time) string {
	return domain.VMRunInstanceID(vmID, startedAt)
}

// resolveVM resolves vmID to the prepared run being created, if any, or to
// its live running instance. prepared reports the former.
func (h *BridgeHost) resolveVM(ctx context.Context, vmID string) (BridgeVM, bool, error) {
	h.mu.Lock()
	p := h.prepared[vmID]
	if p != nil && !p.expiresAt.After(h.opts.Now()) {
		p = nil
	}
	h.mu.Unlock()
	if p != nil {
		return p.vm, true, nil
	}
	if IsJobBridgeKey(vmID) {
		h.mu.Lock()
		j, ok := h.activeJobs[vmID]
		h.mu.Unlock()
		if !ok {
			return BridgeVM{}, false, ErrBridgeVMNotFound
		}
		return j, false, nil
	}
	if h.opts.LiveVM == nil {
		return BridgeVM{}, false, ErrBridgeVMNotFound
	}
	vm, err := h.opts.LiveVM(ctx, vmID)
	return vm, false, err
}

// PrepareVM registers a VM run that is being created on this node, so
// create-time attaches from device nodes can bind its bridges before it
// boots. The reservation is short-lived: once ttl passes without
// ActivateVM, it is dropped and every bridge bound to it is torn down and
// reported to its device node. The returned cancel does the same at once
// (failed create or boot); it is a no-op after activation.
//
// Interactive hot-lend never sees a prepared run: it resolves running VMs
// only.
func (h *BridgeHost) PrepareVM(vm BridgeVM, ttl time.Duration) (cancel func(reason string), err error) {
	if vm.ID == "" || vm.InstanceID == "" || vm.IP == "" || vm.Gateway == "" || ttl <= 0 {
		return nil, ErrBridgeValidation
	}
	h.mu.Lock()
	if old := h.prepared[vm.ID]; old != nil && old.vm.InstanceID != vm.InstanceID {
		h.mu.Unlock()
		h.dropPrepared(vm.ID, old.vm.InstanceID, "superseded by a newer run")
		h.mu.Lock()
	}
	p := &preparedVM{vm: vm, expiresAt: h.opts.Now().Add(ttl)}
	h.prepared[vm.ID] = p
	p.timer = time.AfterFunc(ttl, func() { h.dropPrepared(vm.ID, vm.InstanceID, "create-time reservation expired") })
	h.mu.Unlock()
	return func(reason string) { h.dropPrepared(vm.ID, vm.InstanceID, reason) }, nil
}

// PreparedVM returns the prepared VM run (vmID, instanceID) while it is
// still prepared and unexpired. Job attempts are never returned.
func (h *BridgeHost) PreparedVM(vmID, instanceID string) (BridgeVM, bool) {
	if vmID == "" || instanceID == "" || IsJobBridgeKey(vmID) {
		return BridgeVM{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.prepared[vmID]
	if p == nil || p.vm.InstanceID != instanceID || !p.expiresAt.After(h.opts.Now()) {
		return BridgeVM{}, false
	}
	return p.vm, true
}

// ActivateVM marks the prepared run (vmID, instanceID) as running: its
// bridges accept sockets once their commit is known too, and are checked
// against the live VM from now on. It reports whether the run was prepared.
func (h *BridgeHost) ActivateVM(vmID, instanceID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.prepared[vmID]
	if p == nil || p.vm.InstanceID != instanceID {
		return false
	}
	p.timer.Stop()
	delete(h.prepared, vmID)
	return true
}

// dropPrepared removes the prepared run (vmID, instanceID), if still
// prepared, and tears down every bridge bound to it, telling the device
// nodes.
func (h *BridgeHost) dropPrepared(vmID, instanceID, reason string) {
	h.mu.Lock()
	p := h.prepared[vmID]
	if p == nil || p.vm.InstanceID != instanceID {
		h.mu.Unlock()
		return
	}
	p.timer.Stop()
	delete(h.prepared, vmID)
	var hit []*hostBridge
	for _, b := range h.bridges {
		if !b.closed && b.spec.VMID == vmID && b.spec.VMInstanceID == instanceID {
			hit = append(hit, b)
		}
	}
	h.mu.Unlock()
	for _, b := range hit {
		h.teardown(b, reason, true)
	}
}

// MarkAttachCommitted records that the device node committed the
// create-time lease leaseID at generation gen (learned from a 200 attach,
// a request_id replay, or a confirm with committed=true; never a PATCH).
// It publishes the endpoint, so a prepared VM sees it in endpoints.json
// before it boots. It reports whether such a bridge is bound here.
func (h *BridgeHost) MarkAttachCommitted(leaseID string, gen uint64) bool {
	h.mu.Lock()
	b, ok := h.bridges[leaseID]
	if !ok || b.closed || b.spec.Generation != gen {
		h.mu.Unlock()
		return false
	}
	b.attachCommitted = true
	b.committed = true
	spec := b.spec
	h.mu.Unlock()
	h.notifyEndpoints(spec)
	return true
}

// EndLease tears down the bridge of leaseID, if bound here, and tells its
// device node, so the device node ends the lease. It is idempotent.
func (h *BridgeHost) EndLease(leaseID, reason string) {
	h.mu.Lock()
	b, ok := h.bridges[leaseID]
	h.mu.Unlock()
	if ok && !b.closed {
		h.teardown(b, reason, true)
	}
}

// PrepareVMRun implements domain.RemoteDeviceRunPreparer.
func (h *BridgeHost) PrepareVMRun(run domain.PreparedVMRun, ttl time.Duration) (func(reason string), error) {
	return h.PrepareVM(BridgeVM{ID: run.VMID, InstanceID: run.InstanceID, IP: run.IP, Gateway: run.Gateway, Owner: run.Owner, CallerSubject: run.CallerSubject}, ttl)
}

// ActivateVMRun implements domain.RemoteDeviceRunPreparer.
func (h *BridgeHost) ActivateVMRun(vmID, instanceID string) bool {
	return h.ActivateVM(vmID, instanceID)
}

var _ domain.RemoteDeviceRunPreparer = (*BridgeHost)(nil)

// RecoverAttachCommit reconciles a create-time attach whose /attach answer
// was lost: it finds the bridge the device node bound here for deviceID on
// the prepared run (vmID, instanceID) and asks the device node, over
// /confirm, whether it committed the lease. Only a confirm with
// committed=true marks the bridge committed; anything else tears it down
// and reports the device node so the lease ends. It returns the committed
// lease and generation.
func (h *BridgeHost) RecoverAttachCommit(ctx context.Context, deviceID, vmID, instanceID string) (string, uint64, error) {
	if deviceID == "" || vmID == "" || instanceID == "" {
		return "", 0, ErrBridgeValidation
	}
	h.mu.Lock()
	var b *hostBridge
	for _, c := range h.bridges {
		if !c.closed && c.createTime && c.spec.DeviceID == deviceID && c.spec.VMID == vmID && c.spec.VMInstanceID == instanceID {
			b = c
			break
		}
	}
	h.mu.Unlock()
	if b == nil {
		return "", 0, ErrBridgeLeaseNotFound
	}
	spec := b.spec
	committed := false
	var err error
	if h.opts.ConfirmCommitted == nil {
		err = ErrBridgeConfirmRefused
	} else {
		cctx, cancel := context.WithTimeout(ctx, defaultBridgeConfirmBudget)
		committed, err = h.opts.ConfirmCommitted(cctx, spec)
		cancel()
	}
	if err == nil && committed && h.MarkAttachCommitted(spec.LeaseID, spec.Generation) {
		return spec.LeaseID, spec.Generation, nil
	}
	h.teardown(b, "create-time attach not committed after a lost answer", true)
	if err == nil {
		err = ErrBridgeConfirmRefused
	}
	return "", 0, err
}

// StandingAttach is one device this node asks another node for, on the
// strength of the standing grant of the identity a running VM runs as.
type StandingAttach struct {
	DeviceNodeID string
	DeviceID     string
	VMID         string
	VMInstanceID string
	Principal    string
}

// ExpectStandingAttach records that this node is asking for a until done is
// called. Only meanwhile may the device node bind and commit its bridge
// without a caller who may use the VM.
func (h *BridgeHost) ExpectStandingAttach(a StandingAttach) (done func()) {
	h.mu.Lock()
	h.standing[a]++
	h.mu.Unlock()
	return sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.standing[a]--; h.standing[a] <= 0 {
			delete(h.standing, a)
		}
	})
}

// StandingAttachExpected reports whether this node is asking for exactly a.
func (h *BridgeHost) StandingAttachExpected(a StandingAttach) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.standing[a] > 0
}

// OnBridgeEnded sets fn to be told the lease ID of every bridge torn down.
func (h *BridgeHost) OnBridgeEnded(fn func(leaseID string)) {
	h.mu.Lock()
	h.onEnded = fn
	h.mu.Unlock()
}
