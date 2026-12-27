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
	// DeviceKind is the device's kind ("adb"), published to the VM.
	DeviceKind string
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
	epw      *EndpointWriter
}

type hostBridge struct {
	spec     BridgeSpec
	vm       BridgeVM
	endpoint string
	ln       net.Listener
	fwd      *domain.RemoteDeviceForward
	timer    *time.Timer
	conns    map[net.Conn]struct{}
	closed   bool
	// committed: the device node committed the lease (its first PATCH after
	// the bind). Only committed bridges are published to the VM.
	committed bool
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
	h := &BridgeHost{opts: opts, bridges: map[string]*hostBridge{}, fences: map[string]uint64{}, creating: map[string]bool{}}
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
	}
	return h, nil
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
	key := fenceKey(spec.DeviceNodeID, spec.DeviceID)

	h.mu.Lock()
	if b, ok := h.bridges[spec.LeaseID]; ok && !b.closed {
		if b.spec.sameBinding(spec) {
			endpoint := b.endpoint
			h.mu.Unlock()
			// identical active binding: still require the VM instance to be live
			if vm, err := h.opts.LiveVM(ctx, spec.VMID); err != nil || vm.InstanceID != spec.VMInstanceID {
				return "", ErrBridgeVMInstance
			}
			return endpoint, nil
		}
		if b.spec.DeviceNodeID != spec.DeviceNodeID {
			h.mu.Unlock()
			return "", ErrBridgeUnauthorizedPeer
		}
	}
	if spec.Generation <= h.fences[key] {
		h.mu.Unlock()
		return "", ErrBridgeStaleGeneration
	}
	if h.creating[key] {
		h.mu.Unlock()
		return "", fmt.Errorf("%w: another bridge create for this device is in flight", domain.ErrUnavailable)
	}
	h.creating[key] = true
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.creating, key)
		h.mu.Unlock()
	}()

	vm, err := h.opts.LiveVM(ctx, spec.VMID)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBridgeVMNotFound, err)
	}
	if vm.InstanceID != spec.VMInstanceID {
		return "", ErrBridgeVMInstance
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
	if spec.Generation <= h.fences[key] {
		h.mu.Unlock()
		return "", ErrBridgeStaleGeneration
	}
	h.fences[key] = spec.Generation
	if err := h.saveFencesLocked(); err != nil {
		h.mu.Unlock()
		return "", fmt.Errorf("%w: persist bridge fence: %w", domain.ErrUnavailable, err)
	}
	var older []*hostBridge
	for _, b := range h.bridges {
		if !b.closed && fenceKey(b.spec.DeviceNodeID, b.spec.DeviceID) == key {
			older = append(older, b)
		}
	}
	h.mu.Unlock()
	for _, b := range older {
		h.teardown(b, "superseded by a newer lease generation", false)
	}

	var issued func(string) bool
	if w := h.endpointWriter(); w != nil {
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
	b := &hostBridge{spec: spec, vm: vm, endpoint: net.JoinHostPort(vm.Gateway, strconv.Itoa(port)), ln: ln, conns: map[net.Conn]struct{}{}}
	// Bound is issued: never handed to another lease of this run, even if
	// this bridge rolls back before its commit.
	h.endpointWriter().MarkIssued(spec.VMID, spec.VMInstanceID, b.endpoint)
	if h.opts.Firewall != nil {
		fwd := domain.RemoteDeviceForward{LeaseID: spec.LeaseID, SrcIP: vm.IP, DstIP: vm.Gateway, DstPort: port}
		if err := h.opts.Firewall.AllowRemoteDeviceForward(ctx, fwd); err != nil {
			_ = ln.Close()
			return "", fmt.Errorf("%w: remote device firewall: %w", domain.ErrUnavailable, err)
		}
		b.fwd = &fwd
	}

	h.mu.Lock()
	h.bridges[spec.LeaseID] = b
	h.armTimerLocked(b)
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
	b, err := h.lookupPinned(leaseID, gen, vmID, instance, transportPeer)
	if err != nil {
		return BridgeSpec{}, err
	}
	vm, err := h.opts.LiveVM(ctx, b.spec.VMID)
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
	b.spec.ExpiresAt = expiresAt
	b.committed = true
	h.armTimerLocked(b)
	spec := b.spec
	h.mu.Unlock()
	h.notifyEndpoints(spec)
	return spec, nil
}

// Delete tears a bridge down on the device node's request (fenced).
func (h *BridgeHost) Delete(_ context.Context, leaseID string, gen uint64, vmID, instance, transportPeer, reason string) error {
	b, err := h.lookupPinned(leaseID, gen, vmID, instance, transportPeer)
	if err != nil {
		return err
	}
	if reason == "" {
		reason = "lease ended on the device node"
	}
	h.teardown(b, reason, false)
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
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		go h.serveConn(b, c)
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
	ctx, cancel := context.WithTimeout(context.Background(), defaultBridgeConfirmBudget)
	vm, err := h.opts.LiveVM(ctx, b.spec.VMID)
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
		out = append(out, endpointView(b.spec.LeaseID, b.spec.DeviceKind, b.endpoint, exp))
	}
	return out
}

// VMInstanceID derives a live VM instance ID from the VM's ID and the start
// time of its current run, so every start, restart or recreate changes it.
func VMInstanceID(vmID string, startedAt time.Time) string {
	return domain.VMRunInstanceID(vmID, startedAt)
}
