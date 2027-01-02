// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Modes of the per-VM runtime directory and its snapshot: readable by every
// user inside the VM (the runner and the tools run as different users).
const (
	endpointDirMode  os.FileMode = 0o755
	endpointFileMode os.FileMode = 0o644
)

// ErrStaleVMInstance reports an endpoint callback for a VM run that is no
// longer the VM's live run (or a VM with no prepared run).
var ErrStaleVMInstance = errors.New("stale vm run instance")

// EndpointSource returns the committed active remote-device endpoints a
// source holds for one VM run.
type EndpointSource func(vmID, instanceID string) []*nexusv1.RemoteDeviceEndpoint

// EndpointWriter is the sole writer of every VM's endpoint snapshot
// (<root>/<vm id>/remote-devices/endpoints.json, mounted read-only into the
// VM at /run/nexus/remote-devices). It serializes updates per VM, rejects
// callbacks of an older VM run, and on every change atomically replaces the
// snapshot with the full active set at the next revision.
//
// The snapshot is discovery only: leases are enforced by their listeners
// and firewall rules, which close independently of it.
type EndpointWriter struct {
	root string
	log  *slog.Logger

	mu      sync.Mutex
	runs    map[string]*endpointRun // by vm id
	sources []EndpointSource
	binders []RunBinder
}

// RunBinder binds the leases a source holds for vmID without a VM run (taken
// before the VM started, at create) to the run instanceID that just began.
type RunBinder func(vmID, instanceID string)

type endpointRun struct {
	mu       sync.Mutex
	vmID     string
	instance string
	dir      string
	revision uint64
	last     string          // the published endpoint set, for change detection
	issued   map[string]bool // every endpoint published in this run
	gone     bool
}

// NewEndpointWriter returns an EndpointWriter keeping its directories under
// root (the daemon uses <state dir>/vm-runtime).
func NewEndpointWriter(root string, log *slog.Logger) *EndpointWriter {
	if log == nil {
		log = slog.Default()
	}
	return &EndpointWriter{root: root, log: log, runs: map[string]*endpointRun{}}
}

// AddSource adds a source of endpoints. Sources must not call the writer
// while holding locks the writer's callers hold.
func (w *EndpointWriter) AddSource(src EndpointSource) {
	w.mu.Lock()
	w.sources = append(w.sources, src)
	w.mu.Unlock()
}

// AddRunBinder adds a binder Prepare calls once a new run is live, before
// it publishes the run's first active set.
func (w *EndpointWriter) AddRunBinder(b RunBinder) {
	w.mu.Lock()
	w.binders = append(w.binders, b)
	w.mu.Unlock()
}

// Dir returns the host directory of vmID's snapshot.
func (w *EndpointWriter) Dir(vmID string) string {
	return filepath.Join(w.root, vmID, "remote-devices")
}

// Prepare starts a new run of vmID: it creates the VM's runtime directory and
// writes an empty snapshot at revision 1, then publishes any endpoint the VM
// already holds (leases taken at create) at the next revision. It returns the
// directory to mount. Callbacks of earlier runs are rejected from now on.
func (w *EndpointWriter) Prepare(vmID, instanceID string) (string, error) {
	if vmID == "" || instanceID == "" || strings.ContainsAny(vmID, `/\`) || vmID == "." || vmID == ".." {
		return "", fmt.Errorf("remote device endpoints: invalid vm %q or instance %q: %w", vmID, instanceID, domain.ErrValidation)
	}
	run := &endpointRun{vmID: vmID, instance: instanceID, dir: w.Dir(vmID), issued: map[string]bool{}}
	// Held from before the run is visible, so no callback sees it before
	// its first snapshot.
	run.mu.Lock()
	w.mu.Lock()
	old := w.runs[vmID]
	w.runs[vmID] = run
	w.mu.Unlock()
	if old != nil {
		// Waits out a write of the old run in progress.
		old.mu.Lock()
		old.gone = true
		old.mu.Unlock()
	}
	err := func() error {
		if err := os.MkdirAll(run.dir, endpointDirMode); err != nil {
			return err
		}
		// MkdirAll leaves an existing directory's mode and is subject to
		// the umask.
		for _, d := range []string{filepath.Dir(run.dir), run.dir} {
			if err := os.Chmod(d, endpointDirMode); err != nil {
				return err
			}
		}
		_ = os.Remove(filepath.Join(run.dir, domain.RemoteDeviceEndpointsFile+".tmp"))
		return run.writeLocked(1, nil)
	}()
	if err != nil {
		run.gone = true
		run.mu.Unlock()
		w.mu.Lock()
		if w.runs[vmID] == run {
			delete(w.runs, vmID)
		}
		w.mu.Unlock()
		return "", fmt.Errorf("remote device endpoints for vm %s: %w", vmID, err)
	}
	run.mu.Unlock()
	w.mu.Lock()
	binders := append([]RunBinder(nil), w.binders...)
	w.mu.Unlock()
	for _, b := range binders {
		b(vmID, instanceID)
	}
	if err := w.Refresh(vmID, instanceID); err != nil {
		w.log.Warn("remote device endpoints not published", "vm", vmID, "err", err)
	}
	return run.dir, nil
}

// Resume takes over the run of vmID that outlived a daemon restart. When the
// snapshot on disk belongs to instanceID, revisions continue from it (they
// never go back within a run) and the active set is republished; otherwise
// the run starts over as Prepare does.
func (w *EndpointWriter) Resume(vmID, instanceID string) error {
	if vmID == "" || instanceID == "" || strings.ContainsAny(vmID, `/\`) || vmID == "." || vmID == ".." {
		return fmt.Errorf("remote device endpoints: invalid vm %q or instance %q: %w", vmID, instanceID, domain.ErrValidation)
	}
	dir := w.Dir(vmID)
	var prev nexusv1.RemoteDeviceEndpointSnapshot
	b, err := os.ReadFile(filepath.Join(dir, domain.RemoteDeviceEndpointsFile))
	if err != nil || wire.Unmarshal(b, &prev) != nil || prev.GetVmInstanceId() != instanceID || prev.GetRevision() == 0 {
		_, err := w.Prepare(vmID, instanceID)
		return err
	}
	run := &endpointRun{vmID: vmID, instance: instanceID, dir: dir, revision: prev.GetRevision(), issued: map[string]bool{}}
	eps := prev.GetEndpoints()
	sort.Slice(eps, func(i, j int) bool { return eps[i].GetLeaseId() < eps[j].GetLeaseId() })
	run.last = endpointsKey(eps)
	for _, ep := range eps {
		run.issued[ep.GetEndpoint()] = true
	}
	w.mu.Lock()
	old := w.runs[vmID]
	w.runs[vmID] = run
	w.mu.Unlock()
	if old != nil {
		old.mu.Lock()
		old.gone = true
		old.mu.Unlock()
	}
	return w.Refresh(vmID, instanceID)
}

// Remove ends vmID's run and deletes its runtime directory. Later callbacks
// for the VM are rejected until the next Prepare.
func (w *EndpointWriter) Remove(vmID string) {
	if vmID == "" || strings.ContainsAny(vmID, `/\`) || vmID == "." || vmID == ".." {
		return
	}
	w.mu.Lock()
	run := w.runs[vmID]
	delete(w.runs, vmID)
	w.mu.Unlock()
	if run != nil {
		run.mu.Lock()
		run.gone = true
		run.mu.Unlock()
	}
	if err := os.RemoveAll(filepath.Join(w.root, vmID)); err != nil {
		w.log.Warn("remote device runtime directory not removed", "vm", vmID, "err", err)
	}
}

// run returns vmID's live run if instanceID names it. An empty instanceID
// names no run: every callback must carry the run it is for.
func (w *EndpointWriter) run(vmID, instanceID string) (*endpointRun, []EndpointSource, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	run := w.runs[vmID]
	if run == nil || instanceID == "" || instanceID != run.instance {
		return nil, nil, fmt.Errorf("vm %s run %q: %w", vmID, instanceID, ErrStaleVMInstance)
	}
	return run, append([]EndpointSource(nil), w.sources...), nil
}

// LiveInstance returns the instance of vmID's live run, or "" when none is
// prepared.
func (w *EndpointWriter) LiveInstance(vmID string) string {
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if run := w.runs[vmID]; run != nil {
		return run.instance
	}
	return ""
}

// Refresh republishes vmID's snapshot from the sources if its active set
// changed. A callback naming another run than the live one, or no run, is
// rejected with ErrStaleVMInstance.
//
// A callback carries no state of its own: the snapshot is rebuilt from the
// sources' current committed leases, so a delayed callback of a lease that
// ended (even of the same run) can never bring it back or overwrite a
// replacement lease.
func (w *EndpointWriter) Refresh(vmID, instanceID string) error {
	if vmID == "" {
		return nil
	}
	run, sources, err := w.run(vmID, instanceID)
	if err != nil {
		return err
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if run.gone {
		return fmt.Errorf("vm %s run %q: %w", vmID, run.instance, ErrStaleVMInstance)
	}
	var eps []*nexusv1.RemoteDeviceEndpoint
	for _, src := range sources {
		eps = append(eps, src(vmID, run.instance)...)
	}
	sort.Slice(eps, func(i, j int) bool { return eps[i].GetLeaseId() < eps[j].GetLeaseId() })
	// Issued before the write is tried: even if it fails, the endpoints are
	// never given to another lease of this run.
	for _, ep := range eps {
		run.issued[ep.GetEndpoint()] = true
	}
	key := endpointsKey(eps)
	if key == run.last {
		return nil
	}
	if err := run.writeLocked(run.revision+1, eps); err != nil {
		return fmt.Errorf("remote device endpoints for vm %s: %w", vmID, err)
	}
	run.last = key
	return nil
}

// Notify is Refresh for callbacks: stale callbacks are dropped, failures
// logged. It reports whether the snapshot is up to date.
func (w *EndpointWriter) Notify(vmID, instanceID string) bool {
	if w == nil || vmID == "" {
		return false
	}
	err := w.Refresh(vmID, instanceID)
	if err != nil && !errors.Is(err, ErrStaleVMInstance) {
		w.log.Warn("remote device endpoints not published", "vm", vmID, "err", err)
	}
	return err == nil
}

// MarkIssued records that endpoint was bound for a lease of vmID's run
// instanceID, so it is never given to another lease of that run, even when
// the lease never commits or its snapshot is never written. It is a no-op
// for a run that is not live.
func (w *EndpointWriter) MarkIssued(vmID, instanceID, endpoint string) {
	if w == nil || vmID == "" || endpoint == "" {
		return
	}
	run, _, err := w.run(vmID, instanceID)
	if err != nil {
		return
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if !run.gone {
		run.issued[endpoint] = true
	}
}

// Issued reports whether endpoint was bound or published for vmID's live run
// instanceID. Within one run an endpoint is never given to another lease.
func (w *EndpointWriter) Issued(vmID, instanceID, endpoint string) bool {
	if w == nil || vmID == "" {
		return false
	}
	run, _, err := w.run(vmID, instanceID)
	if err != nil {
		return false
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	return !run.gone && run.issued[endpoint]
}

// Revision returns the revision last written for vmID's live run, or 0.
func (w *EndpointWriter) Revision(vmID string) uint64 {
	run, _, err := w.run(vmID, w.LiveInstance(vmID))
	if err != nil {
		return 0
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	return run.revision
}

func endpointsKey(eps []*nexusv1.RemoteDeviceEndpoint) string {
	var b strings.Builder
	for _, ep := range eps {
		fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%s\x01", ep.GetLeaseId(), ep.GetKind(), ep.GetEndpoint(), ep.GetExpiresAt())
	}
	return b.String()
}

// writeLocked atomically replaces the snapshot file: temp file in the same
// directory, fsync, rename. run.mu must be held.
func (r *endpointRun) writeLocked(revision uint64, eps []*nexusv1.RemoteDeviceEndpoint) error {
	b, err := wire.Marshal(&nexusv1.RemoteDeviceEndpointSnapshot{VmInstanceId: r.instance, Revision: revision, Endpoints: eps})
	if err != nil {
		return err
	}
	final := filepath.Join(r.dir, domain.RemoteDeviceEndpointsFile)
	tmp := final + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, endpointFileMode)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(endpointFileMode); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(r.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	r.revision = revision
	return nil
}

// endpointView is the snapshot entry of one lease.
func endpointView(leaseID, kind, endpoint string, expiresAt *time.Time, untilRevoked bool) *nexusv1.RemoteDeviceEndpoint {
	ep := &nexusv1.RemoteDeviceEndpoint{LeaseId: leaseID, Kind: strings.ToLower(kind), Endpoint: endpoint}
	if expiresAt != nil && !expiresAt.IsZero() {
		ep.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	} else if untilRevoked {
		ep.UntilRevoked = true
	}
	return ep
}

// maxListenAttempts caps how often a lease listener is rebound to avoid an
// endpoint already published to the VM run.
const maxListenAttempts = 16

// listenFresh binds a listener on host port 0 whose endpoint issued does not
// report as already published. Rejected listeners stay bound until a fresh
// one is found, so the kernel never hands the same port back.
func listenFresh(listen func(network, addr string) (net.Listener, error), host string, issued func(endpoint string) bool) (net.Listener, error) {
	var rejected []net.Listener
	defer func() {
		for _, ln := range rejected {
			_ = ln.Close()
		}
	}()
	for range maxListenAttempts {
		ln, err := listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			return nil, err
		}
		port := 0
		if a, ok := ln.Addr().(*net.TCPAddr); ok {
			port = a.Port
		}
		if issued == nil || !issued(net.JoinHostPort(host, strconv.Itoa(port))) {
			return ln, nil
		}
		rejected = append(rejected, ln)
	}
	return nil, fmt.Errorf("no fresh port after %d attempts", maxListenAttempts)
}
