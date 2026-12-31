// SPDX-License-Identifier: Apache-2.0

// Package app contains application use-cases that orchestrate domain ports.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"
	"golang.org/x/sync/singleflight"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// VMServiceConfig holds configurable defaults for the VM service.
type VMServiceConfig struct {
	// CDIDirs holds the CDI spec directories; nil means the standard ones.
	CDIDirs            []string
	NodeID             string
	DefaultImage       string
	DefaultRuntime     string
	NetworkAutoMigrate bool
	DetachOnShutdown   bool
	Metrics            MetricsConfig
	HostShares         []domain.HostShare
	// DeniedHostPaths is the bootstrap denied_host_paths: host folders no
	// share may equal, lie under, or be an ancestor of (checked again at start).
	DeniedHostPaths []string
	// VMLogDir holds each VM's captured main-process output (<id>.log and
	// one rotated <id>.log.1). Empty disables log capture.
	VMLogDir string
	// VMLogMaxBytes caps each VM's active log file; 0 = DefaultVMLogMaxBytes.
	VMLogMaxBytes int64
	// DefaultStoppedTTLSec is the stopped TTL given to VMs that are reaped
	// (policy-bound, or with an idle timeout or max duration) and set none;
	// 0 = DefaultStoppedTTLSec, negative = none.
	DefaultStoppedTTLSec int
	// SpoolDir holds the files an export spools each image and drive stream
	// to; empty means os.TempDir. It should be on disk, not in memory.
	SpoolDir string
	// ImportMaxBytes caps the body of an archive import over the API;
	// 0 = DefaultImportMaxBytes, negative = no limit.
	ImportMaxBytes int64
	// RootCheck is how VM containers that run as root without an opt-in are
	// treated (the vm-root-check setting); empty = domain.RootCheckWarn.
	RootCheck domain.RootCheckMode
	// HostShareStartCheck is how a VM whose owner is no longer granted a
	// restricted host share it has is treated when its container starts or is
	// rebuilt (the host-share-start-check setting); empty = warn.
	HostShareStartCheck domain.HostShareStartCheckMode
	// DangerousDeviceAllow names host device paths (such as /dev/mem or a
	// raw disk) that may be defined despite the dangerous-device guard. It
	// comes from the bootstrap config only (devices-allow-dangerous).
	DangerousDeviceAllow []string
}

// rootCheck is the daemon's vm-root-check mode.
func (s *VMService) rootCheck() domain.RootCheckMode {
	if s.config.RootCheck == domain.RootCheckEnforce {
		return domain.RootCheckEnforce
	}
	return domain.RootCheckWarn
}

// rootPolicyDenied says whether a VM that asks for allow_root lacks it in the
// caller's policy limits. Only true in warn mode: enforce refuses it in
// reserveVM.
func rootPolicyDenied(pe domain.AppPolicy, allowRoot bool, limits domain.NexusPolicyLimits) bool {
	return pe.Bound() && allowRoot && !limits.AllowRoot
}

// containerUserOpts returns the create options that run vm's container as u,
// with the daemon's root check.
func (s *VMService) containerUserOpts(u domain.ContainerUser, vm *domain.VM, policyDenied bool) []domain.CreateOpt {
	return domain.ContainerUserOpts(u, vm, s.rootCheck(), policyDenied)
}

// DefaultImportMaxBytes caps an imported archive when ImportMaxBytes is unset.
const DefaultImportMaxBytes int64 = 1 << 40

// ImportMaxBytes is the largest archive body an import over the API accepts;
// 0 means no limit.
func (s *VMService) ImportMaxBytes() int64 {
	switch {
	case s.config.ImportMaxBytes < 0:
		return 0
	case s.config.ImportMaxBytes == 0:
		return DefaultImportMaxBytes
	}
	return s.config.ImportMaxBytes
}

// ClusterStateSyncer replicates VM, drive, and virtual network metadata into ClusterFSM across the cluster.
type ClusterStateSyncer interface {
	SyncVM(ctx context.Context, vm *domain.VM) error
	DeleteVM(ctx context.Context, id string) error
	SyncDrive(ctx context.Context, d *domain.Drive) error
	DeleteDrive(ctx context.Context, id string) error
	SyncNetwork(ctx context.Context, n *domain.VirtualNetwork) error
	DeleteNetwork(ctx context.Context, id string) error
}

// MetricsConfig controls in-VM node_exporter provisioning.
type MetricsConfig struct {
	NodeExporterPath string   // host path to node_exporter binary, empty = disabled
	ListenPort       int      // port node_exporter listens on inside VMs
	Collectors       []string // enabled collector names
}

// VMService orchestrates VM lifecycle operations.
type VMService struct {
	// stopWatches are the UntilStopped contexts by VM ID.
	stopWatchMu sync.Mutex
	stopWatches map[string]map[*stopWatch]struct{}

	// inventory resolves VM device classes to host devices (nil = none).
	inventory domain.InventoryProvider
	// advertised is the operator-set host:port other machines reach this
	// node at; empty when unset (see SetAdvertisedAddress).
	advertised     atomic.Pointer[string]
	store          domain.VMStore
	runtime        domain.Runtime
	network        domain.Network
	driveStore     domain.DriveStore
	storage        domain.Storage
	deviceStore    domain.DeviceStore
	dns            domain.DNSManager
	templateStore  domain.TemplateStore
	snapshotStore  domain.SnapshotStore
	driveSnapshots domain.DriveSnapshotStore
	driveSchedules domain.DriveSnapshotScheduleStore
	keyed          domain.KeyedStore
	creds          *driveCredentials
	keyedLocks     keyedLockMap
	execTokens     domain.ExecTokenStore
	execTokenLocks keyedLockMap
	// execUses are the requests being made with an exec token, by VM.
	execUsesMu   sync.Mutex
	execUses     map[string]map[*execUse]struct{}
	custodyLocks keyedLockMap // credential custody, per drive
	scheduler    driveSchedulerState
	// snapSpace is the last measurement of each local drive's snapshot group.
	snapSpace     driveSnapshotSpaceState
	netStore      domain.VirtualNetworkStore
	firewall      domain.FirewallEnforcer
	publishStore  domain.PublishStore
	publish       publishState
	vpn           domain.VPNProvider
	remoteDevices domain.RemoteDeviceManager
	// detachRetry holds IDs of drives that had no snapshots at startup but
	// failed the startup snapshot-group detach; only those are retried.
	detachRetryMu sync.Mutex
	detachRetry   map[string]struct{}
	// firstRuns holds the first run of VMs created with remote_devices: the
	// run their create-time leases are bound to, prepared on the run
	// preparer until StartVM boots it.
	firstRunMu     sync.Mutex
	runPreparer    domain.RemoteDeviceRunPreparer
	runningHook    atomic.Pointer[func()]
	firstRuns      map[string]*firstRun
	config         VMServiceConfig
	health         *HealthService
	hostMem        domain.HostMemoryProbe
	headroom       HeadroomConfig
	hwLedger       hardwareLedger
	syncMu         sync.RWMutex
	evictMu        sync.Mutex
	clusterSync    ClusterStateSyncer
	peerPool       domain.PeerEndpoints
	peerHTTP       *http.Client
	policyMu       sync.RWMutex
	policyProvider func() domain.AppPolicy
	// nodeSchedule: see SetNodeScheduleProvider (nil: admit every VM).
	nodeSchedule func() domain.EvictionPeer
	cdi          domain.CDIResolver // nil: no CDI device is present
	activityMu   sync.Mutex
	lastActivity map[string]time.Time
	logMu        sync.Mutex
	logMarks     map[string]logMark // last seen size/mtime of each VM log
	events       eventBroker
	webhookMu    sync.Mutex
	webhookEmit  WebhookEmitter
	stoppingMu   sync.Mutex
	stopping     map[string]int // VMs being stopped or deleted through the API
	stopsMu      sync.Mutex     // guards stops, stopsClosed and the vmStops' fields
	stops        map[string]*vmStop
	stopsClosed  bool               // the daemon is shutting down
	stopsCtx     context.Context    // ends when shutdown abandons the stops in progress
	stopsCancel  context.CancelFunc // cancels stopsCtx
	exitsMu      sync.Mutex
	exits        map[string][]vmExit // unhandled exits; an entry means a goroutine is on it
	// restartsMu guards the restart fields below.
	restartsMu      sync.Mutex
	restartsPending map[string]*pendingRestart
	restartsRunning map[string]chan struct{} // closed when the attempt is over
	restartsClosed  bool                     // the daemon is shutting down
	backoffs        map[string]*backoffState
	startedAt       map[string]time.Time // last successful start
	restartCounts   map[string]RestartCounts
	restartsCtx     context.Context    // ends when shutdown abandons the running restarts
	restartsCancel  context.CancelFunc // cancels restartsCtx
	// healthMu guards healthCtx, healthMonitors and their timers.
	healthMu       sync.Mutex
	healthCtx      context.Context // nil until StartHealthMonitor
	healthMonitors map[string]*healthMonitor
	healthActive   atomic.Int64 // checks and health restarts in progress
	healthProbe    func(ctx context.Context, vm *domain.VM, c *domain.HealthCheck) checkResult

	clock     stopClock
	vmLocksMu sync.Mutex
	vmLocks   map[string]*vmLock
	envMu     sync.Mutex
	expandMu  sync.Mutex // serializes root size expansions
	// quotaMu serializes policy quota checks with the reservations and writes
	// they admit. It guards reserved.
	quotaMu  sync.Mutex
	reserved map[string]quotaUsage // in-flight usage per owner

	tiering *driveTiering // nil unless hot/cold drive tiering is enabled
	// coldCleanup is the configured cold drive store, set even while tiering
	// is off, so deleting a drive still removes its stream.
	coldCleanup domain.ColdDriveStore

	// memMu makes the Kata memory cap check and the hold of the admitted
	// VM's memory one step. It guards memInflight, the memory of creates and
	// starts that were admitted but that the store doesn't show yet, by VM ID.
	memMu       sync.Mutex
	memInflight map[string]inflightMem

	// secretFS puts secret files on the host; nil = secret files disabled.
	// secretsMu guards secretSets, the VMs' secret files, held in memory only.
	secretFS   domain.SecretFS
	secretsMu  sync.Mutex
	secretSets map[string]*secretSet

	// statHostPath checks that a host share's host_path exists before a VM
	// starts. Tests replace it so they never touch the host.
	statHostPath func(string) (os.FileInfo, error)
	// checkSubpath checks a host share's subpath on the host.
	checkSubpath func(parent, sub domain.HostShare) error
	// hostProbeTimeout bounds each look at a host share's path, and hostProbes
	// holds those in progress (see probeHostShare).
	hostProbeTimeout time.Duration
	hostProbes       singleflight.Group

	// holds are the local ownership holds (nil: every VM may start, as before
	// ownership). outbox makes cluster reports durable (nil: reported directly).
	holds      domain.OwnershipStore
	outbox     domain.OutboxStore
	outboxKick chan struct{}
	creating   sync.Map // IDs of the VMs a create is running for

	// remoteDeviceEndpoints keeps each VM run's read-only remote device
	// runtime directory (nil: none mounted).
	remoteDeviceEndpoints domain.RemoteDeviceEndpointRuntime

	// imagePull classifies possibly private images (nil: none are).
	imagePull domain.ImagePullAuthorizer

	// execLimits: see SetExecLimitsProvider (nil: the defaults).
	execLimits atomic.Pointer[ExecLimitsProvider]
}

// ExecLimitsProvider reads the exec limits in force.
type ExecLimitsProvider func(ctx context.Context) (domain.ExecLimits, error)

// SetExecLimitsProvider registers where the exec limits are read, on every
// exec, so a changed limit applies to the next one. Without a provider (the
// standalone VM service, which has no config store) the defaults apply.
func (s *VMService) SetExecLimitsProvider(fn ExecLimitsProvider) { s.execLimits.Store(&fn) }

// ExecLimits returns the exec limits in force.
func (s *VMService) ExecLimits(ctx context.Context) (domain.ExecLimits, error) {
	if fn := s.execLimits.Load(); fn != nil && *fn != nil {
		return (*fn)(ctx)
	}
	return domain.DefaultExecLimits(), nil
}

// SetImagePullAuthorizer makes VM creation check a caller's image scope
// before it may run an image that a classifies as possibly private, even
// when that image is already in the node's image cache.
func (s *VMService) SetImagePullAuthorizer(a domain.ImagePullAuthorizer) { s.imagePull = a }

// ImagePullAuthorizer returns what SetImagePullAuthorizer set, nil for none.
// Requests forwarded to a peer are checked with it before they leave.
func (s *VMService) ImagePullAuthorizer() domain.ImagePullAuthorizer { return s.imagePull }

// mayRunImage refuses a policy-bound remote caller whose image_scope does
// not cover a possibly private image (a caller with no image_scope is
// refused unless it holds "*" or node:admin): an earlier authenticated pull by
// another project must never authorize this caller to run it from the
// warm node cache.
func (s *VMService) mayRunImage(principal domain.Principal, remote bool, pe domain.AppPolicy, ref string) error {
	if s.imagePull == nil || !remote || pe == nil || !pe.Bound() || !s.imagePull.PrivateImage(ref) {
		return nil
	}
	access := pe.PrivateImageAccess(principal)
	if access.AllowsRef(ref) {
		return nil
	}
	if access.Repositories() == "" {
		return fmt.Errorf("image %q is from a private registry and requires a covering image_scope: %w",
			ref, domain.ErrForbidden)
	}
	return fmt.Errorf("image %q is from a private registry and outside your image_scope (%s): %w",
		ref, access.Repositories(), domain.ErrForbidden)
}

// SetPolicyProvider registers a live policy provider consulted on VM creation and GPU attachment.
func (s *VMService) SetPolicyProvider(fn func() domain.AppPolicy) {
	s.policyMu.Lock()
	s.policyProvider = fn
	s.policyMu.Unlock()
}

// SetNodeScheduleProvider registers a live view of this node's schedule
// state (cordon, drain, ephemeral, taints). Creating a VM and explicitly
// starting one are refused with domain.ErrNodeUnschedulable when the node
// does not admit the VM (see domain.CheckNodeAdmitsVM). Without a provider
// (standalone) every VM is admitted.
func (s *VMService) SetNodeScheduleProvider(fn func() domain.EvictionPeer) {
	s.policyMu.Lock()
	s.nodeSchedule = fn
	s.policyMu.Unlock()
}

// checkNodeAdmits refuses a VM with tags this node does not admit now.
func (s *VMService) checkNodeAdmits(tags []string) error {
	s.policyMu.RLock()
	fn := s.nodeSchedule
	s.policyMu.RUnlock()
	if fn == nil {
		return nil
	}
	return domain.CheckNodeAdmitsVM(fn(), tags)
}

// checkNodeAcceptsNewDrives refuses creating a drive by cloning while this
// node is cordoned or draining, so a caller fails over to an open node
// before any snapshot or clone is taken. Taints are deliberately not
// checked: a tainted node still admits VMs that tolerate it, and those VMs
// need their drives cloned here.
func (s *VMService) checkNodeAcceptsNewDrives() error {
	s.policyMu.RLock()
	fn := s.nodeSchedule
	s.policyMu.RUnlock()
	if fn == nil {
		return nil
	}
	return domain.CheckNodeNotCordoned(fn())
}

func (s *VMService) currentPolicy() domain.AppPolicy {
	s.policyMu.RLock()
	fn := s.policyProvider
	s.policyMu.RUnlock()
	if fn != nil {
		if pe := fn(); pe != nil {
			return pe
		}
	}
	return domain.OpenPolicy{}
}

// WithCDIResolver sets how CDI devices are looked up on this host.
func WithCDIResolver(r domain.CDIResolver) func(*VMService) {
	return func(s *VMService) { s.cdi = r }
}

// RestartCounts are the automatic restarts of a VM since the daemon started.
type RestartCounts struct {
	Exit   uint64 // because its main process exited
	Health uint64 // because it was unhealthy
}

// VMRestartCounts returns the automatic restarts of VM id since the daemon
// started.
func (s *VMService) VMRestartCounts(id string) RestartCounts {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	return s.restartCounts[id]
}

// NewVMService creates a VMService with the given ports and config.
func NewVMService(store domain.VMStore, runtime domain.Runtime, network domain.Network, opts ...func(*VMService)) *VMService {
	svc := &VMService{
		store:           store,
		runtime:         runtime,
		network:         network,
		dns:             domain.NoopDNSManager{},
		lastActivity:    make(map[string]time.Time),
		logMarks:        make(map[string]logMark),
		stopping:        make(map[string]int),
		stops:           make(map[string]*vmStop),
		exits:           make(map[string][]vmExit),
		restartsPending: make(map[string]*pendingRestart),
		restartsRunning: make(map[string]chan struct{}),
		backoffs:        make(map[string]*backoffState),
		startedAt:       make(map[string]time.Time),
		restartCounts:   make(map[string]RestartCounts),
		healthMonitors:  make(map[string]*healthMonitor),
		clock:           realStopClock(),
		vmLocks:         make(map[string]*vmLock),
		secretSets:      make(map[string]*secretSet),
		statHostPath:    os.Stat,
		checkSubpath:    checkSubpathOnHost,
		outboxKick:      make(chan struct{}, 1),

		hostProbeTimeout: defaultHostProbeTimeout,

		config: VMServiceConfig{
			DefaultImage:   "docker.io/library/alpine:latest",
			DefaultRuntime: "io.containerd.runc.v2",
		},
	}
	svc.healthProbe = svc.probeHealth
	svc.stopsCtx, svc.stopsCancel = context.WithCancel(context.Background())
	svc.restartsCtx, svc.restartsCancel = context.WithCancel(context.Background())
	for _, opt := range opts {
		opt(svc)
	}
	if svc.execTokens != nil {
		svc.store = &execTokenVMStore{VMStore: svc.store, s: svc}
	}
	return svc
}

// WithRemoteDevices sets the remote device bridge that leases devices to VMs
// created with remote_devices.
func WithRemoteDevices(m domain.RemoteDeviceManager) func(*VMService) {
	return func(s *VMService) { s.remoteDevices = m }
}

// WithRemoteDeviceEndpoints sets the keeper of each VM run's read-only
// remote device runtime directory (mounted at domain.RemoteDeviceRuntimeDir),
// where running VMs discover leases lent to them after they started.
func WithRemoteDeviceEndpoints(r domain.RemoteDeviceEndpointRuntime) func(*VMService) {
	return func(s *VMService) { s.remoteDeviceEndpoints = r }
}

// DefaultRemoteDevicePrepareTTL bounds how long a VM created with
// remote_devices keeps its first run prepared before StartVM boots it.
const DefaultRemoteDevicePrepareTTL = 10 * time.Minute

// firstRun is the pre-allocated first run of a VM created with
// remote_devices.
type firstRun struct {
	startedAt time.Time
	instance  string
	expiresAt time.Time
	cancel    func(reason string)
}

// SetVMRunningHook sets fn to be called whenever a VM became running (a start,
// a restart, or a run taken over when the daemon started). It must not block.
func (s *VMService) SetVMRunningHook(fn func()) {
	s.runningHook.Store(&fn)
}

func (s *VMService) notifyVMRunning() {
	if fn := s.runningHook.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
}

// SetRemoteDeviceRunPreparer sets the preparer that registers a new VM's
// first run before its create-time remote device attach, so devices other
// nodes own can be bridged to that exact run before it boots.
func (s *VMService) SetRemoteDeviceRunPreparer(p domain.RemoteDeviceRunPreparer) {
	s.firstRunMu.Lock()
	s.runPreparer = p
	s.firstRunMu.Unlock()
}

// prepareFirstRun pre-allocates the first run of a VM created with
// remote_devices and registers it on the run preparer, if any. It returns
// the run's instance ID, which the create-time attach binds to.
func (s *VMService) prepareFirstRun(ctx context.Context, vm *domain.VM) string {
	callerSubject := ""
	if caller, ok := domain.CallerFromContext(ctx); ok {
		callerSubject = caller.Subject
	}
	startedAt := newRunStart()
	fr := &firstRun{startedAt: startedAt, instance: domain.VMRunInstanceID(vm.ID, startedAt),
		expiresAt: startedAt.Add(DefaultRemoteDevicePrepareTTL)}
	s.firstRunMu.Lock()
	defer s.firstRunMu.Unlock()
	if s.runPreparer != nil && vm.IP != "" && vm.Gateway != "" {
		cancel, err := s.runPreparer.PrepareVMRun(domain.PreparedVMRun{
			VMID: vm.ID, InstanceID: fr.instance, IP: vm.IP, Gateway: vm.Gateway, Owner: vm.Owner,
			CallerSubject: callerSubject,
		}, DefaultRemoteDevicePrepareTTL)
		if err != nil {
			log.Warn("create: prepare first run for remote devices", "id", vm.ID, "err", err)
		} else {
			fr.cancel = cancel
		}
	}
	if s.firstRuns == nil {
		s.firstRuns = map[string]*firstRun{}
	}
	s.firstRuns[vm.ID] = fr
	return fr.instance
}

// takeFirstRun removes and returns the VM's pre-allocated first run while
// it is still prepared; an expired one is dropped (its bridges are gone).
func (s *VMService) takeFirstRun(vmID string) *firstRun {
	s.firstRunMu.Lock()
	defer s.firstRunMu.Unlock()
	fr := s.firstRuns[vmID]
	delete(s.firstRuns, vmID)
	if fr != nil && !time.Now().Before(fr.expiresAt) {
		if fr.cancel != nil {
			fr.cancel("create-time reservation expired")
		}
		return nil
	}
	return fr
}

// abortFirstRun drops the VM's pre-allocated first run, tearing down the
// bridges bound to it.
func (s *VMService) abortFirstRun(vmID, reason string) {
	s.firstRunMu.Lock()
	fr := s.firstRuns[vmID]
	delete(s.firstRuns, vmID)
	s.firstRunMu.Unlock()
	if fr != nil && fr.cancel != nil {
		fr.cancel(reason)
	}
}

// activateFirstRun tells the run preparer the first run booted.
func (s *VMService) activateFirstRun(vmID string, fr *firstRun) {
	s.firstRunMu.Lock()
	p := s.runPreparer
	s.firstRunMu.Unlock()
	if fr.cancel != nil && p != nil && !p.ActivateVMRun(vmID, fr.instance) {
		log.Warn("start: first run was no longer prepared for remote devices", "id", vmID, "instance", fr.instance)
	}
}

// newRunStart returns the start time of a new VM run, at the precision every
// store keeps, so the run instance derived from it before boot matches the
// one derived from the stored VM afterwards.
func newRunStart() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond)
}

// remoteDeviceRuntimeOpts prepares the VM run's remote device runtime
// directory with an empty endpoint snapshot and returns its read-only
// directory mount (never a single-file mount, so atomic replacement reaches
// runc and Kata guests alike).
func (s *VMService) remoteDeviceRuntimeOpts(vm *domain.VM, startedAt time.Time) []domain.CreateOpt {
	if s.remoteDeviceEndpoints == nil {
		return nil
	}
	dir, err := s.remoteDeviceEndpoints.Prepare(vm.ID, domain.VMRunInstanceID(vm.ID, startedAt))
	if err != nil {
		log.Warn("start: prepare remote device runtime directory", "id", vm.ID, "err", err)
		return []domain.CreateOpt{domain.WithoutMounts(domain.RemoteDeviceRuntimeDir)}
	}
	return []domain.CreateOpt{domain.WithMounts([]domain.Mount{{
		HostPath: dir, ContainerPath: domain.RemoteDeviceRuntimeDir, ReadOnly: true, NoSuid: true, NoDev: true, NoExec: true,
	}})}
}

// containerEnv is the env a VM's container gets: the VM's own, plus the
// endpoints of the remote devices it leases now, plus NEXUS_VM_ID set to the
// VM's own ID. Neither the lease env nor NEXUS_VM_ID is stored, so the lease
// env disappears with the lease and the stored env shown to callers never
// carries Nexus's own value. NEXUS_VM_ID is applied last, so it wins.
func (s *VMService) containerEnv(vm *domain.VM) map[string]string {
	var extra map[string]string
	if s.remoteDevices != nil {
		extra = s.remoteDevices.EnvForVM(vm.ID)
	}
	env := make(map[string]string, len(vm.Env)+len(extra)+1)
	for k, v := range vm.Env {
		env[k] = v
	}
	for k, v := range extra {
		env[k] = v
	}
	env[domain.VMIDEnvKey] = vm.ID
	return env
}

// releaseRemoteDevices ends the VM's remote device leases.
func (s *VMService) releaseRemoteDevices(ctx context.Context, vmID string) {
	s.abortFirstRun(vmID, "vm released")
	if s.remoteDevices != nil {
		s.remoteDevices.ReleaseVM(ctx, vmID)
	}
	s.removeRemoteDeviceRuntime(vmID)
}

// resumeRemoteDeviceRuntime takes over the remote device runtime directory
// of a VM run that outlived a daemon restart, continuing its revisions. The
// leases of the run ended with the daemon, so the next snapshot is empty.
func (s *VMService) resumeRemoteDeviceRuntime(vm *domain.VM) {
	if s.remoteDeviceEndpoints == nil || vm.StartedAt == nil {
		return
	}
	if err := s.remoteDeviceEndpoints.Resume(vm.ID, domain.VMRunInstanceID(vm.ID, *vm.StartedAt)); err != nil {
		log.Warn("reconnect: resume remote device runtime directory", "id", vm.ID, "err", err)
	}
}

// removeRemoteDeviceRuntime deletes the VM's remote device runtime directory:
// the run it was prepared for ended or never started.
func (s *VMService) removeRemoteDeviceRuntime(vmID string) {
	if s.remoteDeviceEndpoints != nil {
		s.remoteDeviceEndpoints.Remove(vmID)
	}
}

// WithHostPathStat replaces the function that checks a host share's host_path
// exists before a VM starts (os.Stat by default).
func WithHostPathStat(stat func(string) (os.FileInfo, error)) func(*VMService) {
	return func(s *VMService) { s.statHostPath = stat }
}

// WithHostPathTimeout sets how long a look at a host share's path on the host
// may take before the share counts as unresponsive (5 seconds by default).
func WithHostPathTimeout(d time.Duration) func(*VMService) {
	return func(s *VMService) { s.hostProbeTimeout = d }
}

// WithConfig sets the VMService configuration.
func WithConfig(cfg VMServiceConfig) func(*VMService) {
	return func(s *VMService) {
		s.config = cfg
	}
}

// WithRootCheck sets how VM containers that run as root without an opt-in are
// treated, keeping the rest of the config.
func WithRootCheck(mode domain.RootCheckMode) func(*VMService) {
	return func(s *VMService) {
		s.config.RootCheck = mode
	}
}

// WithHostShareStartCheck sets how a VM whose owner is no longer granted a
// restricted host share it has is treated at start and container rebuild,
// keeping the rest of the config.
func WithHostShareStartCheck(mode domain.HostShareStartCheckMode) func(*VMService) {
	return func(s *VMService) {
		s.config.HostShareStartCheck = mode
	}
}

// WithStorage enables drive management with the given store and storage backend.
func WithStorage(driveStore domain.DriveStore, storage domain.Storage) func(*VMService) {
	return func(s *VMService) {
		s.driveStore = driveStore
		s.storage = storage
	}
}

// WithDeviceStore enables device management.
func WithDeviceStore(deviceStore domain.DeviceStore) func(*VMService) {
	return func(s *VMService) {
		s.deviceStore = deviceStore
	}
}

// WithTemplateStore enables provisioning templates.
func WithTemplateStore(ts domain.TemplateStore) func(*VMService) {
	return func(s *VMService) {
		s.templateStore = ts
	}
}

// WithDNS enables internal DNS management.
func WithDNS(dns domain.DNSManager) func(*VMService) {
	return func(s *VMService) {
		s.dns = dns
	}
}

// WithSnapshotStore enables snapshot management.
func WithSnapshotStore(ss domain.SnapshotStore) func(*VMService) {
	return func(s *VMService) {
		s.snapshotStore = ss
	}
}

// WithNetworkStore enables virtual network / VPC management.
func WithNetworkStore(ns domain.VirtualNetworkStore) func(*VMService) {
	return func(s *VMService) {
		s.netStore = ns
	}
}

// WithFirewall configures host firewall policy enforcement for virtual networks.
func WithFirewall(fw domain.FirewallEnforcer) func(*VMService) {
	return func(s *VMService) {
		s.firewall = fw
	}
}

// WithVPN configures external VPN route advertisement and status reporting.
func WithVPN(vpn domain.VPNProvider) func(*VMService) {
	return func(s *VMService) {
		s.vpn = vpn
	}
}

// WithHealth enables runtime health gating for VM creation.
func WithHealth(h *HealthService) func(*VMService) {
	return func(s *VMService) {
		s.health = h
	}
}

// WithClusterSync enables cluster-wide replication of VM and drive records.
func WithClusterSync(cs ClusterStateSyncer) func(*VMService) {
	return func(s *VMService) {
		s.clusterSync = cs
	}
}

// SetClusterSync configures cluster sync and stamps NodeID once consensus initializes.
func (s *VMService) SetClusterSync(cs ClusterStateSyncer, nodeID string) {
	s.syncMu.Lock()
	s.clusterSync = cs
	if nodeID != "" {
		s.config.NodeID = nodeID
	}
	s.syncMu.Unlock()
}

func (s *VMService) nodeID() string {
	s.syncMu.RLock()
	defer s.syncMu.RUnlock()
	return s.config.NodeID
}

func (s *VMService) syncVM(ctx context.Context, vm *domain.VM) {
	s.syncMu.RLock()
	cs := s.clusterSync
	nid := s.config.NodeID
	s.syncMu.RUnlock()
	if cs == nil || vm == nil {
		return
	}
	if s.enqueueOutbox(ctx, outboxVMKey+vm.ID) {
		return
	}
	cp := *vm
	if cp.NodeID == "" {
		cp.NodeID = nid
	}
	if err := cs.SyncVM(ctx, &cp); err != nil {
		log.Warn("cluster vm sync failed", "vm", cp.ID, "err", err)
	}
}

func (s *VMService) syncVMDeleted(ctx context.Context, id string) {
	s.syncMu.RLock()
	cs := s.clusterSync
	s.syncMu.RUnlock()
	if cs == nil {
		return
	}
	// Delete at once, so a create that reuses the name right after doesn't find it taken;
	// queue (and retry with backoff) only when the cluster can't be reached.
	err := cs.DeleteVM(ctx, id)
	if err == nil || isConflict(err) {
		return
	}
	if s.enqueueOutbox(ctx, outboxVMKey+id) {
		return
	}
	log.Warn("cluster vm delete sync failed", "vm", id, "err", err)
}

func (s *VMService) syncDrive(ctx context.Context, d *domain.Drive) {
	s.syncMu.RLock()
	cs := s.clusterSync
	nid := s.config.NodeID
	s.syncMu.RUnlock()
	if cs == nil || d == nil {
		return
	}
	if s.enqueueOutbox(ctx, outboxDriveKey+d.ID) {
		return
	}
	cp := *d
	if cp.NodeID == "" {
		cp.NodeID = nid
	}
	if err := cs.SyncDrive(ctx, &cp); err != nil {
		log.Warn("cluster drive sync failed", "drive", cp.ID, "err", err)
	}
}

func (s *VMService) syncDriveDeleted(ctx context.Context, id string) {
	s.syncMu.RLock()
	cs := s.clusterSync
	s.syncMu.RUnlock()
	if cs == nil {
		return
	}
	if s.enqueueOutbox(ctx, outboxDriveKey+id) {
		return
	}
	if err := cs.DeleteDrive(ctx, id); err != nil {
		log.Warn("cluster drive delete sync failed", "drive", id, "err", err)
	}
}

// nodeExporterContainerPath is where the node_exporter binary is bind-mounted
// inside every VM.
const nodeExporterContainerPath = "/usr/local/bin/node_exporter"

// nodeExporterMount returns the bind mount of the host node_exporter binary
// into a VM. It is always read-only, nosuid and nodev; it must stay
// executable, so noexec is not set.
func (s *VMService) nodeExporterMount() domain.Mount {
	return domain.Mount{
		HostPath:      s.config.Metrics.NodeExporterPath,
		ContainerPath: nodeExporterContainerPath,
		ReadOnly:      true,
		NoSuid:        true,
		NoDev:         true,
	}
}

// MetricsPort returns the configured node_exporter listen port.
func (s *VMService) MetricsPort() int {
	if s.config.Metrics.ListenPort == 0 {
		return 9100
	}
	return s.config.Metrics.ListenPort
}

const minRootSize = 64 * 1_000_000 // 64M

// CreateVM validates parameters, creates a container via the runtime, and
// persists the VM record.
func (s *VMService) CreateVM(ctx context.Context, params domain.CreateVMParams) (*domain.VM, error) {
	// Until the VM holds them, a failed create wipes the secret files (the
	// normalized files share their content).
	secretsHeld := false
	defer func() {
		if !secretsHeld {
			domain.WipeSecretFiles(params.SecretFiles)
		}
	}()
	for _, tag := range params.Tags {
		if err := nxid.ValidateName(tag); err != nil {
			return nil, fmt.Errorf("invalid tag %q: %v: %w", tag, err, domain.ErrValidation)
		}
	}
	if len(params.Tags) > 20 {
		return nil, fmt.Errorf("too many tags (max 20): %w", domain.ErrValidation)
	}
	if params.Name == "" {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(params.Name); err != nil {
		return nil, fmt.Errorf("invalid name: %v: %w", err, domain.ErrValidation)
	}
	if params.Image == "" {
		params.Image = s.config.DefaultImage
	}
	if params.Runtime == "" {
		params.Runtime = s.config.DefaultRuntime
	}
	if s.health != nil {
		if err := s.health.RuntimeHealthy(params.Runtime); err != nil {
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
		}
	}
	if params.RootSize < 0 {
		return nil, fmt.Errorf("root_size must be positive: %w", domain.ErrValidation)
	}
	if params.RootSize > 0 && params.RootSize < minRootSize {
		return nil, fmt.Errorf("root_size minimum is 64M: %w", domain.ErrValidation)
	}
	if err := validateResources(params.Cores, params.MemoryMiB); err != nil {
		return nil, err
	}
	if err := domain.CheckUserEnvKeys(params.Env); err != nil {
		return nil, err
	}
	if err := domain.ValidateLabels(params.Labels); err != nil {
		return nil, err
	}
	if err := domain.ValidateProjectID(params.ProjectID); err != nil {
		return nil, err
	}
	if err := domain.ValidateEndpoints(params.Endpoints); err != nil {
		return nil, err
	}
	cu, err := domain.ContainerUser{
		User: params.User, AdditionalGIDs: params.AdditionalGIDs,
		AllowRoot: params.AllowRoot, AllowRootReason: params.AllowRootReason,
	}.Normalize()
	if err != nil {
		return nil, err
	}
	params.User, params.AdditionalGIDs, params.AllowRootReason = cu.User, cu.AdditionalGIDs, cu.AllowRootReason
	if params.IdleTimeoutSec < 0 {
		return nil, fmt.Errorf("idle_timeout_sec must be non-negative: %w", domain.ErrValidation)
	}
	if params.MaxDurationSec < 0 {
		return nil, fmt.Errorf("max_duration_sec must be non-negative: %w", domain.ErrValidation)
	}
	if params.StoppedTTLSec < 0 {
		return nil, fmt.Errorf("stopped_ttl_sec must be non-negative: %w", domain.ErrValidation)
	}
	if err := domain.ValidateStopGraceSec(params.StopGraceSec); err != nil {
		return nil, err
	}
	if err := domain.ValidateRunsAs(params.RunsAs); err != nil {
		return nil, err
	}
	if err := domain.ValidateRestartMaxTries(params.RestartMaxTries); err != nil {
		return nil, err
	}
	if params.HealthCheck != nil {
		check, err := params.HealthCheck.Normalize()
		if err != nil {
			return nil, err
		}
		params.HealthCheck = check
	}

	if err := domain.ValidateMemoryForRuntime(params.Runtime, params.MemoryMiB); err != nil {
		return nil, err
	}
	if err := domain.ValidateNestedContainers(params.Runtime, params.NestedContainers); err != nil {
		return nil, err
	}
	deviceClasses, err := normalizeVMDeviceClasses(params.DeviceClasses)
	if err != nil {
		return nil, err
	}
	params.DeviceClasses = deviceClasses
	if err := validateVMHardware(params.Runtime, params.MemoryMiB, params.DeviceClasses, nil); err != nil {
		return nil, err
	}
	if len(params.RemoteDevices) > 0 {
		if s.remoteDevices == nil {
			return nil, fmt.Errorf("remote_devices: the remote device bridge is not enabled: %w", domain.ErrValidation)
		}
		if err := domain.ValidateRemoteDeviceSelectors(params.RemoteDevices); err != nil {
			return nil, err
		}
	}

	secretFiles, secretsOnRestart, err := s.normalizeSecrets(params.SecretFiles, params.SecretFilesOnRestart)
	if err != nil {
		return nil, err
	}

	params.Init = domain.WantsInit(params.Init, params.TemplateName)

	owner := strings.TrimSpace(params.Owner)
	principal, remote, pe := s.policyCaller(ctx)
	if err := s.mayRunImage(principal, remote, pe, params.Image); err != nil {
		return nil, err
	}
	// Naming another identity as the principal (the lessee of the VM's remote
	// device leases) needs device:delegate or node:admin; personal device:use is not enough.
	if caller, ok := domain.CallerFromContext(ctx); ok && !s.currentPolicy().MayActFor(caller, params.Principal) {
		return nil, fmt.Errorf("%q may not create a VM for principal %q (needs device:delegate or node:admin): %w",
			caller.Subject, strings.TrimSpace(params.Principal), domain.ErrForbidden)
	}
	// Leases for an authenticated caller who named no principal are for the
	// caller, so an authorizer checks it and not this daemon's own identity.
	if len(params.RemoteDevices) > 0 && strings.TrimSpace(params.Principal) == "" {
		if caller, ok := domain.CallerFromContext(ctx); ok {
			params.Principal = caller.Subject
		}
	}
	if owner == "" && remote && principal.Subject != "" {
		owner = principal.Subject
	}
	if pe.Bound() {
		var err error
		if owner, err = policyOwner(pe, principal, params.Owner); err != nil {
			return nil, err
		}
	}
	if err := s.authorizeNewVM(ctx, owner, params.Tags); err != nil {
		return nil, err
	}
	if err := s.authorizePrivileged(ctx, owner, params.Tags, params.Runtime, params.Init, params.NestedContainers); err != nil {
		return nil, err
	}
	if len(params.DeviceClasses) > 0 {
		if err := s.checkHardwarePolicy(ctx, pe, hardwareCheck{
			owner: owner, persistent: domain.HasTag(params.Tags, domain.TagDoNotReap), classes: params.DeviceClasses,
		}); err != nil {
			return nil, err
		}
		if _, err := s.resolveVMDeviceClasses(ctx, &domain.VM{Name: params.Name, DeviceClasses: params.DeviceClasses}); err != nil {
			return nil, err
		}
	}
	if err := s.authorizeHealthCommand(ctx, params.Name, owner, params.Tags, params.HealthCheck); err != nil {
		return nil, err
	}
	// A cordoned, draining or tainted node refuses the VM before any drive,
	// network or runtime resource is allocated or the VM is stored.
	if err := s.checkNodeAdmits(params.Tags); err != nil {
		return nil, err
	}
	if params.Init {
		if err := s.checkTemplate(ctx, params.TemplateName); err != nil {
			return nil, err
		}
	}
	if err := checkSize("root_size", uint64(params.RootSize)); err != nil {
		return nil, err
	}
	vmID := nxid.New()
	// The name is unique in the cluster: reserve it first, so a second create
	// with the same name fails before it allocates anything.
	defer s.markCreating(vmID)()
	releaseName, err := s.reserveVMName(ctx, vmID, params.Name)
	if err != nil {
		return nil, err
	}
	created := false
	defer func() {
		if !created {
			releaseName()
		}
	}()
	// A reserve-memory VM's memory is held until the VM is stored, so a
	// concurrent create or start can't spend it meanwhile.
	releaseMem, err := s.checkCreateHeadroom(ctx, &domain.VM{ID: vmID, Runtime: params.Runtime, MemoryMiB: params.MemoryMiB, Tags: params.Tags})
	if err != nil {
		return nil, err
	}
	defer releaseMem()
	quota, limits, err := s.reserveVM(ctx, pe, principal, owner, params, 0)
	if err != nil {
		return nil, err
	}
	defer quota.release()
	idleTimeoutSec, maxDurationSec := clampTimeouts(limits, params.IdleTimeoutSec, params.MaxDurationSec)
	stoppedTTLSec := s.clampStoppedTTL(pe.Bound(), limits, params.StoppedTTLSec, idleTimeoutSec, maxDurationSec)

	if params.RestartPolicy == "" {
		params.RestartPolicy = domain.RestartPolicyNone
	}
	if !domain.ValidRestartPolicy(params.RestartPolicy) {
		return nil, fmt.Errorf("invalid restart_policy %q: %w", params.RestartPolicy, domain.ErrValidation)
	}
	if params.RestartStrategy == "" {
		params.RestartStrategy = domain.RestartStrategyBackoff
	}
	if !domain.ValidRestartStrategy(params.RestartStrategy) {
		return nil, fmt.Errorf("invalid restart_strategy %q: %w", params.RestartStrategy, domain.ErrValidation)
	}

	vm := &domain.VM{
		ID:               vmID,
		NodeID:           s.nodeID(),
		Owner:            owner,
		Name:             params.Name,
		Tags:             params.Tags,
		Labels:           copyLabels(params.Labels),
		ProjectID:        params.ProjectID,
		Endpoints:        domain.StripEndpointAddresses(params.Endpoints),
		User:             params.User,
		AdditionalGIDs:   params.AdditionalGIDs,
		AllowRoot:        params.AllowRoot,
		AllowRootReason:  params.AllowRootReason,
		State:            domain.VMStateCreated,
		Image:            params.Image,
		Runtime:          params.Runtime,
		RootSize:         params.RootSize,
		Cores:            params.Cores,
		MemoryMiB:        params.MemoryMiB,
		DeviceClasses:    params.DeviceClasses,
		IdleTimeoutSec:   idleTimeoutSec,
		MaxDurationSec:   maxDurationSec,
		StoppedTTLSec:    stoppedTTLSec,
		StopGraceSec:     params.StopGraceSec,
		RunsAs:           params.RunsAs,
		Creator:          creatorOf(ctx),
		Shell:            params.Shell,
		RestartPolicy:    params.RestartPolicy,
		RestartStrategy:  params.RestartStrategy,
		RestartMaxTries:  params.RestartMaxTries,
		HealthCheck:      params.HealthCheck,
		NestedContainers: params.NestedContainers,
		SecretsExpected:  len(secretFiles) > 0,
		CreatedAt:        time.Now().UTC(),
	}

	var netSetupOpts []domain.SetupOpt
	if err := s.checkShareAttach(s.callerShareAccess(ctx), params.Shares); err != nil {
		return nil, err
	}
	// The VM's owner must be allowed the restricted shares it gets, whoever
	// creates it (enforce only).
	if err := s.checkResultingOwnerShares(vm.Owner, params.Shares); err != nil {
		return nil, err
	}
	shareNames, shareMounts, err := s.resolveHostShareMounts(ctx, params.Shares)
	if err != nil {
		return nil, err
	}
	vm.Shares = shareNames

	if strings.TrimSpace(params.NetworkID) != "" {
		if s.netStore == nil {
			return nil, fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
		}
		targetNet, err := s.netStore.ResolveNetwork(ctx, strings.TrimSpace(params.NetworkID))
		if err != nil {
			return nil, fmt.Errorf("resolve network %q: %w", params.NetworkID, err)
		}
		vm.NetworkID = targetNet.ID
		netSetupOpts = append(netSetupOpts, domain.WithNetwork(targetNet.ID, targetNet.BridgeName, targetNet.CIDR))
	}

	netInfo, err := s.network.Setup(ctx, vm.ID, netSetupOpts...)
	if err != nil {
		return nil, fmt.Errorf("network setup: %w", err)
	}
	vm.IP = netInfo.IP
	vm.Gateway = netInfo.Gateway
	vm.NetNSPath = netInfo.NetNSPath

	vm.DNSConfig = params.DNSConfig

	if vm.Gateway != "" {
		if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
			s.network.Teardown(ctx, vm.ID) //nolint:errcheck
			return nil, fmt.Errorf("dns gateway: %w", err)
		}
	}

	if err := s.dns.AddRecord(ctx, vm.Name, vm.IP); err != nil {
		s.network.Teardown(ctx, vm.ID) //nolint:errcheck
		return nil, fmt.Errorf("dns add record: %w", err)
	}
	resolvConfPath, err := s.dns.GenerateResolvConf(vm.ID, vm.Gateway, vm.DNSConfig)
	if err != nil {
		s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
		s.network.Teardown(ctx, vm.ID)   //nolint:errcheck
		return nil, fmt.Errorf("dns resolv.conf: %w", err)
	}

	createOpts := []domain.CreateOpt{domain.WithHostname(vm.Name)}
	if netInfo.NetNSPath != "" {
		createOpts = append(createOpts, domain.WithNetNS(netInfo.NetNSPath))
	}
	if resolvConfPath != "" {
		createOpts = append(createOpts, domain.WithResolvConf(resolvConfPath))
	}
	if params.RootSize > 0 {
		createOpts = append(createOpts, domain.WithRootSize(params.RootSize))
	}
	if vm.NestedContainers {
		createOpts = append(createOpts, domain.WithNestedContainers())
	}
	if vm.MemoryMiB > 0 {
		createOpts = append(createOpts, domain.WithMemoryLimit(domain.MemoryBytes(vm.MemoryMiB)))
	}
	if vm.Cores > 0 {
		createOpts = append(createOpts, domain.WithCPULimit(int64(vm.Cores)*100000, 100000, 0))
	}

	// Bind-mount node_exporter when metrics are configured.
	if s.config.Metrics.NodeExporterPath != "" {
		createOpts = append(createOpts, domain.WithMounts([]domain.Mount{s.nodeExporterMount()}))
	}
	if len(shareMounts) > 0 {
		createOpts = append(createOpts, domain.WithMounts(shareMounts))
	}

	// Init injection: detect distro, resolve template, write init script.
	if params.Init {
		initPath, templateID, stopSignal, err := s.resolveInitScript(ctx, vm.ID, vm.Runtime, params.Image, params.TemplateName)
		if err != nil {
			s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
			s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck
			s.network.Teardown(ctx, vm.ID)   //nolint:errcheck
			return nil, fmt.Errorf("init script: %w", err)
		}
		vm.Init = true
		vm.TemplateID = templateID
		createOpts = append(createOpts, domain.WithInitScript(initPath))
		if stopSignal != 0 {
			createOpts = append(createOpts, domain.WithStopSignal(stopSignal))
		}
	}

	vm.Env = params.Env
	// Remote devices are leased last before the container exists, so every
	// failure from here on rolls the leases back with the rest.
	// They bind to the VM's first run, pre-allocated (and prepared for
	// bridges from other nodes) here and booted by StartVM.
	if len(params.RemoteDevices) > 0 {
		instance := s.prepareFirstRun(ctx, vm)
		if _, err := s.remoteDevices.Attach(ctx, domain.RemoteDeviceAttachRequest{
			VMID: vm.ID, VMInstanceID: instance, Principal: strings.TrimSpace(params.Principal), Selectors: params.RemoteDevices,
			BindIP: vm.Gateway, ClientIP: vm.IP,
		}); err != nil {
			s.abortFirstRun(vm.ID, "create-time attach failed")
			s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
			s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck
			s.network.Teardown(ctx, vm.ID)   //nolint:errcheck
			return nil, fmt.Errorf("remote devices: %w", err)
		}
	}
	if env := s.containerEnv(vm); len(env) > 0 {
		var envSlice []string
		for k, v := range env {
			envSlice = append(envSlice, k+"="+v)
		}
		createOpts = append(createOpts, domain.WithEnv(envSlice))
	}

	createOpts = append(createOpts, s.containerUserOpts(vm.ContainerUser(), vm, rootPolicyDenied(pe, vm.AllowRoot, limits))...)
	classDevices, err := s.resolveVMDeviceClasses(ctx, vm)
	if err != nil {
		s.releaseRemoteDevices(ctx, vm.ID)
		s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
		s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck
		s.network.Teardown(ctx, vm.ID)   //nolint:errcheck
		return nil, err
	}
	if len(classDevices) > 0 {
		createOpts = append(createOpts, domain.WithDevices(classDevices))
	}

	if err := s.runtime.Create(ctx, vm.ID, vm.Image, vm.Runtime, createOpts...); err != nil {
		s.releaseRemoteDevices(ctx, vm.ID)
		s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
		s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck
		s.network.Teardown(ctx, vm.ID)   //nolint:errcheck // best-effort rollback
		return nil, fmt.Errorf("%w: create: %w", domain.ErrRuntimeFailed, err)
	}

	if err := quota.commit(func() error { return s.store.Create(ctx, vm) }); err != nil {
		s.releaseRemoteDevices(ctx, vm.ID)
		s.runtime.Delete(ctx, vm.ID)   //nolint:errcheck // best-effort rollback
		s.network.Teardown(ctx, vm.ID) //nolint:errcheck // best-effort rollback
		return nil, fmt.Errorf("store create: %w", err)
	}
	// Held before anything can start it. A crash before this line leaves the VM
	// unheld; the boot claim takes it.
	if err := s.holdNewVM(ctx, vm.ID); err != nil {
		ctx := context.WithoutCancel(ctx)
		// A record that can't be removed keeps its name; the boot claim takes it.
		if dErr := s.store.Delete(ctx, vm.ID); dErr != nil {
			created = true
			log.Warn("remove unheld vm record", "id", vm.ID, "err", dErr)
		} else if dErr := s.holds.DeleteHold(ctx, vm.ID); dErr != nil {
			log.Warn("delete ownership hold failed", "id", vm.ID, "err", dErr)
		}
		if !created {
			s.releaseRemoteDevices(ctx, vm.ID)
			s.runtime.Delete(ctx, vm.ID)     //nolint:errcheck // best-effort rollback
			s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
			s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck
			s.network.Teardown(ctx, vm.ID)   //nolint:errcheck // best-effort rollback
		}
		return nil, fmt.Errorf("write ownership hold: %w", err)
	}
	created = true

	s.holdSecrets(vm.ID, secretFiles, secretsOnRestart)
	secretsHeld = true
	s.touchActivity(vm.ID)
	s.syncVM(ctx, vm)
	if vm.NetworkID != "" {
		if err := s.reconcileNetworking(ctx); err != nil {
			log.Warn("firewall reconcile after create failed", "vm", vm.ID, "err", err)
		}
	}
	s.reconcilePublishedLogged(ctx, "create")
	log.Info("vm created", "id", vm.ID, "name", vm.Name, "tags", vm.Tags, "ip", vm.IP)
	s.emitLifecycleEvent(ctx, domain.EventVMCreated, vm)
	return s.visible(ctx, vm), nil
}

// GetVM retrieves a VM by ID or name.
func (s *VMService) GetVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.store.Resolve(ctx, ref)
	return s.visibleVM(ctx, vm, err)
}

// ListVMs returns VMs matching the filter.
func (s *VMService) ListVMs(ctx context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	vms, err := s.store.List(ctx, filter)
	if err != nil {
		return nil, err
	}
	for i, vm := range vms {
		vms[i] = s.visible(ctx, vm)
	}
	return vms, nil
}

// StartVM starts a created or stopped VM and clears its stop hold. A held VM
// (see HoldVM) is refused until its hold is released. A VM that is
// draining is still running, so starting it is a conflict. A successful start
// cancels a pending restart and forgets the automatic restarts so far; a failed
// one leaves a pending restart to try again.
func (s *VMService) StartVM(ctx context.Context, ref string) error {
	return s.StartVMWithOptions(ctx, ref, StartVMOptions{})
}

// StartVMWithOptions is StartVM, with the secret files to give the VM.
func (s *VMService) StartVMWithOptions(ctx context.Context, ref string, opts StartVMOptions) error {
	// startVMLocked clears opts.SecretFiles once the VM holds them; until
	// then a failed start wipes the decoded files.
	defer func() { domain.WipeSecretFiles(opts.SecretFiles) }()
	var err error
	if opts.SecretFilesOnRestart != "" || opts.ReplaceSecrets {
		files, onRestart, err := s.normalizeSecrets(opts.SecretFiles, opts.SecretFilesOnRestart)
		if err != nil {
			return err
		}
		opts.SecretFiles, opts.SecretFilesOnRestart = files, onRestart
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return err
	}
	// An explicit start obeys this node's cordon and taints. Starts the
	// daemon makes itself (boot recovery, restart policy) go through
	// startVMLocked and are not refused: they resume VMs the node already
	// runs, and NoExecute eviction moves those off the node.
	if err := s.checkNodeAdmits(vm.Tags); err != nil {
		return err
	}
	// The first start marks a keyed VM as used for good.
	if err := s.noteKeyed(ctx, domain.KeyedKindVM, vm.ID, true); err != nil {
		return err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	return s.startVMLocked(ctx, vm.ID, &opts)
}

// startVMLocked is StartVM for VM id, whose lock the caller holds. opts is nil
// for a start the caller didn't ask for, which leaves the secret files as they
// are.
func (s *VMService) startVMLocked(ctx context.Context, id string, opts *StartVMOptions) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := s.checkHeld(ctx, vm.ID); err != nil {
		return err
	}
	if vm.State == domain.VMStateRunning {
		if vm.Draining() {
			return fmt.Errorf("vm is draining and can be started once it has stopped: %w", domain.ErrInvalidState)
		}
		return fmt.Errorf("vm is already running: %w", domain.ErrInvalidState)
	}
	if vm.Held {
		return errHeld(vm)
	}
	// Every start, the daemon's own included, mounts protected drives only
	// read-only in the one VM they are bound to.
	if err := s.checkCustodyStart(ctx, vm.ID); err != nil {
		return err
	}
	// A new acquisition of the VM's hardware obeys the current policy.
	if err := s.recheckVMHardware(ctx, vm); err != nil {
		return err
	}
	if opts != nil {
		if opts.ReplaceSecrets {
			s.holdSecrets(vm.ID, opts.SecretFiles, opts.SecretFilesOnRestart)
			opts.SecretFiles = nil
		} else if opts.SecretFilesOnRestart != "" {
			s.setSecretsOnRestart(vm.ID, opts.SecretFilesOnRestart)
		}
	}

	if err := s.checkVMHostShares(ctx, vm); err != nil {
		return err
	}
	releaseMem, err := s.checkStartHeadroom(ctx, vm)
	if err != nil {
		return err
	}
	// The memory stays held until the store shows the VM running or it is
	// stopped again; if it can't be stopped it may still use the memory.
	keepMem := false
	defer func() {
		if !keepMem {
			releaseMem()
		}
	}()
	// The VM's bounded memory and exclusive devices are reserved in the
	// node's hardware ledger (shared with the scheduler) until it stops.
	releaseHW, err := s.reserveHardware(ctx, vm)
	if err != nil {
		return err
	}
	keepHW := false
	defer func() {
		if !keepHW {
			releaseHW()
		}
	}()
	if err := s.refreshNetworkForStart(ctx, vm); err != nil {
		return err
	}
	// Cold drives are staged back to the hot tier first, and stay there
	// while the VM starts.
	releaseDrives, err := s.holdAttachedDrivesHot(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer releaseDrives()

	// The first start of a VM created with remote_devices boots the run its
	// create-time leases are bound to; a failed boot ends them.
	first := s.takeFirstRun(vm.ID)
	startOpts, startedAt, err := s.buildStartOptsAt(ctx, vm, first)
	if err != nil {
		if first != nil {
			if first.cancel != nil {
				first.cancel("vm start options failed")
			}
			s.releaseRemoteDevices(ctx, vm.ID)
		}
		return err
	}
	if err := s.runtime.Start(ctx, vm.ID, startOpts...); err != nil {
		s.releaseSecretMount(ctx, vm.ID)
		if first != nil {
			if first.cancel != nil {
				first.cancel("vm failed to boot")
			}
			s.releaseRemoteDevices(ctx, vm.ID)
		}
		s.removeRemoteDeviceRuntime(vm.ID)
		return fmt.Errorf("%w: start: %w", domain.ErrRuntimeFailed, err)
	}
	if first != nil {
		s.activateFirstRun(vm.ID, first)
	}
	unrecorded := func() {
		if stopErr := s.runtime.Stop(ctx, vm.ID); stopErr != nil {
			keepMem, keepHW = true, true
			log.Warn("start: stop unrecorded task, keeping its memory held", "id", vm.ID, "err", stopErr)
			return
		}
		s.removeRemoteDeviceRuntime(vm.ID)
	}
	s.cancelRestart(vm.ID)
	s.noteStarted(vm.ID)

	if vm.StopHold || vm.DrainDeadline != nil {
		if err := s.store.SetDrain(ctx, vm.ID, nil, false); err != nil {
			unrecorded()
			return fmt.Errorf("store clear stop hold: %w", err)
		}
		vm.StopHold, vm.DrainDeadline = false, nil
	}
	if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, startedAt); err != nil {
		unrecorded()
		return fmt.Errorf("store update: %w", err)
	}
	if vm.LastExitCode != nil || vm.ExitReason != "" || vm.ExitDetail != "" {
		if err := s.store.ClearExit(ctx, vm.ID); err != nil {
			log.Warn("start: clear exit metadata", "id", vm.ID, "err", err)
		}
		vm.LastExitCode, vm.ExitReason, vm.ExitDetail = nil, "", ""
	}
	vm.State = domain.VMStateRunning
	keepHW = true
	if vm.Health != (domain.HealthStatus{}) {
		vm.Health = domain.HealthStatus{}
		s.storeHealth(vm.ID, vm.Health)
	}
	if vm.RestartTries != 0 || vm.RestartGaveUp {
		if err := s.store.SetRestartTries(ctx, vm.ID, 0, false); err != nil {
			log.Warn("start: reset restart tries", "id", vm.ID, "err", err)
		}
		vm.RestartTries, vm.RestartGaveUp = 0, false
	}
	if opts != nil {
		// An explicit start decides whether the VM has secret files.
		if expected := s.hasHeldSecrets(vm.ID); expected != vm.SecretsExpected {
			s.setSecretsExpected(ctx, vm.ID, expected)
			vm.SecretsExpected = expected
		}
	} else {
		s.noteAutoStartSecrets(vm)
	}
	s.armHealth(vm)
	s.touchActivity(vm.ID)
	s.syncVM(ctx, vm)

	log.Info("vm started", "id", vm.ID)
	s.notifyVMRunning()
	s.emitLifecycleEvent(ctx, domain.EventVMStarted, vm)

	// Start node_exporter for VMs without init (init VMs use supervised service).
	if !vm.Init {
		s.execStartMetrics(vm.ID)
	}

	if vm.Shell == "" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := s.SyncShell(ctx, vm.ID); err != nil {
				log.Warn("auto shell sync failed", "vm", vm.ID, "err", err)
			}
		}()
	}

	return nil
}

// buildStartOpts constructs the current daemon-managed Start options for a VM so
// recreated containers pick up fresh resolv.conf, init scripts, netns, hostname,
// and metrics mounts after daemon restarts or network migrations. It fails if
// the VM may not have one of its host shares (any more): the container's spec
// still has the mount, so the VM must not start.
//
// It also returns the start time of the new run, which the caller records as
// the VM's start: the run's remote device runtime directory is prepared for
// the instance derived from it before boot.
func (s *VMService) buildStartOpts(ctx context.Context, vm *domain.VM) ([]domain.CreateOpt, time.Time, error) {
	return s.buildStartOptsAt(ctx, vm, nil)
}

// buildStartOptsAt is buildStartOpts for the pre-allocated first run first,
// if not nil, so the run's instance matches the one its create-time remote
// device leases are bound to (and endpoints.json carries them before boot).
func (s *VMService) buildStartOptsAt(ctx context.Context, vm *domain.VM, first *firstRun) ([]domain.CreateOpt, time.Time, error) {
	startedAt := newRunStart()
	if first != nil {
		startedAt = first.startedAt
	}
	shareMounts, err := s.hostShareMountsForVM(ctx, vm)
	if err != nil {
		return nil, time.Time{}, err
	}
	var startOpts []domain.CreateOpt
	if vm.Name != "" {
		startOpts = append(startOpts, domain.WithHostname(vm.Name))
	}
	if p := s.vmLogPath(vm.ID); p != "" {
		id := vm.ID
		startOpts = append(startOpts, domain.WithLogPath(p),
			domain.WithLogCaptureReport(func(notCaptured string) { s.recordLogCapture(id, notCaptured) }))
	}
	if vm.NestedContainers {
		startOpts = append(startOpts, domain.WithNestedContainers())
	}
	// Re-applied on every start, so a rootfs that lost its limit gets it back.
	if vm.RootSize > 0 {
		startOpts = append(startOpts, domain.WithRootSize(vm.RootSize))
	}
	// Start reuses the container's spec, so limits changed since it was built
	// have to be passed, also when there is none any more.
	startOpts = append(startOpts, domain.WithReplaceLimits(),
		domain.WithMemoryLimit(domain.MemoryBytes(vm.MemoryMiB)),
		domain.WithCPULimit(int64(vm.Cores)*100000, 100000, 0))
	if vm.NetNSPath != "" {
		startOpts = append(startOpts, domain.WithNetNS(vm.NetNSPath))
	}
	if s.dns != nil {
		if vm.Gateway != "" {
			if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
				log.Warn("start: ensure dns gateway", "id", vm.ID, "gateway", vm.Gateway, "err", err)
			}
		}
		if path, err := s.dns.GenerateResolvConf(vm.ID, vm.Gateway, vm.DNSConfig); err != nil {
			log.Warn("start: regenerate resolv.conf", "id", vm.ID, "err", err)
		} else if path != "" {
			startOpts = append(startOpts, domain.WithResolvConf(path))
		}
	}
	if vm.Init && s.templateStore != nil {
		if initPath, _, _, err := s.resolveVMInitScript(ctx, vm, vm.Image, vm.TemplateID); err != nil {
			log.Warn("start: resolve init script", "id", vm.ID, "err", err)
		} else if initPath != "" {
			startOpts = append(startOpts, domain.WithInitScript(initPath))
		}
	}
	if s.config.Metrics.NodeExporterPath != "" {
		startOpts = append(startOpts, domain.WithMounts([]domain.Mount{s.nodeExporterMount()}))
	}
	if len(shareMounts) > 0 {
		startOpts = append(startOpts, domain.WithMounts(shareMounts))
	}
	startOpts = append(startOpts, s.remoteDeviceRuntimeOpts(vm, startedAt)...)
	// Always pass a non-nil env, even an empty one, so the runtime rebuilds the
	// container env and drops variables the user has since removed.
	env := s.containerEnv(vm)
	envSlice := make([]string, 0, len(env))
	for k, v := range env {
		envSlice = append(envSlice, k+"="+v)
	}
	slices.Sort(envSlice)
	startOpts = append(startOpts, domain.WithEnv(envSlice))
	// CDI devices contribute env of their own, which the rebuild must keep.
	// Device classes resolve again on every start: a class gone from the host
	// fails the start (ErrUnavailable) and keeps the declared claim.
	// Their freshly resolved device nodes replace those the container's spec
	// was created with, so a renumbered or replaced device is what the VM gets.
	classDevices, err := s.resolveVMDeviceClasses(ctx, vm)
	if err != nil {
		return nil, time.Time{}, err
	}
	if s.deviceStore != nil || len(vm.DeviceClasses) > 0 {
		devices, err := s.vmDeviceInfos(ctx, vm)
		if err != nil {
			log.Warn("start: get devices", "id", vm.ID, "err", err)
		}
		if err == nil && len(vm.DeviceClasses) > 0 {
			startOpts = append(startOpts, domain.WithDeviceRefresh(classDeviceRefresh(vm.DeviceClasses, devices, classDevices)))
		}
		var cdiDevices []domain.DeviceInfo
		for _, d := range devices {
			if domain.IsCDIDevice(d.HostPath) {
				cdiDevices = append(cdiDevices, domain.DeviceInfo{HostPath: d.HostPath})
			}
		}
		if len(cdiDevices) > 0 {
			startOpts = append(startOpts, domain.WithDevices(cdiDevices))
		}
	}
	// Last, so nothing can fail after the secret files are on the host.
	secretOpts, err := s.secretStartOpts(ctx, vm)
	if err != nil {
		return nil, time.Time{}, err
	}
	return append(startOpts, secretOpts...), startedAt, nil
}

func isKataRuntime(runtime string) bool {
	return strings.Contains(strings.ToLower(runtime), "kata")
}

func (s *VMService) netSetupOptsForVM(ctx context.Context, vm *domain.VM, preferredIP string) ([]domain.SetupOpt, error) {
	var opts []domain.SetupOpt
	if vm.NetworkID != "" {
		if s.netStore == nil {
			return nil, fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
		}
		targetNet, err := s.netStore.ResolveNetwork(ctx, vm.NetworkID)
		if err != nil {
			return nil, fmt.Errorf("resolve network %q: %w", vm.NetworkID, err)
		}
		opts = append(opts, domain.WithNetwork(targetNet.ID, targetNet.BridgeName, targetNet.CIDR))
	}
	if preferredIP != "" {
		opts = append(opts, domain.WithPreferredIP(preferredIP))
	}
	return opts, nil
}

// refreshNetworkForStart tears down and recreates a Kata VM's CNI network
// namespace before starting so Kata's tc/tap state does not collide with
// leftover kernel rules in a persisted netns.
func (s *VMService) refreshNetworkForStart(ctx context.Context, vm *domain.VM) error {
	if s.network == nil || vm.NetNSPath == "" || !isKataRuntime(vm.Runtime) {
		return nil
	}
	opts, err := s.netSetupOptsForVM(ctx, vm, vm.IP)
	if err != nil {
		return fmt.Errorf("network opts before start: %w", err)
	}
	if err := s.network.Teardown(ctx, vm.ID); err != nil {
		return fmt.Errorf("network teardown before start: %w", err)
	}
	netInfo, err := s.network.Setup(ctx, vm.ID, opts...)
	if err != nil {
		return fmt.Errorf("network setup before start: %w", err)
	}
	if netInfo.IP != vm.IP || netInfo.Gateway != vm.Gateway || netInfo.NetNSPath != vm.NetNSPath {
		if err := s.store.UpdateNetwork(ctx, vm.ID, netInfo.IP, netInfo.Gateway, netInfo.NetNSPath); err != nil {
			return fmt.Errorf("store update network: %w", err)
		}
		vm.IP = netInfo.IP
		vm.Gateway = netInfo.Gateway
		vm.NetNSPath = netInfo.NetNSPath
		if s.dns != nil && vm.IP != "" {
			if err := s.dns.AddRecord(ctx, vm.Name, vm.IP); err != nil {
				log.Warn("start: update dns record after network rebuild failed", "id", vm.ID, "err", err)
			}
		}
		if vm.NetworkID != "" {
			if err := s.reconcileNetworking(ctx); err != nil {
				log.Warn("firewall reconcile after network rebuild failed", "vm", vm.ID, "err", err)
			}
		}
		s.reconcilePublishedLogged(ctx, "address change")
		s.syncVM(ctx, vm)
	}
	return nil
}

// DeleteVM stops the container if running, then removes it and its store record.
// It overrides a stop in progress, and allows at most the default grace period
// however long the VM's own is.
func (s *VMService) DeleteVM(ctx context.Context, ref string) error {
	vm, err := s.resolveToChange(ctx, ref, capVMDelete)
	if err != nil {
		return err
	}
	done := s.markStopping(vm.ID)
	defer done()
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.checkDeletable(ctx, vm.ID); err != nil {
		return err
	}
	// A stop in progress finishes first (and announces itself), so cur is the
	// state the delete itself takes the VM out of.
	s.cancelRestart(vm.ID)
	if err := s.overrideStop(ctx, vm.ID); err != nil {
		return err
	}
	cur, err := s.store.Get(ctx, vm.ID)
	if err != nil {
		return err
	}
	if err := s.deleteVMLocked(ctx, vm.ID); err != nil {
		return err
	}
	if cur.State == domain.VMStateRunning {
		// A running VM deleted (by a user or the reaper) stops first.
		stopped := *cur
		stopped.State = domain.VMStateStopped
		s.emitStopped(ctx, &stopped)
	}
	s.emitLifecycleEvent(ctx, domain.EventVMDeleted, vm)
	return nil
}

// deleteVMLocked is DeleteVM for VM id, whose lock the caller holds after
// marking it as stopping (markStopping).
func (s *VMService) deleteVMLocked(ctx context.Context, id string) error {
	s.cancelRestart(id)
	if err := s.overrideStop(ctx, id); err != nil {
		return err
	}
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.State == domain.VMStateRunning {
		if err := s.runtime.Stop(ctx, vm.ID, domain.WithStopGrace(min(vm.StopGrace(), domain.DefaultStopGrace))); err != nil {
			log.Warn("runtime stop before delete failed", "id", vm.ID, "err", err)
		}
	}
	if err := s.runtime.Delete(ctx, vm.ID); err != nil {
		log.Warn("runtime delete failed", "id", vm.ID, "err", err)
	}
	s.endExecTokens(ctx, vm.ID)
	// The VM is gone, so memory held for an unrecorded task of it is free.
	s.dropHold(vm.ID)
	s.releaseHardware(vm.ID)
	s.dropSecrets(vm.ID)
	s.releaseSecretMount(ctx, vm.ID)

	s.releaseRemoteDevices(ctx, vm.ID)
	if err := s.network.Teardown(ctx, vm.ID); err != nil {
		log.Warn("network teardown failed", "id", vm.ID, "err", err)
	}

	s.dns.RemoveRecord(ctx, vm.Name) //nolint:errcheck
	s.dns.CleanupResolvConf(vm.ID)   //nolint:errcheck

	if s.driveStore != nil {
		if err := s.driveStore.DetachAllDrives(ctx, vm.ID); err != nil {
			log.Warn("detach drives failed", "id", vm.ID, "err", err)
		}
	}

	if s.deviceStore != nil {
		if err := s.deviceStore.DetachAllDevices(ctx, vm.ID); err != nil {
			log.Warn("detach devices failed", "id", vm.ID, "err", err)
		}
	}

	// Clean up all snapshots (on-disk data; DB records cascade via ON DELETE CASCADE).
	// Rootfs snapshots form a chain (each is the parent of the next), so they
	// go newest first.
	if s.snapshotStore != nil {
		snaps, err := s.snapshotStore.ListSnapshots(ctx, vm.ID)
		if err != nil {
			log.Warn("list snapshots for delete failed", "id", vm.ID, "err", err)
		}
		sort.SliceStable(snaps, func(i, j int) bool { return snaps[i].CreatedAt.After(snaps[j].CreatedAt) })
		for _, snap := range snaps {
			if err := s.deleteRootfsSnapshot(ctx, vm.ID+"@"+snap.Name); err != nil {
				log.Warn("delete rootfs snapshot failed", "id", vm.ID, "snapshot", snap.Name, "err", err)
			}
			s.cleanupAllSnapshots(ctx, vm.ID, snap.Name)
		}
	}
	// Reclaim any rootfs snapshots left behind, such as ancestors that
	// DeleteSnapshot couldn't remove while the VM still built on them.
	if err := s.runtime.CleanupRootfsSnapshots(ctx, vm.ID); err != nil {
		log.Warn("rootfs snapshot cleanup failed", "id", vm.ID, "err", err)
	}

	if err := s.store.Delete(ctx, vm.ID); err != nil {
		return fmt.Errorf("store delete: %w", err)
	}
	if s.holds != nil {
		if err := s.holds.DeleteHold(ctx, vm.ID); err != nil {
			log.Warn("delete ownership hold failed", "id", vm.ID, "err", err)
		}
	}
	s.clearActivity(vm.ID)
	s.forgetRestarts(vm.ID)
	s.removeVMLogs(vm.ID)
	s.syncVMDeleted(ctx, vm.ID)
	if vm.NetworkID != "" {
		if err := s.reconcileNetworking(ctx); err != nil {
			log.Warn("firewall reconcile after delete failed", "vm", vm.ID, "err", err)
		}
	}
	s.reconcilePublishedLogged(ctx, "delete")

	log.Info("vm deleted", "id", vm.ID)
	return nil
}

// errNotRunning refuses an action that needs VM to be running.
func errNotRunning(vm *domain.VM, action string) error {
	return fmt.Errorf("vm must be running to %s, but it is %s: %w", action, vm.State, domain.ErrInvalidState)
}

// ExecVM runs a command in a running VM.
func (s *VMService) ExecVM(ctx context.Context, ref string, cmd []string) (*domain.ExecResult, error) {
	if len(cmd) == 0 {
		return nil, fmt.Errorf("cmd is required: %w", domain.ErrValidation)
	}

	vm, err := s.resolveFor(ctx, ref, capVMExec)
	if err != nil {
		return nil, err
	}
	if vm.State != domain.VMStateRunning {
		return nil, errNotRunning(vm, "run a command")
	}

	s.touchActivity(vm.ID)
	run := s.runtime.Exec
	if _, ok := domain.ExecGrantFromContext(ctx); ok {
		run = s.execBuffered
	}
	result, err := run(ctx, vm.ID, cmd)
	if ended := domain.ExecTokenError(ctx, nil); ended != nil {
		return nil, ended
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrExecFailed, err)
	}
	return result, nil
}

// ExecStreamVM runs a command in the VM and streams output to the provided writers.
// Returns the exit code when the process exits.
func (s *VMService) ExecStreamVM(ctx context.Context, ref string, cmd []string, stdout, stderr io.Writer) (int, error) {
	if len(cmd) == 0 {
		return -1, fmt.Errorf("cmd is required: %w", domain.ErrValidation)
	}

	vm, err := s.resolveFor(ctx, ref, capVMExec)
	if err != nil {
		return -1, err
	}
	if vm.State != domain.VMStateRunning {
		return -1, errNotRunning(vm, "run a command")
	}

	s.touchActivity(vm.ID)
	code, err := s.runtime.ExecStream(ctx, vm.ID, cmd, stdout, stderr)
	if ended := domain.ExecTokenError(ctx, nil); ended != nil {
		return -1, ended
	}
	if err != nil {
		return -1, fmt.Errorf("%w: %w", domain.ErrExecFailed, err)
	}
	return code, nil
}

// ExecStreamVMWithOptions runs opts.Cmd in the VM with stdin, a working
// directory, environment, timeout and caps, and streams its output. Caps left
// at 0 are the configured ExecLimits; a caller may lower a cap, never raise it.
// A timeout is reported in the result, not as an error.
func (s *VMService) ExecStreamVMWithOptions(ctx context.Context, ref string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	failed := domain.ExecStreamResult{ExitCode: -1}
	if err := opts.Validate(); err != nil {
		return failed, err
	}
	vm, err := s.resolveFor(ctx, ref, capVMExec)
	if err != nil {
		return failed, err
	}
	if vm.State != domain.VMStateRunning {
		return failed, errNotRunning(vm, "run a command")
	}
	limits, err := s.ExecLimits(ctx)
	if err != nil {
		return failed, fmt.Errorf("read exec limits: %w", err)
	}
	maxInput, err := execCap("max_input_bytes", opts.MaxInputBytes, limits.MaxInputBytes)
	if err != nil {
		return failed, err
	}
	maxOutput, err := execCap("max_output_bytes", opts.MaxOutputBytes, limits.MaxOutputBytes)
	if err != nil {
		return failed, err
	}

	// The caps are enforced here, whatever the runtime, so it gets none.
	opts.MaxInputBytes, opts.MaxOutputBytes = 0, 0
	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	inputExceeded := func() bool { return false }
	if opts.Stdin != nil {
		in := domain.LimitExecInput(opts.Stdin, maxInput)
		opts.Stdin = &cancelOnInputLimit{ExecInputLimiter: in, cancel: cancel}
		inputExceeded = in.Exceeded
	}
	out := domain.LimitExecOutput(maxOutput)

	s.touchActivity(vm.ID)
	res, err := s.runtime.ExecStreamWithOptions(execCtx, vm.ID, opts, out.Writer(stdout), out.Writer(stderr))
	res.Truncated = res.Truncated || out.Truncated()
	if ended := domain.ExecTokenError(ctx, nil); ended != nil {
		res.ExitCode = -1
		return res, ended
	}
	if inputExceeded() {
		res.ExitCode = -1
		return res, domain.ErrExecInputLimitExceeded
	}
	if err != nil {
		res.ExitCode = -1
		return res, fmt.Errorf("%w: %w", domain.ErrExecFailed, err)
	}
	return res, nil
}

// execCap returns the cap to enforce: limit, or the caller's own lower one.
func execCap(name string, requested, limit int64) (int64, error) {
	if requested == 0 { // negative: refused by Validate
		return limit, nil
	}
	if requested > limit {
		return 0, fmt.Errorf("%s %d is over the configured limit of %d: %w", name, requested, limit, domain.ErrValidation)
	}
	return requested, nil
}

// cancelOnInputLimit ends the exec as soon as its stdin is over the limit.
type cancelOnInputLimit struct {
	*domain.ExecInputLimiter
	cancel context.CancelFunc
}

func (r *cancelOnInputLimit) Read(p []byte) (int, error) {
	n, err := r.ExecInputLimiter.Read(p)
	if r.Exceeded() {
		r.cancel()
	}
	return n, err
}

// ExecConsoleVM opens an interactive TTY console in the VM.
func (s *VMService) ExecConsoleVM(ctx context.Context, ref string, cmd []string, cols, rows uint16) (*domain.ConsoleSession, error) {
	vm, err := s.resolveFor(ctx, ref, capVMExec)
	if err != nil {
		return nil, err
	}
	if vm.State != domain.VMStateRunning {
		return nil, errNotRunning(vm, "open a console")
	}

	// Shell resolution: explicit cmd > VM shell field > /bin/sh
	if len(cmd) == 0 {
		shell := vm.Shell
		if shell == "" {
			shell = "/bin/sh"
		}
		cmd = []string{shell}
	}

	s.touchActivity(vm.ID)
	sess, err := s.runtime.ExecConsole(ctx, vm.ID, cmd, cols, rows)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrExecFailed, err)
	}
	return sess, nil
}

// ExpandRootSize increases the root size quota for a VM.
func (s *VMService) ExpandRootSize(ctx context.Context, ref string, newSize int64) error {
	// The delta is measured from the current size, so expansions can't overlap.
	s.expandMu.Lock()
	defer s.expandMu.Unlock()

	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return err
	}
	principal, _, pe := s.policyCaller(ctx)
	if pe.Bound() && !isNodeAdmin(pe, principal) && strings.TrimSpace(vm.Owner) != principal.Subject {
		return fmt.Errorf("%q may not expand a VM it does not own: %w", principal.Subject, domain.ErrForbidden)
	}
	if vm.RootSize == 0 {
		return fmt.Errorf("VM has no root size limit set: %w", domain.ErrValidation)
	}
	if newSize <= vm.RootSize {
		return fmt.Errorf("new size must be larger than current (%d): %w", vm.RootSize, domain.ErrValidation)
	}
	if err := checkSize("root_size", uint64(newSize)); err != nil {
		return err
	}

	owner, delta := strings.TrimSpace(vm.Owner), newSize-vm.RootSize
	var admit func() error
	if pe.Bound() {
		admit = func() error { return s.enforceStorageQuota(ctx, pe, principal, owner, delta) }
	}
	quota, err := s.reserveQuota(owner, quotaUsage{storage: delta}, admit)
	if err != nil {
		return err
	}
	defer quota.release()

	if err := s.runtime.SetSnapshotQuota(ctx, vm.ID+"-snap", newSize); err != nil {
		return fmt.Errorf("set quota: %w", err)
	}

	if err := quota.commit(func() error { return s.store.UpdateRootSize(ctx, vm.ID, newSize) }); err != nil {
		s.runtime.SetSnapshotQuota(ctx, vm.ID+"-snap", vm.RootSize) //nolint:errcheck // best-effort rollback
		return fmt.Errorf("store update root_size: %w", err)
	}

	log.Info("root size expanded", "id", vm.ID, "old", vm.RootSize, "new", newSize)
	return nil
}

// UpdateShell sets the default shell for console sessions.
func (s *VMService) UpdateShell(ctx context.Context, ref, shell string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if err := s.store.UpdateShell(ctx, vm.ID, shell); err != nil {
		return nil, fmt.Errorf("update shell: %w", err)
	}
	vm, err = s.store.Get(ctx, vm.ID)
	return s.visibleVM(ctx, vm, err)
}

// UpdateRestartPolicy changes the restart policy and strategy for a VM.
func (s *VMService) UpdateRestartPolicy(ctx context.Context, ref string, policy domain.RestartPolicy, strategy domain.RestartStrategy) (*domain.VM, error) {
	return s.UpdateRestartPolicyWithLimit(ctx, ref, policy, strategy, nil)
}

// UpdateRestartPolicyWithLimit is UpdateRestartPolicy that also sets the limit on
// restarts in a row (0 = none) and begins to count anew. A nil maxTries leaves
// both alone.
func (s *VMService) UpdateRestartPolicyWithLimit(ctx context.Context, ref string, policy domain.RestartPolicy, strategy domain.RestartStrategy, maxTries *int) (*domain.VM, error) {
	if maxTries != nil {
		if err := domain.ValidateRestartMaxTries(*maxTries); err != nil {
			return nil, err
		}
	}
	if !domain.ValidRestartPolicy(policy) {
		return nil, fmt.Errorf("invalid restart_policy %q: %w", policy, domain.ErrValidation)
	}
	if !domain.ValidRestartStrategy(strategy) {
		return nil, fmt.Errorf("invalid restart_strategy %q: %w", strategy, domain.ErrValidation)
	}

	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}

	if err := s.store.UpdateRestartPolicy(ctx, vm.ID, policy, strategy); err != nil {
		return nil, fmt.Errorf("store update restart policy: %w", err)
	}

	if maxTries != nil {
		// The crash monitor counts tries under the lock.
		unlock, err := s.lockVM(ctx, vm.ID)
		if err != nil {
			return nil, err
		}
		defer unlock()
		if err := s.store.UpdateRestartMaxTries(ctx, vm.ID, *maxTries); err != nil {
			return nil, fmt.Errorf("store update restart max tries: %w", err)
		}
		vm.RestartMaxTries, vm.RestartTries, vm.RestartGaveUp = *maxTries, 0, false
	}

	vm.RestartPolicy = policy
	vm.RestartStrategy = strategy
	log.Info("restart policy updated", "id", vm.ID, "policy", policy, "strategy", strategy)
	return s.visible(ctx, vm), nil
}

// UpdateEnv replaces the whole environment of a VM with env; keys not in env
// are removed. Use PatchEnv to change individual keys. The new env takes
// effect on the next Start (container recreation applies the updated spec).
func (s *VMService) UpdateEnv(ctx context.Context, ref string, env map[string]string) (*domain.VM, error) {
	if err := validateEnvKeys(env, nil); err != nil {
		return nil, err
	}
	s.envMu.Lock()
	defer s.envMu.Unlock()
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if env == nil {
		env = map[string]string{}
	}
	if err := s.store.UpdateEnv(ctx, vm.ID, env); err != nil {
		return nil, fmt.Errorf("store update env: %w", err)
	}
	vm.Env = env
	log.Info("env updated", "id", vm.ID, "count", len(env))
	return s.visible(ctx, vm), nil
}

// PatchEnv merges set into the VM's existing environment and then removes the
// keys in unset; every other key is kept. A key may not appear in both. Like
// UpdateEnv, the result takes effect on the next Start.
func (s *VMService) PatchEnv(ctx context.Context, ref string, set map[string]string, unset []string) (*domain.VM, error) {
	if err := validateEnvKeys(set, unset); err != nil {
		return nil, err
	}
	for _, k := range unset {
		if _, ok := set[k]; ok {
			return nil, fmt.Errorf("env key %q is both set and unset: %w", k, domain.ErrValidation)
		}
	}
	// Serialize read-modify-write so concurrent patches can't drop each other's keys.
	s.envMu.Lock()
	defer s.envMu.Unlock()
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	merged := make(map[string]string, len(vm.Env)+len(set))
	for k, v := range vm.Env {
		merged[k] = v
	}
	for k, v := range set {
		merged[k] = v
	}
	for _, k := range unset {
		delete(merged, k)
	}
	if err := s.store.UpdateEnv(ctx, vm.ID, merged); err != nil {
		return nil, fmt.Errorf("store update env: %w", err)
	}
	vm.Env = merged
	log.Info("env patched", "id", vm.ID, "set", len(set), "unset", len(unset), "count", len(merged))
	return s.visible(ctx, vm), nil
}

func validateEnvKeys(set map[string]string, unset []string) error {
	check := func(k string) error {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("invalid env key %q: %w", k, domain.ErrValidation)
		}
		return nil
	}
	for k := range set {
		if err := check(k); err != nil {
			return err
		}
	}
	if err := domain.CheckUserEnvKeys(set); err != nil {
		return err
	}
	for _, k := range unset {
		if err := check(k); err != nil {
			return err
		}
	}
	return nil
}

// SetTags replaces all tags on a VM.
func (s *VMService) SetTags(ctx context.Context, ref string, tags []string) (*domain.VM, error) {
	for _, tag := range tags {
		if err := nxid.ValidateName(tag); err != nil {
			return nil, fmt.Errorf("invalid tag %q: %v: %w", tag, err, domain.ErrValidation)
		}
	}
	if len(tags) > 20 {
		return nil, fmt.Errorf("too many tags (max 20): %w", domain.ErrValidation)
	}

	// Held across the check and the write so concurrent calls can't both pass.
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()

	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}

	if p, pe := s.CallerPolicy(ctx); pe.Bound() {
		if err := pe.CheckTagChange(p, vm.Tags, tags); err != nil {
			return nil, fmt.Errorf("%w: %w", err, domain.ErrForbidden)
		}
	}

	// Adding do-not-reap after creation must pass the same persistent
	// sub-ceiling as CreateVM, so an ephemeral worker can't opt out of
	// reaping later.
	if domain.HasTag(tags, domain.TagDoNotReap) && !domain.HasTag(vm.Tags, domain.TagDoNotReap) {
		principal, hasPrincipal := domain.PrincipalFromContext(ctx)
		isNonLoopback := hasPrincipal && !(principal.AuthMethod == "loopback" && principal.Subject == "loopback")
		if pe := s.currentPolicy(); pe.Bound() && isNonLoopback {
			limits, matched := pe.EffectiveLimits(principal)
			if !matched {
				return nil, fmt.Errorf("policy denies tag %q for %q: %w", domain.TagDoNotReap, principal.Subject, domain.ErrForbidden)
			}
			// The persistent quota counts by owner, so only the owner (or an
			// admin) may exempt a VM from reaping.
			if !isNodeAdmin(pe, principal) && strings.TrimSpace(vm.Owner) != principal.Subject {
				return nil, fmt.Errorf("%q may not add tag %q to a VM it does not own: %w", principal.Subject, domain.TagDoNotReap, domain.ErrForbidden)
			}
			if err := s.enforcePersistentPolicy(ctx, limits, principal.Subject, vm.ID, vm.Cores, vm.MemoryMiB); err != nil {
				return nil, err
			}
		}
		// Tagging a VM that already holds hardware makes that hardware
		// persistent: a regular-VM grant doesn't cover it.
		if err := s.recheckVMHardware(ctx, &domain.VM{ID: vm.ID, Owner: vm.Owner, Tags: tags}); err != nil {
			return nil, err
		}
	}

	// Likewise reserve-memory: it holds memory while stopped, so it needs the
	// same policy permission as do-not-reap.
	if domain.HasTag(tags, domain.TagReserveMemory) && !domain.HasTag(vm.Tags, domain.TagReserveMemory) {
		principal, hasPrincipal := domain.PrincipalFromContext(ctx)
		isNonLoopback := hasPrincipal && !(principal.AuthMethod == "loopback" && principal.Subject == "loopback")
		if pe := s.currentPolicy(); pe.Bound() && isNonLoopback {
			limits, matched := pe.EffectiveLimits(principal)
			if !matched || !limits.AllowDoNotReap {
				return nil, fmt.Errorf("policy denies tag %q for %q: %w", domain.TagReserveMemory, principal.Subject, domain.ErrForbidden)
			}
			if !isNodeAdmin(pe, principal) && strings.TrimSpace(vm.Owner) != principal.Subject {
				return nil, fmt.Errorf("%q may not add tag %q to a VM it does not own: %w", principal.Subject, domain.TagReserveMemory, domain.ErrForbidden)
			}
		}
	}

	if err := s.store.SetTags(ctx, vm.ID, tags); err != nil {
		return nil, fmt.Errorf("set tags: %w", err)
	}

	vm.Tags = tags
	log.Info("tags updated", "id", vm.ID, "tags", tags)
	return s.visible(ctx, vm), nil
}

// replaceTimeout bounds replacing a container, once the old one is deleted.
const replaceTimeout = time.Minute

// UpdateImage replaces a VM's container image. The VM must be stopped.
// The old container is deleted and a new one created from the new image,
// preserving all existing configuration (network, drives, devices, env, init).
// The new image is pulled and checked first; if that fails, nothing changes.
// It cancels a pending crash restart: the VM stays stopped until it is started.
func (s *VMService) UpdateImage(ctx context.Context, ref, newImage string) (*domain.VM, error) {
	return s.UpdateImageWithOptions(ctx, ref, newImage, UpdateImageOptions{})
}

// UpdateImageOptions are the optional settings of an image update.
type UpdateImageOptions struct {
	// AllowRoot changes the VM's allow_root opt-in: nil keeps it and its
	// reason, true sets it (AllowRootReason must then be non-blank), false
	// clears it and its reason.
	AllowRoot *bool
	// AllowRootReason is the reason for AllowRoot true; it must be empty
	// otherwise.
	AllowRootReason string
}

// nextRoot returns the allow_root opt-in and reason the VM has after the
// update, given its current ones.
func (o UpdateImageOptions) nextRoot(allowRoot bool, reason string) (bool, string, error) {
	r := strings.TrimSpace(o.AllowRootReason)
	switch {
	case o.AllowRoot == nil:
		if r != "" {
			return false, "", fmt.Errorf("allow_root_reason is set but allow_root is not; set allow_root: true to run as root: %w", domain.ErrValidation)
		}
		return allowRoot, reason, nil
	case *o.AllowRoot:
		if r == "" {
			return false, "", fmt.Errorf("allow_root needs a non-empty allow_root_reason: %w", domain.ErrValidation)
		}
		return true, r, nil
	default:
		if r != "" {
			return false, "", fmt.Errorf("allow_root_reason is set but allow_root is false; set allow_root: true to run as root: %w", domain.ErrValidation)
		}
		return false, "", nil
	}
}

// UpdateImageWithOptions is UpdateImage that can also change the VM's
// allow_root opt-in. The new opt-in is checked against the caller's policy
// and applies to the check of the new image; it is stored with the image, so
// a refused update changes nothing.
func (s *VMService) UpdateImageWithOptions(ctx context.Context, ref, newImage string, opts UpdateImageOptions) (*domain.VM, error) {
	if newImage == "" {
		return nil, fmt.Errorf("image is required: %w", domain.ErrValidation)
	}
	if _, _, err := opts.nextRoot(false, ""); err != nil {
		return nil, err
	}

	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// Nothing may start the VM while its container is replaced.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("vm must be stopped to update image: %w", domain.ErrInvalidState)
	}
	// Otherwise the caller could put a program of theirs in a VM with rights
	// that they may not hand out.
	if err := s.authorizePrivileged(ctx, vm.Owner, vm.Tags, vm.Runtime, vm.Init, vm.NestedContainers); err != nil {
		return nil, err
	}

	if s.health != nil {
		if err := s.health.RuntimeHealthy(vm.Runtime); err != nil {
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
		}
	}

	if err := s.checkVMHostShares(ctx, vm); err != nil {
		return nil, err
	}
	// Recreating the container acquires its hardware again.
	if err := s.recheckVMHardware(ctx, vm); err != nil {
		return nil, err
	}

	// The opt-in the VM has after the update, and whether the caller's policy
	// grants it.
	nextAllowRoot, nextAllowRootReason, err := opts.nextRoot(vm.AllowRoot, vm.AllowRootReason)
	if err != nil {
		return nil, err
	}
	principal, remote, pe := s.policyCaller(ctx)
	// As on create: a cached private image outside the caller's image_scope
	// must not be swapped into the VM.
	if err := s.mayRunImage(principal, remote, pe, newImage); err != nil {
		return nil, err
	}
	var limits domain.NexusPolicyLimits
	if pe.Bound() {
		limits, _ = pe.EffectiveLimits(principal)
		// Under vm-root-check: warn the container logs this instead (see
		// rootPolicyDenied), as on create.
		if opts.AllowRoot != nil && *opts.AllowRoot && !limits.AllowRoot && s.rootCheck() == domain.RootCheckEnforce {
			return nil, fmt.Errorf("policy does not allow allow_root for %q: %w", principal.Subject, domain.ErrForbidden)
		}
	}
	// The container is checked and created as the VM is after the update.
	// Under vm-root-check: enforce an opt-in the caller's policy does not
	// grant doesn't count, so a root image is refused while a non-root one
	// still runs; under warn the container logs it (see rootPolicyDenied).
	policyDenied := rootPolicyDenied(pe, nextAllowRoot, limits)
	next := *vm
	next.AllowRoot, next.AllowRootReason = nextAllowRoot, nextAllowRootReason
	if policyDenied && s.rootCheck() == domain.RootCheckEnforce {
		next.AllowRoot, next.AllowRootReason = false, ""
	}

	// Build create opts from existing VM config (same as CreateVM).
	createOpts := []domain.CreateOpt{domain.WithHostname(vm.Name)}
	if vm.NetNSPath != "" {
		createOpts = append(createOpts, domain.WithNetNS(vm.NetNSPath))
	}
	if vm.Gateway != "" {
		if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
			log.Warn("update image: ensure dns gateway", "id", vm.ID, "gateway", vm.Gateway, "err", err)
		}
	}
	resolvConfPath, err := s.dns.GenerateResolvConf(vm.ID, vm.Gateway, vm.DNSConfig)
	if err == nil && resolvConfPath != "" {
		createOpts = append(createOpts, domain.WithResolvConf(resolvConfPath))
	}
	if vm.RootSize > 0 {
		createOpts = append(createOpts, domain.WithRootSize(vm.RootSize))
	}
	if vm.NestedContainers {
		createOpts = append(createOpts, domain.WithNestedContainers())
	}
	if vm.MemoryMiB > 0 {
		createOpts = append(createOpts, domain.WithMemoryLimit(domain.MemoryBytes(vm.MemoryMiB)))
	}
	if vm.Cores > 0 {
		createOpts = append(createOpts, domain.WithCPULimit(int64(vm.Cores)*100000, 100000, 0))
	}
	if env := s.containerEnv(vm); len(env) > 0 {
		var envSlice []string
		for k, v := range env {
			envSlice = append(envSlice, k+"="+v)
		}
		createOpts = append(createOpts, domain.WithEnv(envSlice))
	}

	// Bind-mount node_exporter when metrics are configured.
	if s.config.Metrics.NodeExporterPath != "" {
		createOpts = append(createOpts, domain.WithMounts([]domain.Mount{s.nodeExporterMount()}))
	}
	shareMounts, err := s.hostShareMountsForVM(ctx, vm)
	if err != nil {
		return nil, err
	}
	if len(shareMounts) > 0 {
		createOpts = append(createOpts, domain.WithMounts(shareMounts))
	}

	// Drives — get attached drives and add as bind mounts.
	if s.driveStore != nil && s.storage != nil {
		drives, err := s.driveStore.GetDrivesByVM(ctx, vm.ID)
		if err != nil {
			return nil, fmt.Errorf("get drives: %w", err)
		}
		if len(drives) > 0 {
			var mounts []domain.Mount
			for _, d := range drives {
				mounts = append(mounts, domain.Mount{
					HostPath:      s.storage.VolumePath(d.Name),
					ContainerPath: d.MountPath,
					ReadOnly:      d.ReadOnlyFor(vm.ID),
				})
			}
			createOpts = append(createOpts, domain.WithMounts(mounts))
		}
	}

	// Devices: attached mappings plus the devices the VM's classes resolve to.
	devInfos, err := s.vmDeviceInfos(ctx, vm)
	if err != nil {
		return nil, err
	}
	if len(devInfos) > 0 {
		createOpts = append(createOpts, domain.WithDevices(devInfos))
	}

	createOpts = append(createOpts, s.containerUserOpts(next.ContainerUser(), &next, policyDenied)...)

	// Everything that can fail on the new image happens before the old container
	// is deleted, so that a failure leaves the VM as it was.
	if err := s.runtime.CheckCreate(ctx, vm.ID, newImage, vm.Runtime, createOpts...); err != nil {
		return nil, fmt.Errorf("check new image: %w", err)
	}

	// Init injection — re-resolve for the new image. This is last because it
	// overwrites the VM's init script.
	templateID := vm.TemplateID
	if vm.Init {
		if s.templateStore != nil {
			initPath, newTemplateID, stopSignal, err := s.resolveVMInitScript(ctx, vm, newImage, s.templateForImage(ctx, vm, newImage))
			if err != nil {
				return nil, fmt.Errorf("init script for new image: %w", err)
			}
			templateID = newTemplateID
			createOpts = append(createOpts, domain.WithInitScript(initPath))
			if stopSignal != 0 {
				createOpts = append(createOpts, domain.WithStopSignal(stopSignal))
			}
		}
	}

	// From here on, a caller giving up must not leave the VM half replaced.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replaceTimeout)
	defer cancel()
	if err := s.runtime.Delete(ctx, vm.ID); err != nil {
		return nil, fmt.Errorf("delete old container: %w", err)
	}
	if err := s.runtime.Create(ctx, vm.ID, newImage, vm.Runtime, createOpts...); err != nil {
		return nil, fmt.Errorf("%w: create container with new image: %w (%s)", domain.ErrRuntimeFailed, err, s.restoreOldImage(ctx, vm))
	}
	if err := s.store.UpdateImageAndRoot(ctx, vm.ID, newImage, templateID, nextAllowRoot, nextAllowRootReason); err != nil {
		return nil, fmt.Errorf("store update image: %w", err)
	}
	s.cancelRestart(vm.ID)

	vm.Image = newImage
	vm.TemplateID = templateID
	vm.AllowRoot, vm.AllowRootReason = nextAllowRoot, nextAllowRootReason
	log.Info("image updated", "id", vm.ID, "name", vm.Name, "image", newImage, "allow_root", nextAllowRoot)
	return s.visible(ctx, vm), nil
}

// restoreOldImage creates the container of vm, which an image update deleted,
// from its old image again. It returns the outcome for the error message.
func (s *VMService) restoreOldImage(ctx context.Context, vm *domain.VM) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replaceTimeout)
	defer cancel()
	if err := s.recreateContainer(ctx, vm); err != nil {
		log.Error("update image: restore container from old image", "id", vm.ID, "image", vm.Image, "err", err)
		return fmt.Sprintf("the VM has no container now: creating it from the old image %s failed too: %v", vm.Image, err)
	}
	return fmt.Sprintf("the VM's container was created from the old image %s again, with a new root filesystem", vm.Image)
}

func validateResources(cores, memoryMiB int) error {
	if cores < 0 {
		return fmt.Errorf("cores must be non-negative: %w", domain.ErrValidation)
	}
	if memoryMiB < 0 {
		return fmt.Errorf("memory_mib must be non-negative: %w", domain.ErrValidation)
	}
	return nil
}

// UpdateResources changes the CPU core and memory limits of a VM, which must be
// stopped. nil leaves a limit as it is, and 0 removes it. The next start applies
// them; everything else about the VM, its root filesystem included, stays.
// It cancels a pending crash restart: the VM stays stopped until it is started.
//
// memoryMiB is in MiB; callers that take memory_gib convert it with
// domain.ResolveMemoryMiB.
func (s *VMService) UpdateResources(ctx context.Context, ref string, cores, memoryMiB *int) (*domain.VM, error) {
	if cores == nil && memoryMiB == nil {
		return nil, fmt.Errorf("cores, memory_mib or memory_gib is required: %w", domain.ErrValidation)
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// Nothing may start the VM with the old limits while they are replaced.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.storeResources(ctx, vm.ID, cores, memoryMiB); err != nil {
		return nil, err
	}
	s.cancelRestart(vm.ID)
	log.Info("resources updated", "id", vm.ID, "name", vm.Name, "cores", vm.Cores, "memory_mib", vm.MemoryMiB)
	return s.visible(ctx, vm), nil
}

// storeResources checks and stores new limits for VM id, and returns the VM with
// them. The caller holds the VM's lock.
func (s *VMService) storeResources(ctx context.Context, id string, cores, memoryMiB *int) (*domain.VM, error) {
	// Held across the check and the write so concurrent calls can't both pass.
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()

	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("vm must be stopped to update resources: %w", domain.ErrInvalidState)
	}
	if err := s.authorizePrivileged(ctx, vm.Owner, vm.Tags, vm.Runtime, vm.Init, vm.NestedContainers); err != nil {
		return nil, err
	}
	newCores, newMemMiB := vm.Cores, vm.MemoryMiB
	if cores != nil {
		newCores = *cores
	}
	if memoryMiB != nil {
		newMemMiB = *memoryMiB
	}
	if err := validateResources(newCores, newMemMiB); err != nil {
		return nil, err
	}
	if err := domain.ValidateMemoryForRuntime(vm.Runtime, newMemMiB); err != nil {
		return nil, err
	}
	// A VM holding hardware keeps a bounded memory limit: clearing it to 0
	// would count its claim as nothing.
	var devices []*domain.Device
	if s.deviceStore != nil {
		if devices, err = s.deviceStore.GetDevicesByVM(ctx, vm.ID); err != nil {
			return nil, fmt.Errorf("get devices: %w", err)
		}
	}
	if err := validateVMHardware(vm.Runtime, newMemMiB, vm.DeviceClasses, devices); err != nil {
		return nil, err
	}
	if p, pe := s.CallerPolicy(ctx); pe.Bound() {
		if err := s.enforceResourceChange(ctx, pe, p, vm, newCores, newMemMiB); err != nil {
			return nil, err
		}
	}
	if err := s.store.UpdateResources(ctx, vm.ID, newCores, newMemMiB); err != nil {
		return nil, fmt.Errorf("store update resources: %w", err)
	}
	vm.Cores, vm.MemoryMiB = newCores, newMemMiB
	return vm, nil
}

// UpdateShares replaces the host shares of a VM, which must be stopped, with
// shares, each "<share>" or "<share>/<subpath>". auto_attach shares are always
// kept. The container is rebuilt with the new mounts on its root filesystem;
// everything else about the VM stays. Like UpdateResources, it cancels a
// pending crash restart.
func (s *VMService) UpdateShares(ctx context.Context, ref string, shares []string) (*domain.VM, error) {
	return s.changeShares(ctx, ref, func([]string) []string { return shares })
}

// PatchShares adds and removes individual host shares of a VM, keeping the
// rest; otherwise it is like UpdateShares. Removing a share that the VM doesn't
// have does nothing, and removing an auto_attach share is refused.
func (s *VMService) PatchShares(ctx context.Context, ref string, add, remove []string) (*domain.VM, error) {
	add, remove = trimShares(add), trimShares(remove)
	if len(add) == 0 && len(remove) == 0 {
		return nil, fmt.Errorf("add or remove is required: %w", domain.ErrValidation)
	}
	byName := s.hostShareAllowlist()
	for _, entry := range remove {
		if slices.Contains(add, entry) {
			return nil, fmt.Errorf("host share %q is both added and removed: %w", entry, domain.ErrValidation)
		}
		if byName[entry].AutoAttach {
			return nil, fmt.Errorf("host share %q is attached to every VM (auto_attach) and can't be removed: %w", entry, domain.ErrValidation)
		}
	}
	return s.changeShares(ctx, ref, func(current []string) []string {
		kept := slices.DeleteFunc(slices.Clone(current), func(entry string) bool {
			return slices.Contains(remove, entry)
		})
		return append(kept, add...)
	})
}

func trimShares(entries []string) []string {
	var out []string
	for _, entry := range entries {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// changeShares replaces the host shares of a stopped VM by what change makes of
// the current ones, and rebuilds its container.
func (s *VMService) changeShares(ctx context.Context, ref string, change func(current []string) []string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	// Nothing may start the VM while its container is replaced.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("vm must be stopped to change its host shares: %w", domain.ErrInvalidState)
	}
	if err := s.authorizePrivileged(ctx, vm.Owner, vm.Tags, vm.Runtime, vm.Init, vm.NestedContainers); err != nil {
		return nil, err
	}
	requested := change(vm.Shares)
	if err := s.checkShareAttach(s.callerShareAccess(ctx), addedShares(vm.Shares, requested)); err != nil {
		return nil, err
	}
	// The shares the VM ends up with must all be allowed to its owner
	// (enforce only). Removing every refused share passes, so a stopped VM
	// whose owner lost a grant, or that has no owner, can always be cleaned up.
	if err := s.checkResultingOwnerShares(vm.Owner, requested); err != nil {
		return nil, err
	}
	names, _, err := s.resolveHostShareMounts(ctx, requested)
	if err != nil {
		return nil, err
	}

	// From here on, a caller giving up must not leave the VM half changed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replaceTimeout)
	defer cancel()
	old := vm.Shares
	if err := s.store.UpdateShares(ctx, vm.ID, names); err != nil {
		return nil, fmt.Errorf("store update shares: %w", err)
	}
	vm.Shares = names
	if err := s.recreateContainer(ctx, vm); err != nil {
		// ctx may have run out.
		undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replaceTimeout)
		defer cancel()
		if undoErr := s.store.UpdateShares(undoCtx, vm.ID, old); undoErr != nil {
			log.Error("update shares: restore the old shares", "id", vm.ID, "err", undoErr)
		}
		return nil, fmt.Errorf("recreate container: %w", err)
	}
	s.cancelRestart(vm.ID)
	s.syncVM(ctx, vm)
	log.Info("host shares updated", "id", vm.ID, "name", vm.Name, "shares", names)
	return s.visible(ctx, vm), nil
}

// ResetNetwork deletes the bridge and clears CNI state. Refuses if any VMs exist.
func (s *VMService) ResetNetwork(ctx context.Context) error {
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return fmt.Errorf("list vms: %w", err)
	}
	if len(vms) > 0 {
		return fmt.Errorf("%d VM(s) exist, delete them first: %w", len(vms), domain.ErrNetworkInUse)
	}
	return s.network.ResetNetwork(ctx)
}

// --- Drive operations ---

// CreateDrive creates a new persistent data volume.
func (s *VMService) CreateDrive(ctx context.Context, params domain.CreateDriveParams) (*domain.Drive, error) {
	if s.storage == nil {
		return nil, fmt.Errorf("drives not enabled: %w", domain.ErrValidation)
	}
	if params.Name == "" {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(params.Name); err != nil {
		return nil, fmt.Errorf("invalid name: %v: %w", err, domain.ErrValidation)
	}
	if params.MountPath == "" {
		return nil, fmt.Errorf("mount_path is required: %w", domain.ErrValidation)
	}
	if err := domain.CheckNotSecretsPath("mount_path", params.MountPath); err != nil {
		return nil, err
	}
	if params.Size == "" {
		return nil, fmt.Errorf("size is required: %w", domain.ErrValidation)
	}

	sizeBytes, err := bytesize.Parse(params.Size)
	if err != nil {
		return nil, fmt.Errorf("%v: %w", err, domain.ErrValidation)
	}
	if err := checkSize("size", sizeBytes); err != nil {
		return nil, err
	}

	tags, err := validateDriveTags(params.Tags)
	if err != nil {
		return nil, err
	}

	owner := strings.TrimSpace(params.Owner)
	principal, hasPrincipal := domain.PrincipalFromContext(ctx)
	isNonLoopback := hasPrincipal && !(principal.AuthMethod == "loopback" && principal.Subject == "loopback")
	if owner == "" && isNonLoopback && principal.Subject != "" {
		owner = principal.Subject
	}
	var admit func() error
	if pe := s.currentPolicy(); pe.Bound() && isNonLoopback {
		if owner, err = policyOwner(pe, principal, params.Owner); err != nil {
			return nil, err
		}
		admit = func() error { return s.enforceDrivePolicyQuotas(ctx, pe, principal, sizeBytes) }
	}
	if err := s.authorizeNewDrive(ctx, owner, tags); err != nil {
		return nil, err
	}
	quota, err := s.reserveQuota(owner, quotaUsage{storage: int64(sizeBytes)}, admit)
	if err != nil {
		return nil, err
	}
	defer quota.release()

	d := &domain.Drive{
		ID:        nxid.New(),
		NodeID:    s.nodeID(),
		Owner:     owner,
		Tags:      tags,
		Name:      params.Name,
		SizeBytes: sizeBytes,
		MountPath: params.MountPath,
		CreatedAt: time.Now().UTC(),
	}

	if _, err := s.storage.CreateVolume(ctx, d.Name, d.SizeBytes); err != nil {
		return nil, fmt.Errorf("create volume: %w", err)
	}

	if err := quota.commit(func() error { return s.driveStore.CreateDrive(ctx, d) }); err != nil {
		s.storage.DeleteVolume(ctx, d.Name) //nolint:errcheck // best-effort rollback
		return nil, fmt.Errorf("store create drive: %w", err)
	}

	s.syncDrive(ctx, d)
	log.Info("drive created", "id", d.ID, "name", d.Name, "size", d.SizeBytes, "owner", d.Owner, "principal", principalName(ctx))
	return d, nil
}

// GetDrive retrieves a drive by ID or name. The caller's vm_scope must cover
// the drive.
func (s *VMService) GetDrive(ctx context.Context, ref string) (*domain.Drive, error) {
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeDrive(ctx, d, driveReadCaps...); err != nil {
		return nil, err
	}
	return d, nil
}

// ListDrives returns the drives the caller's vm_scope covers.
func (s *VMService) ListDrives(ctx context.Context) ([]*domain.Drive, error) {
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return nil, err
	}
	access := s.driveAccess(ctx, driveReadCaps...)
	if access.Operator() {
		return drives, nil
	}
	visible := drives[:0]
	for _, d := range drives {
		if access.Allows(d.Owner, d.Tags) {
			visible = append(visible, d)
		}
	}
	return visible, nil
}

// DeleteDrive removes a drive. Fails if the drive is attached to a VM.
func (s *VMService) DeleteDrive(ctx context.Context, ref string) error {
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return err
	}
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return err
	}
	if d.Attached() {
		return fmt.Errorf("drive %q attached to %s: %w", d.Name, describeAttachments(d), domain.ErrDriveAttached)
	}
	unlockCustody := s.lockCustody(d.ID)
	defer unlockCustody()
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return err
	}
	if d.Attached() {
		return fmt.Errorf("drive %q attached to %s: %w", d.Name, describeAttachments(d), domain.ErrDriveAttached)
	}
	// A protected drive goes only once its credentials are retired.
	if d.CredentialProtected {
		active, err := s.driveHasActiveCredential(ctx, d.ID)
		if err != nil {
			return fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
		}
		if active {
			return fmt.Errorf("drive %q holds a credential that isn't retired; retire it first: %w", d.Name, domain.ErrInvalidState)
		}
	}
	if s.tiering != nil {
		// No tier transition may run while the drive goes.
		unlock, err := s.tiering.lockDrive(ctx, d.ID)
		if err != nil {
			return err
		}
		defer unlock()
		if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
			return err
		}
		if d.Attached() {
			return fmt.Errorf("drive %q attached to %s: %w", d.Name, describeAttachments(d), domain.ErrDriveAttached)
		}
	}

	// Its snapshots outlive it: a drive that has some, or that a schedule
	// matches, gets a last one first.
	if err := s.preDeleteSnapshotLocked(ctx, d); err != nil {
		return err
	}
	if err := s.recordDriveDeleted(ctx, d); err != nil {
		return err
	}
	if err := s.deleteDriveDataLocked(ctx, d); err != nil {
		return err
	}
	if err := s.driveStore.DeleteDrive(ctx, d.ID); err != nil {
		return fmt.Errorf("store delete drive: %w", err)
	}
	s.syncDriveDeleted(ctx, d.ID)

	log.Info("drive deleted", "id", d.ID, "name", d.Name, "principal", principalName(ctx))
	return nil
}

// AttachDrive attaches a drive to a stopped VM, recreating the container
// with the new mount.
func (s *VMService) AttachDrive(ctx context.Context, driveRef, vmRef string) error {
	return s.AttachDriveWithOptions(ctx, driveRef, vmRef, AttachDriveOptions{})
}

// AttachDriveOptions holds per-attachment settings.
type AttachDriveOptions struct {
	ReadOnly bool // mount the drive read-only for this attachment
}

// AttachDriveWithOptions is AttachDrive with per-attachment settings.
func (s *VMService) AttachDriveWithOptions(ctx context.Context, driveRef, vmRef string, opts AttachDriveOptions) error {
	vm, err := s.resolveToChange(ctx, vmRef, capDriveCreate)
	if err != nil {
		return err
	}
	// Nothing may start the VM while its container is replaced; a pending
	// restart waits.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return err
	}
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("VM must be stopped to attach drives: %w", domain.ErrInvalidState)
	}

	d, err := s.driveStore.ResolveDrive(ctx, driveRef)
	if err != nil {
		return err
	}
	// Enrollment may not mark or key the drive while it is attached.
	unlockCustody := s.lockCustody(d.ID)
	defer unlockCustody()
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return err
	}
	// The drive's own owner and tags decide, read-only included, whether or
	// not it is attached anywhere. Authorization comes first so a caller who
	// may not use the drive learns nothing about its custody.
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return err
	}
	if err := checkCustodyAttach(d, vm.ID, opts.ReadOnly); err != nil {
		return err
	}
	// The first attachment marks a keyed drive as used for good.
	if err := s.noteKeyed(ctx, domain.KeyedKindDrive, d.ID, true); err != nil {
		return err
	}
	if _, ok := d.Attachment(vm.ID); ok {
		return fmt.Errorf("drive %q is already attached to VM %s: %w", d.Name, vm.Name, domain.ErrValidation)
	}
	if w, ok := d.Writer(); ok && !opts.ReadOnly {
		return fmt.Errorf("drive %q is already attached writable to VM %s; attach it read-only or detach that VM first: %w",
			d.Name, w.VMID, domain.ErrDriveAttached)
	}
	// Sharing an attached drive shows its data to this VM too.
	for _, a := range d.Attachments {
		if err := s.authorizeAttached(ctx, a.VMID, capDriveCreate); err != nil {
			return err
		}
	}

	// The new container mounts the drive's volume, so it must be hot.
	releaseDrive, err := s.holdDriveHot(ctx, d)
	if err != nil {
		return err
	}
	defer releaseDrive()

	if err := s.driveStore.AttachDrive(ctx, d.ID, vm.ID, opts.ReadOnly); err != nil {
		return fmt.Errorf("store attach: %w", err)
	}
	// A protected drive is bound to the first VM it is attached to.
	firstBind := d.CredentialProtected && d.CredentialVMID == ""
	if firstBind {
		if err := s.driveStore.UpdateDriveCredentialCustody(ctx, d.ID, true, vm.ID); err != nil {
			s.driveStore.DetachDrive(ctx, d.ID, vm.ID) //nolint:errcheck // best-effort rollback
			return fmt.Errorf("bind drive %q to VM %s: %w", d.Name, vm.Name, err)
		}
	}

	if err := s.recreateContainer(ctx, vm); err != nil {
		s.driveStore.DetachDrive(ctx, d.ID, vm.ID) //nolint:errcheck // best-effort rollback
		if firstBind {
			// Undo the binding but never the protection.
			s.driveStore.UpdateDriveCredentialCustody(ctx, d.ID, true, "") //nolint:errcheck // best-effort rollback
		}
		return fmt.Errorf("recreate container: %w", err)
	}
	s.syncDrive(ctx, s.reloadDrive(ctx, d))

	log.Info("drive attached", "drive", d.Name, "vm", vm.Name, "read_only", opts.ReadOnly, "principal", principalName(ctx))
	return nil
}

// DetachDrive detaches a drive from its only VM, recreating the container
// without the mount. A drive attached to several VMs needs
// DetachDriveFromVM.
func (s *VMService) DetachDrive(ctx context.Context, driveRef string) error {
	return s.DetachDriveFromVM(ctx, driveRef, "")
}

// DetachDriveFromVM detaches a drive from one VM, recreating that VM's
// container without the mount. Other VMs attached to the drive keep it
// and may stay running. With vmRef empty the drive must have at most one
// attachment. Detaching a drive that isn't attached to the VM is a no-op.
func (s *VMService) DetachDriveFromVM(ctx context.Context, driveRef, vmRef string) error {
	d, err := s.driveStore.ResolveDrive(ctx, driveRef)
	if err != nil {
		return err
	}
	if err := s.authorizeDrive(ctx, d, driveChangeCaps...); err != nil {
		return err
	}

	var vm *domain.VM
	if vmRef == "" {
		switch len(d.Attachments) {
		case 0:
			return nil // already detached, idempotent
		case 1:
		default:
			return fmt.Errorf("drive %q is attached to %d VMs; name the VM to detach it from: %w",
				d.Name, len(d.Attachments), domain.ErrValidation)
		}
		vmID := d.Attachments[0].VMID
		if err := s.authorizeAttached(ctx, vmID, capDriveCreate); err != nil {
			return err
		}
		vm, err = s.store.Get(ctx, vmID)
		if err != nil {
			return err
		}
		if err := s.checkNotRunsAs(ctx, vm); err != nil {
			return err
		}
	} else {
		vm, err = s.resolveToChange(ctx, vmRef, capDriveCreate)
		if err != nil {
			return err
		}
	}
	if _, ok := d.Attachment(vm.ID); !ok {
		return nil // not attached to this VM, idempotent
	}
	// Nothing may start the VM while its container is replaced; a pending
	// restart waits. Read both again under the lock.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return err
	}
	if d, err = s.driveStore.GetDrive(ctx, d.ID); err != nil {
		return err
	}
	att, ok := d.Attachment(vm.ID)
	if !ok {
		return nil // detached meanwhile, idempotent
	}
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("VM must be stopped to detach drives: %w", domain.ErrInvalidState)
	}

	if err := s.driveStore.DetachDrive(ctx, d.ID, vm.ID); err != nil {
		return fmt.Errorf("store detach: %w", err)
	}

	if err := s.recreateContainer(ctx, vm); err != nil {
		s.driveStore.AttachDrive(ctx, d.ID, vm.ID, att.ReadOnly) //nolint:errcheck // best-effort rollback
		return fmt.Errorf("recreate container: %w", err)
	}
	d = s.reloadDrive(ctx, d)
	s.syncDrive(ctx, d)
	s.noteDriveUsed(d.ID)

	log.Info("drive detached", "drive", d.Name, "vm", vm.Name, "attachments", len(d.Attachments), "principal", principalName(ctx))
	return nil
}

// reloadDrive re-reads d after its attachments changed, falling back to d.
func (s *VMService) reloadDrive(ctx context.Context, d *domain.Drive) *domain.Drive {
	if fresh, err := s.driveStore.GetDrive(ctx, d.ID); err == nil {
		return fresh
	}
	return d
}

// describeAttachments names the VMs a drive is attached to, for errors.
func describeAttachments(d *domain.Drive) string {
	if len(d.Attachments) == 1 {
		return "VM " + d.Attachments[0].VMID
	}
	ids := make([]string, len(d.Attachments))
	for i, a := range d.Attachments {
		ids[i] = a.VMID
	}
	return fmt.Sprintf("%d VMs (%s)", len(ids), strings.Join(ids, ", "))
}

// --- Device operations ---

// validatePermissions checks that s contains only 'r', 'w', 'm' with no duplicates.
func validatePermissions(s string) bool {
	if len(s) == 0 || len(s) > 3 {
		return false
	}
	seen := make(map[rune]bool, 3)
	for _, c := range s {
		if c != 'r' && c != 'w' && c != 'm' {
			return false
		}
		if seen[c] {
			return false
		}
		seen[c] = true
	}
	return true
}

// CreateDevice registers a new host device mapping.
func (s *VMService) CreateDevice(ctx context.Context, params domain.CreateDeviceParams) (*domain.Device, error) {
	if s.deviceStore == nil {
		return nil, fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	if err := s.checkDefineDevice(ctx); err != nil {
		return nil, err
	}
	params, err := normalizeDevice(params)
	if err != nil {
		return nil, err
	}
	if err := checkDangerousDevice(params.HostPath, s.config.DangerousDeviceAllow); err != nil {
		return nil, err
	}
	if !domain.IsCDIDevice(params.HostPath) {
		if _, err := statDevice(params.HostPath); err != nil {
			return nil, err
		}
	}

	d := newDeviceMapping(params)

	if err := s.deviceStore.CreateDevice(ctx, d); err != nil {
		return nil, fmt.Errorf("store create device: %w", err)
	}

	log.Info("device created", "id", d.ID, "name", d.Name, "host_path", d.HostPath)
	return d, nil
}

// GetDevice retrieves a device by ID or name.
func (s *VMService) GetDevice(ctx context.Context, ref string) (*domain.Device, error) {
	if s.deviceStore == nil {
		return nil, fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	return s.deviceStore.ResolveDevice(ctx, ref)
}

// ListDevices returns all devices.
func (s *VMService) ListDevices(ctx context.Context) ([]*domain.Device, error) {
	if s.deviceStore == nil {
		return nil, fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	return s.deviceStore.ListDevices(ctx)
}

// DeleteDevice removes a device. Fails if the device is attached to a VM.
func (s *VMService) DeleteDevice(ctx context.Context, ref string) error {
	if s.deviceStore == nil {
		return fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	d, err := s.deviceStore.ResolveDevice(ctx, ref)
	if err != nil {
		return err
	}
	if d.VMID != "" {
		return fmt.Errorf("device %q attached to VM %s: %w", d.HostPath, d.VMID, domain.ErrDeviceAttached)
	}

	if err := s.deviceStore.DeleteDevice(ctx, d.ID); err != nil {
		return fmt.Errorf("store delete device: %w", err)
	}

	log.Info("device deleted", "id", d.ID, "host_path", d.HostPath)
	return nil
}

// AttachDevice attaches a device to a stopped VM, recreating the container
// with the new device mapping.
func (s *VMService) AttachDevice(ctx context.Context, deviceRef, vmRef string) error {
	if s.deviceStore == nil {
		return fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	vm, err := s.resolveToChange(ctx, vmRef, capDeviceAttach)
	if err != nil {
		return err
	}
	// Nothing may start the VM while its container is replaced; a pending
	// restart waits.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return err
	}
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("VM must be stopped to attach devices: %w", domain.ErrInvalidState)
	}

	d, err := s.deviceStore.ResolveDevice(ctx, deviceRef)
	if err != nil {
		return err
	}
	if slices.Contains(d.VMIDs, vm.ID) {
		return nil // already attached to this VM, idempotent
	}
	if d.VMID != "" && !d.Shared {
		return fmt.Errorf("device already attached to VM %s: %w", d.VMID, domain.ErrDeviceAttached)
	}
	attached, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
	if err != nil {
		return fmt.Errorf("get devices: %w", err)
	}
	if err := validateVMHardware(vm.Runtime, vm.MemoryMiB, vm.DeviceClasses, append(attached, d)); err != nil {
		return err
	}
	// A mapping defined before the guard, or whose allowlist entry was since
	// removed, is not attached.
	if err := checkDangerousDevice(d.HostPath, s.config.DangerousDeviceAllow); err != nil {
		return err
	}
	if pe := s.currentPolicy(); pe.Bound() {
		classes, err := s.vmAllHardwareClasses(ctx, vm, d.HostPath)
		if err != nil {
			return err
		}
		if err := s.checkHardwarePolicy(ctx, pe, hardwareCheck{
			owner: vm.Owner, vmID: vm.ID, persistent: domain.HasTag(vm.Tags, domain.TagDoNotReap), classes: classes,
		}); err != nil {
			return err
		}
	}

	if err := s.deviceStore.AttachDevice(ctx, d.ID, vm.ID); err != nil {
		return fmt.Errorf("store attach: %w", err)
	}

	if err := s.recreateContainer(ctx, vm); err != nil {
		s.deviceStore.DetachDeviceFromVM(ctx, d.ID, vm.ID) //nolint:errcheck // best-effort rollback
		return fmt.Errorf("recreate container: %w", err)
	}

	log.Info("device attached", "device", d.HostPath, "vm", vm.Name)
	return nil
}

// DetachDevice detaches a device from its VM, recreating the container
// without the device mapping.
func (s *VMService) DetachDevice(ctx context.Context, deviceRef string) error {
	if s.deviceStore == nil {
		return fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	d, err := s.deviceStore.ResolveDevice(ctx, deviceRef)
	if err != nil {
		return err
	}
	if d.VMID == "" {
		return nil // already detached, idempotent
	}

	if err := s.authorizeAttached(ctx, d.VMID, capDeviceAttach); err != nil {
		return err
	}
	vm, err := s.store.Get(ctx, d.VMID)
	if err != nil {
		return err
	}
	if err := s.checkNotRunsAs(ctx, vm); err != nil {
		return err
	}
	// Nothing may start the VM while its container is replaced; a pending
	// restart waits. Read both again under the lock.
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return err
	}
	if d, err = s.deviceStore.GetDevice(ctx, d.ID); err != nil {
		return err
	}
	if !slices.Contains(d.VMIDs, vm.ID) {
		// Detached, or moved to another VM, meanwhile.
		if d.VMID == "" {
			return nil
		}
		return fmt.Errorf("device %q was attached to VM %s meanwhile: %w", d.HostPath, d.VMID, domain.ErrDeviceAttached)
	}
	if vm.State == domain.VMStateRunning {
		return fmt.Errorf("VM must be stopped to detach devices: %w", domain.ErrInvalidState)
	}

	// A shared mapping held by several VMs is detached from this one only.
	if err := s.deviceStore.DetachDeviceFromVM(ctx, d.ID, vm.ID); err != nil {
		return fmt.Errorf("store detach: %w", err)
	}

	if err := s.recreateContainer(ctx, vm); err != nil {
		s.deviceStore.AttachDevice(ctx, d.ID, vm.ID) //nolint:errcheck // best-effort rollback
		return fmt.Errorf("recreate container: %w", err)
	}

	log.Info("device detached", "device", d.HostPath, "vm", vm.Name)
	return nil
}

// SyncDNS loads all existing VM records into the DNS manager.
// Called once at startup to populate the hosts file.
func (s *VMService) SyncDNS(ctx context.Context) error {
	if s.netStore != nil {
		nets, err := s.netStore.ListNetworks(ctx)
		if err != nil {
			return fmt.Errorf("list networks for dns sync: %w", err)
		}
		for _, n := range nets {
			if n.Gateway != "" {
				if err := s.dns.EnsureGateway(ctx, n.Gateway); err != nil {
					log.Warn("dns sync: ensure network gateway", "network", n.ID, "gateway", n.Gateway, "err", err)
				}
			}
		}
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return fmt.Errorf("list vms for dns sync: %w", err)
	}
	var count int
	for _, vm := range vms {
		if vm.Gateway != "" {
			if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
				log.Warn("dns sync: ensure vm gateway", "id", vm.ID, "gateway", vm.Gateway, "err", err)
			}
		}
		if vm.IP != "" {
			if err := s.dns.AddRecord(ctx, vm.Name, vm.IP); err != nil {
				return fmt.Errorf("dns sync %s: %w", vm.Name, err)
			}
			count++
		}
	}
	log.Info("dns synced", "records", count)
	return nil
}

// recreateContainer replaces the containerd container for a VM, keeping its rootfs,
// applying the current set of attached drives as mounts and devices.
func (s *VMService) recreateContainer(ctx context.Context, vm *domain.VM) error {
	if err := s.checkVMHostShares(ctx, vm); err != nil {
		return err
	}
	var mounts []domain.Mount
	if s.driveStore != nil && s.storage != nil {
		drives, err := s.driveStore.GetDrivesByVM(ctx, vm.ID)
		if err != nil {
			return fmt.Errorf("get drives: %w", err)
		}
		for _, d := range drives {
			mounts = append(mounts, domain.Mount{
				HostPath:      s.storage.VolumePath(d.Name),
				ContainerPath: d.MountPath,
				ReadOnly:      d.ReadOnlyFor(vm.ID),
			})
		}
	}

	if s.config.Metrics.NodeExporterPath != "" {
		mounts = append(mounts, s.nodeExporterMount())
	}
	shareMounts, err := s.hostShareMountsForVM(ctx, vm)
	if err != nil {
		return err
	}
	mounts = append(mounts, shareMounts...)

	deviceInfos, err := s.vmDeviceInfos(ctx, vm)
	if err != nil {
		return err
	}

	if vm.Gateway != "" {
		if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
			log.Warn("recreate: ensure dns gateway", "id", vm.ID, "gateway", vm.Gateway, "err", err)
		}
	}

	resolvConfPath, err := s.dns.GenerateResolvConf(vm.ID, vm.Gateway, vm.DNSConfig)
	if err != nil {
		return fmt.Errorf("dns resolv.conf: %w", err)
	}

	if err := s.runtime.Stop(ctx, vm.ID); err != nil {
		log.Debug("runtime stop before recreate", "id", vm.ID, "err", err)
	}
	createOpts := []domain.CreateOpt{domain.WithHostname(vm.Name)}
	if vm.NetNSPath != "" {
		createOpts = append(createOpts, domain.WithNetNS(vm.NetNSPath))
	}
	if len(mounts) > 0 {
		createOpts = append(createOpts, domain.WithMounts(mounts))
	}
	if len(deviceInfos) > 0 {
		createOpts = append(createOpts, domain.WithDevices(deviceInfos))
	}
	if resolvConfPath != "" {
		createOpts = append(createOpts, domain.WithResolvConf(resolvConfPath))
	}
	if vm.RootSize > 0 {
		createOpts = append(createOpts, domain.WithRootSize(vm.RootSize))
	}
	if vm.NestedContainers {
		createOpts = append(createOpts, domain.WithNestedContainers())
	}
	if vm.MemoryMiB > 0 {
		createOpts = append(createOpts, domain.WithMemoryLimit(domain.MemoryBytes(vm.MemoryMiB)))
	}
	if vm.Cores > 0 {
		createOpts = append(createOpts, domain.WithCPULimit(int64(vm.Cores)*100000, 100000, 0))
	}
	if vm.Init {
		script := vm.ScriptOverride
		distro := ""
		if script == "" && s.templateStore != nil && vm.TemplateID != "" {
			tmpl, err := s.templateStore.GetTemplate(ctx, vm.TemplateID)
			if err != nil {
				return fmt.Errorf("get template for init: %w", err)
			}
			script = tmpl.Script
			distro = tmpl.Distro
		}
		if script != "" {
			if distro != "" && s.config.Metrics.NodeExporterPath != "" {
				script = injectMetricsService(script, distro, s.config.Metrics)
			}
			path, err := s.writeInitScript(vm.ID, vm.Runtime, script)
			if err != nil {
				return fmt.Errorf("write init script: %w", err)
			}
			createOpts = append(createOpts, domain.WithInitScript(path))
			if sig := initStopSignal(script); sig != 0 {
				createOpts = append(createOpts, domain.WithStopSignal(sig))
			}
		}
	}

	if env := s.containerEnv(vm); len(env) > 0 {
		var envSlice []string
		for k, v := range env {
			envSlice = append(envSlice, k+"="+v)
		}
		createOpts = append(createOpts, domain.WithEnv(envSlice))
	}

	// The VM was admitted when it was created (or its image updated), so
	// recreating its container keeps its user but does not check root again:
	// VMs made before the root check keep working.
	createOpts = append(createOpts, domain.WithUser(vm.User), domain.WithAdditionalGIDs(vm.AdditionalGIDs))

	// Not Delete and Create: that would discard the VM's rootfs.
	if err := s.runtime.Recreate(ctx, vm.ID, vm.Image, vm.Runtime, createOpts...); err != nil {
		return fmt.Errorf("%w: recreate: %w", domain.ErrRuntimeFailed, err)
	}
	return nil
}

// SyncShell detects the root user's default shell from inside a running VM
// and persists it to the shell field. Returns the updated VM.
func (s *VMService) SyncShell(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if vm.State != domain.VMStateRunning {
		return nil, errNotRunning(vm, "detect its shell")
	}

	result, err := s.runtime.Exec(ctx, vm.ID, []string{"getent", "passwd", "root"})
	if err != nil {
		return nil, fmt.Errorf("exec getent: %w", err)
	}
	if result.ExitCode != 0 {
		return nil, fmt.Errorf("getent exited %d: %s", result.ExitCode, result.Stderr)
	}

	shell, err := parseShellFromPasswd(result.Stdout)
	if err != nil {
		return nil, err
	}

	if shell != vm.Shell {
		if err := s.store.UpdateShell(ctx, vm.ID, shell); err != nil {
			return nil, fmt.Errorf("update shell: %w", err)
		}
	}

	vm, err = s.store.Get(ctx, vm.ID)
	return s.visibleVM(ctx, vm, err)
}

// parseShellFromPasswd extracts the shell (field 7) from a passwd-format line.
func parseShellFromPasswd(output string) (string, error) {
	line := strings.TrimSpace(strings.SplitN(output, "\n", 2)[0])
	if line == "" {
		return "", fmt.Errorf("empty passwd output: %w", domain.ErrValidation)
	}
	fields := strings.Split(line, ":")
	if len(fields) < 7 {
		return "", fmt.Errorf("malformed passwd line (%d fields): %w", len(fields), domain.ErrValidation)
	}
	shell := fields[6]
	if shell == "" {
		return "", fmt.Errorf("empty shell in passwd: %w", domain.ErrValidation)
	}
	if !strings.HasPrefix(shell, "/") {
		return "", fmt.Errorf("shell %q is not an absolute path: %w", shell, domain.ErrValidation)
	}
	return shell, nil
}

// --- Template operations ---

// CreateTemplate creates a new provisioning template.
func (s *VMService) CreateTemplate(ctx context.Context, params domain.CreateTemplateParams) (*domain.Template, error) {
	if s.templateStore == nil {
		return nil, fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	if params.Name == "" {
		return nil, fmt.Errorf("name is required: %w", domain.ErrValidation)
	}
	if params.Distro == "" {
		return nil, fmt.Errorf("distro is required: %w", domain.ErrValidation)
	}
	if params.Script == "" {
		return nil, fmt.Errorf("script is required: %w", domain.ErrValidation)
	}

	now := time.Now().UTC()
	t := &domain.Template{
		ID:        nxid.New(),
		Name:      params.Name,
		Distro:    params.Distro,
		Script:    params.Script,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.templateStore.CreateTemplate(ctx, t); err != nil {
		return nil, fmt.Errorf("store create template: %w", err)
	}
	log.Info("template created", "id", t.ID, "name", t.Name, "distro", t.Distro)
	return t, nil
}

// GetTemplate retrieves a template by ID or name.
func (s *VMService) GetTemplate(ctx context.Context, ref string) (*domain.Template, error) {
	if s.templateStore == nil {
		return nil, fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	return s.templateStore.ResolveTemplate(ctx, ref)
}

// ListTemplates returns all templates.
func (s *VMService) ListTemplates(ctx context.Context) ([]*domain.Template, error) {
	if s.templateStore == nil {
		return nil, fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	return s.templateStore.ListTemplates(ctx)
}

// UpdateTemplate updates a template's name, distro, and script.
func (s *VMService) UpdateTemplate(ctx context.Context, ref string, params domain.CreateTemplateParams) (*domain.Template, error) {
	if s.templateStore == nil {
		return nil, fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	if err := s.authorizeShared(ctx, "template"); err != nil {
		return nil, err
	}
	t, err := s.templateStore.ResolveTemplate(ctx, ref)
	if err != nil {
		return nil, err
	}
	name := params.Name
	if name == "" {
		name = t.Name
	}
	distro := params.Distro
	if distro == "" {
		distro = t.Distro
	}
	script := params.Script
	if script == "" {
		script = t.Script
	}
	if err := s.templateStore.UpdateTemplate(ctx, t.ID, name, distro, script); err != nil {
		return nil, fmt.Errorf("update template: %w", err)
	}
	log.Info("template updated", "id", t.ID, "name", name)
	return s.templateStore.GetTemplate(ctx, t.ID)
}

// DeleteTemplate deletes a template if no VMs reference it.
func (s *VMService) DeleteTemplate(ctx context.Context, ref string) error {
	if s.templateStore == nil {
		return fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	t, err := s.templateStore.ResolveTemplate(ctx, ref)
	if err != nil {
		return err
	}
	n, err := s.templateStore.CountTemplateRefs(ctx, t.ID)
	if err != nil {
		return fmt.Errorf("count template refs: %w", err)
	}
	if n > 0 {
		return fmt.Errorf("template %q referenced by %d VM(s): %w", t.Name, n, domain.ErrTemplateInUse)
	}
	if err := s.templateStore.DeleteTemplate(ctx, t.ID); err != nil {
		return fmt.Errorf("delete template: %w", err)
	}
	log.Info("template deleted", "id", t.ID, "name", t.Name)
	return nil
}

// UpdateScriptOverride sets or clears a per-VM init script override.
func (s *VMService) UpdateScriptOverride(ctx context.Context, ref, script string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if !vm.Init {
		return nil, fmt.Errorf("VM does not have init enabled: %w", domain.ErrValidation)
	}
	vm.ScriptOverride = script
	// Persist via the init update query (keeps init=true, template_id unchanged).
	// We reuse the store's UpdateInit if available, or just update fields directly.
	// For now, we re-create the init script.
	return s.visible(ctx, vm), nil
}

// checkTemplate refuses a new init VM whose template does not exist. An empty
// name is fine: the template then follows from the image's distro.
func (s *VMService) checkTemplate(ctx context.Context, name string) error {
	if s.templateStore == nil {
		return fmt.Errorf("templates not enabled: %w", domain.ErrValidation)
	}
	if name == "" {
		return nil
	}
	_, err := s.templateStore.ResolveTemplate(ctx, name)
	if errors.Is(err, domain.ErrNotFound) {
		// Not ErrNotFound: that would say that the VM was not found.
		return fmt.Errorf("unknown template %q: %w", name, domain.ErrValidation)
	}
	if err != nil {
		return fmt.Errorf("resolve template %q: %w", name, err)
	}
	return nil
}

// templateForImage returns the template that vm keeps when it moves to newImage,
// or "" when the one for the new image's distro applies. Within a distro a VM
// keeps its template, which may have been picked by name.
func (s *VMService) templateForImage(ctx context.Context, vm *domain.VM, newImage string) string {
	if vm.TemplateID == "" || vm.ScriptOverride != "" {
		return vm.TemplateID
	}
	newDistro, err := s.runtime.DetectDistro(ctx, newImage)
	if err != nil {
		return "" // resolving the script reports it
	}
	oldDistro, err := s.runtime.DetectDistro(ctx, vm.Image)
	if err != nil {
		log.Warn("update image: detect distro of old image", "id", vm.ID, "image", vm.Image, "err", err)
		return ""
	}
	if oldDistro != newDistro {
		return ""
	}
	return vm.TemplateID
}

// resolveVMInitScript is resolveInitScript for an existing VM: a VM with its own
// script keeps that script, and its template ID.
func (s *VMService) resolveVMInitScript(ctx context.Context, vm *domain.VM, image, templateName string) (path, templateID string, stopSignal int, err error) {
	if vm.ScriptOverride == "" {
		return s.resolveInitScript(ctx, vm.ID, vm.Runtime, image, templateName)
	}
	path, err = s.writeInitScript(vm.ID, vm.Runtime, vm.ScriptOverride)
	return path, vm.TemplateID, initStopSignal(vm.ScriptOverride), err
}

// resolveInitScript determines the effective init script for a VM, writes it
// to a temp file, and returns the file path and template ID.
func (s *VMService) resolveInitScript(ctx context.Context, vmID, runtime, image, templateName string) (path, templateID string, stopSignal int, err error) {
	var tmpl *domain.Template

	if templateName != "" {
		tmpl, err = s.templateStore.ResolveTemplate(ctx, templateName)
		if err != nil {
			return "", "", 0, fmt.Errorf("resolve template %q: %w", templateName, err)
		}
	} else {
		distro, err := s.runtime.DetectDistro(ctx, image)
		if err != nil {
			return "", "", 0, fmt.Errorf("detect distro: %w", err)
		}
		tmpl, err = s.templateStore.GetTemplateByDistro(ctx, distro)
		if err != nil {
			return "", "", 0, fmt.Errorf("no template for distro %q: %w", distro, err)
		}
	}

	script := tmpl.Script
	if s.config.Metrics.NodeExporterPath != "" {
		script = injectMetricsService(script, tmpl.Distro, s.config.Metrics)
	}

	scriptPath, err := s.writeInitScript(vmID, runtime, script)
	if err != nil {
		return "", "", 0, err
	}
	return scriptPath, tmpl.ID, initStopSignal(script), nil
}

// writeInitScript writes a shell script to a temp file for bind-mounting. An
// empty runtime means the daemon's default.
func (s *VMService) writeInitScript(vmID, runtime, script string) (string, error) {
	if runtime == "" {
		runtime = s.config.DefaultRuntime
	}
	if isKataRuntime(runtime) {
		script = injectExecCgroup(script)
	}
	dir := os.TempDir()
	initDir := dir + "/nexus-init"
	if err := os.MkdirAll(initDir, 0755); err != nil {
		return "", fmt.Errorf("create init dir: %w", err)
	}
	path := initDir + "/" + vmID + ".sh"
	if err := os.WriteFile(path, []byte(script), 0755); err != nil {
		return "", fmt.Errorf("write init script: %w", err)
	}
	return path, nil
}

// execCgroupSnippet creates the cgroup that Kata 4.0.0 and newer puts exec
// processes in. Without it they go in the VM's root cgroup, which can't hold
// processes once systemd has enabled controllers there. A failure must not stop
// the VM from booting, even under "set -e".
const execCgroupSnippet = "mkdir -p /sys/fs/cgroup/init 2>/dev/null || true # keeps exec working (injected by nexus)"

// injectExecCgroup inserts execCgroupSnippet at the start of an init script,
// after the shebang if there is one.
func injectExecCgroup(script string) string {
	if !strings.HasPrefix(script, "#!") {
		return execCgroupSnippet + "\n" + script
	}
	shebang, rest, _ := strings.Cut(script, "\n")
	return shebang + "\n" + execCgroupSnippet + "\n" + rest
}

// initStopSignal returns the signal number to send when stopping a container
// running the given init script. systemd requires SIGRTMIN+3 (37); busybox
// init (Alpine/OpenRC) accepts SIGUSR2 (12) for poweroff. Returns 0 if the
// init system is unknown (falls back to SIGTERM).
func initStopSignal(script string) int {
	if strings.Contains(script, "systemd") {
		return 37 // SIGRTMIN+3
	}
	if strings.Contains(script, "/sbin/init") {
		return 12 // SIGUSR2 — busybox init poweroff
	}
	return 0
}

// injectMetricsService inserts a node_exporter service definition into an
// init script, before the final `exec /sbin/init` line. The service is
// managed by the VM's init system (OpenRC or systemd) so it gets supervised.
func injectMetricsService(script, distro string, mc MetricsConfig) string {
	snippet := metricsServiceSnippet(distro, mc)
	if snippet == "" {
		return script
	}

	// Insert before the last `exec` line (typically `exec /sbin/init`).
	lines := strings.Split(script, "\n")
	var result []string
	inserted := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inserted && strings.HasPrefix(trimmed, "exec ") {
			result = append(result, "", snippet, "")
			inserted = true
		}
		result = append(result, line)
	}
	if !inserted {
		// No exec line found — append at end.
		result = append(result, "", snippet)
	}
	return strings.Join(result, "\n")
}

// metricsServiceSnippet returns distro-specific shell commands to install a
// node_exporter service that the init system will start and supervise.
func metricsServiceSnippet(distro string, mc MetricsConfig) string {
	args := fmt.Sprintf("--web.listen-address=:%d --collector.disable-defaults", mc.ListenPort)
	for _, c := range mc.Collectors {
		args += " --collector." + c
	}

	switch distro {
	case "alpine":
		return fmt.Sprintf(`# node_exporter service (injected by nexus)
cat > /etc/init.d/node_exporter << 'NEXUS_NE_EOF'
#!/sbin/openrc-run
command="/usr/local/bin/node_exporter"
command_args="%s"
command_background=true
pidfile="/run/node_exporter.pid"
NEXUS_NE_EOF
chmod +x /etc/init.d/node_exporter
rc-update add node_exporter default`, args)

	case "ubuntu", "debian", "arch":
		return fmt.Sprintf(`# node_exporter service (injected by nexus)
mkdir -p /etc/systemd/system
cat > /etc/systemd/system/node_exporter.service << 'NEXUS_NE_EOF'
[Unit]
Description=Node Exporter
[Service]
ExecStart=/usr/local/bin/node_exporter %s
[Install]
WantedBy=multi-user.target
NEXUS_NE_EOF
systemctl enable node_exporter`, args)

	default:
		return ""
	}
}

// execStartMetrics fires node_exporter via exec inside a running VM.
// Used as a fallback for VMs that don't have init enabled.
func (s *VMService) execStartMetrics(vmID string) {
	if s.config.Metrics.NodeExporterPath == "" {
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cmd := []string{
			"/usr/local/bin/node_exporter",
			fmt.Sprintf("--web.listen-address=:%d", s.config.Metrics.ListenPort),
			"--collector.disable-defaults",
		}
		for _, c := range s.config.Metrics.Collectors {
			cmd = append(cmd, "--collector."+c)
		}

		if _, err := s.runtime.Exec(ctx, vmID, cmd); err != nil {
			log.Warn("metrics exec failed", "vm", vmID, "err", err)
		}
	}()
}

// enforceVMPolicyQuotas and the other quota checks below read s.reserved, so
// callers hold s.quotaMu.
//
// enforceVMPolicyQuotas checks the principal's Nexus policy limits against existing owned VMs
// and drives, returning domain.ErrForbidden when any cap is exceeded.
func (s *VMService) enforceVMPolicyQuotas(ctx context.Context, pe domain.AppPolicy, p domain.Principal, params domain.CreateVMParams) (domain.NexusPolicyLimits, error) {
	limits, matched := pe.EffectiveLimits(p)
	if !matched {
		return limits, fmt.Errorf("policy denies VM creation for %q: %w", p.Subject, domain.ErrForbidden)
	}

	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return limits, fmt.Errorf("list VMs for quota check: %w", err)
	}

	inflight := s.reserved[p.Subject]
	count, usedCores, usedMemMiB := inflight.vms, inflight.cores, inflight.memMiB
	usedStorageBytes := inflight.storage
	for _, vm := range vms {
		if strings.TrimSpace(vm.Owner) != p.Subject {
			continue
		}
		count++
		usedCores += vm.Cores
		usedMemMiB += vm.MemoryMiB
		usedStorageBytes += vm.RootSize
	}
	if limits.MaxStorageGiB > 0 {
		driveBytes, err := s.usedDriveBytesForOwner(ctx, p.Subject)
		if err != nil {
			return limits, err
		}
		usedStorageBytes += driveBytes
	}

	if limits.MaxVMs > 0 && count+1 > limits.MaxVMs {
		return limits, fmt.Errorf("vm count quota exceeded (%d > %d): %w", count+1, limits.MaxVMs, domain.ErrForbidden)
	}
	// A VM without a limit (0) can use the whole host, so a capped policy
	// can't count it: it must ask for an explicit amount.
	if limits.MaxCores > 0 && params.Cores <= 0 {
		return limits, fmt.Errorf("policy caps cpu cores at %d: explicit cores (> 0) is required: %w", limits.MaxCores, domain.ErrForbidden)
	}
	if limits.MaxMemoryGiB > 0 && params.MemoryMiB <= 0 {
		return limits, fmt.Errorf("policy caps memory at %d GiB: explicit memory_mib or memory_gib (> 0) is required: %w", limits.MaxMemoryGiB, domain.ErrForbidden)
	}
	if limits.MaxCores > 0 && usedCores+params.Cores > limits.MaxCores {
		return limits, fmt.Errorf("cpu cores quota exceeded (%d > %d): %w", usedCores+params.Cores, limits.MaxCores, domain.ErrForbidden)
	}
	if limits.MaxMemoryGiB > 0 && usedMemMiB+params.MemoryMiB > capMiB(limits.MaxMemoryGiB) {
		return limits, fmt.Errorf("memory quota exceeded (%d MiB > %d GiB): %w", usedMemMiB+params.MemoryMiB, limits.MaxMemoryGiB, domain.ErrForbidden)
	}
	if limits.MaxStorageGiB > 0 {
		maxBytes := int64(limits.MaxStorageGiB) << 30
		if usedStorageBytes+params.RootSize > maxBytes {
			return limits, fmt.Errorf("storage quota exceeded (%d > %d bytes): %w", usedStorageBytes+params.RootSize, maxBytes, domain.ErrForbidden)
		}
	}
	return limits, nil
}

// enforcePersistentPolicy checks the do-not-reap persistent sub-ceiling for
// owner: the policy must allow the tag, and owner's existing do-not-reap VMs
// (excluding excludeID) plus the new cores/memory must fit max_persistent_*.
func (s *VMService) enforcePersistentPolicy(ctx context.Context, limits domain.NexusPolicyLimits, owner, excludeID string, cores, memMiB int) error {
	if !limits.AllowDoNotReap {
		return fmt.Errorf("policy does not allow tag %q for %q: %w", domain.TagDoNotReap, owner, domain.ErrForbidden)
	}
	if limits.MaxPersistentCores > 0 && cores <= 0 {
		return fmt.Errorf("persistent policy caps cpu cores at %d: explicit cores (> 0) is required: %w", limits.MaxPersistentCores, domain.ErrForbidden)
	}
	if limits.MaxPersistentMemoryGiB > 0 && memMiB <= 0 {
		return fmt.Errorf("persistent policy caps memory at %d GiB: explicit memory_mib or memory_gib (> 0) is required: %w", limits.MaxPersistentMemoryGiB, domain.ErrForbidden)
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return fmt.Errorf("list VMs for persistent quota check: %w", err)
	}
	inflight := s.reserved[owner]
	count := 1 + inflight.persistentVMs
	usedCores, usedMem := cores+inflight.persistentCores, memMiB+inflight.persistentMemMiB
	for _, vm := range vms {
		if vm.ID == excludeID || strings.TrimSpace(vm.Owner) != owner || !domain.HasTag(vm.Tags, domain.TagDoNotReap) {
			continue
		}
		count++
		usedCores += vm.Cores
		usedMem += vm.MemoryMiB
	}
	if limits.MaxPersistentVMs > 0 && count > limits.MaxPersistentVMs {
		return fmt.Errorf("persistent vm quota exceeded (%d > %d): %w", count, limits.MaxPersistentVMs, domain.ErrForbidden)
	}
	if limits.MaxPersistentCores > 0 && usedCores > limits.MaxPersistentCores {
		return fmt.Errorf("persistent cpu cores quota exceeded (%d > %d): %w", usedCores, limits.MaxPersistentCores, domain.ErrForbidden)
	}
	if limits.MaxPersistentMemoryGiB > 0 && usedMem > capMiB(limits.MaxPersistentMemoryGiB) {
		return fmt.Errorf("persistent memory quota exceeded (%d MiB > %d GiB): %w", usedMem, limits.MaxPersistentMemoryGiB, domain.ErrForbidden)
	}
	return nil
}

func (s *VMService) enforceDrivePolicyQuotas(ctx context.Context, pe domain.AppPolicy, p domain.Principal, addBytes uint64) error {
	return s.enforceStorageQuota(ctx, pe, p, p.Subject, int64(addBytes))
}

// enforceStorageQuota checks that owner can grow by addBytes within p's
// max_storage_gib.
func (s *VMService) enforceStorageQuota(ctx context.Context, pe domain.AppPolicy, p domain.Principal, owner string, addBytes int64) error {
	limits, matched := pe.EffectiveLimits(p)
	if !matched {
		return fmt.Errorf("policy denies storage for %q: %w", p.Subject, domain.ErrForbidden)
	}
	if limits.MaxStorageGiB <= 0 {
		return nil
	}
	used, err := s.usedStorageBytesForOwner(ctx, owner)
	if err != nil {
		return err
	}
	maxBytes := int64(limits.MaxStorageGiB) << 30
	if used+addBytes > maxBytes {
		return fmt.Errorf("storage quota exceeded (%d > %d bytes): %w", used+addBytes, maxBytes, domain.ErrForbidden)
	}
	return nil
}

func (s *VMService) usedStorageBytesForOwner(ctx context.Context, owner string) (int64, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return 0, nil
	}
	total := s.reserved[owner].storage
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return 0, fmt.Errorf("list VMs for storage quota check: %w", err)
	}
	for _, vm := range vms {
		if strings.TrimSpace(vm.Owner) == owner {
			total += vm.RootSize
		}
	}
	driveBytes, err := s.usedDriveBytesForOwner(ctx, owner)
	if err != nil {
		return 0, err
	}
	return total + driveBytes, nil
}

func (s *VMService) usedDriveBytesForOwner(ctx context.Context, owner string) (int64, error) {
	if s.driveStore == nil {
		return 0, nil
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return 0, nil
	}
	drives, err := s.driveStore.ListDrives(ctx)
	if err != nil {
		return 0, fmt.Errorf("list drives for storage quota check: %w", err)
	}
	var total int64
	for _, d := range drives {
		if strings.TrimSpace(d.Owner) == owner {
			total += int64(d.SizeBytes)
		}
	}
	// Snapshot space counts as declared bytes for as long as the drive or
	// any of its snapshots exists.
	snapBytes, err := s.snapshotSpaceBytesForOwner(ctx, owner, drives)
	if err != nil {
		return 0, err
	}
	return total + snapBytes, nil
}

func (s *VMService) touchActivity(vmID string) {
	s.activityMu.Lock()
	if s.lastActivity == nil {
		s.lastActivity = make(map[string]time.Time)
	}
	s.lastActivity[vmID] = time.Now().UTC()
	s.activityMu.Unlock()
}

// bumpActivity moves VM vmID's last activity forward to t; it never moves it
// back.
func (s *VMService) bumpActivity(vmID string, t time.Time) {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	if s.lastActivity == nil {
		s.lastActivity = make(map[string]time.Time)
	}
	if cur, ok := s.lastActivity[vmID]; !ok || t.After(cur) {
		s.lastActivity[vmID] = t
	}
}

// markStopping records that VM vmID is being stopped or deleted through the
// API, so the crash monitor leaves its exit to the caller. Call the returned
// function when done.
func (s *VMService) markStopping(vmID string) func() {
	s.stoppingMu.Lock()
	if s.stopping == nil {
		s.stopping = make(map[string]int)
	}
	s.stopping[vmID]++
	s.stoppingMu.Unlock()
	return func() {
		s.stoppingMu.Lock()
		if s.stopping[vmID]--; s.stopping[vmID] <= 0 {
			delete(s.stopping, vmID)
		}
		s.stoppingMu.Unlock()
	}
}

func (s *VMService) isStopping(vmID string) bool {
	s.stoppingMu.Lock()
	defer s.stoppingMu.Unlock()
	return s.stopping[vmID] > 0
}

// HeartbeatVM records activity on a running VM, resetting its idle timer.
// MaxDurationSec still applies. It returns the VM and the activity time.
func (s *VMService) HeartbeatVM(ctx context.Context, ref string) (*domain.VM, time.Time, error) {
	vm, err := s.resolveFor(ctx, ref, capVMLaunch, capVMExec)
	if err != nil {
		return nil, time.Time{}, err
	}
	if vm.State != domain.VMStateRunning {
		return nil, time.Time{}, errNotRunning(vm, "record activity")
	}
	s.touchActivity(vm.ID)
	ts, _ := s.getLastActivity(vm.ID)
	return s.visible(ctx, vm), ts, nil
}

func (s *VMService) clearActivity(vmID string) {
	s.activityMu.Lock()
	delete(s.lastActivity, vmID)
	s.activityMu.Unlock()
}

func (s *VMService) getLastActivity(vmID string) (time.Time, bool) {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	if s.lastActivity == nil {
		return time.Time{}, false
	}
	t, ok := s.lastActivity[vmID]
	return t, ok
}

// ReapExpiredVMs deletes running VMs whose idle timeout or max duration has
// elapsed, and stopped VMs whose stopped TTL has elapsed. New output in a
// running VM's log counts as activity. Draining VMs are left alone. Persistent drives attached to reaped
// VMs are detached, not deleted. VMs tagged do-not-reap are never reaped.
func (s *VMService) ReapExpiredVMs(ctx context.Context, now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		log.Warn("vm reaper: list failed", "err", err)
		return 0
	}
	reaped := 0
	for _, vm := range vms {
		if vm.NodeID != "" && s.nodeID() != "" && vm.NodeID != s.nodeID() {
			continue // another node's VM, replicated into this store
		}
		s.sweepVMLog(vm.ID)
		// Persistent VMs were admitted within the policy's do-not-reap
		// sub-ceiling (CreateVM/SetTags); ephemeral VMs keep their caps.
		if domain.HasTag(vm.Tags, domain.TagDoNotReap) {
			continue
		}
		// A held or paused VM is kept for whoever interrupted it to look at.
		if vm.Held || vm.Paused {
			continue
		}
		reason := s.reapReason(vm, now)
		if reason == "" || s.activeStop(vm.ID) != nil {
			continue
		}
		log.Warn("reaping expired VM", "id", vm.ID, "name", vm.Name, "owner", vm.Owner, "reason", reason)
		if err := s.DeleteVM(ctx, vm.ID); err != nil {
			log.Warn("vm reaper: delete failed", "id", vm.ID, "err", err)
			continue
		}
		s.publishEvent(s.vmEvent(VMEventReaped, vm, vm.LastExitCode, reason, now))
		reaped++
	}
	return reaped
}

// reapReason returns why vm should be reaped at now, or "".
func (s *VMService) reapReason(vm *domain.VM, now time.Time) string {
	switch vm.State {
	case domain.VMStateStopped:
		if vm.StoppedTTLSec > 0 && vm.StoppedAt != nil &&
			now.Sub(*vm.StoppedAt) >= time.Duration(vm.StoppedTTLSec)*time.Second {
			return ReapReasonStoppedTTL
		}
	case domain.VMStateRunning:
		if vm.Draining() {
			return "" // already on its way down
		}
		startTime := vm.CreatedAt
		if vm.StartedAt != nil && !vm.StartedAt.IsZero() {
			startTime = *vm.StartedAt
		}
		if vm.MaxDurationSec > 0 && now.Sub(startTime) >= time.Duration(vm.MaxDurationSec)*time.Second {
			return ReapReasonMaxDuration
		}
		if vm.IdleTimeoutSec > 0 {
			lastAct, ok := s.getLastActivity(vm.ID)
			if !ok || lastAct.Before(startTime) {
				lastAct = startTime
			}
			if now.Sub(lastAct) >= time.Duration(vm.IdleTimeoutSec)*time.Second {
				return ReapReasonIdleTimeout
			}
		}
	}
	return ""
}

// StartReaper starts a background loop that reaps idle and max-duration VMs at the given interval.
func (s *VMService) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.ReapExpiredVMs(ctx, time.Now().UTC())
			}
		}
	}()
}

func (s *VMService) hostShareAllowlist() map[string]domain.HostShare {
	byName := make(map[string]domain.HostShare, len(s.config.HostShares))
	for _, raw := range s.config.HostShares {
		name := strings.TrimSpace(raw.Name)
		if name == "" {
			continue
		}
		byName[name] = domain.HostShare{
			Name:          name,
			HostPath:      filepath.Clean(strings.TrimSpace(raw.HostPath)),
			ContainerPath: filepath.Clean(strings.TrimSpace(raw.ContainerPath)),
			AutoAttach:    raw.AutoAttach,
			Writable:      raw.Writable,
			AllowSubpaths: raw.AllowSubpaths,
			SubpathsOnly:  raw.SubpathsOnly,
			Restricted:    raw.Restricted,
		}
	}
	return byName
}

// defaultHostProbeTimeout is how long a look at a host share's path may take.
const defaultHostProbeTimeout = 5 * time.Second

// probeHostShare runs probe, which looks at sh's path on the host, and returns
// its error. System calls on a hung filesystem (such as a dead NFS mount)
// can't be interrupted, and callers hold the VM's lock, so it gives up with
// ErrUnavailable once hostProbeTimeout passes or ctx is done, leaving the probe
// behind. Later calls with the same kind and share join a probe that is still
// stuck, so retries don't pile up blocked threads.
func (s *VMService) probeHostShare(ctx context.Context, kind string, sh domain.HostShare, probe func() error) error {
	done := s.hostProbes.DoChan(kind+"\x00"+sh.Name+"\x00"+sh.HostPath, func() (any, error) {
		return nil, probe()
	})
	timer := time.NewTimer(s.hostProbeTimeout)
	defer timer.Stop()
	select {
	case res := <-done:
		return res.Err
	case <-ctx.Done():
	case <-timer.C:
	}
	return fmt.Errorf("host share %q host_path %q is unresponsive: %w", sh.Name, sh.HostPath, domain.ErrUnavailable)
}

// selectHostShare returns the share that entry, "<share>" or
// "<share>/<subpath>", selects from byName. found is false if there is no such
// share. Below a share, the host is checked too: see checkSubpathOnHost.
func (s *VMService) selectHostShare(ctx context.Context, byName map[string]domain.HostShare, entry string) (sh domain.HostShare, found bool, err error) {
	name, _, isSub := strings.Cut(entry, "/")
	parent, ok := byName[name]
	if !ok {
		return domain.HostShare{}, false, nil
	}
	if sh, err = parent.Select(entry); err != nil {
		return domain.HostShare{}, true, err
	}
	if isSub {
		// A probe left behind must not read sh, which the return overwrites.
		sub := sh
		if err := s.probeHostShare(ctx, "subpath", sub, func() error { return s.checkSubpath(parent, sub) }); err != nil {
			return domain.HostShare{}, true, err
		}
	}
	return sh, true, nil
}

// checkSubpathOnHost checks that sub, a subpath of parent, is an existing
// directory that symlinks don't lead out of parent's host_path, nor back to
// host_path itself. Anything that can't be checked is refused.
func checkSubpathOnHost(parent, sub domain.HostShare) error {
	root, err := filepath.EvalSymlinks(parent.HostPath)
	if err != nil {
		return fmt.Errorf("host share %q: resolve host_path: %w: %w", parent.Name, err, domain.ErrValidation)
	}
	target, err := filepath.EvalSymlinks(sub.HostPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("host share %q: directory %q does not exist: %w", sub.Name, sub.HostPath, domain.ErrShareSubpathNotFound)
	}
	if err != nil {
		return fmt.Errorf("host share %q: resolve directory: %w: %w", sub.Name, err, domain.ErrValidation)
	}
	if !pathContains(root, target) {
		return fmt.Errorf("host share %q: %q leads outside the share through a symlink: %w", sub.Name, sub.HostPath, domain.ErrValidation)
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("host share %q: %w: %w", sub.Name, err, domain.ErrValidation)
	}
	if !info.IsDir() {
		return fmt.Errorf("host share %q: %q is not a directory: %w", sub.Name, sub.HostPath, domain.ErrValidation)
	}
	return nil
}

func hostShareToMount(sh domain.HostShare) domain.Mount {
	return domain.Mount{
		HostPath:      sh.HostPath,
		ContainerPath: sh.ContainerPath,
		ReadOnly:      !sh.Writable,
		NoSuid:        true,
		NoDev:         true,
	}
}

func (s *VMService) resolveHostShareMounts(ctx context.Context, requested []string) ([]string, []domain.Mount, error) {
	byName := s.hostShareAllowlist()
	selected := make(map[string]domain.HostShare)

	for _, sh := range byName {
		if sh.AutoAttach {
			selected[sh.Name] = sh
		}
	}
	for _, req := range requested {
		name := strings.TrimSpace(req)
		if name == "" {
			continue
		}
		sh, ok, err := s.selectHostShare(ctx, byName, name)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			return nil, nil, fmt.Errorf("unknown host share %q: %w", req, domain.ErrValidation)
		}
		selected[sh.Name] = sh
	}
	if len(selected) == 0 {
		return nil, nil, nil
	}

	names := make([]string, 0, len(selected))
	for name := range selected {
		names = append(names, name)
	}
	sort.Strings(names)

	byDest := make(map[string]string, len(names))
	mounts := make([]domain.Mount, 0, len(names))
	for _, name := range names {
		sh := selected[name]
		if prev, dup := byDest[sh.ContainerPath]; dup {
			return nil, nil, fmt.Errorf("host shares %q and %q share container_path %q: %w", prev, sh.Name, sh.ContainerPath, domain.ErrValidation)
		}
		byDest[sh.ContainerPath] = sh.Name
		mounts = append(mounts, hostShareToMount(sh))
	}
	shares := make([]domain.HostShare, 0, len(names))
	for _, name := range names {
		shares = append(shares, selected[name])
	}
	if err := checkHostShareNesting(shares); err != nil {
		return nil, nil, err
	}
	return names, mounts, nil
}

// pathContains reports whether inner lies strictly below outer. Both paths are
// cleaned and compared segment by segment, so /run/a does not contain /run/ab.
func pathContains(outer, inner string) bool {
	outer, inner = filepath.Clean(outer), filepath.Clean(inner)
	if outer == inner {
		return false
	}
	if outer == "/" {
		return strings.HasPrefix(inner, "/")
	}
	return strings.HasPrefix(inner, outer+"/")
}

// checkHostShareNesting rejects a share whose container_path lies under that
// of a read-only share: the runtime can't create the inner mountpoint inside
// the outer read-only bind, so the container would fail to start.
func checkHostShareNesting(shares []domain.HostShare) error {
	for _, outer := range shares {
		if outer.Writable {
			continue
		}
		for _, inner := range shares {
			if pathContains(outer.ContainerPath, inner.ContainerPath) {
				return fmt.Errorf("host share %q container_path %q is nested under read-only host share %q container_path %q: %w",
					inner.Name, inner.ContainerPath, outer.Name, outer.ContainerPath, domain.ErrValidation)
			}
		}
	}
	return nil
}

// checkVMHostShares validates vm's host shares before its container is started
// or recreated: VMs created before the nesting check existed may still carry
// nested read-only shares, and a share's host_path may have gone away. A
// host_path that does not exist or does not respond is an error; other stat
// failures are logged.
func (s *VMService) checkVMHostShares(ctx context.Context, vm *domain.VM) error {
	// Under enforce, refuse before any work is done or the host is looked at.
	// Under warn the refused entries are logged once, by hostShareMountsForVM,
	// which every start and rebuild goes through.
	if err := s.checkResultingOwnerShares(vm.Owner, vm.Shares); err != nil {
		return err
	}
	shares, err := s.hostSharesForVM(ctx, vm)
	if err != nil {
		return err
	}
	if err := checkHostShareNesting(shares); err != nil {
		return err
	}
	for _, sh := range shares {
		// This resolves symlinks on the host, so it can hang like the stat.
		if err := s.probeHostShare(ctx, "denied", sh, func() error {
			if err := domain.CheckDeniedHostPath(sh.HostPath, s.config.DeniedHostPaths); err != nil {
				return fmt.Errorf("host share %q: %w", sh.Name, err)
			}
			return nil
		}); err != nil {
			return err
		}
		if err := s.probeHostShare(ctx, "stat", sh, func() error {
			_, err := s.statHostPath(sh.HostPath)
			return err
		}); err != nil {
			if errors.Is(err, domain.ErrUnavailable) {
				return err
			}
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("host share %q host_path %q does not exist: %w", sh.Name, sh.HostPath, domain.ErrValidation)
			}
			// The daemon may run unprivileged while the runtime binds as
			// root, so a path the daemon can't stat may still be mountable.
			log.Warn("cannot stat host share host_path; starting anyway",
				"vm", vm.ID, "share", sh.Name, "host_path", sh.HostPath, "err", err)
		}
	}
	return nil
}

// hostShareMountsForVM returns the mounts of vm's host shares. Every start,
// restart and container rebuild goes through it, so it also re-checks the
// restricted entries against the VM's owner (checkOwnerShares).
func (s *VMService) hostShareMountsForVM(ctx context.Context, vm *domain.VM) ([]domain.Mount, error) {
	if err := s.checkOwnerShares(vm); err != nil {
		return nil, err
	}
	shares, err := s.hostSharesForVM(ctx, vm)
	if err != nil {
		return nil, err
	}
	var mounts []domain.Mount
	for _, sh := range shares {
		mounts = append(mounts, hostShareToMount(sh))
	}
	return mounts, nil
}

// hostSharesForVM returns the configured shares vm selected, in its order,
// skipping names no longer configured. An entry that the share's configuration
// no longer permits, or a subpath that fails its check on the host, is an error.
func (s *VMService) hostSharesForVM(ctx context.Context, vm *domain.VM) ([]domain.HostShare, error) {
	if vm == nil || len(vm.Shares) == 0 {
		return nil, nil
	}
	byName := s.hostShareAllowlist()
	seen := make(map[string]bool, len(vm.Shares))
	var shares []domain.HostShare
	for _, raw := range vm.Shares {
		name := strings.TrimSpace(raw)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		sh, ok, err := s.selectHostShare(ctx, byName, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			log.Warn("configured host share not found for vm", "vm", vm.ID, "share", name)
			continue
		}
		shares = append(shares, sh)
	}
	return shares, nil
}

// ShareMounts returns how each of vm's host shares is mounted: its entry,
// container path and whether it is writable, in vm's order. Entries are
// resolved against the daemon's configuration by name only, without touching
// the host, so listing VMs stays cheap; entries whose share is no longer
// configured, or no longer permits the entry, are left out. The host path is
// never part of the result.
func (s *VMService) ShareMounts(vm *domain.VM) []domain.ShareMount {
	if s == nil || vm == nil || len(vm.Shares) == 0 {
		return nil
	}
	byName := s.hostShareAllowlist()
	seen := make(map[string]bool, len(vm.Shares))
	var out []domain.ShareMount
	for _, raw := range vm.Shares {
		entry := strings.TrimSpace(raw)
		if entry == "" || seen[entry] {
			continue
		}
		seen[entry] = true
		name, _, _ := strings.Cut(entry, "/")
		parent, ok := byName[name]
		if !ok {
			continue
		}
		sh, err := parent.Select(entry)
		if err != nil {
			continue
		}
		out = append(out, domain.ShareMount{Entry: entry, ContainerPath: sh.ContainerPath, Writable: sh.Writable})
	}
	return out
}

// copyLabels returns a copy of labels, nil for none.
func copyLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

// holdAttachedDrivesHot is holdDrivesHot for the drives attached to vmID.
// The caller holds the VM's lock.
func (s *VMService) holdAttachedDrivesHot(ctx context.Context, vmID string) (func(), error) {
	if s.driveStore == nil {
		return func() {}, nil
	}
	drives, err := s.driveStore.GetDrivesByVM(ctx, vmID)
	if err != nil {
		return nil, fmt.Errorf("get drives: %w", err)
	}
	return s.holdDrivesHot(ctx, drives)
}
