// Package daemon is the scheduler's half of "nexus daemon": the runner, the REST API and the
// MCP endpoint, beside the VM service in one process, meant to run as a systemd user service.
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/artifacts"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/brokernet"
	"github.com/Work-Fort/Nexus/internal/infra/caches"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	rdhttp "github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/interactive"
	"github.com/Work-Fort/Nexus/internal/infra/inventory"
	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/podman"
	"github.com/Work-Fort/Nexus/internal/infra/rdma"
	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	api "github.com/Work-Fort/Nexus/scheduler/internal/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/docfile"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/bundles"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/celexpr"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudbackend"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudresults"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gitfetch"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gitmem"
	gpuext "github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/external"
	gpufake "github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/fake"
	gpunone "github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/none"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/gufo"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/hivedir"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/images"
	schedik "github.com/Work-Fort/Nexus/scheduler/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	mcpapi "github.com/Work-Fort/Nexus/scheduler/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/metrics"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/netprobe"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/notify"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/outputsink"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/peerclient"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/ramdisk"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/workspace"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/web"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/prometheus/client_golang/prometheus"
)

// ErrRestartRequested is returned by Run/RunWithOptions when POST /v1/daemon/restart
// triggered an orderly shutdown intended for immediate in-place re-exec.
var ErrRestartRequested = errors.New("daemon restart requested")

// Options lets an embedding binary mount extra HTTP routes, MCP tools, consensus hooks,
// workload eviction, and multi-link failover callbacks onto the daemon.
type Options struct {
	ExtraRoutes func(*http.ServeMux)
	// ExecTokenGate decides the requests that carry an exec token of a VM: next is the
	// daemon's handler with its authentication, routes the same without. Nil: no VM service
	// in this daemon, so every exec token is refused.
	ExecTokenGate func(next, routes http.Handler) http.Handler
	// DriveStorage measures the VM service's drives and drive snapshots for GET
	// /v1/storage/usage (nil: no VM service in this daemon).
	DriveStorage func(ctx context.Context) (rootdomain.DriveStorageReading, error)
	// StorageWarnings are the storage misconfigurations the VM service found at start,
	// reported as storage_warnings in GET /v1/node/status.
	StorageWarnings []string
	// BtrfsSharedRoot sets the nexus_storage_btrfs_shared_root gauge: drive quotas are on
	// for a Btrfs filesystem shared with / or system snapshots.
	BtrfsSharedRoot  bool
	ExtraMCPTools    []func(*mcpserver.MCPServer)
	ExtraMetrics     []prometheus.Collector // served on /metrics with the daemon's own
	OnConsensusReady func(nodeID string, rn *consensus.RaftNode)
	WorkloadEvictor  rootdomain.WorkloadEvictor
	// HardwareClaims is the node-local hardware claim ledger shared with the VM service
	// (nil: no VM service in this daemon). Job admission reserves its claims in it, running
	// hardware VMs' memory is taken off usable memory, and its VM claims are published over
	// gossip and on GET /v1/node/status.
	HardwareClaims *rootdomain.HardwareClaimLedger
	// ImagePull classifies possibly private images: a VM request forwarded to
	// a peer may name one only within the caller's image_scope.
	ImagePull rootdomain.ImagePullAuthorizer
	// IsolatedSandboxOps is the host backend startup reconciliation of offline isolated jobs
	// uses (teardown + independent verification, upload reconciliation, orphan cleanup). Nil:
	// no isolated backend; any isolated row left to reconcile quarantines isolated work.
	IsolatedSandboxOps service.IsolatedSandboxOps
	// IsolatedHostCheck is the live host check of the isolated runtime. It is used only when
	// isolated.trusted_fixture_harness is enabled; otherwise no capability is probed or advertised.
	IsolatedHostCheck service.IsolatedHostCheck
	// IsolatedBackend builds the executing isolated host backend around the inference channel
	// binder. It is called only when isolated.trusted_fixture_harness is enabled, and then replaces
	// IsolatedSandboxOps. Nil: this node executes no isolated job.
	IsolatedBackend func(ik.BindInferenceFunc) ik.Ops
	// IsolatedListen returns the bound and verified AF_VSOCK listener of the child netns at
	// nsPath, for a daemon that cannot enter it. Nil: the daemon binds it itself.
	IsolatedListen func(nsPath string, port uint32) (*os.File, error)
	// CSRIssuer reports csr_issuer in GET /v1/node/status.
	CSRIssuer            func() rootdomain.CSRIssuerCapability
	OnPeerPoolReady      func(pool *transport.EndpointPool)
	OnPeerTransportReady func(rt http.RoundTripper)
	// OnDevicePeerReady receives the dedicated remote-device peer transport
	// (remote_device_peers): its own endpoint pool and mTLS transport, both nil
	// when disabled, and a live check of whether authentication is on (then a nil
	// transport means cross-node remote devices fail closed).
	OnDevicePeerReady func(pool *transport.EndpointPool, rt *auth.DevicePeerTransport, authOn func() bool)
	// DevicePeerReservedCredentials are the cert/key files of this node's other
	// credentials (enrollment, authz): the device-peer cert and key may neither be
	// those files nor reuse their certificates' public keys.
	DevicePeerReservedCredentials []string
	OnPolicyProviderReady         func(func() *auth.PolicyEngine)
	// OnNodeScheduleReady is handed a live view of this node's schedule state
	// (cordon, ephemeral, taints): the VM service refuses VMs the node does
	// not admit.
	OnNodeScheduleReady func(func() rootdomain.EvictionPeer)
	// OnExecLimitsReady is handed the live reader of the exec config section: the VM service
	// caps streamed execs with it.
	OnExecLimitsReady func(func(context.Context) (rootdomain.ExecLimits, error))
	// OnRuntimePolicyLoaded runs once the stored policy revision (if any) is in force at start.
	OnRuntimePolicyLoaded func()
	// ConfigPath is the file a reload (SIGHUP, POST /v1/admin/reload) reads; empty: the default.
	ConfigPath string
	// Overrides applies the daemon's command-line overrides (listen flags) to a config; a reload
	// applies it to the config it reads, as was done at start. nil: none.
	Overrides         func(*config.Config)
	ContainerdRuntime *ctrd.Runtime
	// RemoteDevices is the remote device bridge jobs lease devices from (nil: none).
	RemoteDevices rootdomain.RemoteDeviceManager
	// AttemptPreparer gives job attempts bridged to devices other nodes own
	// their own network namespace (nil: such attaches fail closed).
	AttemptPreparer rootdomain.RemoteDeviceAttemptPreparer
	// OnWebhooksReady is handed the function that queues an event (type, time, labels and
	// its workfort.nexus.v1 payload) for the webhook subscriptions, the same outbox the job
	// events use; the VM service sends its vm.* events through it.
	OnWebhooksReady func(emit func(ctx context.Context, typ string, at time.Time, labels map[string]string, payload proto.Message) error)
	// CloudBroker marks this node as having a cloud account (also set by any
	// cloud.accounts entry in the config): host-network
	// workloads are refused (configured engines at start, every workload at
	// launch) and MetadataBlock must install the metadata block before any
	// workload starts.
	CloudBroker bool
	// MetadataBlock installs the instance metadata block on every workload
	// network (the VM service's nftables helper). Required when CloudBroker is
	// set: the daemon refuses to start without it, or when it fails.
	MetadataBlock func(ctx context.Context) error
	// MetadataBlockEnsure checks the live firewall table for the metadata block
	// and re-applies it when missing (an nft flush); it reports whether it
	// re-applied. On a broker the daemon calls it every MetadataBlockCheckInterval.
	MetadataBlockEnsure func(ctx context.Context) (bool, error)
	// HiveClient is this node's Hive service identity (the authz block's ca_file,
	// cert_file, key_file and token_file), presented when reading Hive's directories
	// (hive_directory_url). Empty TLS files: the daemon's own client TLS is used.
	HiveClient hivedir.Credentials
}

// MetadataBlockCheckInterval is how often a cloud broker checks the live table
// for the metadata block.
var MetadataBlockCheckInterval = 30 * time.Second

// watchMetadataBlock re-applies the metadata block whenever the live table lost
// it, until ctx ends.
func watchMetadataBlock(ctx context.Context, ensure func(ctx context.Context) (bool, error), every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		reapplied, err := ensure(cctx)
		cancel()
		switch {
		case err != nil:
			log.Error("metadata block missing from the live firewall table and re-apply failed", "err", err)
		case reapplied:
			log.Warn("metadata block was missing from the live firewall table; re-applied")
		}
	}
}

// applyCloudBroker enforces the cloud-broker guards before any workload starts:
// configured host-network workloads are refused, the metadata block is
// installed, and router refuses host-network workloads from then on.
//
// On a node with scheduler.local_workloads: false (a broker-only node) router refuses
// every local workload, and a broker needs neither the metadata block nor the network
// checks: nothing local runs that could reach the metadata service.
func applyCloudBroker(ctx context.Context, opts Options, cfg *config.Config, router *rootdomain.RuntimeRouter) error {
	if !cfg.AllowsLocalWorkloads() {
		router.SetLocalWorkloads(false)
	}
	if !opts.CloudBroker && !cfg.IsCloudBroker() {
		return nil
	}
	if err := cfg.CheckCloudBrokerWorkloads(true); err != nil {
		return err
	}
	if !cfg.AllowsLocalWorkloads() {
		router.SetCloudBroker(true)
		return nil
	}
	if err := checkBrokerNetworks(ctx); err != nil {
		return err
	}
	if opts.MetadataBlock == nil {
		return fmt.Errorf("node has a cloud account but no metadata block is available: the VM service (vm-enabled: true) with the nexus-nft helper (nft-helper) is required on a cloud broker: %w", rootdomain.ErrValidation)
	}
	if err := opts.MetadataBlock(ctx); err != nil {
		return fmt.Errorf("install metadata block: %w", err)
	}
	router.SetCloudBroker(true)
	return nil
}

// brokerBypassListers lists the macvlan/ipvlan networks on this host; a
// variable so tests never read real links or run podman.
var brokerBypassListers = func() (host rootdomain.BypassNetworkLister, podman *brokernet.PodmanLister) {
	return brokernet.NewNetlinkLister(), brokernet.NewPodmanLister()
}

// checkBrokerNetworks refuses to start as a cloud broker while a macvlan or
// ipvlan network exists (its traffic bypasses the forward-chain metadata
// block). Engines naming any network other than pasta, slirp4netns or none are
// never placed on nor started on a broker (domain.EngineSettings.CloudBrokerRefusal).
func checkBrokerNetworks(ctx context.Context) error {
	host, pod := brokerBypassListers()
	var listers []rootdomain.BypassNetworkLister
	if host != nil {
		listers = append(listers, host)
	}
	if pod != nil {
		listers = append(listers, pod)
	}
	return rootdomain.CheckNoBypassNetworks(ctx, listers...)
}

func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// listenAll binds every listen address, in order. An address may not exist yet when the
// service starts (a VPN or a late interface), so "cannot assign requested address" is retried
// with a growing pause; every address must be up within wait of the start. Any other error,
// such as a port in use, fails at once. When one address fails, the ones already bound are
// closed and the error names the address.
func listenAll(ctx context.Context, addrs []string, bind func(addr string) (net.Listener, error), wait, pause time.Duration, log *slog.Logger) ([]net.Listener, error) {
	deadline := time.Now().Add(wait)
	lns := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := listenWith(ctx, func() (net.Listener, error) { return bind(addr) }, addr, time.Until(deadline), pause, log)
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return nil, err
		}
		lns = append(lns, ln)
	}
	return lns, nil
}

// buildWorkspaces is the workspace root of builds (nil without builds). On the fake machine a
// file in its directory says whether the root counts as a RAM disk.
func buildWorkspaces(cfg *config.Config) domain.BuildWorkspaces {
	b := cfg.BuildSettings()
	if b == nil {
		return nil
	}
	isRAM := ramdisk.IsTmpfs
	if cfg.Machine.Kind == "fake" {
		isRAM = machine.FakeIsRAM(cfg.Machine.FakeRoot)
	}
	return &workspace.Root{Dir: b.WorkspaceRoot, IsRAMFunc: isRAM}
}

// cloudBackends and sourceArchiver are what a stateless broker reaches outside its database:
// the providers of its pools, and git servers. Tests replace them.
var (
	cloudBackends  = func(f *cloudbackend.Factory) steprun.CloudBackendFactory { return f.Backend }
	sourceArchiver = func() domain.SourceArchiver { return gitmem.Git{} }
)

// settingClusterID holds the cluster ID of a stateless broker. It is in the database, not made
// from the machine's name, so that a successor on another machine finds the same tasks.
const settingClusterID = "cloud_cluster_id"

func storedClusterID(ctx context.Context, store domain.Store) (string, error) {
	if id, ok, err := store.GetSetting(ctx, settingClusterID); err != nil || (ok && id != "") {
		return id, err
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	return id, store.SetSetting(ctx, settingClusterID, id)
}

// endedJob says when a job of this machine ended; ok is false while it runs.
func endedJob(store domain.Store) func(context.Context, string) (time.Time, bool) {
	return func(ctx context.Context, id string) (time.Time, bool) {
		job, err := store.GetJob(ctx, id)
		if err != nil || !job.State.Terminal() || job.FinishedAt == nil {
			return time.Time{}, false
		}
		return *job.FinishedAt, true
	}
}

// bindTCP binds the daemon's listen addresses. A test replaces it to hand
// over a listener it already holds, so no other test can take the port.
var bindTCP = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

// dedicatedMTLSConfig is base for an mtls_listen address. That listener exists
// for client certificates, so it requires one even where
// auth.mtls.require_client_cert leaves them optional.
func dedicatedMTLSConfig(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg
}

// newAPIServer is the daemon's HTTP server for one set of listeners; tlsCfg nil serves plain HTTP.
func newAPIServer(h http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

// mergeErrs forwards both channels' values into one.
func mergeErrs(a, b <-chan error) <-chan error {
	out := make(chan error, cap(a)+cap(b))
	for _, ch := range []<-chan error{a, b} {
		go func(c <-chan error) {
			for err := range c {
				out <- err
			}
		}(ch)
	}
	return out
}

// serveAll serves srv on every listener. The channel receives each Serve's return.
func serveAll(srv *http.Server, lns []net.Listener) <-chan error {
	errs := make(chan error, len(lns))
	useTLS := srv.TLSConfig != nil
	for _, ln := range lns {
		go func(l net.Listener) {
			if useTLS {
				errs <- srv.ServeTLS(l, "", "")
			} else {
				errs <- srv.Serve(l)
			}
		}(ln)
	}
	return errs
}

func listenWith(ctx context.Context, bind func() (net.Listener, error), addr string, wait, pause time.Duration, log *slog.Logger) (net.Listener, error) {
	deadline := time.Now().Add(wait)
	for {
		ln, err := bind()
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, fmt.Errorf("listen on %s: %w", addr, err)
		}
		log.Info("the listen address is not up yet; waiting", "listen", addr, "retry_in", pause.String())
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("listen on %s: stopped while waiting for the address", addr)
		case <-time.After(pause):
		}
		if pause *= 2; pause > 15*time.Second {
			pause = 15 * time.Second
		}
	}
}

// Run starts every subsystem and blocks until ctx is cancelled or the HTTP server fails.
// Exported so tests can call it with a cancellable context.
func Run(ctx context.Context, cfg *config.Config, version string) error {
	return RunWithOptions(ctx, cfg, version, Options{})
}

// RunWithOptions starts every subsystem plus any unified host routes/MCP tools on the same listener.
func RunWithOptions(ctx context.Context, cfg *config.Config, version string, opts Options) error {
	if err := cfg.CheckStateless(); err != nil { // before anything is opened
		return err
	}
	log := logger(cfg.LogLevel)
	slog.SetDefault(log)
	ctx, stopDaemon := context.WithCancel(ctx)
	defer stopDaemon()
	var restartRequested atomic.Bool

	// How steps are started decides whether a restart of this daemon interrupts a job.
	var steps domain.StepRunner = steprun.Runner{}
	launch := cfg.Runner.StepLaunch
	if cfg.IsStateless() {
		launch = "child" // no step runs here: nothing is looked for
	}
	if launch == "auto" {
		launch = "detached"
		if steprun.SystemdAvailable(ctx) {
			launch = "systemd"
		}
	}
	if launch != "child" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("find this program for the step supervisor: %w", err)
		}
		if launch == "systemd" && !steprun.SystemdAvailable(ctx) {
			return errors.New("runner.step_launch is systemd, but no systemd user manager answers")
		}
		steps = steprun.NewDetached(exe, launch == "systemd")
	}
	if cfg.Builds != nil && launch != "systemd" && !cfg.IsStateless() {
		log.Warn("builds run without systemd units (runner.step_launch is " + launch + "): their memory claims and CPU and IO weights are not enforced, only counted")
	}

	if !cfg.PostgresDB() { // PostgreSQL has a leader lock of its own and needs no file here
		unlock, err := lockDB(cfg.DB)
		if err != nil {
			return err
		}
		defer unlock()
	}
	store, leadership, err := infra.Open(ctx, cfg, log)
	if err != nil {
		if ctx.Err() != nil {
			return nil // stopped while it waited for the leadership
		}
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = store.Close() }()
	// The runner, and with it every dispatch and watcher, and the deliveries have contexts of
	// their own, so the shutdown can be ordered.
	runnerCtx, runnerCancel := context.WithCancel(context.Background())
	defer runnerCancel()
	outboxCtx, outboxCancel := context.WithCancel(context.Background())
	defer outboxCancel()
	cloudSteps := &steprun.Mux{NoLocal: !cfg.AllowsLocalWorkloads()}
	if leadership != nil {
		// Another daemon may lead from now on: stop everything at once, in no order. The
		// store refuses the writes still under way, and its Ping fails, so the health check
		// does too.
		go func() {
			select {
			case <-leadership.Lost():
				log.Error("stopping: the leadership of the scheduler database is lost", "error", leadership.Err())
				runnerCancel()
				cloudSteps.Close()
				outboxCancel()
				stopDaemon()
			case <-ctx.Done():
			}
		}()
	}

	bootstrapCfg := *cfg
	if cfg.Cluster != nil {
		cl := *cfg.Cluster
		bootstrapCfg.Cluster = &cl
	}
	seeded, overlaid, err := config.ReconcileDB(ctx, store, cfg, log)
	if err != nil {
		return fmt.Errorf("reconcile db config: %w", err)
	}
	if len(seeded) > 0 {
		log.Info("seeded DB-backed config from YAML", "sections", seeded)
	}
	if len(overlaid) > 0 {
		log.Info("loaded DB-backed config sections from the database", "sections", overlaid)
	}
	if err := overlayReplicatedCloudPools(cfg, log); err != nil {
		return err
	}
	if err := cfg.Validate(""); err != nil {
		return err
	}

	var mach domain.Machine
	shell := machine.ShellConfig{Wrapper: cfg.Machine.SSHWrapper, Unit: cfg.Machine.Unit, Backup: cfg.Machine.Backup,
		Service: cfg.Machine.Service, Timeout: cfg.Machine.CommandTimeout}
	switch cfg.Machine.Kind {
	case "fake":
		mach, err = machine.NewFake(cfg.Machine.FakeRoot)
	case "ssh":
		mach, err = machine.NewSSH(shell)
	default:
		mach, err = machine.NewLocal(shell)
	}
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	// The GPU clocks adapter is chosen here, once; nothing else names a driver.
	var gpuc domain.GPUClocker = gpunone.Adapter{}
	switch cfg.GPUClocks.Driver {
	case "external":
		sh, ok := mach.(*machine.Shell)
		if !ok {
			return errors.New("config: gpu_clocks.driver external needs machine.kind local or ssh")
		}
		gpuc = gpuext.New(sh, gpuext.Config{
			Device:       cfg.GPUClocks.External.Device,
			Helper:       cfg.GPUClocks.External.Helper,
			Sudo:         cfg.GPUClocks.External.Sudo,
			FixedDomains: cfg.GPUClocks.External.FixedDomains,
		})
	case "fake":
		gpuc = gpufake.New(filepath.Join(cfg.Machine.FakeRoot, "gpu"))
	}

	var deliver domain.Notifier = notify.Discard{}
	switch {
	case cfg.Ntfy.SinkFile != "":
		deliver = notify.NewSink(cfg.Ntfy.SinkFile)
	case cfg.NtfyURL() != "":
		deliver = notify.NewNtfy(cfg.NtfyURL(), api.Transport())
	default:
		log.Warn("no ntfy URL configured (ntfy.url_file or ntfy.url): nothing will be posted")
	}
	if _, none := deliver.(notify.Discard); !none {
		deliver = notify.Stamp(deliver, cfg.Machine.Name)
	}
	outbox := notify.NewOutbox(store.DB(), deliver, log, store.QueueFlavor())
	meter := metrics.New(version)
	outbox.Observe = meter.Notification
	// job events for the webhook subscriptions: queued in the database, delivered in the
	// background (to receivers outside the cluster: the default transport, not the peers')
	hooks := webhooks.New(store.DB(), store, nil, log, store.QueueFlavor())
	if cfg.Webhooks.Retention > 0 {
		hooks.Retention = cfg.Webhooks.Retention
	}
	if opts.OnWebhooksReady != nil {
		opts.OnWebhooksReady(func(ctx context.Context, typ string, at time.Time, labels map[string]string, payload proto.Message) error {
			return hooks.Emit(ctx, domain.JobEvent{Type: typ, At: at, Labels: labels, Payload: payload})
		})
	}

	// The page's build id: a hash of the embedded files. NEXUS_UI_BUILD replaces it;
	// that is for the page's own tests, which need one binary to stand for two builds.
	var uiFS fs.FS
	uiBuild := ""
	if sub, err := fs.Sub(web.Dist, "dist"); err == nil {
		if uiBuild = httpapi.UIBuild(sub); uiBuild != "" {
			uiFS = sub
		}
	}
	if v := os.Getenv("NEXUS_UI_BUILD"); v != "" {
		if uiBuild != "" && httpapi.ValidUIBuild(v) {
			uiBuild = v
			log.Warn("NEXUS_UI_BUILD is set: the page's build id is taken from it, not from the embedded files (this is for the page's tests; unset it on a real machine)", "ui_build", v)
		} else {
			log.Warn("NEXUS_UI_BUILD is set but not used (no page is built in, or the value is not an id)")
		}
	}
	exprs, err := celexpr.New(cfg.ExprLimits())
	if err != nil {
		return err
	}
	if err := cfg.CheckExpressions(exprs); err != nil {
		return err
	}
	policy := cfg.Policy()
	policy.Exprs = exprs
	var inv rootdomain.InventoryProvider
	var imgMgr domain.ImageManager
	if cfg.Machine.Kind != "fake" && !cfg.IsStateless() {
		inv = inventory.NewHostProbe()
	}

	regAuth, err := registryAuth(cfg)
	if err != nil {
		return fmt.Errorf("registry auth: %w", err)
	}
	var ctrdRT *ctrd.Runtime
	var ctrdAdapter *ctrd.WorkloadAdapter
	runtimes := []rootdomain.WorkloadRuntime{podman.New()}
	switch {
	case cfg.IsStateless():
		runtimes = nil // no local runtime, and no image store
	case opts.ContainerdRuntime != nil:
		ctrdRT = opts.ContainerdRuntime
		ctrdAdapter = ctrd.NewWorkloadAdapter(ctrdRT)
		runtimes = append(runtimes, ctrdAdapter)
		imgMgr = images.NewContainerd(ctrdRT)
	case connectsContainerd(cfg, launch):
		sock := cfg.Runner.ContainerSocket
		if sock == "" {
			sock = "/run/containerd/containerd.sock"
		}
		ns := cfg.Runner.ContainerNamespace
		if ns == "" {
			ns = "nexus"
		}
		ctrdRT, err = ctrd.New(sock, ns, cfg.Runner.ContainerSnapshotter, "")
		if err != nil {
			return fmt.Errorf("connect containerd runtime: %w", err)
		}
		if regAuth != nil {
			ctrdRT.SetRegistryAuth(regAuth)
		}
		defer func() { _ = ctrdRT.Close() }()
		ctrdAdapter = ctrd.NewWorkloadAdapter(ctrdRT)
		runtimes = append(runtimes, ctrdAdapter)
		imgMgr = images.NewContainerd(ctrdRT)
	case cfg.Machine.Kind != "fake":
		imgMgr = images.NewPodman("")
	}
	router := rootdomain.NewRuntimeRouter(inv, runtimes...)
	if err := applyCloudBroker(ctx, opts, cfg, router); err != nil {
		return err
	}
	if (opts.CloudBroker || cfg.IsCloudBroker()) && cfg.AllowsLocalWorkloads() && opts.MetadataBlockEnsure != nil {
		go watchMetadataBlock(ctx, opts.MetadataBlockEnsure, MetadataBlockCheckInterval, log)
	}
	if launch == "container" {
		cr := steprun.NewContainerRunner(ctrdAdapter, cfg.Runner.DefaultImage)
		cr.Inventory = inv
		steps = cr
	}
	// Cloud steps ("cloud:<pool>" runtimes) go through a Mux in front of the local runner.
	// Every cloud_pools entry whose provider adapter builds here (an aws-batch pool whose
	// account is configured on this node with a valid credential helper) gets a remote
	// runner; a pool without one keeps its jobs pending as cloud_pool_not_brokered, with
	// the reason logged once, and every local step goes to the base runner.
	cloudFactory := cloudbackend.New(cfg, log)
	cloudSteps.Base = steps
	var cloudIndex domain.CloudStepStore
	if cfg.IsStateless() {
		var ok bool
		if cloudIndex, ok = store.(domain.CloudStepStore); !ok {
			return fmt.Errorf("the scheduler database keeps no cloud steps: %w", config.ErrStateless)
		}
		if cloudFactory.ClusterID, err = storedClusterID(ctx, store); err != nil {
			return fmt.Errorf("cluster id: %w", err)
		}
		cloudSteps.Stored = &steprun.Stored{Steps: cloudIndex, Source: sourceArchiver(),
			SegmentBytes: int64(cfg.CloudLogs.SegmentKiB) << 10, MaxBacklog: int64(cfg.CloudLogs.MaxBacklogMiB) << 20}
	}
	cloudBackend := cloudBackends(cloudFactory)
	cloudSteps.UpdatePools(cfg.CloudPools, cloudBackend, cloudFactory.ClusterID)
	defer cloudSteps.Close()
	steps = cloudSteps

	var (
		apiKeys auth.APIKeyValidator
		keyVal  *storeAPIKeyValidator
	)
	if store != nil {
		keyVal = newStoreAPIKeyValidator(store, cfg.Cluster != nil && cfg.Cluster.Consensus != nil && cfg.Cluster.Consensus.Enabled)
		apiKeys = keyVal
	}
	// The runtime authorization policy lives in the database (replicated through the ClusterFSM
	// when consensus is on); the legacy policy_url / policy_file holder is only its fallback.
	dbPolicy := &auth.StorePolicyHolder{}
	authMW, srvTLS, cliTLS, policyFn, peerToken, err := initAuth(ctx, cfg, apiKeys, dbPolicy, log)
	if err != nil {
		return err
	}
	if opts.OnPolicyProviderReady != nil && policyFn != nil {
		opts.OnPolicyProviderReady(policyFn)
	}

	basePeerTr := api.Transport()
	if cliTLS != nil {
		basePeerTr.TLSClientConfig = cliTLS
	}
	var basePeerRT http.RoundTripper = basePeerTr
	peerRT := auth.NewPeerTokenTransport(basePeerRT, peerToken)
	if opts.OnPeerTransportReady != nil {
		opts.OnPeerTransportReady(peerRT)
	}

	devicePeerPool, devicePeerRT, err := initDevicePeers(cfg, opts.DevicePeerReservedCredentials, log)
	if err != nil {
		return err
	}
	if opts.OnDevicePeerReady != nil {
		// devicePeerPool is never handed to applyDirectoryToPools: the cluster
		// directory must never add, alter or downgrade device-peer endpoints.
		opts.OnDevicePeerReady(devicePeerPool, devicePeerRT, authActiveFunc(cfg, peerToken, policyFn))
	}

	peerPool := buildEndpointPool(cfg)
	if opts.OnPeerPoolReady != nil {
		opts.OnPeerPoolReady(peerPool)
	}

	var onLeadMu sync.RWMutex
	var onLeadSvc func(bool)
	gossip := consensus.NewObservationalStore()
	raftNode, vipMgr, err := initConsensus(cfg, log, peerRT, peerPool, func(isLeader bool) {
		onLeadMu.RLock()
		fn := onLeadSvc
		onLeadMu.RUnlock()
		if fn != nil {
			fn(isLeader)
		}
	})
	if err != nil {
		return err
	}
	if raftNode != nil {
		defer func() { _ = raftNode.Close() }()
		if keyVal != nil {
			keyVal.SetRaftNode(raftNode)
		}
		if fsm := raftNode.ClusterFSM(); fsm != nil {
			// every node marks its local copies of revoked keys revoked too, both when a
			// revocation applies and when a snapshot restores
			if store != nil {
				fsm.SetAPIKeyRevokeObserver(func(revs []consensus.ClusterAPIKeyRevocation) {
					markLocalKeysRevoked(store, revs, log)
				})
			}
			// every node hot-swaps its policy engine when a revision applies or a snapshot restores
			fsm.SetPolicyObserver(func(rev consensus.ClusterPolicyRevision, ok bool) {
				if !ok {
					dbPolicy.Clear()
					return
				}
				if err := dbPolicy.SetRevision(rev.Revision, []byte(rev.RawPolicy)); err != nil {
					log.Error("replicated policy revision is invalid; keeping the previous policy", "revision", rev.Revision, "err", err)
				}
			})
		}
		if opts.OnConsensusReady != nil {
			opts.OnConsensusReady(raftNode.ID(), raftNode)
		}
	}
	if vipMgr != nil {
		defer func() {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = vipMgr.OnLeadershipChange(releaseCtx, false)
		}()
	}

	lendCtrl := initInteractive(cfg)
	rdmaMon, rdmaGang := initRDMA(cfg, inv, router)
	goCache, checkouts, ociClient := initCaches(cfg, regAuth)
	nfsMgr, nfsSpecs, recvHandler := initStorage(cfg, rdmaMon)

	var ephemeral bool
	if cfg.Cluster != nil {
		ephemeral = cfg.Cluster.Ephemeral
	}
	initialTaints := cfg.NodeTaints()

	var sharedPeerClient *peerclient.Client
	if len(cfg.Peers.List) > 0 {
		sharedPeerClient = peerclient.NewWithPool(peerPool, peerRT)
	}
	var workerPeers domain.WorkerPeers
	var clusterPeers domain.ClusterPeers
	var tierPeers domain.TierPeers
	if sharedPeerClient != nil {
		workerPeers = sharedPeerClient
		if cfg.ClusterSettings().CanLeadHead() {
			clusterPeers = sharedPeerClient
		}
		if t := cfg.Disk.Tiering; len(t.Sources) > 0 || t.Cold.Peer != "" || len(t.AcceptInto) > 0 {
			tierPeers = sharedPeerClient
		}
	}

	peerEphem := make(map[string]bool, len(cfg.Peers.List))
	for _, p := range cfg.Peers.List {
		if p.Role == "non_voter" {
			peerEphem[p.Name] = true
		}
	}

	var linkSvc atomic.Pointer[service.Service]
	var linkMon *transport.LinkMonitor
	if cfg.Cluster != nil && cfg.Cluster.LinkFailover != nil && cfg.Cluster.LinkFailover.Enabled {
		lf := cfg.Cluster.LinkFailover
		poll := time.Duration(lf.PollMS) * time.Millisecond
		evacOnUndock := cfg.Cluster.Ephemeral
		if lf.EvacuateOnUndock != nil {
			evacOnUndock = *lf.EvacuateOnUndock
		}
		uncordonOnRedock := true
		if lf.UncordonOnRedock != nil {
			uncordonOnRedock = *lf.UncordonOnRedock
		}
		linkMon = transport.NewLinkMonitor(peerPool, transport.LinkMonitorConfig{
			Interface:    lf.PrimaryInterface,
			PollInterval: poll,
			OnDown: func(mCtx context.Context) {
				if evacOnUndock {
					if s := linkSvc.Load(); s != nil {
						s.HandleUndock(mCtx)
					}
				}
			},
			OnUp: func(mCtx context.Context) {
				if s := linkSvc.Load(); s != nil {
					s.HandleRedock(mCtx, uncordonOnRedock)
				}
			},
		})
	}

	machineLabels := cfg.Machine.Labels
	if inv != nil {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if startupInv, pErr := inv.Probe(probeCtx); pErr == nil && len(startupInv.Labels) > 0 {
			machineLabels = labels.Merge(startupInv.Labels, cfg.Machine.Labels)
		}
		cancel()
	}

	sink, err := outputSink(cfg, cliTLS, log)
	if err != nil {
		return fmt.Errorf("output sink: %w", err)
	}
	if hw := opts.HardwareClaims; hw != nil {
		// the node's VM hardware claims are advisory observational state for a leader
		// placing jobs on this node (each node still reserves locally on launch)
		hwNode := cfg.Machine.Name
		if hwNode == "" {
			hwNode = "local"
		}
		publish := func([]rootdomain.HardwareClaimSummary) {
			if err := service.PublishHardwareClaims(gossip, hwNode, hw); err != nil {
				log.Warn("publish hardware claims to gossip", "error", err)
			}
		}
		hw.OnChange(publish)
		publish(nil)
	}
	// Ended jobs are looked for in the database too when blobs.backend is not database (any
	// more): what was moved there stays readable.
	archive := &results.Archive{Files: results.Outputs{Root: cfg.ResultsRoot}, Stored: results.Database{Blobs: store},
		Ended: endedJob(store), MaxJob: cfg.Blobs.MaxJobBytes(), Log: log}
	deps := service.Deps{Store: store, Events: hooks, Webhooks: hooks, Machine: mach, GPU: gpuc, Server: gufo.NewWith(cfg.Server.BaseURL, cfg.Server.HealthPath, api.Transport()), Notifier: outbox,
		Steps: steps, Spans: archive, Outputs: archive, Log: log, Recorder: meter, Energy: energyMeter(cfg, mach, log), Probe: netprobe.New(), Peers: workerPeers, TierPeers: tierPeers, Cluster: clusterPeers,
		Workspaces: buildWorkspaces(cfg), Fetcher: gitfetch.Git{}, OutputSink: sink, Inventory: inv,
		Gossip: gossip, Router: router, HardwareClaims: opts.HardwareClaims,
		RDMAMon: rdmaMon, RDMAGang: rdmaGang, LinkHealthInterval: linkHealthInterval(cfg), Checkouts: checkouts,
		NFSSpecs: nfsSpecs, StorageWarnings: opts.StorageWarnings,
		InitialTaints: initialTaints, Ephemeral: ephemeral,
		PeerEphemeral: peerEphem, Evictor: opts.WorkloadEvictor, CSRIssuer: opts.CSRIssuer, RemoteDevices: opts.RemoteDevices, AttemptPreparer: opts.AttemptPreparer, PeerStatusReader: sharedPeerClient,
		Bundles:     bundles.New(filepath.Join(cfg.StateDir(), "bundles"), 0),
		DiagPaths:   []struct{ Name, Path string }{{"db_dir", cfg.StateDir()}},
		AuthPolicy:  authz.Provider(policyFn),
		PolicyStore: store, PolicyHolder: dbPolicy, PolicyRules: authz.Rules{}, BootstrapAdmins: bootstrapAdmins(cfg),
		Images: imgMgr, PeerURLs: peerURLsMap(cfg), PeerTransport: peerRT,
		ValidateDBConfig: func(snap domain.DBConfigSnapshot) error {
			return config.ValidateSnapshot(&bootstrapCfg, snap)
		}}
	if cfg.Blobs.InDatabase() {
		deps.Bundles = bundles.NewDatabase(store, 0)
	}
	if cfg.IsStateless() {
		// nothing of a job is a file here, and there are no image, bundle or directory to show
		res := cloudresults.Store{Index: cloudIndex, Objects: cloudSteps}
		deps.Spans, deps.Outputs, deps.CloudResults = res, res, cloudSteps
		deps.Bundles, deps.DiagPaths, deps.Fetcher = nil, nil, nil
		if cfg.Builds != nil {
			deps.Workspaces = workspace.None{}
		}
	}
	// Optional adapters are set only when configured: a nil pointer stored in an
	// interface port would not compare equal to nil.
	if raftNode != nil {
		deps.Raft = raftNode
	}
	if vipMgr != nil {
		deps.VIP = vipMgr
	}
	if lendCtrl != nil {
		deps.Lend = lendCtrl
	}
	if ociClient != nil {
		deps.OCI = ociClient
	}
	if nfsMgr != nil {
		deps.NFSMgr = nfsMgr
	}
	if peerPool != nil {
		deps.PeerPool = peerPool
	}
	if linkMon != nil {
		deps.LinkMonitor = linkMon
	}
	var bootID func() string
	if cfg.IsStateless() {
		bootID = func() string { return "" } // jobs outlive the machine the broker runs on
	}
	svc, runner := service.New(service.Config{
		BootIDFn: bootID,
		UIBuild:  uiBuild, Exprs: exprs,
		Policy: policy, BaselineSHA: cfg.Baseline.UnitSHA256, BaselineSlots: cfg.Baseline.TotalSlots, BaselineNCtx: cfg.Baseline.NCtx,
		ResultsRoot: cfg.ResultsDir(), HealthTimeout: cfg.Server.HealthTimeout, HealthPoll: cfg.Server.HealthPoll,
		GuardPoll: cfg.Runner.GuardPoll, IdlePoll: cfg.Runner.IdlePoll, UnitCheck: cfg.Runner.UnitCheck, KeepStepOnStop: true, Version: version, GuardMaxReadFailures: cfg.Runner.GuardMaxReadFailures,
		MaxResumes: cfg.Runner.MaxResumes, MaxToolYields: cfg.Limits.MaxToolYields, MachineName: cfg.Machine.Name, MachineLabels: machineLabels, NoAdoptUnlabeled: !cfg.AdoptsUnlabeled(), BaselineUnmanaged: !cfg.ManagesBaseline(), NoModelServer: cfg.NoModelServer(),
		GPUSettle: cfg.GPUClocks.SettleSeconds,
		GPUVerify: time.Duration(cfg.GPUClocks.VerifySeconds) * time.Second,
		Usage: service.UsageConfig{Kinds: cfg.UsageToolKinds(), Location: usageZone(cfg.Usage.Timezone),
			EnergySample:  time.Duration(cfg.Usage.EnergySampleMinutes) * time.Minute,
			EnergyTimeout: time.Duration(cfg.Usage.EnergyProbeTimeoutS+5) * time.Second,
			IdleAlert:     time.Duration(cfg.Usage.IdleAlertMinutes) * time.Minute, Heartbeat: time.Duration(cfg.Usage.HeartbeatSeconds) * time.Second},
		Outputs:       outputsConfig(cfg),
		Workers:       workerConfig(cfg),
		ServerJournal: cfg.ServerJournal.Enabled, ServerJournalMaxMiB: cfg.Limits.ServerJournalMaxMiB, ServerUnit: cfg.Machine.Service,
		PublicURL:        strings.TrimRight(cfg.PublicURL, "/"),
		CloudBroker:      opts.CloudBroker || cfg.IsCloudBroker(),
		NoLocalWorkloads: !cfg.AllowsLocalWorkloads(),
	}, deps)
	if opts.OnNodeScheduleReady != nil {
		opts.OnNodeScheduleReady(svc.LocalEvictionPeer)
	}
	if opts.OnExecLimitsReady != nil {
		opts.OnExecLimitsReady(svc.ExecLimits)
	}
	linkSvc.Store(svc)
	// build profile writes by build:profile holders are bounded by the bootstrap builds block
	svc.SetBuildsBootstrap(cfg.Builds)
	// delegated artifact links: signed for, and served from, this node's configured origin
	if cfg.Builds != nil && cfg.Builds.ArtifactLinks != nil {
		key, err := cfg.Builds.ArtifactLinks.LoadKey()
		if err != nil {
			return err
		}
		svc.SetArtifactLinks(&service.ArtifactLinkConfig{Origin: cfg.Builds.ArtifactLinks.NormalizedOrigin(), Key: key, TTL: cfg.Builds.ArtifactLinks.TTL()})
	}
	if u := strings.TrimSpace(cfg.HiveDirectoryURL); u != "" {
		// Hive admits this node's service identity (the authz credentials), not its
		// server or peer certificate; without authz credentials the daemon's client TLS is used.
		hc, err := hivedir.NewClient(opts.HiveClient, cliTLS)
		if err != nil {
			return err
		}
		svc.SetProjectDirectory(&hivedir.Directory{BaseURL: u, HTTP: hc})
	}
	// a delegated read for a person names the exact OIDC issuer and subject ("sub"); with
	// another subject claim the identities differ, so no person is read for
	if cfg.Auth != nil && cfg.Auth.OIDC != nil && cfg.Auth.OIDC.Enabled && (cfg.Auth.OIDC.SubjectClaim == "" || cfg.Auth.OIDC.SubjectClaim == "sub") {
		svc.SetOIDCIssuer(strings.TrimSpace(cfg.Auth.OIDC.IssuerURL))
	}
	// KATA_INFERENCE is admitted and started only within the bootstrap endpoint ceilings
	svc.SetInferenceCeilings(cfg.Isolated.InferenceEndpoints)
	// Default off: the isolated probe and advertiser stay nil unless the restricted trusted
	// fixture harness is enabled (validated at config load: explicit allowlists, pinned
	// fixtures, static head only) and a host check is wired.
	var isolatedRun *service.IsolatedRun
	if h := cfg.Isolated.TrustedFixtureHarness; h.Enabled {
		harness := &service.TrustedFixtureHarness{AllowedSubmitters: h.AllowedSubmitters,
			AllowedDiscoveryPeers: h.AllowedDiscoveryPeers, Fixtures: h.Fixtures}
		svc.SetTrustedFixtureHarness(harness)
		// The listeners serve before reconciliation: hold isolated work until it has run.
		svc.HoldIsolatedUntilReconciled()
		if opts.IsolatedBackend != nil {
			binder := schedik.InferenceBinder{Ceilings: cfg.Isolated.InferenceEndpoints, Grants: store,
				Listen: schedik.ListenVia(opts.IsolatedListen)}
			ops := opts.IsolatedBackend(binder.Bind)
			opts.IsolatedSandboxOps = ops
			isolatedRun = &service.IsolatedRun{Launcher: schedik.Launcher{L: ops.L}, Ops: ops, Sink: ops}
		}
		// A node that cannot execute never advertises or admits.
		if opts.IsolatedHostCheck != nil && isolatedRun != nil {
			svc.SetIsolatedCapabilityProbe(service.HarnessCapabilityProbe(harness, cfg.Isolated.InferenceEndpoints, opts.IsolatedHostCheck))
			svc.SetIsolatedCapabilityAdvertiser(service.HarnessCapabilityAdvertiser(harness, cfg.Isolated.InferenceEndpoints, opts.IsolatedHostCheck))
		}
		log.Warn("isolated trusted fixture harness enabled", "fixtures", len(h.Fixtures))
	}
	// cloud steps follow every cloud_pools change (local PUT or import, or a replicated
	// apply or snapshot restore) without a restart
	svc.OnCloudPoolsChange(func(pools domain.CloudPools) {
		brokered := cloudSteps.UpdatePools(pools, cloudBackend, cloudFactory.ClusterID)
		log.Info("cloud pools updated", "pools", len(pools), "brokered", brokered)
	})
	if sharedPeerClient != nil && cfg.ClusterSettings().CanLeadHead() {
		// Single-authority isolated head coordinator (v2 routes); it refuses under cluster.role auto.
		svc.SetIsolatedHead(svc.NewIsolatedHead(store, sharedPeerClient))
	}
	if raftNode != nil && raftNode.ClusterFSM() != nil {
		fsm := raftNode.ClusterFSM()
		// every node's pool registry learns a replicated cloud_pools change as it applies
		fsm.SetConfigObserver(func(section string, body json.RawMessage) {
			if section == domain.ConfigSectionCloudPools {
				svc.NotifyCloudPools(body)
			}
		})
		// entries replayed from the Raft log before the observer was set are caught up here
		if rec, found, err := fsm.ConfigSection(domain.ConfigSectionCloudPools); err != nil {
			log.Warn("read replicated cloud_pools", "err", err)
		} else if found {
			svc.NotifyCloudPools(rec.Body)
		}
	}
	if len(cfg.Cloud.Accounts) > 0 {
		for _, line := range cfg.CloudCheckLines(cloudFactory.Brokered) {
			if strings.HasPrefix(line, "warning: ") {
				log.Warn(strings.TrimPrefix(line, "warning: "))
			}
		}
	}
	if lendCtrl != nil {
		lendCtrl.OnReclaim = svc.ReclaimPreemptibleJobs
	}
	if raftNode != nil {
		onLeadMu.Lock()
		onLeadSvc = svc.OnRaftLeadershipChange
		onLeadMu.Unlock()
		_, isLeader, _, _ := raftNode.Status()
		svc.OnRaftLeadershipChange(isLeader)
	}
	svc.SetStopHook(stopDaemon)
	svc.SetRestartHook(func() {
		restartRequested.Store(true)
		stopDaemon()
	})
	seedStates(ctx, svc, cfg.States.SeedDir, log)
	if err := loadRuntimePolicy(ctx, svc, cfg, log); err != nil {
		return err
	}
	if opts.OnRuntimePolicyLoaded != nil {
		opts.OnRuntimePolicyLoaded()
	}

	mux := http.NewServeMux()
	svc.SetDriveStorage(opts.DriveStorage)
	// Other nodes' storage is not aggregated here: one node's counts are never a Fort total.
	svc.SetStorageUnmeasured(storageHasPeers(cfg))
	httpapi.Register(mux, svc, store, version)
	httpapi.RegisterAuthInfo(mux, policyFn)
	var goCacheHandler http.Handler
	if goCache != nil {
		goCacheHandler = goCache
	}
	httpapi.RegisterClusterControlWithAuthority(mux, svc, raftNode, gossip, goCacheHandler, peerRT,
		&auth.AdminAuthority{Policy: dbPolicy.Engine, BootstrapAdmins: bootstrapAdmins(cfg)})
	httpapi.RegisterStorageReceive(mux, recvHandler)
	// Leader-side remote-device ownership routes (any node may be the leader).
	ownershipRaft := raftNode
	(&rdhttp.RemoteDeviceOwnershipRoutes{Backend: func() rdhttp.RemoteDeviceOwnershipBackend {
		if ownershipRaft == nil || ownershipRaft.ClusterFSM() == nil {
			return nil
		}
		return rdhttp.RaftOwnershipBackend{Node: ownershipRaft}
	}}).Register(mux)
	if opts.ExtraRoutes != nil {
		opts.ExtraRoutes(mux)
	}
	mcpHandler := mcpapi.NewHandlerWithExtras(svc, version, opts.ExtraMCPTools...)
	peers := make([]httpapi.Peer, len(cfg.Peers.List))
	for i, p := range cfg.Peers.List {
		peers[i] = httpapi.Peer{Name: p.Name, URL: p.URL, Labels: p.Labels}
	}
	httpapi.RegisterPeersWithHealthTransport(mux, peers, cfg.Peers.AllowWrite, basePeerRT, peerRT, cfg.Machine.Name, policyFn, opts.ImagePull)
	accept, err := domain.NewAllowlist(cfg.Peers.AcceptWorkersFrom, stdResolver{}, nil, func(name string, err error) {
		log.Warn("a name in peers.accept_workers_from did not resolve: a request from its address is refused", "name", name, "error", err)
	})
	if err != nil { // Validate has checked them
		return err
	}
	rl := &reloader{path: opts.ConfigPath, apply: svc.ReloadPolicy, running: svc.Policy, accept: accept, log: log,
		overrides: opts.Overrides,
		overlay: func(ctx context.Context, c *config.Config) error {
			if _, err := config.OverlayDB(ctx, store, c); err != nil {
				return err
			}
			// with consensus, cloud_pools lives only in the ClusterFSM
			if raftNode != nil && raftNode.ClusterFSM() != nil {
				rec, found, err := raftNode.ClusterFSM().ConfigSection(domain.ConfigSectionCloudPools)
				if err != nil {
					return fmt.Errorf("read replicated cloud_pools: %w", err)
				}
				if found {
					pools, err := domain.ParseCloudPools(rec.Body)
					if err != nil {
						return err
					}
					c.CloudPools = pools
				}
			}
			return nil
		}}
	rl.current = rl.applied(ctx, cfg)
	httpapi.RegisterAdminReload(mux, func(ctx context.Context) (any, error) { return rl.reload(ctx) },
		&auth.AdminAuthority{Policy: dbPolicy.Engine, BootstrapAdmins: bootstrapAdmins(cfg)})
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if _, err := rl.reload(ctx); err != nil {
					log.Error("config reload failed; the running config is unchanged", "error", err)
				}
			}
		}
	}()
	httpapi.RegisterWorker(mux, svc, accept)
	httpapi.RegisterCluster(mux, svc, accept)
	intake := httpapi.IntakeFrom{}
	for _, a := range cfg.DiskSettings().Tiering.AcceptInto {
		l, err := domain.NewAllowlist(a.From, stdResolver{}, nil, func(name string, err error) {
			log.Warn("a name in disk.tiering.accept_into's from did not resolve: a call from its address is refused", "peer", a.Peer, "name", name, "error", err)
		})
		if err != nil { // Validate has checked them
			return err
		}
		intake[a.Peer] = l
	}
	httpapi.RegisterTier(mux, svc, accept, intake)
	mux.Handle("/mcp", mcpHandler)
	if cfg.MetricsEnabled() {
		meter.SetBtrfsSharedRoot(opts.BtrfsSharedRoot)
		for _, c := range opts.ExtraMetrics {
			if err := meter.Register(c); err != nil {
				return fmt.Errorf("register metrics: %w", err)
			}
		}
		if raftNode != nil {
			if err := meter.Register(consensus.NewPrometheusCollector(raftNode)); err != nil {
				return fmt.Errorf("register raft metrics: %w", err)
			}
		}
		mux.Handle("GET /metrics", meter.Handler(svc))
	}
	if uiFS != nil {
		httpapi.RegisterUIWithVersion(mux, uiFS, uiBuild, version)
	} else {
		httpapi.RegisterUIWithVersion(mux, web.Dist, "", version) // built without the page
	}

	lns, err := listenAll(ctx, cfg.Listen, bindTCP, cfg.ListenWait, time.Second, log)
	if err != nil {
		return err
	}
	routes := httpapi.ClusterReads(mux, svc)
	handler := routes
	if authMW != nil {
		handler = authMW(handler)
	}
	// Outside the authentication: an exec token is never combined with other rights.
	if opts.ExecTokenGate != nil {
		handler = opts.ExecTokenGate(handler, routes)
	} else {
		handler = rdhttp.ExecTokenGate(handler, routes, nil, nil)
	}
	// With dedicated mtls_listen addresses, listen stays plain HTTP and the mTLS
	// listeners serve TLS; without them, auth.mtls turns every listen address TLS.
	plainTLS := srvTLS
	if len(cfg.MTLSListen) > 0 {
		plainTLS = nil
	}
	srv := newAPIServer(httpapi.WithMiddleware(handler, log), plainTLS)
	srvErr := serveAll(srv, lns)
	var mtlsSrv *http.Server
	if len(cfg.MTLSListen) > 0 {
		if srvTLS == nil {
			return errors.New("mtls_listen needs auth.mtls enabled")
		}
		mtlsLns, err := listenAll(ctx, cfg.MTLSListen, bindTCP, cfg.ListenWait, time.Second, log)
		if err != nil {
			_ = srv.Close()
			return err
		}
		mtlsSrv = newAPIServer(srv.Handler, dedicatedMTLSConfig(srvTLS))
		srvErr = mergeErrs(srvErr, serveAll(mtlsSrv, mtlsLns))
		mtlsBound := make([]string, len(mtlsLns))
		for i, ln := range mtlsLns {
			mtlsBound[i] = ln.Addr().String()
		}
		log.Info("mtls listener started", "mtls_listen", strings.Join(mtlsBound, ","))
	}
	bound := make([]string, len(lns))
	for i, ln := range lns {
		bound[i] = ln.Addr().String()
	}
	log.Info("nexus daemon started", "listen", strings.Join(bound, ","), "version", version, "machine", cfg.Machine.Kind, "step_launch", launch)

	outboxDone := make(chan struct{})
	go func() { outbox.Run(outboxCtx, time.Minute); close(outboxDone) }()
	hooksDone := make(chan struct{})
	go func() { hooks.Run(outboxCtx, 5*time.Second); close(hooksDone) }()

	if raftNode != nil {
		tickInterval := 100 * time.Millisecond
		if cfg.Cluster != nil && cfg.Cluster.Consensus != nil && cfg.Cluster.Consensus.TickMS > 0 {
			tickInterval = time.Duration(cfg.Cluster.Consensus.TickMS) * time.Millisecond
		}
		go runConsensusTick(runnerCtx, raftNode, tickInterval)
		dirClient := &http.Client{Timeout: 5 * time.Second, Transport: peerRT}
		go raftNode.RunDirectoryKeeper(runnerCtx, dirClient, consensusSelfPeer(cfg, raftNode.ID()), 30*time.Second)
		if raftNode.ClusterFSM() != nil {
			go raftNode.RunCapabilityRecorder(runnerCtx, dirClient, consensus.RemoteDeviceOwnershipCapability, 5*time.Second)
		}
	}
	if linkMon != nil {
		go linkMon.Run(runnerCtx)
	}
	if runLinkHealthGossip(cfg, rdmaMon) {
		// probe RDMA ports, publish them through gossip and exchange gossip with the peers, so
		// placement sees links of undocked machines go down and come back
		go svc.RunLinkHealthGossip(runnerCtx)
	}
	// Offline isolated jobs are reconciled before any worker starts or isolated capability is
	// advertised (advertisement and probe stay off unless explicitly wired). A failure
	// quarantines isolated work on this machine; the rest of the daemon keeps running.
	if err := svc.ReconcileIsolated(runnerCtx, opts.IsolatedSandboxOps); err != nil {
		// Quarantine (if any) is logged by the service; a pending committed upload alone
		// is retried on the next start and does not quarantine.
		log.Error("isolated reconciliation incomplete", "err", err)
	}
	// Both loops return at once unless the harness is enabled (and, for the head, static).
	var isolatedLoops sync.WaitGroup
	if isolatedRun != nil {
		isolatedLoops.Go(func() { svc.RunIsolatedMember(runnerCtx, *isolatedRun, 0) })
	}
	isolatedLoops.Go(func() { svc.RunIsolatedHead(runnerCtx, service.IsolatedHeadLoop{}) })
	if cfg.IsStateless() {
		go func() {
			if err := cloudSteps.EndOrphans(runnerCtx, svc.EndedCloudJob); err != nil {
				log.Warn("cloud tasks of ended jobs not ended", "error", err)
			}
			cloudSteps.RunArchiver(runnerCtx, 30*time.Second)
		}()
	}
	archiveDone := make(chan struct{})
	go func() {
		defer close(archiveDone)
		if cfg.Blobs.InDatabase() {
			archive.Run(runnerCtx, 30*time.Second)
		}
	}()
	runnerDone := make(chan struct{})
	go func() { runner.Run(runnerCtx); isolatedLoops.Wait(); close(runnerDone) }()
	svc.StartReadings(runnerCtx) // the machine reads the status shows, made in the background

	// Start-up (migrations, API schemas) leaves garbage behind; hand it back to the system
	// once, so the idle daemon stays small.
	debug.FreeOSMemory()

	select {
	case <-ctx.Done():
	case err := <-srvErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "error", err)
		}
	}
	log.Info("shutting down", "running_step", map[bool]string{true: "left running for the next daemon", false: "stopped, then the baseline is restored"}[steps.Detached()])

	// 0. End the long polls (a page left open holds one all the time). 1. Drain HTTP.
	// 2. Close MCP sessions. 3. Stop the runner and wait for its restore.
	// 4. Deliver what is left in the outbox. 5. The store closes via defer.
	svc.StopWaiting()
	gangCtx, gangCancel := context.WithTimeout(context.Background(), 10*time.Second)
	svc.ShutdownGangs(gangCtx)
	gangCancel()
	httpCtx, httpCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := srv.Shutdown(httpCtx); err != nil {
		log.Error("http shutdown", "error", err)
	}
	if mtlsSrv != nil {
		if err := mtlsSrv.Shutdown(httpCtx); err != nil {
			log.Error("mtls http shutdown", "error", err)
		}
	}
	if err := mcpHandler.Shutdown(httpCtx); err != nil {
		log.Error("mcp shutdown", "error", err)
	}
	httpCancel()
	runnerCancel()
	t := time.NewTimer(cfg.Runner.ShutdownTimeout)
	defer t.Stop()
	select {
	case <-runnerDone:
	case <-t.C:
		log.Warn("shutdown timeout waiting for the runner")
	}
	select {
	case <-archiveDone: // it uses the store too
	case <-t.C:
		log.Warn("shutdown timeout waiting for the move of results to the database")
	}
	// The readings use the store too: wait for them (the runner's context ended them) before
	// the store closes. They are bounded by the same timer.
	readingsDone := make(chan struct{})
	go func() { svc.WaitReadings(); close(readingsDone) }()
	select {
	case <-readingsDone:
	case <-t.C:
		log.Warn("shutdown timeout waiting for the readings")
	}
	if leadership == nil || leadership.Err() == nil { // else the next leader delivers them
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 10*time.Second)
		outbox.Flush(flushCtx)
		flushCancel()
	}
	outboxCancel()
	<-outboxDone
	<-hooksDone
	log.Info("nexus daemon stopped")
	if leadership != nil && leadership.Err() != nil {
		return leadership.Err()
	}
	if restartRequested.Load() {
		return ErrRestartRequested
	}
	return nil
}

// lockDB creates the directory of a SQLite database and takes its lock: one daemon per
// database. The kernel drops the lock when its holder dies, so a stale lock file never blocks
// a start.
func lockDB(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, errors.New("another nexus daemon is using this database")
	}
	_ = lock.Truncate(0)
	_, _ = lock.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)
	return func() { _ = lock.Close() }, nil
}

// seedStates brings the states of the seed files into the database. A seed only adds:
// what was changed or removed through the API stays as it is. A file that cannot be used
// is reported and skipped; the daemon starts all the same.
func seedStates(ctx context.Context, svc *service.Service, dir string, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // no seed directory: nothing to seed
	}
	for _, e := range entries {
		ext := filepath.Ext(e.Name())
		if e.IsDir() || (ext != ".yaml" && ext != ".yml" && ext != ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			log.Error("seed file not read", "file", e.Name())
			continue
		}
		doc, err := docfile.ToJSON(raw)
		if err != nil {
			log.Error("seed file not used", "file", e.Name(), "error", err)
			continue
		}
		res, err := svc.ImportStates(ctx, doc, false, "seed")
		if err != nil {
			problems, _ := service.IsValidation(err)
			log.Error("seed file not used", "file", e.Name(), "problems", strings.Join(problems, "; "))
			continue
		}
		made := 0
		for _, s := range res.States {
			if s.Outcome == "created" || s.Outcome == "updated" {
				made++
			}
		}
		log.Info("seed file applied", "file", e.Name(), "states", len(res.States), "created_or_updated", made, "default", res.Default)
	}
}

// usageZone loads usage.timezone (checked at load: UTC when it cannot be loaded here).
func usageZone(name string) *time.Location {
	if name == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// energyMeter builds the energy meter from usage.energy_probe: nil (no energy is recorded)
// when it is empty or the machine adapter cannot run a program for its output.
func energyMeter(cfg *config.Config, mach domain.Machine, log *slog.Logger) domain.EnergyMeter {
	if len(cfg.Usage.EnergyProbe) == 0 {
		return nil
	}
	cmd, ok := mach.(domain.CommandOutput)
	if !ok {
		log.Warn("usage.energy_probe is set but the machine adapter cannot run it: no energy is recorded")
		return nil
	}
	return machine.EnergyProbe{Cmd: cmd, Argv: cfg.Usage.EnergyProbe, Timeout: time.Duration(cfg.Usage.EnergyProbeTimeoutS) * time.Second}
}

// outputsConfig is the outputs block as the service takes it.
func outputsConfig(cfg *config.Config) service.OutputsConfig {
	b, tail, followers, idle := cfg.OutputLimits()
	return service.OutputsConfig{Serve: cfg.Outputs.Serve, MaxReadBytes: b, MaxTailLines: tail, MaxFollowers: followers, FollowIdle: idle}
}

// workerConfig is the timing of a lease and the peers' link addresses.
func workerConfig(cfg *config.Config) service.WorkerConfig {
	l := cfg.Peers.Lease
	links := map[string]string{}
	var names []string
	peerLabels := map[string]map[string]string{}
	ports := map[string]int{}
	for _, p := range cfg.Peers.List {
		if p.WorkerPort > 0 {
			ports[p.Name] = p.WorkerPort
		}
		names = append(names, p.Name)
		peerLabels[p.Name] = p.Labels
		if p.Link != "" {
			links[p.Name] = p.Link
		}
	}
	return service.WorkerConfig{PeerNames: names, PeerLabels: peerLabels, LeaseTTL: l.TTL(), Heartbeat: l.Heartbeat(), GrantWait: l.GrantWait(), RetryWindow: l.RetryWindow(), LinkTimeout: l.LinkTimeout(), Links: links, WorkerPorts: ports}
}

// peerLine is the head's line to the peripherals' daemons, nil when none is configured.
func peerURLsMap(cfg *config.Config) map[string]string {
	urls := make(map[string]string, len(cfg.Peers.List))
	for _, p := range cfg.Peers.List {
		urls[p.Name] = p.URL
	}
	return urls
}

func buildEndpointPool(cfg *config.Config) *transport.EndpointPool {
	endpoints := make(map[string][]string, len(cfg.Peers.List))
	for _, p := range cfg.Peers.List {
		list := make([]string, 0, 1+len(p.FallbackURLs))
		list = append(list, p.URL)
		list = append(list, p.FallbackURLs...)
		endpoints[p.Name] = list
	}
	for _, cp := range cfg.EffectiveConsensusPeers() {
		if _, exists := endpoints[cp.ID]; !exists && cp.Address != "" {
			list := make([]string, 0, 1+len(cp.FallbackAddresses))
			list = append(list, cp.Address)
			list = append(list, cp.FallbackAddresses...)
			endpoints[cp.ID] = list
		}
	}
	var opts []transport.PoolOption
	if cfg.Cluster != nil && cfg.Cluster.LinkFailover != nil && cfg.Cluster.LinkFailover.ProbeTimeoutMS > 0 {
		opts = append(opts, transport.WithProbeTimeout(time.Duration(cfg.Cluster.LinkFailover.ProbeTimeoutMS)*time.Millisecond))
	}
	return transport.NewEndpointPool(endpoints, opts...)
}

// buildConsensusEndpointPool builds the Raft control-plane pool strictly from
// the effective consensus peers, so peers.list (data plane) never overrides
// explicit cluster.consensus.peers addresses.
func buildConsensusEndpointPool(cfg *config.Config) *transport.EndpointPool {
	endpoints := make(map[string][]string)
	for _, cp := range cfg.EffectiveConsensusPeers() {
		if cp.Address == "" {
			continue
		}
		list := make([]string, 0, 1+len(cp.FallbackAddresses))
		list = append(list, cp.Address)
		list = append(list, cp.FallbackAddresses...)
		endpoints[cp.ID] = list
	}
	var opts []transport.PoolOption
	if cfg.Cluster != nil && cfg.Cluster.LinkFailover != nil && cfg.Cluster.LinkFailover.ProbeTimeoutMS > 0 {
		opts = append(opts, transport.WithProbeTimeout(time.Duration(cfg.Cluster.LinkFailover.ProbeTimeoutMS)*time.Millisecond))
	}
	return transport.NewEndpointPool(endpoints, opts...)
}

// stdResolver looks host names up with Go's standard resolver.
type stdResolver struct{}

func (stdResolver) Lookup(ctx context.Context, host string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP.String())
	}
	return out, nil
}

type checkoutFetcherAdapter struct{ fetcher gitfetch.Git }

func (a checkoutFetcherAdapter) FetchCommit(ctx context.Context, repoURL, commit, destDir string) error {
	_, err := a.fetcher.Fetch(ctx, domain.FetchRequest{
		Dir:        destDir,
		URL:        repoURL,
		Ref:        commit,
		AllowLocal: strings.HasPrefix(repoURL, "/"),
	})
	return err
}

// applyDirectoryToPools points every pool at the addresses the directory records for each node
// other than self, and drops removed nodes from them. Other nodes without an address keep their
// configured endpoints.
func applyDirectoryToPools(self string, nodes []consensus.ClusterNodeRecord, pools ...*transport.EndpointPool) {
	for _, rec := range nodes {
		if rec.ID == "" || rec.ID == self || (rec.Addr == "" && !rec.Removed) {
			continue
		}
		for _, p := range pools {
			if p != nil {
				// A removed record has no address, which removes the peer.
				p.SetPeer(rec.ID, rec.Addr, rec.FallbackAddrs...)
			}
		}
	}
}

// consensusSelfPeer is this node's own entry in the effective consensus peers: the address it
// registers in the directory.
func consensusSelfPeer(cfg *config.Config, nodeID string) consensus.PeerConfig {
	for _, p := range cfg.EffectiveConsensusPeers() {
		if p.ID == nodeID {
			return consensus.PeerConfig{ID: p.ID, RaftID: p.RaftID, Addr: p.Address, FallbackAddrs: append([]string(nil), p.FallbackAddresses...)}
		}
	}
	return consensus.PeerConfig{ID: nodeID}
}

func runConsensusTick(ctx context.Context, rn *consensus.RaftNode, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			rn.Tick(tickCtx)
			cancel()
		}
	}
}

type storeAPIKeyValidator struct {
	store domain.APIKeyStore
	// requireRaft is set when consensus is enabled: until the Raft node is attached and caught
	// up, every key is refused (a stale local row may have been revoked meanwhile).
	requireRaft bool
	raft        atomic.Pointer[consensus.RaftNode]
}

func newStoreAPIKeyValidator(store domain.APIKeyStore, requireRaft bool) *storeAPIKeyValidator {
	if store == nil {
		return nil
	}
	return &storeAPIKeyValidator{store: store, requireRaft: requireRaft}
}

func (v *storeAPIKeyValidator) SetRaftNode(rn *consensus.RaftNode) {
	if v == nil || rn == nil || rn.ClusterFSM() == nil {
		return
	}
	v.raft.Store(rn)
}

func (v *storeAPIKeyValidator) ValidateAPIKey(ctx context.Context, rawToken string) (auth.Principal, error) {
	if v == nil {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	var cluster service.ClusterKeyState
	var ready func() bool
	if rn := v.raft.Load(); rn != nil {
		cluster, ready = rn.ClusterFSM(), func() bool { return rn.AwaitCaughtUp(ctx, service.CatchUpWait) }
	} else if v.requireRaft {
		return auth.Principal{}, auth.ErrInvalidAPIKey
	}
	return service.ValidateAPIKeyToken(ctx, v.store, cluster, ready, time.Now().UTC(), rawToken)
}

// markLocalKeysRevoked records replicated revocations in the node's local key store. Keys the
// store does not hold are skipped.
func markLocalKeysRevoked(store domain.APIKeyStore, revs []consensus.ClusterAPIKeyRevocation, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, rev := range revs {
		at, err := time.Parse(time.RFC3339Nano, rev.RevokedAt)
		if err != nil {
			at = time.Now().UTC()
		}
		if err := store.RevokeAPIKey(ctx, rev.ID, at); err != nil && !errors.Is(err, domain.ErrNotFound) {
			log.Error("mark replicated api key revocation locally", "key_id", rev.ID, "err", err)
		}
	}
}

func bootstrapAdmins(cfg *config.Config) []string {
	if cfg.Auth == nil {
		return nil
	}
	return append([]string(nil), cfg.Auth.BootstrapAdmins...)
}

// loadRuntimePolicy swaps the stored policy revision in at startup and warns about deprecated
// policy sources: they apply only until a database revision is seeded.
func loadRuntimePolicy(ctx context.Context, svc *service.Service, cfg *config.Config, log *slog.Logger) error {
	loaded, err := svc.LoadActivePolicy(ctx)
	if err != nil {
		return fmt.Errorf("load runtime policy: %w", err)
	}
	if cfg.Auth == nil {
		return nil
	}
	legacy := strings.TrimSpace(cfg.Auth.PolicyURL) != "" || strings.TrimSpace(cfg.Auth.PolicyFile) != "" ||
		strings.TrimSpace(cfg.Auth.PolicyCacheFile) != "" || cfg.Auth.PolicyPollSeconds != 0
	switch {
	case loaded && legacy:
		log.Warn("the database policy is authoritative: auth.policy_url, auth.policy_file, auth.policy_cache_file and auth.policy_poll_seconds are ignored; remove them from the configuration")
	case legacy:
		log.Warn("auth.policy_url / auth.policy_file are deprecated: seed the database policy with `nexus admin policy set`, after which they are ignored")
	}
	return nil
}

func initAuth(ctx context.Context, cfg *config.Config, apiKeys auth.APIKeyValidator, dbPolicy *auth.StorePolicyHolder, log *slog.Logger) (
	mw func(http.Handler) http.Handler,
	srvTLS *tls.Config,
	cliTLS *tls.Config,
	policyFn func() *auth.PolicyEngine,
	peerToken string,
	err error,
) {
	peerToken, err = cfg.ResolvePeerToken()
	if err != nil {
		return nil, nil, nil, nil, "", fmt.Errorf("init auth peer token: %w", err)
	}
	if dbPolicy != nil {
		policyFn = dbPolicy.Engine
	}
	if cfg.Auth == nil {
		if apiKeys == nil && peerToken == "" && policyFn == nil {
			return nil, nil, nil, nil, "", nil
		}
		mwCfg := auth.MiddlewareConfig{
			APIKeys:        apiKeys,
			PolicyProvider: policyFn,
			PeerToken:      peerToken,
			AllowLoopback:  true,
		}
		return func(next http.Handler) http.Handler {
			return auth.Middleware(mwCfg, next)
		}, nil, nil, policyFn, peerToken, nil
	}
	allowLoopback := true
	if cfg.Auth.AllowLoopback != nil {
		allowLoopback = *cfg.Auth.AllowLoopback
	}
	var oidcVerifier *auth.OIDCVerifier
	if cfg.Auth.OIDC != nil && cfg.Auth.OIDC.Enabled {
		oidcVerifier, err = auth.NewOIDCVerifier(ctx, auth.OIDCConfig{
			Enabled:      true,
			IssuerURL:    cfg.Auth.OIDC.IssuerURL,
			Audience:     cfg.Auth.OIDC.Audience,
			GroupsClaim:  cfg.Auth.OIDC.GroupsClaim,
			SubjectClaim: cfg.Auth.OIDC.SubjectClaim,
		})
		if err != nil {
			return nil, nil, nil, nil, "", fmt.Errorf("init auth oidc: %w", err)
		}
	}
	var mtlsCfg auth.MTLSConfig
	if cfg.Auth.MTLS != nil && cfg.Auth.MTLS.Enabled {
		mtlsCfg = auth.MTLSConfig{
			Enabled:           true,
			CAFile:            cfg.Auth.MTLS.CAFile,
			CertFile:          cfg.Auth.MTLS.CertFile,
			KeyFile:           cfg.Auth.MTLS.KeyFile,
			RequireClientCert: cfg.Auth.MTLS.RequireClientCert,
			AllowedPeers:      append([]string(nil), cfg.Auth.MTLS.AllowedPeers...),
			SANSuffix:         cfg.Auth.MTLS.SANSuffix,
		}
		srvTLS, err = auth.ServerTLSConfig(mtlsCfg)
		if err != nil {
			return nil, nil, nil, nil, "", fmt.Errorf("init auth server tls: %w", err)
		}
		cliTLS, err = auth.ClientTLSConfig(mtlsCfg)
		if err != nil {
			return nil, nil, nil, nil, "", fmt.Errorf("init auth client tls: %w", err)
		}
	}
	var holder *auth.PolicyHolder
	if strings.TrimSpace(cfg.Auth.PolicyURL) != "" || strings.TrimSpace(cfg.Auth.PolicyFile) != "" {
		cacheFile := strings.TrimSpace(cfg.Auth.PolicyCacheFile)
		if cacheFile == "" && strings.TrimSpace(cfg.Auth.PolicyURL) != "" && cfg.DB != "" && !cfg.PostgresDB() {
			cacheFile = filepath.Join(filepath.Dir(cfg.DB), "policy-cache.hujson")
		}
		pollInterval := time.Duration(cfg.Auth.PolicyPollSeconds) * time.Second
		holder, err = auth.NewPolicyHolder(ctx, auth.PolicyLoaderConfig{
			PolicyURL:    cfg.Auth.PolicyURL,
			PolicyFile:   cfg.Auth.PolicyFile,
			CacheFile:    cacheFile,
			PollInterval: pollInterval,
			Logger:       log,
		})
		if err != nil {
			return nil, nil, nil, nil, "", fmt.Errorf("init auth policy: %w", err)
		}
		if strings.TrimSpace(cfg.Auth.PolicyURL) != "" {
			go holder.Start(ctx)
		}
		if dbPolicy != nil {
			dbPolicy.Legacy = holder.Engine
		} else {
			policyFn = holder.Engine
		}
	}
	if holder != nil && peerToken == "" && log != nil && (len(cfg.Peers.List) > 0 || len(cfg.EffectiveConsensusPeers()) > 0) {
		log.Warn("auth policy enabled with configured cluster peers, but no auth.peer_token_file / peer_token / NEXUS_PEER_TOKEN is set; peer calls will require mTLS or fail with 401")
	}
	devicePeers, err := devicePeerAuthConfig(cfg)
	if err != nil {
		return nil, nil, nil, nil, "", err
	}
	mwCfg := auth.MiddlewareConfig{
		DevicePeers:     devicePeers,
		OIDC:            oidcVerifier,
		MTLS:            mtlsCfg,
		APIKeys:         apiKeys,
		PolicyProvider:  policyFn,
		PeerToken:       peerToken,
		AllowLoopback:   allowLoopback,
		RequireAuth:     cfg.Auth.RequireAuth,
		ExemptPaths:     cfg.Auth.ExemptPaths,
		BootstrapAdmins: append([]string(nil), cfg.Auth.BootstrapAdmins...),
	}
	return func(next http.Handler) http.Handler {
		return auth.Middleware(mwCfg, next)
	}, srvTLS, cliTLS, policyFn, peerToken, nil
}

func initConsensus(cfg *config.Config, log *slog.Logger, peerRT http.RoundTripper, peerPool *transport.EndpointPool, extraOnLead func(bool)) (*consensus.RaftNode, *consensus.VIPManager, error) {
	if cfg.Cluster == nil || cfg.Cluster.Consensus == nil || !cfg.Cluster.Consensus.Enabled {
		return nil, nil, nil
	}
	cc := cfg.Cluster.Consensus
	nodeID := strings.TrimSpace(cc.NodeID)
	if nodeID == "" {
		nodeID = cfg.Machine.Name
	}
	role := consensus.NodeRole(cc.Role)
	if role == "" {
		if cfg.Cluster.Ephemeral {
			role = consensus.RoleNonVoter
		} else {
			role = consensus.RoleVoter
		}
	}
	effectivePeers := cfg.EffectiveConsensusPeers()
	peers := make([]consensus.PeerConfig, 0, len(effectivePeers))
	for _, p := range effectivePeers {
		r := consensus.NodeRole(p.Role)
		if r == "" {
			r = consensus.RoleVoter
		}
		peers = append(peers, consensus.PeerConfig{
			ID:            p.ID,
			RaftID:        p.RaftID,
			Role:          r,
			Addr:          p.Address,
			FallbackAddrs: append([]string(nil), p.FallbackAddresses...),
		})
	}
	if len(peers) == 0 {
		peers = append(peers, consensus.PeerConfig{ID: nodeID, Role: role})
	}
	dbPath := ""
	if cc.StateDir != "" {
		dbPath = filepath.Join(cc.StateDir, "raft.db")
	}

	var vipMgr *consensus.VIPManager
	if cc.VIP != nil && cc.VIP.Enabled {
		vipMgr = &consensus.VIPManager{
			Role:      role,
			Interface: cc.VIP.Interface,
			CIDR:      cc.VIP.CIDR,
		}
	}
	var onLead func(bool)
	if vipMgr != nil || extraOnLead != nil {
		onLead = func(isLeader bool) {
			if vipMgr != nil {
				vCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := vipMgr.OnLeadershipChange(vCtx, isLeader); err != nil {
					log.Warn("vip transition failed", "leader", isLeader, "err", err)
				}
				cancel()
			}
			if extraOnLead != nil {
				extraOnLead(isLeader)
			}
		}
	}

	consensusPool := buildConsensusEndpointPool(cfg)
	var raftTransport consensus.RaftTransport = &consensus.HTTPTransport{
		Pool: consensusPool,
		Client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: peerRT,
		},
	}

	rn, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID:                 nodeID,
		Role:               role,
		Peers:              peers,
		DBPath:             dbPath,
		Transport:          raftTransport,
		UseClusterFSM:      true,
		OnLeadershipChange: onLead,
		AsyncSend:          true,
		Logger:             log,
		Join:               cc.Join,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init consensus raft: %w", err)
	}
	// The directory feeds both endpoint pools live: Raft messages, VM forwarding, migration,
	// eviction and gossip reach a node added or re-addressed at run time without a restart.
	rn.AddDirectoryListener(func(nodes []consensus.ClusterNodeRecord) {
		applyDirectoryToPools(nodeID, nodes, consensusPool, peerPool)
	})
	return rn, vipMgr, nil
}

func initInteractive(cfg *config.Config) *interactive.LendController {
	if cfg.Interactive == nil || !cfg.Interactive.Enabled {
		return nil
	}
	ic := cfg.Interactive
	return &interactive.LendController{
		Config: rootdomain.InteractiveNodeConfig{
			TotalMemoryGiB:      ic.TotalMemoryGiB,
			DesktopReserveGiB:   ic.DesktopMemoryGiB,
			TotalCores:          ic.TotalCores,
			DesktopReserveCores: ic.DesktopCores,
			LendMemoryGiB:       ic.LendMemoryGiB,
		},
		CgroupRoot:    ic.CgroupRoot,
		DesktopCgroup: ic.DesktopCgroup,
		SlicePath:     ic.SlicePath,
	}
}

// linkHealthInterval is rdma.link_health_interval_s (0: the service default).
func linkHealthInterval(cfg *config.Config) time.Duration {
	if cfg.RDMA == nil || cfg.RDMA.LinkHealthIntervalS <= 0 {
		return 0
	}
	return time.Duration(cfg.RDMA.LinkHealthIntervalS) * time.Second
}

// runLinkHealthGossip says whether this node runs the link-health loop: when it probes its own
// RDMA ports, or when it has peers to gossip with (the link graph may live in the database
// rather than in cluster.links, so its absence from the file does not rule the loop out).
func runLinkHealthGossip(cfg *config.Config, rdmaMon rootdomain.RDMAMonitor) bool {
	if rdmaMon != nil {
		return true
	}
	return len(cfg.Peers.List) > 0 || len(cfg.EffectiveConsensusPeers()) > 0
}

func initRDMA(cfg *config.Config, inv rootdomain.InventoryProvider, router *rootdomain.RuntimeRouter) (rootdomain.RDMAMonitor, *service.RDMAGangCoordinator) {
	if cfg.RDMA == nil || !cfg.RDMA.Enabled {
		return nil, nil
	}
	dur := time.Duration(cfg.RDMA.BWDurationS) * time.Second
	mon := &rdma.Monitor{
		Inventory:        inv,
		DriverDebugfsDir: cfg.RDMA.DriverDebugfs,
		BWDuration:       dur,
	}
	gang := &service.RDMAGangCoordinator{
		Launcher: service.NewRouterGangRankLauncher(router, nil),
	}
	return mon, gang
}

func initCaches(cfg *config.Config, regAuth *registryauth.Auth) (*caches.GoCacheServer, *service.SharedCheckoutManager, *artifacts.OCIArtifactClient) {
	if cfg.Caches == nil {
		return nil, nil, nil
	}
	var goCache *caches.GoCacheServer
	if cfg.Caches.GoCacheDir != "" {
		goCache = caches.NewGoCacheServer(cfg.Caches.GoCacheDir)
	}
	var checkouts *service.SharedCheckoutManager
	if cfg.Caches.SharedCheckoutDir != "" {
		checkouts = &service.SharedCheckoutManager{
			RootDir: cfg.Caches.SharedCheckoutDir,
			Fetcher: checkoutFetcherAdapter{fetcher: gitfetch.Git{}},
		}
	}
	var oci *artifacts.OCIArtifactClient
	if cfg.Caches.RegistryURL != "" {
		plain := cfg.Caches.RegistryPlainHTTP
		oci = &artifacts.OCIArtifactClient{
			BaseURL:   cfg.Caches.RegistryURL,
			PlainHTTP: &plain,
			Auth:      regAuth,
		}
	}
	return goCache, checkouts, oci
}

// registryAuth builds the OCI registry trust and credential set from the
// registry block, plus caches.registry_username/password for the artifact
// registry's host. nil when nothing is configured (anonymous pulls).
func registryAuth(cfg *config.Config) (*registryauth.Auth, error) {
	var rc registryauth.Config
	if r := cfg.Registry; r != nil {
		rc = registryauth.Config{
			CAFile: r.CAFile, AuthFile: r.AuthFile, CertFile: r.CertFile, KeyFile: r.KeyFile,
			TrustedOrigins: r.TrustedOrigins, HostsDir: r.HostsDir,
		}
	}
	if c := cfg.Caches; c != nil && c.RegistryURL != "" && c.RegistryUsername != "" {
		if u, err := url.Parse(c.RegistryURL); err == nil && u.Host != "" {
			rc.Credentials = map[string]registryauth.UserPass{u.Host: {Username: c.RegistryUsername, Password: c.RegistryPassword}}
		}
	}
	if !rc.Enabled() {
		return nil, nil
	}
	return registryauth.New(rc)
}

func initStorage(cfg *config.Config, rdmaMon rootdomain.RDMAMonitor) (*storage.NFSManager, []rootdomain.NFSMountSpec, http.Handler) {
	specs := cfg.NFSMountSpecs()
	nfsMgr := &storage.NFSManager{RDMAMon: rdmaMon}
	var recvHandler http.Handler
	if cfg.Storage != nil && len(cfg.Storage.ReplicationReceiveRoots) > 0 {
		recvHandler = storage.ReceiveHandler(cfg.Storage.ReplicationReceiveRoots, nil)
	}
	return nfsMgr, specs, recvHandler
}

// outputSink is the uploader of build jobs' declared outputs, by sink type: web-bundle to
// Combine at builds.combine_bundle_url. It presents builds.combine_bundle_tls's client
// certificate (reloaded from disk when it changes) when that block is set, else the daemon's
// mTLS client identity when mTLS is on. nil when no sink type is configured.
func outputSink(cfg *config.Config, cliTLS *tls.Config, log *slog.Logger) (domain.OutputUploader, error) {
	if cfg.Builds == nil || strings.TrimSpace(cfg.Builds.CombineBundleURL) == "" {
		return nil, nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 2 * time.Minute // an answer after a whole file was sent
	if certFile, keyFile, caFile, ok := cfg.CombineBundleTLSFiles(); ok {
		tlsCfg, src, err := auth.ReloadingClientTLSConfig(certFile, keyFile, caFile)
		if err != nil {
			return nil, fmt.Errorf("builds.combine_bundle_tls: %w", err)
		}
		tr.TLSClientConfig = tlsCfg
		if log != nil {
			log.Info("web-bundle output sink uses its own client certificate", "subject", src.Subject())
		}
	} else if cliTLS != nil {
		tr.TLSClientConfig = cliTLS.Clone()
	}
	return outputsink.Registry{
		outputsink.WebBundleType: outputsink.WebBundle{Client: &outputsink.Client{BaseURL: cfg.Builds.CombineBundleURL, HTTP: &http.Client{Transport: tr}}},
	}, nil
}

// overlayReplicatedCloudPools loads the cloud_pools section from the consensus state
// (raft.db in cluster.consensus.state_dir) onto cfg before it is validated. With
// consensus on, PUT /v1/config/cloud_pools writes only through Raft, so the SQLite
// config store never holds it; without this, a build profile with a cloud:<pool>
// runtime would fail startup validation. Raft is authoritative for the section, so a
// persisted value replaces whatever the SQLite overlay put there.
func overlayReplicatedCloudPools(cfg *config.Config, log *slog.Logger) error {
	if cfg.Cluster == nil || cfg.Cluster.Consensus == nil || !cfg.Cluster.Consensus.Enabled {
		return nil
	}
	dir := strings.TrimSpace(cfg.Cluster.Consensus.StateDir)
	if dir == "" {
		return nil
	}
	raw, found, err := consensus.ReadPersistedConfigSection(filepath.Join(dir, "raft.db"), domain.ConfigSectionCloudPools)
	if err != nil {
		return fmt.Errorf("load replicated cloud_pools: %w", err)
	}
	if !found {
		return nil
	}
	pools, err := domain.ParseCloudPools(raw)
	if err != nil {
		return fmt.Errorf("load replicated cloud_pools: %w", err)
	}
	cfg.CloudPools = pools
	if log != nil {
		log.Info("loaded replicated cloud_pools from consensus state", "pools", len(pools))
	}
	return nil
}

// authActiveFunc reports, on every call, whether authentication is on: auth
// configured (OIDC, mTLS or require_auth), a peer token, or a runtime
// authorization policy in the database. The auth middleware alone is no
// signal: it is installed whenever a policy holder exists, even when empty.
func authActiveFunc(cfg *config.Config, peerToken string, policyFn func() *auth.PolicyEngine) func() bool {
	static := peerToken != ""
	if a := cfg.Auth; a != nil {
		if (a.OIDC != nil && a.OIDC.Enabled) || (a.MTLS != nil && a.MTLS.Enabled) || a.RequireAuth {
			static = true
		}
	}
	return func() bool {
		return static || (policyFn != nil && policyFn() != nil)
	}
}

// connectsContainerd reports whether the daemon connects to containerd at start: only
// when runner.container_socket is set or steps launch in containers (launch is the
// resolved runner.step_launch). A broker-only node (scheduler.local_workloads: false)
// with any other step_launch starts without containerd on the host.
func connectsContainerd(cfg *config.Config, launch string) bool {
	return cfg.Runner.ContainerSocket != "" || launch == "container"
}

// storageHasPeers reports whether other nodes may hold part of the Fort's storage.
func storageHasPeers(cfg *config.Config) bool {
	if len(cfg.Peers.List) > 0 {
		return true
	}
	cl := cfg.Cluster
	return cl != nil && (len(cl.Members) > 0 || (cl.Consensus != nil && len(cl.Consensus.Peers) > 0))
}
