// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/config"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/internal/infra/dns"
	"github.com/Work-Fort/Nexus/internal/infra/dnslink"
	"github.com/Work-Fort/Nexus/internal/infra/eventwire"
	"github.com/Work-Fort/Nexus/internal/infra/hiveissuer"
	"github.com/Work-Fort/Nexus/internal/infra/hostmem"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/inventory"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/internal/infra/nftables"
	"github.com/Work-Fort/Nexus/internal/infra/ownership"
	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
	"github.com/Work-Fort/Nexus/internal/infra/resolved"
	"github.com/Work-Fort/Nexus/internal/infra/secretfs"
	"github.com/Work-Fort/Nexus/internal/infra/starportissuer"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/internal/infra/vmmetrics"
	"github.com/Work-Fort/Nexus/internal/infra/vpn"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
	schedcmd "github.com/Work-Fort/Nexus/scheduler/cmd"
	schedweb "github.com/Work-Fort/Nexus/scheduler/web"
	"github.com/Work-Fort/Scope/go/frontend"
	"github.com/charmbracelet/log"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
)

func newDaemonCmd() *cobra.Command {
	var schedulerListen string
	var mtlsListen []string
	var mtlsSANSuffix string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Start the Nexus daemon: the VM service and the scheduler, each on its own listener",
		Long: `Start the Nexus daemon. When both halves are enabled, one unified HTTP server, one
/mcp endpoint, and one UI are served on scheduler.listen (default 127.0.0.1:8377):

  the VM service   enabled unless --vm-enabled=false (listens on listen when standalone)
  the scheduler    on scheduler.listen (default 127.0.0.1:8377); off unless scheduler.enabled is true

Both are configured in one file (--config, default ~/.config/nexus/config.yaml). SIGINT,
SIGTERM, or "nexus daemon stop" stops everything cleanly.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemon(schedulerListen, mtlsListen, mtlsSANSuffix)
		},
	}

	cmd.Flags().Bool("vm-enabled", true, "Run the VM service (containerd, CNI, DNS, drives); false runs the scheduler alone")
	cmd.Flags().StringVar(&schedulerListen, "scheduler-listen", "", "Scheduler listen address, host:port; replaces every address in scheduler.listen")
	cmd.Flags().StringSliceVar(&mtlsListen, "mtls-listen", nil, "Dedicated mutual-TLS listen address(es), host:port, beside the plain listener; replaces scheduler.mtls_listen (needs scheduler.auth.mtls)")
	cmd.Flags().StringVar(&mtlsSANSuffix, "mtls-san-suffix", "", "Agent client-certificate suffix: a DNS SAN/CN <principal>.<suffix> authenticates as <principal> without cluster:peers; replaces scheduler.auth.mtls.san_suffix")
	addVMFlags(cmd)
	cmd.AddCommand(sched.DaemonStopCmd(), sched.DaemonRestartCmd(), sched.DaemonReloadCmd())
	return cmd
}

// runDaemon runs the enabled halves in this process until a signal, "nexus daemon stop", or a
// failure. When both VM and scheduler halves are enabled, they share the single unified
// HTTP listener and /mcp endpoint on scheduler.listen (default 127.0.0.1:8377).
func runDaemon(schedulerListen string, mtlsListen []string, mtlsSANSuffix string) error {
	vmOn := config.GetBool("vm-enabled")
	schedOn, err := sched.LoadDaemon(schedulerListen)
	if err != nil {
		return err
	}
	sched.UseMTLSFlags(mtlsListen, mtlsSANSuffix)
	if !vmOn && !schedOn {
		return errors.New("nothing to run: vm-enabled is false and scheduler.enabled is not true")
	}
	if schedOn {
		// the scheduler's configuration is checked before anything starts
		if err := sched.CheckDaemon(); err != nil {
			return err
		}
	}
	if schedOn && vmOn && !sched.AllowsLocalWorkloads() {
		return errors.New("scheduler.local_workloads is false, so this node runs no VMs: set vm-enabled: false")
	}

	// SIGHUP reloads the scheduler's config (the scheduler handles it); it never ends the daemon
	signal.Ignore(syscall.SIGHUP)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(schedcmd.WatchParent(ctx))
	defer cancel()

	if schedOn && vmOn {
		vmRT, err := setupVMRuntime(sched.IsCloudBroker())
		if err != nil {
			return fmt.Errorf("vm service: %w (vm-enabled: false runs the scheduler without it)", err)
		}
		defer vmRT.close()
		// Prometheus discovery (and VM endpoint addresses) name the
		// operator-set advertise_address, never a guessed one.
		vmRT.svc.SetAdvertisedAddress(sched.AdvertisedTarget())
		// Published endpoint addresses use the advertised address: reconcile
		// once it is known (boot recovery may have run before it was set).
		if err := vmRT.svc.ReconcilePublished(ctx); err != nil {
			log.Warn("reconcile published endpoints at start failed", "err", err)
		}

		// One node-local hardware claim ledger, shared by VM starts and the
		// scheduler's job admission; rebuilt from the running VMs at start.
		hwClaims := domain.NewHardwareClaimLedger(0)
		vmRT.svc.SetHardwareClaimLedger(hwClaims)
		if err := vmRT.svc.ReconcileHardwareClaims(ctx); err != nil {
			log.Warn("reconcile hardware claims at start failed", "err", err)
		}

		var peerRT http.RoundTripper
		var policyFn func() *auth.PolicyEngine
		vmForwarder := newClusterVMForwarder()
		devicePeerView := remoteDevicePeerView{vmForwarder}
		// Per-attempt namespaces need CNI networking: without it no attempt
		// preparer is wired, local-only remote devices keep working, and an
		// attach to a device another node owns fails closed on that node
		// (it never bridges into an unprepared job attempt).
		var attemptPrep domain.RemoteDeviceAttemptPreparer
		if _, noop := vmRT.network.(*cni.NoopNetwork); !noop && vmRT.network != nil && vmRT.remoteDevices != nil {
			vmRT.attemptPreparer = &remotedev.LazyAttemptPreparer{}
			attemptPrep = vmRT.attemptPreparer
		}
		isoPriv := newIsolatedPrivilege()
		opts := schedcmd.DaemonOptions{
			ExtraRoutes: func(mux *http.ServeMux) {
				httpapi.RegisterVMRoutesWithForwarder(mux, vmRT.svc, vmRT.health, vmForwarder)
				host := wireRemoteDeviceBridges(ctx, vmRT, devicePeerView)
				httpapi.RegisterClusterRemoteDeviceRoutesWithBridges(mux, vmRT.remoteDevices, vmRT.svc.CallerPolicy, devicePeerView,
					host, &remoteDeviceVMs{svc: vmRT.svc, fwd: vmForwarder})
			},
			ExecTokenGate: func(next, routes http.Handler) http.Handler {
				return httpapi.ExecTokenGate(next, routes, vmRT.svc, vmForwarder)
			},
			RemoteDevices:   vmRT.remoteDevices,
			DriveStorage:    vmRT.svc.DriveStorageUsage,
			StorageWarnings: vmRT.storageWarnings,
			BtrfsSharedRoot: vmRT.btrfsSharedRoot,
			AttemptPreparer: attemptPrep,
			ImagePull:       vmRT.svc.ImagePullAuthorizer(),
			ExtraMetrics: []prometheus.Collector{
				vmmetrics.New(vmRT.svc, vmmetrics.WithHostMemory(vmRT.hostMem)),
				vmmetrics.NewSnapshotSpace(vmRT.svc),
			},
			ExtraMCPTools: []func(*mcpserver.MCPServer){
				func(s *mcpserver.MCPServer) {
					nexusmcp.RegisterTools(s, vmRT.svc, vmRT.health)
				},
			},
			OnDevicePeerReady: func(pool *transport.EndpointPool, rt *auth.DevicePeerTransport, authOn func() bool) {
				vmForwarder.SetDevicePeerTransport(pool, rt, authOn)
			},
			DevicePeerReservedCredentials: reservedCredentialFiles(),
			OnPeerTransportReady: func(rt http.RoundTripper) {
				peerRT = rt
				vmForwarder.SetTransport(rt)
			},
			OnConsensusReady: func(nodeID string, rn *consensus.RaftNode) {
				vmRT.svc.SetClusterSync(newRaftClusterSyncer(rn, peerRT), nodeID)
				vmForwarder.SetConsensus(nodeID, rn)
				wireRemoteDeviceOwnership(ctx, vmRT, devicePeerView, nodeID, rn)
				// Reports to the cluster go through the durable outbox; it also
				// resyncs and reconciles ownership on (re)connect and every 10 min.
				vmRT.svc.StartClusterOutbox(ctx)
			},
			WorkloadEvictor: vmRT.svc,
			HardwareClaims:  hwClaims,
			CSRIssuer:       vmRT.svc.CSRIssuer,
			OnPeerPoolReady: func(pool *transport.EndpointPool) {
				var hc *http.Client
				if peerRT != nil {
					hc = &http.Client{Transport: peerRT}
				}
				vmRT.svc.SetPeerTransport(pool, hc)
				vmForwarder.SetPool(pool)
			},
			OnNodeScheduleReady: vmRT.svc.SetNodeScheduleProvider,
			OnExecLimitsReady:   execLimitsHook(vmRT.svc),
			OnPolicyProviderReady: func(fn func() *auth.PolicyEngine) {
				policyFn = fn
				vmRT.svc.SetPolicyProvider(auth.AppPolicyProvider(fn))
			},
			OnRuntimePolicyLoaded: func() {
				var pe *auth.PolicyEngine
				if policyFn != nil {
					pe = policyFn()
				}
				warnUnenforcedRestrictedShares(vmRT.hostShares, pe)
			},
			OnWebhooksReady: func(emit func(ctx context.Context, typ string, at time.Time, labels map[string]string, payload proto.Message) error) {
				vmRT.svc.SetWebhookEmitter(func(ctx context.Context, typ string, at time.Time, labels map[string]string, ev domain.VMWebhookEvent) error {
					return emit(ctx, typ, at, labels, eventwire.VMEvent(ev))
				})
			},
			ContainerdRuntime: vmRT.runtime,
			// Startup reconciliation of isolated jobs runs against the real host backend. Probing,
			// advertisement and execution stay off unless the trusted fixture harness is enabled.
			IsolatedSandboxOps: isolatedOps(vmRT.runtime, config.GlobalPaths.StateDir, isoPriv),
			IsolatedHostCheck:  isolatedHostCheck(isoPriv),
			IsolatedBackend:    isolatedBackend(vmRT.runtime, config.GlobalPaths.StateDir, isoPriv),
			IsolatedListen:     isoPriv.listen(),
			HiveClient:         hiveClientCredentials(),
		}
		if he := vmRT.firewall; he != nil {
			// already installed by setupVMRuntime on a broker; the scheduler applies it
			// again (idempotent) and refuses to start without it
			opts.MetadataBlock = func(ctx context.Context) error { return installMetadataBlock(ctx, he, os.Getuid()) }
			opts.MetadataBlockEnsure = he.EnsureMetadataBlock
		}
		err = sched.RunDaemonWithOptions(ctx, opts)
		shutdownCtx, sCancel := context.WithTimeout(context.Background(), 15*time.Second)
		vmRT.shutdown(shutdownCtx)
		sCancel()
		if errors.Is(err, schedcmd.ErrRestartRequested) {
			vmRT.close()
			return reexecSelf()
		}
		if err != nil {
			return fmt.Errorf("scheduler: %w", err)
		}
		return nil
	}

	if vmOn {
		ready := make(chan struct{})
		return runVMService(ctx, ready)
	}
	// A broker-only node holds no VMs or devices, but answers the other nodes'
	// remote device lookups (empty, VM not found) instead of a route 404.
	var brokerSelf atomic.Value
	brokerSelf.Store("")
	err = sched.RunDaemonWithOptions(ctx, schedcmd.DaemonOptions{
		ExtraRoutes: func(mux *http.ServeMux) {
			httpapi.RegisterBrokerRemoteDevicePeerRoutes(mux, func() string { return brokerSelf.Load().(string) })
		},
		OnConsensusReady: func(nodeID string, _ *consensus.RaftNode) {
			brokerSelf.Store(nodeID)
		},
		HiveClient: hiveClientCredentials(),
	})
	if errors.Is(err, schedcmd.ErrRestartRequested) {
		return reexecSelf()
	}
	if err != nil {
		return fmt.Errorf("scheduler: %w", err)
	}
	return nil
}

// execLimitsHook makes svc read its exec limits from the scheduler's config store.
func execLimitsHook(svc *app.VMService) func(func(context.Context) (domain.ExecLimits, error)) {
	return func(fn func(context.Context) (domain.ExecLimits, error)) { svc.SetExecLimitsProvider(fn) }
}

func reexecSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for restart: %w", err)
	}
	log.Info("restarting daemon in place", "executable", exe)
	return syscall.Exec(exe, os.Args, os.Environ())
}

type vmRuntimeHandle struct {
	svc           *app.VMService
	remoteDevices *remotedev.Manager
	health        *app.HealthService
	hostMem       domain.HostMemoryProbe
	runtime       *ctrd.Runtime
	firewall      *nftables.HelperEnforcer // nil: no nexus-nft helper
	monitorCancel context.CancelFunc
	cleanups      []func()
	hostShares    []domain.HostShare // as configured
	// storageWarnings are the storage misconfigurations found at start;
	// btrfsSharedRoot: one of them is storage.CheckBtrfsSharedRoot's.
	storageWarnings []string
	btrfsSharedRoot bool
	// remoteDeviceFW guards cross-node remote device bridges this node hosts.
	remoteDeviceFW domain.RemoteDeviceFirewall

	// remoteDeviceEndpoints writes each VM run's endpoint snapshot, for
	// local leases and the cross-node bridges this node hosts alike.
	remoteDeviceEndpoints *remotedev.EndpointWriter

	// network is the node's CNI network (a no-op one when networking is
	// off); job attempts bridged to devices other nodes own get their own
	// namespace on it.
	network domain.Network
	// attemptPreparer prepares those attempts once the bridge host exists.
	attemptPreparer *remotedev.LazyAttemptPreparer
	// imagePull classifies images from credentialed registries as possibly
	// private (nil: no registry auth configured).
	imagePull domain.ImagePullAuthorizer
}

func (h *vmRuntimeHandle) shutdown(ctx context.Context) {
	if h.monitorCancel != nil {
		h.monitorCancel()
	}
	if h.svc != nil {
		h.svc.Shutdown(ctx)
	}
}

func (h *vmRuntimeHandle) close() {
	for i := len(h.cleanups) - 1; i >= 0; i-- {
		h.cleanups[i]()
	}
}

// hostDNS registers the VM domains with the host's resolver.
type hostDNS interface {
	app.ResolvedOps
	Unregister() error
}

// registerHostDNS registers host DNS and returns the health check that keeps it
// registered. Call it before startHealth: the first check then finds the
// registration, and close stops the checks before it removes the registration,
// so that a check can't bring it back. A failure is not fatal; the check reports
// it and tries again.
func (h *vmRuntimeHandle) registerHostDNS(dns hostDNS) app.HealthCheck {
	if err := dns.Register(); err != nil {
		log.Warn("host dns: could not register with resolved", "err", err)
	} else {
		log.Info("host dns registered", "link", dnslink.Name)
	}
	h.cleanups = append(h.cleanups, func() {
		if err := dns.Unregister(); err != nil {
			log.Warn("host dns: could not remove the registration", "err", err)
		}
	})
	return app.NewResolvedDNSCheck(dns, 30*time.Second)
}

// startHealth starts the health checks; close stops them.
func (h *vmRuntimeHandle) startHealth(checks []app.HealthCheck) *app.HealthService {
	health := app.NewHealthService(checks...)
	health.SetVersion(Version)
	health.Start(context.Background())
	h.cleanups = append(h.cleanups, health.Stop)
	return health
}

// setupVMRuntime starts the VM service. cloudBroker (the scheduler config gives
// this node a cloud account) installs the metadata block before anything runs.
func setupVMRuntime(cloudBroker bool) (*vmRuntimeHandle, error) {
	h := &vmRuntimeHandle{}
	ok := false
	defer func() {
		if !ok {
			h.close()
		}
	}()

	dsn := config.GetString("db")
	if dsn == "" {
		dsn = filepath.Join(config.GlobalPaths.StateDir, "nexus.db")
	}
	socketPath := config.GetString("containerd-socket")
	namespace := config.GetString("namespace")

	store, err := infra.Open(dsn)
	if err != nil {
		log.Error("failed to open database", "dsn", dsn, "err", err)
		return nil, fmt.Errorf("open database: %w", err)
	}
	h.cleanups = append(h.cleanups, func() { _ = store.Close() })

	snapshotter := config.GetString("snapshotter")
	quotaHelper := config.GetString("quota-helper")
	if quotaHelper != "" {
		if resolved, err := exec.LookPath(quotaHelper); err != nil {
			log.Warn("quota helper not found, root_size quota disabled", "helper", quotaHelper)
			quotaHelper = ""
		} else {
			quotaHelper = resolved
		}
	}
	btrfsHelper := config.GetString("btrfs-helper")
	if btrfsHelper != "" {
		if resolved, err := exec.LookPath(btrfsHelper); err != nil {
			log.Warn("btrfs helper not found, export/import will use direct btrfs calls", "helper", btrfsHelper)
			btrfsHelper = ""
		} else {
			btrfsHelper = resolved
		}
	}

	runtime, err := ctrd.New(socketPath, namespace, snapshotter, quotaHelper)
	if err != nil {
		log.Error("failed to connect to containerd", "socket", socketPath, "namespace", namespace, "err", err)
		return nil, fmt.Errorf("connect to containerd: %w", err)
	}
	h.cleanups = append(h.cleanups, func() { _ = runtime.Close() })
	runtime.SetVMLogger(config.GetString("vm-logger"))
	runtime.SetVMMKiller(config.GetString("vmm-killer"))
	if rc := (registryauth.Config{
		CAFile:         config.GetString("registry-ca-file"),
		AuthFile:       config.GetString("registry-auth-file"),
		CertFile:       config.GetString("registry-cert-file"),
		KeyFile:        config.GetString("registry-key-file"),
		TrustedOrigins: config.GetStringSlice("registry-trusted-origins"),
		HostsDir:       config.GetString("registry-hosts-dir"),
	}); rc.Enabled() {
		regAuth, err := registryauth.New(rc)
		if err != nil {
			return nil, fmt.Errorf("registry auth: %w", err)
		}
		runtime.SetRegistryAuth(regAuth)
		h.imagePull = regAuth
	}
	runtime.SetKataConfigDir(filepath.Join(config.GlobalPaths.StateDir, "kata-nested"))

	detachVMs := config.GetBool("vm-detach-on-shutdown")

	var network domain.Network
	if config.GetBool("network-enabled") {
		cniCfg := cni.Config{
			BinDir:     config.GetString("cni-bin-dir"),
			Subnet:     config.GetString("network-subnet"),
			BridgeName: config.GetString("bridge-name"),
			HelperBin:  config.GetString("netns-helper"),
			CNIExecBin: config.GetString("cni-exec-bin"),
		}
		cniNet, err := cni.New(cniCfg)
		if err != nil {
			log.Error("failed to init CNI networking", "subnet", cniCfg.Subnet, "err", err)
			return nil, fmt.Errorf("init cni: %w", err)
		}
		cniNet.SetPreserveOnClose(detachVMs)
		h.cleanups = append(h.cleanups, func() { _ = cniNet.Close() })
		network = cniNet
	} else {
		network = &cni.NoopNetwork{}
	}

	var dnsManager domain.DNSManager
	var dnsProcess *dns.Manager
	var dnsLoopback string
	var dnsDomains []string
	if config.GetBool("network-enabled") && config.GetBool("dns-enabled") {
		gatewayIP, err := cni.GatewayIP(config.GetString("network-subnet"))
		if err != nil {
			return nil, fmt.Errorf("derive gateway IP: %w", err)
		}
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/tmp/nexus-dns-%d", os.Getuid())
		}
		dnsHelper := config.GetString("dns-helper")
		if dnsHelper != "" {
			if resolved, err := exec.LookPath(dnsHelper); err != nil {
				log.Warn("dns helper not found, CoreDNS may fail to bind port 53", "helper", dnsHelper)
				dnsHelper = ""
			} else {
				dnsHelper = resolved
			}
		}
		for _, d := range strings.Split(config.GetString("dns-domains"), ",") {
			if d = strings.TrimSpace(d); d != "" {
				dnsDomains = append(dnsDomains, d)
			}
		}
		hasNexus := false
		for _, d := range dnsDomains {
			if d == "nexus" {
				hasNexus = true
				break
			}
		}
		if !hasNexus {
			dnsDomains = append([]string{"nexus"}, dnsDomains...)
		}
		dnsLoopback = config.GetString("dns-loopback")
		dnsUpstreams, err := config.GetDNSUpstreams()
		if err != nil {
			return nil, fmt.Errorf("invalid dns.upstreams config: %w", err)
		}
		rawForwards, err := config.GetDNSForwards()
		if err != nil {
			return nil, fmt.Errorf("invalid dns.forwards config: %w", err)
		}
		dnsForwards := make([]dns.ForwardRule, 0, len(rawForwards))
		for _, fw := range rawForwards {
			dnsForwards = append(dnsForwards, dns.ForwardRule{
				Domain:  fw.Domain,
				Servers: fw.Servers,
			})
		}
		dm, err := dns.New(dns.Config{
			CoreDNSBin: config.GetString("coredns-bin"),
			DNSHelper:  dnsHelper,
			GatewayIP:  gatewayIP,
			LoopbackIP: dnsLoopback,
			Domains:    dnsDomains,
			StateDir:   filepath.Join(config.GlobalPaths.StateDir, "dns"),
			RuntimeDir: filepath.Join(runtimeDir, "nexus", "dns"),
			Upstreams:  dnsUpstreams,
			Forwards:   dnsForwards,
		})
		if err != nil {
			return nil, fmt.Errorf("init dns: %w", err)
		}
		dnsManager = dm
		dnsProcess = dm
		log.Info("dns enabled", "gateway", gatewayIP)
	} else {
		dnsManager = domain.NoopDNSManager{}
	}

	if logFile != nil {
		h.cleanups = append(h.cleanups, func() { _ = logFile.Close() })
	}

	nodeExporterPath := config.GetString("node-exporter-path")
	if nodeExporterPath != "" {
		if resolved, err := exec.LookPath(nodeExporterPath); err != nil {
			log.Warn("node_exporter not found, metrics disabled", "path", nodeExporterPath)
			nodeExporterPath = ""
		} else {
			nodeExporterPath = resolved
		}
	}

	hostShares, err := loadHostShares()
	if err != nil {
		return nil, err
	}
	h.hostShares = hostShares

	importMax, err := parseImportMaxSize(config.GetString("import-max-size"))
	if err != nil {
		return nil, err
	}
	spoolDir := config.GetString("spool-dir")
	if spoolDir == "" {
		spoolDir = filepath.Join(config.GlobalPaths.StateDir, "spool")
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool-dir: %w", err)
	}

	rootCheck, err := domain.ParseRootCheckMode(config.GetString("vm-root-check"))
	if err != nil {
		return nil, err
	}

	shareStartCheck, err := domain.ParseHostShareStartCheckMode(config.GetString("host-share-start-check"))
	if err != nil {
		return nil, err
	}

	var svcOpts []func(*app.VMService)
	svcOpts = append(svcOpts, app.WithConfig(app.VMServiceConfig{
		RootCheck:            rootCheck,
		HostShareStartCheck:  shareStartCheck,
		DangerousDeviceAllow: config.GetStringSlice("devices-allow-dangerous"),
		ImportMaxBytes:       importMax,
		SpoolDir:             spoolDir,
		DefaultImage:         config.GetString("agent-image"),
		DefaultRuntime:       config.GetString("runtime"),
		NetworkAutoMigrate:   config.GetBool("network-auto-migrate"),
		DetachOnShutdown:     detachVMs,
		HostShares:           hostShares,
		DeniedHostPaths:      config.GetStringSlice("denied_host_paths"),
		VMLogDir:             filepath.Join(config.GlobalPaths.StateDir, "vm-logs"),
		VMLogMaxBytes:        app.DefaultVMLogMaxBytes,
		DefaultStoppedTTLSec: app.DefaultStoppedTTLSec,
		Metrics: app.MetricsConfig{
			NodeExporterPath: nodeExporterPath,
			ListenPort:       config.GetInt("metrics.listen-port"),
			Collectors:       config.GetStringSlice("metrics.collectors"),
		},
	}))
	svcOpts = append(svcOpts, app.WithDNS(dnsManager))
	if secretFS := newSecretFS(); secretFS != nil {
		svcOpts = append(svcOpts, app.WithSecretFS(secretFS))
	}

	drivesDir := config.GetString("drives-dir")
	if drivesDir == "" {
		drivesDir = filepath.Join(config.GlobalPaths.StateDir, "drives")
	}
	var storageBackend domain.Storage
	isBtrfs, _ := btrfs.IsBtrfs(filepath.Dir(drivesDir))
	if isBtrfs {
		bs, err := storage.NewBtrfsWithOpts(drivesDir, quotaHelper, btrfsHelper)
		if err != nil {
			return nil, fmt.Errorf("init btrfs storage: %w", err)
		}
		storageBackend = bs
		if w := storage.CheckBtrfsSharedRoot(drivesDir, quotaHelper != ""); w != nil {
			log.Warn("btrfs drive quotas on a shared filesystem", "drives_dir", w.DrivesDir, "fsid", w.FSID,
				"shared_root", w.SharedRoot, "has_snapshots", w.HasSnapshots, "warning", w.Message())
			h.btrfsSharedRoot = true
			h.storageWarnings = append(h.storageWarnings, w.Message())
		}
	} else {
		ns, err := storage.NewNoop(drivesDir)
		if err != nil {
			return nil, fmt.Errorf("init noop storage: %w", err)
		}
		storageBackend = ns
	}
	svcOpts = append(svcOpts, app.WithStorage(store, storageBackend))
	if coldDir := strings.TrimSpace(config.GetString("cold-drives-dir")); coldDir != "" {
		if !isBtrfs {
			log.Error("cold-drives-dir is set but the drives dir is not on btrfs; drive tiering stays off "+
				"and cold drives can't be used", "drives_dir", drivesDir)
			// Still remove a deleted drive's stream from the cold directory.
			if cold, err := storage.NewPOSIXColdDriveStore(coldDir, false); err == nil {
				svcOpts = append(svcOpts, app.WithColdDrives(app.ColdDriveConfig{}, cold))
			}
		} else {
			compress := config.GetBool("cold-drives-compress")
			cold, err := storage.NewPOSIXColdDriveStore(coldDir, compress)
			if err != nil {
				return nil, fmt.Errorf("init cold drive store: %w", err)
			}
			if err := cold.Ready(context.Background()); err != nil {
				// Not fatal: the store may be mounted later. Tiering checks
				// again before every scan and stage.
				log.Error("cold drive store not ready; offloads and recovery wait for it", "err", err)
			}
			svcOpts = append(svcOpts, app.WithColdDrives(app.ColdDriveConfig{
				Enabled:       true,
				NoOffload:     !config.GetBool("cold-drives-offload"),
				Dir:           coldDir,
				Compress:      compress,
				IdleCooldown:  config.GetDuration("cold-drives-cooldown"),
				ScanInterval:  config.GetDuration("cold-drives-scan-interval"),
				MaxConcurrent: config.GetInt("cold-drives-max-concurrent"),
			}, cold))
		}
	}
	// Local ownership holds and the cluster outbox: a small file of their own,
	// synced on every write, so a hold is on disk before what it guards.
	if err := os.MkdirAll(config.GlobalPaths.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	ownStore, err := ownership.Open(filepath.Join(config.GlobalPaths.StateDir, "vm-ownership.db"))
	if err != nil {
		return nil, err
	}
	h.cleanups = append(h.cleanups, func() { _ = ownStore.Close() })
	svcOpts = append(svcOpts, app.WithOwnershipStore(ownStore), app.WithOutboxStore(ownStore))
	svcOpts = append(svcOpts, app.WithDeviceStore(store))
	svcOpts = append(svcOpts, app.WithTemplateStore(store))
	svcOpts = append(svcOpts, app.WithSnapshotStore(store))
	svcOpts = append(svcOpts, app.WithDriveSnapshotStore(store))
	svcOpts = append(svcOpts, app.WithDriveSnapshotScheduleStore(store))
	svcOpts = append(svcOpts, app.WithKeyedStore(store))
	svcOpts = append(svcOpts, app.WithExecTokenStore(store))
	// Host-local drive credentials, signed by Hive with this node's own
	// enrollment certificate. Without one, csr_issuer reports why.
	var svcRef *app.VMService
	credNodeID := func() string {
		if id := config.GetString("enrollment.node-id"); id != "" {
			return id
		}
		if svcRef != nil {
			return svcRef.NodeID()
		}
		return ""
	}
	credIssuer := hiveissuer.New(hiveissuer.Config{
		HiveURL:     config.GetString("enrollment.hive-url"),
		ClientCert:  config.GetString("enrollment.client-cert"),
		ClientKey:   config.GetString("enrollment.client-key"),
		CACert:      config.GetString("enrollment.ca-cert"),
		SharedCerts: config.GetStringSlice("enrollment.shared-certs"),
		NodeID:      credNodeID,
	})
	svcOpts = append(svcOpts, app.WithDriveCredentials(store, credIssuer, nil))
	// Operator-configured named issuer profiles (enrollment.issuer-profiles).
	// A credential enrolled through one always goes back to it; nothing falls
	// back to the default issuer.
	issuerProfiles, err := config.GetCredentialIssuerProfiles()
	if err != nil {
		return nil, err
	}
	if len(issuerProfiles) > 0 {
		profiles := make(map[string]app.CredentialIssuer, len(issuerProfiles))
		for _, p := range issuerProfiles {
			profiles[p.Name] = starportissuer.New(starportissuer.Config{
				URL: p.URL, ClientCert: p.ClientCert, ClientKey: p.ClientKey, CACert: p.CACert, TrustBundle: p.TrustBundle,
				NodeID: credNodeID,
			})
		}
		svcOpts = append(svcOpts, app.WithCredentialIssuerProfiles(profiles))
	}
	svcOpts = append(svcOpts, app.WithNetworkStore(store))
	svcOpts = append(svcOpts, app.WithPublishStore(store))

	var fw domain.FirewallEnforcer = nftables.NoopEnforcer{}
	// On a node with a cloud account the metadata block goes in here, on the
	// helper's first apply: before SyncDNS, RestoreVMs (whose network reconcile
	// rewrites the table, keeping the block) and the crash monitor.
	he, err := prepareFirewall(context.Background(), config.GetString("nft-helper"), cloudBroker, os.Getuid(),
		exec.LookPath, func(bin string) *nftables.HelperEnforcer { return nftables.NewHelperEnforcer(bin) })
	if err != nil {
		return nil, err
	}
	if he != nil {
		fw = he
		h.firewall = he
		if !detachVMs {
			h.cleanups = append(h.cleanups, func() {
				tCtx, tCancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer tCancel()
				if err := he.Teardown(tCtx); err != nil {
					log.Warn("nft teardown failed", "err", err)
				}
			})
		}
	}
	svcOpts = append(svcOpts, app.WithFirewall(fw))

	rdevFW, _ := fw.(domain.RemoteDeviceFirewall)
	h.remoteDeviceFW = rdevFW
	rdev, err := newRemoteDeviceManager(rdevFW)
	if err != nil {
		return nil, err
	}
	h.cleanups = append(h.cleanups, rdev.Close)
	svcOpts = append(svcOpts, app.WithRemoteDevices(rdev))
	rdevEndpoints := remotedev.NewEndpointWriter(filepath.Join(config.GlobalPaths.StateDir, "vm-runtime"), nil)
	rdev.SetEndpointWriter(rdevEndpoints)
	h.remoteDeviceEndpoints = rdevEndpoints
	svcOpts = append(svcOpts, app.WithRemoteDeviceEndpoints(rdevEndpoints))

	vpnProv, err := vpn.New(vpn.Config{
		Provider:   config.GetString("vpn-provider"),
		HelperBin:  config.GetString("vpn-helper"),
		SocketPath: config.GetString("vpn-socket"),
		Interface:  config.GetString("vpn-interface"),
		ControlURL: config.GetString("vpn-control-url"),
	})
	if err != nil {
		return nil, fmt.Errorf("init vpn provider: %w", err)
	}
	svcOpts = append(svcOpts, app.WithVPN(vpnProv))

	headroom, err := headroomConfig()
	if err != nil {
		return nil, err
	}
	memProbe := hostmem.New()
	h.hostMem = memProbe
	svcOpts = append(svcOpts, app.WithHostMemory(memProbe, headroom))
	shmCheck := app.NewShmSpaceCheck(memProbe, 30*time.Second, app.DefaultShmThresholds())

	kataKernelVersion := config.GetString("kata-kernel-version")
	var healthChecks []app.HealthCheck
	healthChecks = append(healthChecks, app.NewContainerdCheck(runtime, 15*time.Second))
	healthChecks = append(healthChecks, app.NewDiskSpaceCheck(
		[]string{config.GlobalPaths.StateDir},
		60*time.Second,
		100*1024*1024,
		10*1024*1024,
	))
	healthChecks = append(healthChecks, shmCheck)
	snapSpaceCheck := app.NewDriveSnapshotSpaceCheck(time.Minute)
	healthChecks = append(healthChecks, snapSpaceCheck)
	if kataKernelVersion != "" {
		kataRuntime := config.GetString("runtime")
		if !domain.IsKataRuntime(kataRuntime) {
			kataRuntime = "io.containerd.kata.v2"
		}
		healthChecks = append(healthChecks, app.NewKataKernelCheck(kataKernelVersion, 30*time.Second,
			func(ctx context.Context) (string, map[string]any, error) { return ctrd.KataConfig(ctx, kataRuntime) }))
	}
	if dnsLoopback != "" {
		healthChecks = append(healthChecks, h.registerHostDNS(
			resolved.NewOps(config.GetString("cni-exec-bin"), dnsLoopback, dnsDomains)))
	}
	health := h.startHealth(healthChecks)
	svcOpts = append(svcOpts, app.WithHealth(health))

	h.network = network
	svcOpts = append(svcOpts, app.WithCDIResolver(cdi.Resolver{}))
	svc := app.NewVMService(store, runtime, network, svcOpts...)
	svcRef = svc
	// VM device classes resolve to host devices through the inventory probe.
	svc.SetInventoryProvider(inventory.NewHostProbe())
	if h.imagePull != nil {
		svc.SetImagePullAuthorizer(h.imagePull)
	}
	shmCheck.SetKataMemory(svc.RunningKataMemory)
	snapSpaceCheck.SetSource(svc.DriveSnapshotSpaceStatuses)
	rdev.SetVMResolver(func(ctx context.Context, ref string) (remotedev.VMNetwork, error) {
		vm, err := svc.GetVM(ctx, ref)
		if errors.Is(err, domain.ErrNotFound) {
			return remotedev.VMNetwork{}, fmt.Errorf("vm %s not found: %w", ref, domain.ErrNotFound)
		}
		if err != nil {
			return remotedev.VMNetwork{}, err
		}
		// A lease forwarded from another node targets this node's VM: the
		// caller must hold live access to it, vm_scope included.
		if caller, ok := auth.CallerFromContext(ctx); ok {
			if _, pe := svc.CallerPolicy(ctx); auth.EngineOf(pe).HasNexusRules() && !httpapi.PolicyVMAccess(auth.EngineOf(pe), caller, vm.ID, vm.Owner, vm.Tags) {
				return remotedev.VMNetwork{}, fmt.Errorf("caller may not use vm %s: %w", ref, domain.ErrForbidden)
			}
		}
		vmNet := remotedev.VMNetwork{ID: vm.ID, IP: vm.IP, Gateway: vm.Gateway, Owner: vm.Owner, RunsAs: vm.RunsAs}
		if vm.State == domain.VMStateRunning && vm.StartedAt != nil {
			vmNet.InstanceID = remotedev.VMInstanceID(vm.ID, *vm.StartedAt)
		}
		return vmNet, nil
	})
	h.remoteDevices = rdev
	// Devices follow standing grants: a VM that starts gets what its runs_as
	// identity may use.
	svc.SetVMRunningHook(rdev.WakeStandingGrants)
	rdev.StartStandingGrants(func(ctx context.Context) ([]*domain.VM, error) { return store.List(ctx, domain.VMFilter{}) })
	if err := svc.SyncDNS(context.Background()); err != nil {
		return nil, fmt.Errorf("sync dns: %w", err)
	}
	// Interrupted tier transitions are settled before any VM starts.
	svc.PrepareDriveTiering(context.Background())
	svc.RestoreVMs(context.Background())
	if _, err := svc.PurgeDriveSnapshotTombstones(context.Background()); err != nil {
		log.Warn("remove old drive snapshot tombstones", "err", err)
	}

	if dnsProcess != nil {
		if err := dnsProcess.Start(context.Background()); err != nil {
			return nil, fmt.Errorf("start dns: %w", err)
		}
		h.cleanups = append(h.cleanups, func() { _ = dnsProcess.Stop() })
	}

	monitorCtx, monitorCancel := context.WithCancel(context.Background())
	svc.StartCrashMonitor(monitorCtx)
	svc.StartHealthMonitor(monitorCtx)
	svc.StartReaper(monitorCtx, 30*time.Second)
	svc.SweepCloneArtifacts(monitorCtx)
	svc.StartDriveTiering(monitorCtx)
	svc.StartDriveSnapshotSchedules(monitorCtx)
	svc.StartDriveSnapshotSpace(monitorCtx, time.Minute)
	go svc.RunDriveCredentialRenewal(monitorCtx, config.GetDuration("enrollment.renew-interval"))
	h.monitorCancel = monitorCancel
	h.cleanups = append(h.cleanups, monitorCancel)
	h.svc = svc
	h.health = health
	h.runtime = runtime
	ok = true
	return h, nil
}

// hiveClientCredentials is this node's Hive service identity from the authz block, which
// the scheduler presents when reading Hive's directories.
func hiveClientCredentials() schedcmd.HiveClientCredentials {
	ac := config.GetAuthzConfig()
	return schedcmd.HiveClientCredentials{CAFile: ac.CAFile, CertFile: ac.CertFile, KeyFile: ac.KeyFile, TokenFile: ac.TokenFile}
}

// newRemoteDeviceManager builds the remote device bridge, with the external
// authorizer when authz.hive_url is set (else the local trusted mode).
func newRemoteDeviceManager(fw domain.RemoteDeviceFirewall) (*remotedev.Manager, error) {
	ac := config.GetAuthzConfig()
	hive, err := remotedev.NewHiveAuthz(remotedev.HiveAuthzConfig{
		URL: ac.HiveURL, CAFile: ac.CAFile, CertFile: ac.CertFile, KeyFile: ac.KeyFile, TokenFile: ac.TokenFile,
	})
	if err != nil {
		return nil, fmt.Errorf("remote devices: %w", err)
	}
	// Lease generations persist in the state directory so a restarted
	// daemon never repeats one (peer bridges fence on them).
	opts := remotedev.Options{Firewall: fw, Generations: remotedev.NewFileGenerations(filepath.Join(config.GlobalPaths.StateDir, "remote-device-lease-generation"))}
	if hive != nil {
		opts.Authz = hive
		log.Info("remote device leases checked by the external authorizer")
	}
	fc := config.GetFlowConfig()
	shares, err := remotedev.NewFlowShares(remotedev.FlowSharesConfig{
		URL: fc.URL, CAFile: fc.CAFile, CertFile: fc.CertFile, KeyFile: fc.KeyFile, TokenFile: fc.TokenFile,
	})
	if err != nil {
		return nil, fmt.Errorf("remote devices: %w", err)
	}
	if shares != nil {
		opts.Shares = shares
		log.Info("agents are told of remote devices shared with them")
	}
	m := remotedev.New(opts)
	if hive == nil || ac.InvalidationStreamOff {
		return m, nil
	}
	feed, err := remotedev.NewInvalidationFeed(remotedev.InvalidationFeedConfig{
		URL: ac.HiveURL, CAFile: ac.CAFile, CertFile: ac.CertFile, KeyFile: ac.KeyFile, TokenFile: ac.TokenFile,
	}, m)
	if err != nil {
		return nil, fmt.Errorf("remote devices: %w", err)
	}
	m.EnableAuthorityFeed()
	ctx, cancel := context.WithCancel(context.Background())
	m.OnClose(cancel)
	go feed.Run(ctx)
	log.Info("remote device leases follow the authorizer's invalidation feed")
	return m, nil
}

// runVMService runs the standalone VM service until ctx ends. ready is closed once it listens.
func runVMService(ctx context.Context, ready chan<- struct{}) error {
	addr := config.GetString("listen")
	log.Info("nexus starting", "addr", addr)
	vmRT, err := setupVMRuntime(false)
	if err != nil {
		return err
	}
	defer vmRT.close()
	// Without the scheduler there is no policy, so every caller is exempt.
	warnUnenforcedRestrictedShares(vmRT.hostShares, nil)
	svc, health := vmRT.svc, vmRT.health

	mux := http.NewServeMux()
	mux.Handle("/mcp", nexusmcp.NewHandler(svc, health))
	httpapi.RegisterRemoteDeviceRoutes(mux, vmRT.remoteDevices, vmRT.svc.CallerPolicy)
	mux.Handle("/", httpapi.NewHandler(svc, health))

	// Frontend UI handler.
	uiManifest := frontend.Manifest{
		Name:    "nexus",
		Label:   "Nexus",
		Route:   "/nexus",
		WSPaths: []string{"/v1/vms/{id}/console"},
	}

	uiDir := config.GetString("ui-dir")
	if uiDir != "" {
		mux.Handle("/ui/", frontend.Handler(os.DirFS(uiDir), uiManifest))
		log.Info("ui enabled", "source", "disk", "dir", uiDir)
	} else {
		var distFS fs.FS = schedweb.Dist
		if _, err := schedweb.Dist.ReadDir("dist"); err == nil {
			sub, err := fs.Sub(schedweb.Dist, "dist")
			if err != nil {
				return fmt.Errorf("ui embed: %w", err)
			}
			distFS = sub
		}
		mux.Handle("/ui/", frontend.Handler(distFS, uiManifest))
		log.Info("ui enabled", "source", "embed")
	}

	httpServer := &http.Server{
		Addr:        addr,
		Handler:     httpapi.ExecTokenGate(mux, mux, svc, nil),
		ReadTimeout: 10 * time.Second,
		IdleTimeout: 60 * time.Second,
		// No WriteTimeout — handlers like VM creation pull images
		// that can take arbitrarily long depending on size and
		// network speed. A fixed timeout silently kills the
		// connection mid-operation.
	}

	errCh := make(chan error, 1)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Error("failed to bind listen address", "addr", addr, "err", err)
		return fmt.Errorf("listen: %w", err)
	}

	log.Info("nexus listening", "addr", ln.Addr())
	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	close(ready)

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	vmRT.shutdown(shutdownCtx)

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Error("http shutdown", "err", err)
	}
	return nil
}

// headroomConfig reads the VM memory headroom limits.
func headroomConfig() (app.HeadroomConfig, error) {
	minShm, err := app.ParseHeadroomSize(config.GetString("min-shm-free"), true)
	if err != nil {
		return app.HeadroomConfig{}, fmt.Errorf("min-shm-free: %w", err)
	}
	minMem, err := app.ParseHeadroomSize(config.GetString("min-host-mem-free"), false)
	if err != nil {
		return app.HeadroomConfig{}, fmt.Errorf("min-host-mem-free: %w", err)
	}
	ratio := config.GetFloat64("max-kata-shm-ratio")
	if ratio < 0 {
		return app.HeadroomConfig{}, fmt.Errorf("max-kata-shm-ratio must not be negative")
	}
	return app.HeadroomConfig{MinShmFreeBytes: minShm, MinHostMemFreeBytes: uint64(minMem), MaxKataShmRatio: ratio}, nil
}

// addVMFlags adds the VM service's flags to the daemon command and binds them to viper.
func addVMFlags(cmd *cobra.Command) {
	cmd.Flags().String("db", "", "Database DSN (postgres://... or SQLite path; default: $XDG_STATE_HOME/nexus/nexus.db)")
	cmd.Flags().String("listen", config.DefaultListenAddr, "HTTP listen address")
	cmd.Flags().String("containerd-socket", config.DefaultSocketPath, "containerd socket path")
	cmd.Flags().String("namespace", config.DefaultNamespace, "containerd namespace")
	cmd.Flags().String("runtime", config.DefaultRuntime, "Default container runtime handler")
	cmd.Flags().String("agent-image", config.DefaultAgentImage, "Default OCI image for agent VMs")
	cmd.Flags().String("cni-bin-dir", config.DefaultCNIBinDir, "Directory containing CNI plugin binaries")
	cmd.Flags().String("network-subnet", config.DefaultNetSubnet, "CIDR subnet for the VM bridge network")
	cmd.Flags().String("bridge-name", config.DefaultBridgeName, "Bridge interface name for VM networking")
	cmd.Flags().Bool("network-enabled", true, "Enable CNI networking for VMs")
	cmd.Flags().String("netns-helper", config.DefaultNetNSHelper, "Path to nexus-netns helper binary")
	cmd.Flags().String("cni-exec-bin", config.DefaultCNIExecBin, "Path to nexus-cni-exec wrapper binary")
	cmd.Flags().String("snapshotter", config.DefaultSnapshotter, "Containerd snapshotter for new VMs (default: overlayfs). "+
		"root_size requires btrfs; Kata VMs on btrfs need a Kata configuration that allows block devices")
	cmd.Flags().String("drives-dir", config.DefaultDrivesDir, "Directory for drive volumes (default: $XDG_STATE_HOME/nexus/drives)")
	cmd.Flags().String("cold-drives-dir", "", "Existing directory (local or NFSv4.2), marked once with `nexus drive cold-init`, for cold drive send streams; "+
		"set to tier idle btrfs drives off the drives dir (empty disables tiering; stage every drive hot before unsetting it)")
	cmd.Flags().Bool("cold-drives-offload", true, "Offload idle drives to the cold tier; false keeps only staging cold drives back (to drain the cold tier before turning tiering off)")
	cmd.Flags().Duration("cold-drives-cooldown", app.DefaultColdDriveCooldown, "How long a drive's VMs must be stopped (or the drive detached) before it moves to the cold tier")
	cmd.Flags().Bool("cold-drives-compress", true, "Compress cold drive streams with zstd")
	cmd.Flags().Duration("cold-drives-scan-interval", app.DefaultColdDriveScanInterval, "How often to look for idle drives to move to the cold tier")
	cmd.Flags().Int("cold-drives-max-concurrent", app.DefaultColdDriveConcurrency, "How many drives may move to the cold tier at once")
	cmd.Flags().String("quota-helper", config.DefaultQuotaHelper, "Path to nexus-quota helper binary (empty to disable)")
	cmd.Flags().String("btrfs-helper", config.DefaultBtrfsHelper, "Path to nexus-btrfs helper binary for send/receive (empty to use direct btrfs calls)")
	cmd.Flags().String("secrets-helper", config.DefaultSecretsHelper, "Path to nexus-secrets helper binary that puts VMs' secret files on tmpfs (empty to disable secret files)")
	cmd.Flags().Bool("secrets-allow-swap", false, "Allow secret files on kernels whose tmpfs has no noswap (before 6.4), where their pages may be swapped out")
	cmd.Flags().String("vmm-killer", config.DefaultVMMKiller, "Path to the nexus-vmm-kill helper that force-kills the hypervisor of a Kata guest that no longer answers, so stop and delete can reap it (empty to disable)")
	cmd.Flags().String("vm-logger", config.DefaultVMLogger, "Path to the nexus-vm-logger binary that logs VMs' output with each line's stream and time (empty: runc VMs' output is logged without them, Kata VMs' output is discarded)")
	cmd.Flags().String("registry-ca-file", "", "PEM CA bundle trusted (with the system roots) for OCI registry pulls")
	cmd.Flags().String("registry-auth-file", "", "auth.json with OCI registry credentials; its hosts are trusted with credentials")
	cmd.Flags().String("registry-cert-file", "", "Client mTLS certificate presented only to trusted registry origins (reloaded on change)")
	cmd.Flags().String("registry-key-file", "", "Key for --registry-cert-file")
	cmd.Flags().StringSlice("registry-trusted-origins", nil, "Registry origins and token realms (host[:port] or scheme://host[:port]) allowed to receive credentials")
	cmd.Flags().String("registry-hosts-dir", "", "containerd certs.d style directory (<host>/hosts.toml, ca.crt) for registry hosts")
	cmd.Flags().String("isolated-netns-helper", config.DefaultIsolatedNetNSHelper, "Path to nexus-isolated-netns helper binary (cap_sys_admin), used for isolated sandboxes when the daemon is not root")
	cmd.Flags().String("isolated-verify-helper", config.DefaultIsolatedVerifyHelper, "Path to nexus-isolated-verify helper binary (cap_sys_ptrace), used for isolated sandboxes when the daemon is not root")
	cmd.Flags().String("isolated-netns-root", "", "Directory of isolated sandboxes' network namespaces (default: /run/nexus/netns/isolated for root and its owner, else /run/user/<uid>/nexus/netns/isolated)")
	cmd.Flags().String("nft-helper", config.DefaultNFTHelper, "Path to nexus-nft helper binary (cap_net_admin, empty to disable)")
	cmd.Flags().String("vpn-provider", "", "VPN provider plugin name (e.g. tailscale; empty or none to disable)")
	cmd.Flags().String("vpn-helper", "", "Override path to nexus-vpn-<provider> plugin binary")
	cmd.Flags().String("vpn-socket", "", "Override VPN daemon Unix socket path")
	cmd.Flags().String("vpn-interface", "", "Override VPN tunnel interface name")
	cmd.Flags().String("vpn-control-url", "", "Override VPN control plane URL")
	cmd.Flags().Bool("dns-enabled", true, "Enable internal DNS for VM name resolution")
	cmd.Flags().String("coredns-bin", config.DefaultCoreDNSBin, "Path to CoreDNS binary")
	cmd.Flags().String("dns-helper", config.DefaultDNSHelper, "Path to nexus-dns helper binary (cap_net_bind_service)")
	cmd.Flags().String("dns-loopback", config.DefaultDNSLoopback, "Loopback IP for host DNS resolution (empty to disable)")
	cmd.Flags().String("dns-domains", config.DefaultDNSDomains, "Comma-separated DNS domains (nexus is always included)")
	cmd.Flags().StringSlice("dns-upstreams", nil, "Comma-separated upstream DNS servers (empty to auto-detect)")
	cmd.Flags().String("node-exporter-path", config.DefaultNodeExporterPath, "Path to node_exporter binary for in-VM metrics (empty to disable)")
	cmd.Flags().String("kata-kernel-version", "", "Expected Anvil kernel version for Kata health check (empty to skip)")
	cmd.Flags().String("min-shm-free", config.DefaultMinShmFree,
		"Free /dev/shm a Kata VM needs to be created or started (auto = min(2Gi, 10% of /dev/shm), 0 disables)")
	cmd.Flags().String("min-host-mem-free", config.DefaultMinHostMemFree,
		"Available host RAM a VM needs to start (0 disables)")
	cmd.Flags().Float64("max-kata-shm-ratio", 0,
		"Cap running and reserve-memory Kata VMs' declared memory at this multiple of /dev/shm's size (0 disables)")
	cmd.Flags().String("import-max-size", config.DefaultImportMaxSize,
		"Largest archive an import over the API accepts (0 disables the limit)")
	cmd.Flags().String("spool-dir", "",
		"Directory an export spools image and drive streams to (default <state-dir>/spool; keep it on disk)")
	cmd.Flags().Bool("network-auto-migrate", true, "Auto-rebuild network namespaces when CNI config changes")
	cmd.Flags().Bool("vm-detach-on-shutdown", true, "Keep running VMs detached across daemon shutdown/restart and reconnect on boot")
	cmd.Flags().String("vm-root-check", string(domain.RootCheckWarn),
		"VMs that run as root without allow_root: warn logs them, enforce refuses them (403)")
	cmd.Flags().String("host-share-start-check", string(domain.HostShareStartCheckWarn),
		"VMs whose owner lost the grant for a restricted host share they have: warn logs at start, enforce refuses the start (403)")
	cmd.Flags().String("ui-dir", "", "Serve UI from disk (dev mode)")

	if err := config.BindFlags(cmd.Flags()); err != nil {
		panic(fmt.Sprintf("bind vm flags: %v", err))
	}
}

// parseImportMaxSize turns the import-max-size setting into
// VMServiceConfig.ImportMaxBytes: "0" disables the limit.
func parseImportMaxSize(v string) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, nil
	}
	n, err := bytesize.Parse(v)
	if err != nil {
		return 0, fmt.Errorf("import-max-size %q: %w", v, err)
	}
	if n == 0 {
		return -1, nil
	}
	if n > math.MaxInt64 {
		return 0, fmt.Errorf("import-max-size %q is too large", v)
	}
	return int64(n), nil
}

// secretFSOptions returns the secret files options the config asks for.
func secretFSOptions() []secretfs.Option {
	if config.GetBool("secrets-allow-swap") {
		return []secretfs.Option{secretfs.WithAllowSwap()}
	}
	return nil
}

// newSecretFS returns where VMs' secret files go, nil when the nexus-secrets
// helper is not available: requests with secret files are refused then.
func newSecretFS() domain.SecretFS {
	helper := config.GetString("secrets-helper")
	if helper == "" {
		return nil
	}
	resolved, err := exec.LookPath(helper)
	if err != nil {
		log.Warn("secrets helper not found, secret files disabled", "helper", helper)
		return nil
	}
	root, err := secretsRoot(os.Getenv("XDG_RUNTIME_DIR"))
	if err != nil {
		log.Warn("secret files disabled", "err", err)
		return nil
	}
	fs, err := secretfs.New(root, resolved, secretFSOptions()...)
	if err != nil {
		log.Warn("secret files disabled", "err", err)
		return nil
	}
	return fs
}

// secretsRoot returns the directory for VMs' secret files under the user's
// runtime directory. Without one there is no private, non-swapped place to
// use, so secret files are refused rather than put in a predictable path
// under /tmp.
func secretsRoot(runtimeDir string) (string, error) {
	if runtimeDir == "" || !filepath.IsAbs(runtimeDir) {
		return "", fmt.Errorf("XDG_RUNTIME_DIR must be set to an absolute path for secret files (run the daemon in a systemd user session, or set it to a private directory such as /run/user/%d)", os.Getuid())
	}
	return filepath.Join(runtimeDir, "nexus", "secrets"), nil
}

// unenforcedRestrictedShares returns the names of the restricted shares that
// nothing restricts, because pe is nil or has no nexus rules.
func unenforcedRestrictedShares(shares []domain.HostShare, pe *auth.PolicyEngine) []string {
	if pe.HasNexusRules() {
		return nil
	}
	var names []string
	for _, sh := range shares {
		if sh.Restricted {
			names = append(names, sh.Name)
		}
	}
	return names
}

// warnUnenforcedRestrictedShares logs, at start, the restricted shares that are
// open to every caller because no policy with nexus rules is in force.
func warnUnenforcedRestrictedShares(shares []domain.HostShare, pe *auth.PolicyEngine) {
	if names := unenforcedRestrictedShares(shares, pe); len(names) > 0 {
		log.Warn("restricted host shares are open to every caller: no policy with nexus rules is in force", "shares", names)
	}
}

// loadHostShares reads and checks host_shares from the config.
func loadHostShares() ([]domain.HostShare, error) {
	rawShares, err := config.GetHostShares()
	if err != nil {
		return nil, fmt.Errorf("load host_shares: %w", err)
	}
	denied := config.GetStringSlice("denied_host_paths")
	if err := domain.ValidateDeniedHostPaths(denied); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	hostShares := make([]domain.HostShare, 0, len(rawShares))
	seenShares := make(map[string]bool, len(rawShares))
	for _, rs := range rawShares {
		sh := domain.HostShare{
			Name:          strings.TrimSpace(rs.Name),
			HostPath:      strings.TrimSpace(rs.HostPath),
			ContainerPath: strings.TrimSpace(rs.ContainerPath),
			AutoAttach:    rs.AutoAttach,
			Writable:      rs.ReadOnly != nil && !*rs.ReadOnly,
			AllowSubpaths: rs.AllowSubpaths,
			SubpathsOnly:  rs.SubpathsOnly,
			Restricted:    rs.Restricted,
		}
		if err := domain.ValidateHostShare(sh); err != nil {
			return nil, fmt.Errorf("config host_shares: %w", err)
		}
		if err := domain.CheckDeniedHostPath(sh.HostPath, denied); err != nil {
			return nil, fmt.Errorf("config host_shares %q: %w", sh.Name, err)
		}
		if seenShares[sh.Name] {
			return nil, fmt.Errorf("config host_shares: duplicate share name %q", sh.Name)
		}
		seenShares[sh.Name] = true
		if _, statErr := os.Stat(sh.HostPath); statErr != nil {
			log.Warn("host share source path not currently accessible", "share", sh.Name, "host_path", sh.HostPath, "err", statErr)
		}
		hostShares = append(hostShares, sh)
	}
	return hostShares, nil
}

// reservedCredentialFiles are this node's enrollment and authz certificate and
// key files, which remote_device_peers must never reuse.
func reservedCredentialFiles() []string {
	ac := config.GetAuthzConfig()
	return []string{
		config.GetString("enrollment.client-cert"),
		config.GetString("enrollment.client-key"),
		ac.CertFile,
		ac.KeyFile,
	}
}
