// Package service holds nexus's business logic: the job service the REST, MCP and CLI
// front ends call, and the runner that works through the queue. It depends on domain ports only.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// Setting keys.
const (
	keyPaused = "paused"
	keyHalted = "halted"
	// keyJobPause holds the pause asked for the running job (a jobPause as JSON) until it
	// takes effect. keyJobResume plus a job id marks a paused job that is to resume.
	keyJobPause  = "job_pause"
	keyJobResume = "job_resume:"
	// keyJobRelease plus a job id marks a paused job that holds the server and is to give it
	// up (pause-job --yield on a paused job); the runner does it on its own goroutine.
	keyJobRelease = "job_release:"
	keyMachine    = "machine"
	keyBaseline   = "baseline_unit"
	keyBootID     = "boot_id"
)

// Config is the part of the configuration the service and the runner need.
type Config struct {
	Policy               *domain.Policy
	BaselineSHA          string
	BaselineSlots        int
	BaselineNCtx         int
	ResultsRoot          string
	HealthTimeout        time.Duration
	HealthPoll           time.Duration
	GuardPoll            time.Duration
	IdlePoll             time.Duration
	GuardMaxReadFailures int
	MaxResumes           int
	// MaxToolYields: how many times one job may yield because of a tool's yield_exits (limits.max_tool_yields); 0 means 3.
	MaxToolYields int
	// ServerJournal turns the saving of the server's journal on (server_journal.enabled);
	// ServerJournalMaxMiB is its size cap (0 means 256); ServerUnit is the journal unit of
	// the model server (machine.service).
	ServerJournal       bool
	ServerJournalMaxMiB int
	ServerUnit          string
	// KeepStepOnStop: when the runner is stopped, a running step is left alone (if the
	// step launcher runs steps outside the daemon) and the next daemon takes it over.
	KeepStepOnStop bool
	// Version is this build, for status displays. UIBuild is the id of the page's build
	// that this daemon serves ("" without the page).
	Version string
	UIBuild string
	// UnitCheck: while no job runs, the unit's sha256 is read again when the last reading
	// is older than this, so a change made by someone else shows in the status. 0 turns
	// the reading off.
	UnitCheck time.Duration
	// MachineName is machine.name, shown on the page.
	MachineName string
	// MachineLabels is machine.labels, shown in the queue.
	MachineLabels map[string]string
	// NoAdoptUnlabeled: containers without the instance label are not this daemon's (see
	// machine.adopt_unlabeled).
	NoAdoptUnlabeled bool
	// BaselineUnmanaged: baseline.manage is false: the daemon never touches the baseline server or unit.
	BaselineUnmanaged bool
	// NoModelServer: no baseline to manage and no engine (a storage or build machine): a job may
	// still ask for the server stopped (a cluster job's hold), which there is nothing to do.
	NoModelServer bool
	// Now is the clock of the stall check (limits.stall_minutes) and of job events. nil: the
	// system's clock.
	Now func() time.Time
	// PublicURL: the base of the links in job events (links.api, links.web); empty: the
	// links are relative.
	PublicURL string
	// CloudBroker: this node holds a cloud account; the runner refuses to start an engine
	// a cloud broker refuses (EngineSettings.CloudBrokerRefusal).
	CloudBroker bool
	// NoLocalWorkloads: this node runs no local workloads (scheduler.local_workloads:
	// false); the runner refuses to start any engine, a lease's worker included.
	NoLocalWorkloads bool
	// EventRetry: how often a lifecycle job event that could not be queued is tried again.
	// 0: every 30 s.
	EventRetry time.Duration
	// BootIDFn returns an identifier for the current OS boot (tests override this to
	// simulate a host reboot; nil reads /proc/sys/kernel/random/boot_id).
	BootIDFn func() string
	// GPUSettle is gpu_clocks.settle_seconds. GPUSample is the interval of the clock
	// sampler (1 s when 0); GPUPoll the interval of the read-back (500 ms when 0).
	GPUSettle int
	GPUSample time.Duration
	GPUPoll   time.Duration
	// GPUVerify is gpu_clocks.verify_seconds as a duration (10 s when 0): how long the
	// read-back polls, every GPUPoll, for the device to show what was asked.
	GPUVerify time.Duration
	// Usage: how the occupancy ledger labels job time (see usage.go).
	Usage UsageConfig
	// ResourceTick is how often a wait for a resource looks for a cancel or a pause, and
	// how often the keepalive and the jobs parked for a resource are looked at (1 s when 0).
	ResourceTick time.Duration
	// Outputs: whether and how the text of a job's logs and files is served (see outputs.go).
	Outputs OutputsConfig
	// Workers: the lease on a peer's lane and the worker of a job (see lease.go, worker.go).
	Workers WorkerConfig
	// CloudRetryBackoff: how long a cloud build that ended with a retryable cloud code
	// waits before its next attempt (domain.RetryableCloud). 0: 30 s.
	CloudRetryBackoff time.Duration
	// Exprs evaluates the CEL expressions of the step gates and start_when. nil: a gate
	// fails with an error saying so.
	Exprs domain.Expressions
}

// WorkerConfig is the timing and the addresses of a job that runs on two machines. A zero
// duration is the default (domain.DefaultLeaseTTL and the others).
type WorkerConfig struct {
	// LeaseTTL: how long a lease on this machine tolerates silence from its head.
	LeaseTTL time.Duration
	// Heartbeat: how often the head renews a lease; GrantWait: how long a lease may wait for
	// the peer's main lane; RetryWindow: how long an unreachable peer is retried; LinkTimeout:
	// how long the head waits to reach the worker at the link address.
	Heartbeat, GrantWait, RetryWindow, LinkTimeout time.Duration
	// Poll is how often the head looks at its leases (2 s when 0).
	Poll time.Duration
	// ReleaseWait: how long the head keeps asking a member to end a cluster hold's lease
	// before it gives up on that member (20 s when 0).
	ReleaseWait time.Duration
	// Links: peer name -> its address on the link, where a worker is reached.
	Links map[string]string
	// WorkerPorts: peer name -> where its worker answers on the link for a cluster job, when
	// peers.list says (else the engine's worker.port).
	WorkerPorts map[string]int
	// PeerNames: the peers of peers.list in order. PeerLabels: their labels in peers.list (a
	// peer's own labels, which win, are read from it when a worker is placed by a selector).
	PeerNames  []string
	PeerLabels map[string]map[string]string
}

// Deps are the ports the service and the runner use.
type Deps struct {
	Store   domain.Store
	Machine domain.Machine
	// GPU sets and reads the GPU's clocks; nil means the feature is off (the daemon's
	// composition root chooses the adapter by gpu_clocks.driver).
	GPU      domain.GPUClocker
	Server   domain.ModelServer
	Notifier domain.Notifier
	Steps    domain.StepRunner
	Spans    domain.SpanSource
	Log      *slog.Logger
	// Recorder counts events for metrics; nil records nothing.
	Recorder domain.Recorder
	// Energy reads the machine's energy counter; nil records no energy.
	Energy domain.EnergyMeter
	// Outputs reads a job's results directory for the output endpoints; nil: they answer
	// that outputs are disabled.
	Outputs domain.OutputStore
	// Probe looks at a worker's port (TCP, or an HTTP path); nil: no worker can be health-checked.
	Probe domain.NetProbe
	// Peers is the head's line to the peripherals' daemons; nil: no job has a worker.
	Peers domain.WorkerPeers
	// TierPeers reads a peer's models for a peer source (disk.tiering.sources); nil: none.
	TierPeers domain.TierPeers
	// Workspaces and Fetcher: the build workspaces and the fetch of a build's commit
	// (needed when the policy has builds).
	Workspaces domain.BuildWorkspaces
	Fetcher    domain.SourceFetcher
	// CloudResults keeps the source, outputs and logs of cloud jobs in the database and
	// object storage; nil: they are files under ResultsRoot. With it, ResultsRoot only names
	// things and nothing is ever written there.
	CloudResults domain.CloudResults
	// OutputSink uploads build jobs' declared outputs to their output sink; nil: none is
	// configured, and a job naming one fails with output_upload_failed.
	OutputSink domain.OutputUploader
	// Cluster: a cluster head's line to its members (needed when the policy makes this
	// machine a head).
	Cluster domain.ClusterPeers
	// Inventory probes host device classes (gpu, npu, rdma) and kernel capabilities; nil
	// disables probing (status omits host inventory and hardware-gated jobs are rejected).
	Inventory rootdomain.InventoryProvider
	// HardwareClaims is the node-local hardware claim ledger shared with the VM service:
	// running hardware VMs' bounded memory is subtracted from usable memory, job admission
	// reserves its claim in it, and its VM claims are published over gossip and on
	// GET /v1/node/status. nil: no VM claims are known.
	HardwareClaims *rootdomain.HardwareClaimLedger
	// Phase 6.2 cluster, interactive workstation, RDMA, and build-group wiring (all optional).
	Raft     domain.ClusterCoordinator
	Gossip   domain.ObservationStore
	VIP      domain.VIPStatus
	Lend     domain.LendControl
	Router   *rootdomain.RuntimeRouter
	RDMAMon  rootdomain.RDMAMonitor
	RDMAGang *RDMAGangCoordinator
	// LinkHealthInterval: how often RDMA link health is probed and gossip exchanged with the
	// peers (0: DefaultLinkHealthInterval).
	LinkHealthInterval time.Duration
	Checkouts          *SharedCheckoutManager
	OCI                domain.OCIArtifacts
	NFSMgr             domain.NFSMounts
	NFSSpecs           []rootdomain.NFSMountSpec
	InitialTaints      []domain.Taint
	Ephemeral          bool
	// PeerEphemeral records known ephemeral flags by peer name for eviction placement.
	PeerEphemeral map[string]bool
	// Evictor shunts running containers/VMs to eligible peer nodes during NoExecute taints or evacuation.
	Evictor rootdomain.WorkloadEvictor
	// CSRIssuer reports csr_issuer in the node status (nil: unset).
	CSRIssuer func() rootdomain.CSRIssuerCapability
	// StorageWarnings are reported as storage_warnings in the node status.
	StorageWarnings []string
	// RemoteDevices leases bridged client devices to jobs that ask for remote_devices (nil:
	// such jobs are refused).
	RemoteDevices rootdomain.RemoteDeviceManager
	// AttemptPreparer, when set, gives each job attempt with remote_devices its own isolated
	// network namespace before the attach, so devices other nodes own can be bridged into it.
	// Without it, such cross-node attaches fail closed (local devices are unaffected).
	AttemptPreparer rootdomain.RemoteDeviceAttemptPreparer
	// PeerPool and LinkMonitor enable multi-link failover and carrier-triggered undock evacuation.
	PeerPool    domain.PeerEndpoints
	LinkMonitor domain.LinkControl
	// PeerStatusReader queries live peer node scheduling state (taints/cordon/ephemeral).
	PeerStatusReader PeerStatusReader
	// Bundles stages remote tool scripts and input archives for zero-SSH cluster workflows.
	Bundles domain.BundleStore
	// APIKeys stores revocable hashed nxk_ agent/service keys (defaults to Store if Store implements APIKeyStore).
	APIKeys domain.APIKeyStore
	// AuthPolicy returns the policy whose job_scope and image_scope limits apply to callers; nil: none do.
	AuthPolicy func() domain.CallerPolicy
	// PolicyStore stores runtime authorization policy revisions when Raft consensus is off
	// (defaults to Store if it implements PolicyStore). With consensus on, the ClusterFSM does.
	PolicyStore domain.PolicyStore
	// PolicyHolder is the live database-backed policy; the service swaps it after a standalone
	// write (with consensus on, the ClusterFSM observer swaps it on every node).
	PolicyHolder domain.PolicyHolder
	// PolicyRules checks runtime policy documents; nil: the policy cannot be written.
	PolicyRules domain.PolicyRules
	// BootstrapAdmins are the protected super-admins from daemon configuration.
	BootstrapAdmins []string
	// LogReader optionally overrides journalctl/dmesg execution in tests.
	LogReader LogReader
	// DiagPaths lists additional host paths to surface in HostTelemetry (e.g. db dir).
	DiagPaths []struct{ Name, Path string }
	// Images manages host container images and peer-to-peer image sync (optional).
	Images domain.ImageManager
	// Events takes job events for webhook subscribers; Webhooks manages the subscriptions.
	// Nil: no job events are sent, and the webhook admin answers that webhooks are off.
	Events   domain.JobEventSink
	Webhooks domain.WebhookAdmin
	// PeerURLs maps configured peer name -> base HTTP URL for peer transfers.
	PeerURLs map[string]string
	// PeerTransport is the HTTP transport used for outbound peer calls (nil uses default).
	PeerTransport http.RoundTripper
	// ValidateDBConfig validates a proposed DBConfigSnapshot merged over bootstrap config.
	ValidateDBConfig func(domain.DBConfigSnapshot) error
}

// OnRaftLeadershipChange updates dynamic cluster head placement loop activity on leadership transitions.
func (s *Service) OnRaftLeadershipChange(isLeader bool) {
	if s == nil || s.runner == nil {
		return
	}
	s.runner.SetClusterHeadActive(isLeader)
}

// transitions fires job state machine triggers one at a time, so a cancel from the API and
// a start from the runner cannot both win.
type transitions struct {
	mu    sync.Mutex
	store domain.JobStateStore
	// after, when set, is told each state a fired trigger moved a job to (after the lock).
	after func(ctx context.Context, id string, to domain.JobState)
	// ended, when set, is told each job that reached a terminal state (after the lock).
	ended func(ctx context.Context, id string)
}

func (t *transitions) fire(ctx context.Context, id string, trigger domain.JobTrigger) error {
	moved, to, err := t.fireLocked(ctx, id, trigger)
	if err == nil && moved && t.after != nil {
		t.after(ctx, id, to)
	}
	if err == nil && moved && to.Terminal() && t.ended != nil {
		t.ended(ctx, id)
	}
	return err
}

func (t *transitions) fireLocked(ctx context.Context, id string, trigger domain.JobTrigger) (moved bool, to domain.JobState, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sm := domain.ConfigureJobMachine(
		func(ctx context.Context) (domain.JobState, error) {
			return t.store.JobState(ctx, id)
		},
		func(ctx context.Context, s domain.JobState) error {
			if err := t.store.SetJobState(ctx, id, s); err != nil {
				return err
			}
			moved, to = true, s
			return nil
		},
	)
	err = sm.FireCtx(ctx, trigger)
	return moved, to, err
}

// Service is the job service. Every front end goes through it, so the same validation
// applies to REST, MCP and CLI input.
type Service struct {
	// storageUnmeasured: part of what this daemon stores is not counted (storage usage is incomplete).
	storageUnmeasured atomic.Bool
	// driveStorage measures the VM service's drives (nil: none here).
	driveStorage DriveStorageFunc
	// attempts holds the prepared job attempts of jobs with remote_devices;
	// attemptPrep prepares them (nil: no per-attempt network isolation).
	attempts    *jobAttempts
	attemptPrep rootdomain.RemoteDeviceAttemptPreparer
	// isoProbe is the live isolated capability check (nil: isolated admissions are refused).
	isoProbe IsolatedCapabilityProbe
	// isoAdvertise lists the verified isolated capabilities for discovery (nil: none).
	isoAdvertise IsolatedCapabilityAdvertiser
	// isoHarness is the trusted fixture harness (nil: not enabled).
	isoHarness *TrustedFixtureHarness
	// isoCeilings is the bootstrap inference endpoint allowlist (nil: no endpoint is allowed).
	isoCeilings map[string]domain.InferenceCeiling
	// isoQuarantine latches the isolated quarantine (orphan cleanup failed).
	isoQuarantine atomic.Bool
	// isoHold refuses isolated work until startup reconciliation ran (HoldIsolatedUntilReconciled).
	isoHold atomic.Bool
	// isoLoop is the store side of the member and head isolated loops (nil: the store has none).
	isoLoop domain.IsolatedLoopStore
	// isoMemberWake and isoHeadWake start a loop pass at once after an admission or a submit.
	isoMemberWake, isoHeadWake chan struct{}
	// isoRuns tracks the active offline isolated executions so CancelIsolated can interrupt them.
	isoRunsMu sync.Mutex
	isoRuns   map[string]*isolatedActiveRun
	// isoHead is the single-authority isolated head coordinator (nil: not a head or no peers).
	isoHead *IsolatedHeadCoordinator
	// isoLedger is the isolated placement attempt ledger (nil: the store has none).
	isoLedger domain.IsolatedLedger
	// isoReader reads isolated job snapshots (nil: the store has none).
	isoReader domain.IsolatedJobReader
	// isoHeadJobs persists a head's isolated jobs (nil: the store has none).
	isoHeadJobs isolatedHeadJobCreator

	cfg     Config
	store   domain.Store
	units   domain.UnitControl
	fsm     *transitions
	runner  *Runner
	changes *Changes
	log     *slog.Logger
	note    domain.Notifier
	resv    *reserver
	disk    *diskWatch
	tier    *tierer
	stop    func()
	restart func()

	imgMu   sync.Mutex
	imgSeen map[string]imageSeen

	// the last look at the engine's health (see engineStatus)
	engMu      sync.Mutex
	engAt      time.Time
	engJob     string
	engHealthy bool
	engProbing bool // a probe is under way (see engineStatus)

	readingsOn atomic.Bool    // StartReadings has run
	readingsWG sync.WaitGroup // the refreshers

	baseMu    sync.Mutex
	baseTried time.Time

	// outputs and followers: see outputs.go
	outputs   domain.OutputStore
	inv       rootdomain.InventoryProvider
	followers atomic.Int32
	nodeCtrl  *NodeControl

	histMu sync.Mutex
	hist   domain.History
	histN  int

	imgMgr    domain.ImageManager
	peerURLs  map[string]string
	peerHTTP  *http.Client
	imgTaskMu sync.Mutex
	imgTasks  map[string]*domain.ImageTask
	imgSeq    atomic.Uint64

	cfgMu sync.Mutex
	// cloudPoolsMu guards cloudPoolsObs, told about every change to cloud_pools.
	cloudPoolsMu  sync.Mutex
	cloudPoolsObs []func(domain.CloudPools)
	// buildsBoot is the bootstrap builds block (allowed_volumes and the isolation and
	// runtime defaults), buildsObs the observers of every build profile write.
	buildsBoot       *config.BuildsConfig
	buildsObs        []func(json.RawMessage)
	validateDBConfig func(domain.DBConfigSnapshot) error
	apiKeys          domain.APIKeyStore
	authPolicy       func() domain.CallerPolicy
	// projectDir is Hive's team directory, for project Leads, team-scoped reads and the
	// projects jobs are bound to (nil: none; those paths fail closed).
	projectDir domain.ProjectDirectory
	// oidcIssuer is the issuer of people authenticated by OIDC (delegated reads for a person).
	oidcIssuer string
	// artifactLinks signs and serves delegated artifact links (nil: none, the route is 503).
	artifactLinks *ArtifactLinkConfig

	policyMu        sync.Mutex
	policyStore     domain.PolicyStore
	policyHolder    domain.PolicyHolder
	policyRules     domain.PolicyRules
	bootstrapAdmins []string

	events   *jobEvents
	webhooks domain.WebhookAdmin
}

// New builds the service and its runner over the same ports.
func New(cfg Config, d Deps) (*Service, *Runner) {
	apiKeyStore := d.APIKeys
	if apiKeyStore == nil {
		if ks, ok := d.Store.(domain.APIKeyStore); ok {
			apiKeyStore = ks
		}
	}
	policyStore := d.PolicyStore
	if policyStore == nil {
		if ps, ok := d.Store.(domain.PolicyStore); ok {
			policyStore = ps
		}
	}
	changes := newChanges()
	ledger, _ := d.Store.(domain.JobEventLedger)    // before the wrappers, which do not carry it
	isoLedger, _ := d.Store.(domain.IsolatedLedger) // before the wrappers, too
	isoReader, _ := d.Store.(domain.IsolatedJobReader)
	isoHeadJobs, _ := d.Store.(isolatedHeadJobCreator)
	isoLoop, _ := d.Store.(domain.IsolatedLoopStore)
	d.Store = workerStore{Store: watchedStore{Store: d.Store, changes: changes}}
	fsm := &transitions{store: d.Store}
	events := &jobEvents{sink: d.Events, ledger: ledger, publicURL: cfg.PublicURL, now: cfg.Now, log: d.Log}
	if d.Events != nil {
		evStore := d.Store
		fsm.after = func(ctx context.Context, id string, to domain.JobState) { events.stateChanged(ctx, evStore, id, to) }
	}
	attempts := &jobAttempts{byJob: map[string]jobAttempt{}}
	if d.RemoteDevices != nil {
		rd := d.RemoteDevices
		fsm.ended = func(ctx context.Context, id string) {
			rd.ReleaseJob(context.WithoutCancel(ctx), id)
			attempts.end(id, "job ended")
		}
		prev := fsm.after
		fsm.after = func(ctx context.Context, id string, to domain.JobState) {
			if to == domain.JobRunning {
				attempts.activate(id)
			}
			if prev != nil {
				prev(ctx, id, to)
			}
		}
	}
	r := newRunner(cfg, d, fsm)
	r.remoteDevices = d.RemoteDevices
	r.attemptNetNS = attempts.netNS
	r.attempts = attempts
	r.events = events
	r.changes = changes
	if d.Peers != nil {
		r.wk = newWorkers(r, d.Peers)
	}
	r.bg.changes = changes
	if r.bl != nil {
		r.bl.changes = changes
	}
	r.res = newResourceSet(r)
	r.resv = &reserver{store: d.Store, note: d.Notifier, rec: r.rec, topic: cfg.Policy.DefaultTopic, clock: cfg.Now, log: d.Log, wake: r.wake}
	r.disk = &diskWatch{set: cfg.Policy.Disk, rd: d.Machine, store: d.Store, note: d.Notifier, rec: r.rec, topic: cfg.Policy.DefaultTopic, clock: cfg.Now, log: d.Log, changes: changes}
	r.tier = newTierer(cfg, d, r.disk, changes)
	r.tier.live = r.pol
	peerRT := d.PeerTransport
	if peerRT == nil {
		peerRT = http.DefaultTransport
	}
	peerURLs := make(map[string]string, len(d.PeerURLs))
	for name, u := range d.PeerURLs {
		peerURLs[name] = strings.TrimRight(u, "/")
	}
	s := &Service{isoLedger: isoLedger, isoReader: isoReader, isoHeadJobs: isoHeadJobs, isoLoop: isoLoop,
		isoMemberWake: make(chan struct{}, 1), isoHeadWake: make(chan struct{}, 1),
		cfg: cfg, store: d.Store, units: d.Machine, fsm: fsm, runner: r, changes: changes,
		log: d.Log, note: d.Notifier, resv: r.resv, disk: r.disk, tier: r.tier,
		outputs: d.Outputs, inv: d.Inventory, nodeCtrl: newNodeControl(cfg, d),
		imgMgr:           d.Images,
		peerURLs:         peerURLs,
		peerHTTP:         &http.Client{Transport: peerRT},
		imgTasks:         map[string]*domain.ImageTask{},
		validateDBConfig: d.ValidateDBConfig,
		authPolicy:       d.AuthPolicy,
		apiKeys:          apiKeyStore,
		policyStore:      policyStore,
		policyHolder:     d.PolicyHolder,
		policyRules:      d.PolicyRules,
		bootstrapAdmins:  append([]string(nil), d.BootstrapAdmins...),
		events:           events,
		webhooks:         d.Webhooks,
		attempts:         attempts,
		attemptPrep:      d.AttemptPreparer,
	}
	r.preempt = s.preemptFor
	r.linkOverlay = s.EffectiveLinks
	return s, r
}

// SummarizeJob is Summarize with what only the daemon knows about a job that is active: the
// pause it was asked for and has not taken yet.
func (s *Service) SummarizeJob(ctx context.Context, j *domain.Job) JobSummary {
	sum := Summarize(j)
	sum.PausePending = s.pausePending(ctx, j)
	return sum
}

// JobDetail is a job with its cleaned spans.
type JobDetail struct {
	*domain.Job
	// Warnings: set in the answer to a submit (see Service.Warnings).
	Warnings []string      `json:"warnings,omitempty"`
	Spans    []domain.Span `json:"spans"`
	// Progress: how far the job is, while it is active.
	Progress *domain.JobProgress `json:"progress,omitempty"`
	// PausePending: a graceful pause was asked for and has not happened yet: since when, and
	// what it waits for. Gone once the job is paused or the pause is taken back.
	PausePending *domain.PausePending `json:"pause_pending,omitempty"`
	// LeaseFor: for a lease a peer holds on this machine's lane, the machine and the job it is
	// for (the holder, split), so that the head's job can be found on the head.
	LeaseFor *LeaseFor `json:"lease_for,omitempty"`
	// ResolvedSourceCommit: the commit a build job's fetch resolved (Proto Job.resolved_source_commit).
	ResolvedSourceCommit string `json:"resolved_source_commit,omitempty"`
	// SinkReceipt: the output sink's receipt (Proto workfort.nexus.v1.OutputSinkReceipt), once
	// the job ended done after uploading its outputs.
	SinkReceipt *domain.OutputSinkReceipt `json:"sink_receipt,omitempty"`
}

// LeaseFor names the head's job that a lease is held for.
type LeaseFor struct {
	Machine string `json:"machine"`
	Job     string `json:"job"`
}

// leaseFor splits a lease's holder, "machine/job".
func leaseFor(j *domain.Job) *LeaseFor {
	if j.Spec.Lease == nil {
		return nil
	}
	m, job, ok := strings.Cut(j.Spec.Lease.Holder, "/")
	if !ok {
		return nil
	}
	return &LeaseFor{Machine: m, Job: job}
}

// RenderResult is the unit a job would install and how it differs from the baseline.
type RenderResult struct {
	Unit           string `json:"unit"`
	Diff           string `json:"diff"`
	SHA256         string `json:"sha256"`
	BaselineSHA256 string `json:"baseline_sha256"`
	// StoppedCompanions: units that are stopped while this unit is installed.
	StoppedCompanions []string `json:"stopped_companions,omitempty"`
	// Engine, Image and Command: for a job on an engine there is no unit file; this is
	// what runs instead (the image and the server's command line, without any host
	// path). Unit and Diff are then empty and SHA256 is that of Image and Command.
	Engine  string   `json:"engine,omitempty"`
	Image   string   `json:"image,omitempty"`
	Command []string `json:"command,omitempty"`
	// Mounts: the read-only mounts the engine's container gets, the source relative to the
	// models root ("" is the root itself).
	Mounts []domain.EngineMount `json:"mounts,omitempty"`
	// RunCommand: for an engine, the whole "podman run" command (image, devices, publish, extra
	// arguments, mounts, variables and the command after the image, {config} replaced), with the
	// host's paths written as <models root> and <job dir>.
	RunCommand []string `json:"run_command,omitempty"`
	// ConfigFile: for an engine that reads a config file, the rendered file (its sha256 is
	// part of SHA256, so two jobs with the same settings share a variant).
	ConfigFile *domain.EngineConfigRecord `json:"config_file,omitempty"`
	// Worker: for an engine with a worker part, what runs on the peer machine; the command
	// above has the worker's address as the engine gets it ("<peer>" stands for the link address).
	Worker *RenderWorker `json:"worker,omitempty"`
}

// RenderWorker is the worker part of an engine job as the peer is asked to run it.
type RenderWorker struct {
	Peer         string            `json:"peer,omitempty"`
	PeerSelector string            `json:"peer_selector,omitempty"`
	Engine       string            `json:"engine"`
	ImageTag     string            `json:"image_tag"`
	Flags        map[string]string `json:"flags,omitempty"`
}

// renderEngine describes what a job on an engine runs.
func (s *Service) renderEngine(spec domain.ServerSpec, jobID string) (*RenderResult, error) {
	set := s.policy().Engine(spec.Engine)
	if set == nil {
		return nil, &domain.ValidationError{Problems: []string{"engine " + spec.Engine + " is not configured"}}
	}
	ref, cmd, mounts := domain.EngineImageRef(set, spec), domain.EngineRecord(set, spec), domain.EngineMounts(set, spec)
	cfgFile := domain.EngineConfigRecordOf(set, spec)
	if jobID == "" {
		jobID = "JOB-ID"
	}
	runCmd, err := domain.EngineRunCommand(set, spec, jobID)
	if err != nil {
		return nil, err
	}
	var worker *RenderWorker
	if w := set.Worker; w != nil && spec.Worker != nil {
		target := w.Peer
		if w.PeerSelector != "" {
			target = "peer " + w.PeerSelector
		}
		cmd = append(cmd, w.FlagName(), "<"+target+">:"+strconv.Itoa(w.Port))
		worker = &RenderWorker{Peer: w.Peer, PeerSelector: w.PeerSelector, Engine: w.Engine, ImageTag: spec.Worker.ImageTag, Flags: map[string]string{}}
		for _, name := range sortedFlagNames(spec.Worker.Flags) {
			e := spec.Worker.Flags[name]
			worker.Flags[name] = e.Value
			if e.Bare {
				worker.Flags[name] = "true"
			}
		}
	}
	sum := ref + "\n" + strings.Join(cmd, " ")
	for _, m := range mounts {
		sum += "\n" + m.Source + ":" + m.Target
	}
	if worker != nil {
		b, _ := json.Marshal(worker)
		sum += "\n" + string(b)
	}
	if cfgFile != nil {
		sum += "\nconfig:" + cfgFile.Path + ":" + cfgFile.SHA256
	}
	return &RenderResult{SHA256: domain.SHA256Text(sum), BaselineSHA256: s.cfg.BaselineSHA, Engine: spec.Engine, Image: ref, Command: cmd, Mounts: mounts, RunCommand: runCmd, ConfigFile: cfgFile, Worker: worker}, nil
}

// Warnings says what is not wrong with a job but will not go as asked unless something
// changes before it runs: a main-lane claim that can never fit (the job runs as without
// claims), and an image that is not on the test machine. A job may be queued behind the job
// that builds its image, so this never refuses; the runner's own check, at the moment the
// job starts, is the one that counts.
func (s *Service) Warnings(ctx context.Context, spec *domain.JobSpec) []string {
	if spec == nil {
		return nil
	}
	return append(s.runner.claimWarnings(spec), s.imageWarnings(ctx, spec)...)
}

// imageWarnings: an image the job needs that is not on the test machine now.
func (s *Service) imageWarnings(ctx context.Context, spec *domain.JobSpec) []string {
	if spec.Server.ImageTag == "" || spec.Server.Stopped {
		return nil
	}
	if spec.Server.Engine != "" {
		ref := spec.Server.ImageName + ":" + spec.Server.ImageTag
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if id, err := s.runner.mach.ImageID(c, ref); err == nil && id == "" {
			return []string{"the image " + ref + " is not on the test machine now; it is never pulled, so the job fails with image_absent unless the image is built before the job runs"}
		}
		return nil
	}
	base := s.knownBaseline(ctx)
	if base == "" {
		return nil
	}
	unit, err := domain.RenderUnit(base, spec.Server)
	if err != nil {
		return nil
	}
	sum, err := domain.SummarizeUnit(unit)
	if err != nil {
		return nil
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	id, err := s.runner.mach.ImageID(c, sum.Image)
	if err != nil || id != "" {
		return nil
	}
	if spec.Server.ImageName != "" {
		return []string{"the image " + sum.Image + " is not on the test machine now; it is never pulled, so the job fails with image_absent unless the image is built before the job runs"}
	}
	return []string{"the image " + sum.Image + " is not on the test machine now; the job fails with image_missing unless it is there when the job runs"}
}

// Validate checks a job document without storing it.
func (s *Service) Validate(ctx context.Context, raw []byte) (*domain.JobSpec, error) {
	return s.parse(ctx, raw)
}

// parse is the one check of a job document: its syntax and the policy (domain.ParseJob),
// then, for a job that sets GPU clocks, the device (clocks it offers, feature usable). A
// job_scope of the caller applies.
func (s *Service) parse(ctx context.Context, raw []byte) (*domain.JobSpec, error) {
	access := s.jobAccess(ctx)
	raw, err := scopeDoc(access, raw)
	if err != nil {
		return nil, err
	}
	spec, err := s.parseAny(ctx, raw)
	if err != nil {
		return nil, err
	}
	if err := scopeSpec(access, spec); err != nil {
		return nil, err
	}
	return spec, nil
}

// parseAny is parse without the caller's job_scope.
func (s *Service) parseAny(ctx context.Context, raw []byte) (*domain.JobSpec, error) {
	if cl := s.policy().Cluster; cl.CanLeadHead() {
		spec, err := domain.ParsePlaced(raw, s.policy(), cl.PlaceBuilds)
		if err != nil {
			return nil, err
		}
		if spec != nil {
			if err := s.runner.placeCheck(ctx, spec); err != nil {
				return nil, err
			}
			return spec, nil
		}
	}
	return s.parseHere(ctx, raw)
}

// parseHere is parse for a job that runs on this machine: a member's admission and the claims
// answer, which a head's job to place never is.
func (s *Service) parseHere(ctx context.Context, raw []byte) (*domain.JobSpec, error) {
	raw, ref, err := s.resolveJobDoc(ctx, raw)
	if err != nil {
		return nil, err
	}
	spec, err := domain.ParseJob(raw, s.policy())
	if err != nil {
		return nil, err
	}
	spec.EngineState = ref
	if err := s.unmanagedValidate(spec); err != nil {
		return nil, err
	}
	if err := s.workerValidate(spec); err != nil {
		return nil, err
	}
	if err := s.runner.gpuValidate(ctx, spec); err != nil {
		return nil, err
	}
	if err := s.engineDirsValidate(ctx, spec); err != nil {
		return nil, err
	}
	if err := s.inventoryValidate(ctx, spec); err != nil {
		return nil, err
	}
	if err := s.checkStartAfter(ctx, spec); err != nil {
		return nil, err
	}
	return spec, nil
}

func (s *Service) inventoryValidate(ctx context.Context, spec *domain.JobSpec) error {
	if len(spec.DeviceClasses) == 0 && len(spec.Capabilities) == 0 {
		return nil
	}
	if s.runner != nil && s.runner.cloudPoolOf(&domain.Job{Spec: *spec}) != "" {
		return nil // a cloud job's devices are the pool's, not this host's (7.7)
	}
	if s.inv == nil {
		return &domain.ValidationError{Problems: []string{"host inventory is unavailable to satisfy requested device_classes/capabilities"}}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	inv, err := s.inv.Probe(probeCtx)
	if err != nil {
		return &domain.ValidationError{Problems: []string{"host inventory probe failed: " + err.Error()}}
	}
	var problems []string
	for _, cls := range spec.DeviceClasses {
		if !inv.HasDeviceClass(cls) {
			problems = append(problems, fmt.Sprintf("device_classes: host lacks required %s device", cls))
		}
	}
	for _, capName := range spec.Capabilities {
		if !inv.HasCapability(capName) {
			problems = append(problems, fmt.Sprintf("capabilities: host lacks required capability %q", capName))
		}
	}
	if len(problems) > 0 {
		return &domain.ValidationError{Problems: problems}
	}
	return nil
}

func (s *Service) populateHostInventory(ctx context.Context, q *domain.QueueState) {
	if s.inv == nil {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	inv, err := s.inv.Probe(probeCtx)
	if err != nil {
		return
	}
	if len(inv.Devices) > 0 {
		devs := make(map[rootdomain.DeviceClass][]string)
		for cls, items := range inv.Devices {
			if len(items) == 0 {
				continue
			}
			paths := make([]string, 0, len(items))
			for _, item := range items {
				paths = append(paths, item.Path)
			}
			slices.Sort(paths)
			devs[cls] = paths
		}
		if len(devs) > 0 {
			q.HostDevices = devs
		}
	}
	if len(inv.Capabilities) > 0 {
		caps := make([]string, 0, len(inv.Capabilities))
		for k, ok := range inv.Capabilities {
			if ok {
				caps = append(caps, k)
			}
		}
		slices.Sort(caps)
		if len(caps) > 0 {
			q.HostCapabilities = caps
		}
	}
	if len(inv.Labels) > 0 {
		q.Labels = labels.Merge(inv.Labels, s.cfg.MachineLabels)
	}
}

func (s *Service) effectiveMachineLabels(ctx context.Context) map[string]string {
	if s.inv == nil {
		return s.cfg.MachineLabels
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	inv, err := s.inv.Probe(probeCtx)
	if err != nil || len(inv.Labels) == 0 {
		return s.cfg.MachineLabels
	}
	return labels.Merge(inv.Labels, s.cfg.MachineLabels)
}

// Submit checks a job document and queues it.
func (s *Service) Submit(ctx context.Context, raw []byte) (*domain.Job, error) {
	spec, err := s.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	if spec.Lease != nil {
		return nil, &domain.ValidationError{Problems: []string{"lease: only a peer's daemon asks for one (POST /v1/worker/leases, from an address of peers.accept_workers_from)"}}
	}
	if err := s.mayActFor(ctx, spec.Principal); err != nil {
		return nil, err
	}
	if err := s.mayUseHardware(ctx, spec); err != nil {
		return nil, err
	}
	if err := s.mayBindProject(ctx, spec.HiveProjectID); err != nil {
		return nil, err
	}
	job := &domain.Job{ID: spec.ID, Owner: spec.Owner, SubmittedBy: submitterOf(ctx), HiveProjectID: spec.HiveProjectID, Priority: spec.Priority, Attempt: 1, State: domain.JobPending,
		ServerKey: spec.Server.Key(), Spec: *spec}
	leased, err := s.attachRemoteDevices(ctx, job)
	if err != nil {
		return nil, err
	}
	s.markRun(ctx)
	if err := s.store.CreateJob(ctx, job); err != nil {
		if leased {
			s.runner.remoteDevices.ReleaseJob(context.WithoutCancel(ctx), job.ID)
			s.attempts.end(job.ID, "job store failed")
		}
		return nil, err
	}
	s.log.Info("job submitted", "job", job.ID, "owner", job.Owner, "priority", job.Priority)
	s.events.submitted(ctx, job)
	s.runner.wake()
	s.runner.head.poke()
	return job, nil
}

// mayActFor refuses an authenticated caller that names another identity as the job's
// principal (the lessee of its remote device leases) without device:delegate or node:admin.
func (s *Service) mayActFor(ctx context.Context, principal string) error {
	caller, ok := rootdomain.CallerFromContext(ctx)
	if !ok {
		return nil
	}
	if s.authPolicy == nil || s.authPolicy().MayActFor(caller, principal) {
		return nil
	}
	return forbidden("%q may not submit a job for principal %q (needs device:delegate or node:admin)", caller.Subject, strings.TrimSpace(principal))
}

// attachRemoteDevices leases the job's remote devices before it is stored, so a device that
// is missing, taken or not allowed refuses the submission. The job gets its id here when it
// named none, as the leases are bound to it.
func (s *Service) attachRemoteDevices(ctx context.Context, job *domain.Job) (bool, error) {
	if len(job.Spec.RemoteDevices) == 0 {
		return false, nil
	}
	rd := s.runner.remoteDevices
	if rd == nil {
		return false, &domain.ValidationError{Problems: []string{"remote_devices: the remote device bridge is not enabled on this machine"}}
	}
	if job.ID == "" {
		job.ID = "job_" + uuid.NewString()
		job.Spec.ID = job.ID
	}
	// Leases for an authenticated caller who named no principal are for the caller, so an
	// authorizer checks it and not this daemon's own identity.
	if strings.TrimSpace(job.Spec.Principal) == "" {
		if caller, ok := rootdomain.CallerFromContext(ctx); ok {
			job.Spec.Principal = caller.Subject
		}
	}
	// Each attempt gets its own id, so a lease another node binds to it is
	// never reused by a later attempt (or a retried submission).
	attemptID := "att_" + uuid.NewString()
	if s.attemptPrep != nil {
		activate, end, err := s.attemptPrep.PrepareJobAttempt(ctx, job.ID, attemptID, job.Spec.Principal)
		if err != nil {
			return false, err
		}
		at := jobAttempt{id: attemptID, activate: activate, end: end}
		if nsp, ok := s.attemptPrep.(rootdomain.RemoteDeviceAttemptNetNS); ok {
			jobID := job.ID
			at.netns = func() string { return nsp.AttemptNetNS(jobID, attemptID) }
		}
		s.attempts.put(job.ID, at)
	}
	if _, err := rd.Attach(ctx, rootdomain.RemoteDeviceAttachRequest{JobID: job.ID, AttemptID: attemptID, Principal: job.Spec.Principal,
		Selectors: job.Spec.RemoteDevices}); err != nil {
		s.attempts.end(job.ID, "remote device attach failed")
		return false, err
	}
	// Every selector resolved on this machine: no bridge to another node
	// needs the attempt's network namespace, so it is not held for the
	// job's whole lifetime. (The local leases are released with the job.)
	if s.attemptPrep != nil && s.attempts.netNS(job.ID) == "" {
		s.attempts.end(job.ID, "local devices only")
	}
	return true, nil
}

// Render shows the unit a job document would install. It changes nothing on the test machine.
func (s *Service) Render(ctx context.Context, raw []byte) (*RenderResult, error) {
	spec, err := s.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	if spec.Server.Engine != "" {
		return s.renderEngine(spec.Server, "")
	}
	base, err := s.baseline(ctx)
	if err != nil {
		return nil, err
	}
	unit, err := domain.RenderUnit(base, spec.Server)
	if err != nil {
		return nil, err
	}
	return &RenderResult{Unit: unit, Diff: domain.UnifiedDiff(base, unit), SHA256: domain.SHA256Text(unit), BaselineSHA256: s.cfg.BaselineSHA,
		StoppedCompanions: spec.Server.StoppedCompanions()}, nil
}

// RenderJob shows the unit a stored job installs and its diff against the baseline.
func (s *Service) RenderJob(ctx context.Context, id string) (*RenderResult, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, err
	}
	if job.Spec.Server.Engine != "" {
		return s.renderEngine(job.Spec.Server, job.ID)
	}
	base, err := s.baseline(ctx)
	if err != nil {
		return nil, err
	}
	unit, err := domain.RenderUnit(base, job.Spec.Server)
	if err != nil {
		return nil, err
	}
	return &RenderResult{Unit: unit, Diff: domain.UnifiedDiff(base, unit), SHA256: domain.SHA256Text(unit), BaselineSHA256: s.cfg.BaselineSHA,
		StoppedCompanions: job.Spec.Server.StoppedCompanions()}, nil
}

// baseline returns the baseline unit text: the stored copy, else the installed unit when it
// verifies as the baseline (a read; nothing is changed).
func (s *Service) baseline(ctx context.Context) (string, error) {
	if text, ok, err := s.store.GetSetting(ctx, keyBaseline); err != nil {
		return "", err
	} else if ok && domain.SHA256Text(text) == s.cfg.BaselineSHA {
		return text, nil
	}
	text, err := s.units.ReadUnit(ctx)
	if err != nil || domain.SHA256Text(text) != s.cfg.BaselineSHA {
		return "", domain.ErrNoBaseline
	}
	if err := s.store.SetSetting(ctx, keyBaseline, text); err != nil {
		return "", err
	}
	return text, nil
}

// List returns one page of jobs and the total number of matches.
func (s *Service) List(ctx context.Context, f domain.JobFilter) ([]*domain.Job, int, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	key, err := s.installedKey(ctx)
	if err != nil {
		return nil, 0, err
	}
	f.InstalledKey = key
	// a caller who doesn't read every job lists only the jobs it may read, so counts and pages
	// match (the directory is read once for the whole listing)
	scope, err := s.readScope(ctx, s.viewerOf(ctx))
	if err != nil {
		return nil, 0, err
	}
	if scope != nil {
		if scope.SubmittedBy == "" && len(scope.HiveProjectIDs) == 0 {
			return []*domain.Job{}, 0, nil
		}
		f.ReadScope = scope
	}
	jobs, total, err := s.store.ListJobs(ctx, f)
	s.runner.res.annotate(jobs...)
	s.runner.annotateStart(jobs...)
	s.runner.annotateHold(jobs...)
	s.annotateDeps(ctx, jobs...)
	return jobs, total, err
}

// Resources describes the configured resources: their state, their last runs and the jobs
// that wait for them. Empty when none is configured.
func (s *Service) Resources(ctx context.Context) []domain.ResourceStatus {
	if s.runner.res == nil {
		return []domain.ResourceStatus{}
	}
	return s.runner.res.status(ctx)
}

// Get returns one job with its spans.
func (s *Service) Get(ctx context.Context, id string) (*JobDetail, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, job); err != nil {
		return nil, err
	}
	spans, err := s.store.ListSpans(ctx, id)
	if err != nil {
		return nil, err
	}
	if spans == nil {
		spans = []domain.Span{}
	}
	s.runner.res.annotate(job)
	var receipt *domain.OutputSinkReceipt
	if job.State == domain.JobDone {
		receipt = job.Run.SinkReceipt
	}
	s.runner.annotateStart(job)
	s.runner.annotateHold(job)
	s.annotateDeps(ctx, job)
	d := &JobDetail{Job: job, Spans: spans, PausePending: s.pausePending(ctx, job), LeaseFor: leaseFor(job), SinkReceipt: receipt}
	if job.Run.Build != nil {
		d.ResolvedSourceCommit = job.Run.Build.Commit
	}
	if job.State.Active() {
		counts, _ := s.store.CountJobs(ctx)
		d.Progress = domain.ProgressOf(job, s.history(ctx, counts[domain.JobDone]+counts[domain.JobFailed]+counts[domain.JobCancelled]), time.Now())
	}
	return d, nil
}

// Cancel removes a pending job from the queue, or asks the runner to stop a job it is
// working on (the step is stopped, then the baseline is restored).
func (s *Service) Cancel(ctx context.Context, id string) (*domain.Job, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayControl(ctx, job); err != nil {
		return nil, err
	}
	return s.cancelJob(ctx, id)
}

// cancelJob is Cancel without the check of the caller, for what the daemon cancels itself.
func (s *Service) cancelJob(ctx context.Context, id string) (*domain.Job, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.State.Terminal() {
		return nil, domain.ErrAlreadyFinished
	}
	if job.State == domain.JobPending {
		if err := s.fsm.fire(ctx, id, domain.TriggerCancel); err == nil {
			now := time.Now().UTC()
			job, err = s.store.GetJob(ctx, id)
			if err != nil {
				return nil, err
			}
			job.FinishedAt, job.Error = &now, domain.CodeCancelled
			if err := s.store.UpdateJob(ctx, job); err != nil {
				return nil, err
			}
			s.log.Info("job cancelled", "job", id, "was", "pending")
			if hw := s.runner.hw; hw != nil {
				hw.Release(rootdomain.HardwareClaimJobPrefix + id) // a claim its admission reserved
			}
			s.events.finishedLate(ctx, job)
			s.runner.sweepDependencies(ctx) // the jobs that wait for it end too
			return job, nil
		}
		// the runner took it in the meantime: fall through to a running cancel
	}
	if err := s.store.RequestCancel(ctx, id); err != nil {
		return nil, err
	}
	if job.Spec.Place != nil && s.runner.head != nil && job.Run.Cluster != nil && job.Run.Cluster.MemberJob != "" {
		job.CancelRequested = true
		s.runner.clusterCancelOnMember(ctx, job) // and again at each poll until the member's job ends
		s.runner.head.poke()
		s.log.Info("cancel requested", "job", id, "member", job.Run.Cluster.Member)
		return s.store.GetJob(ctx, id)
	}
	s.runner.cancel(id)
	s.runner.wake() // a paused job is cancelled by the idle runner
	s.log.Info("cancel requested", "job", id)
	return s.store.GetJob(ctx, id)
}

// Reprioritize changes the priority of a pending job.
func (s *Service) Reprioritize(ctx context.Context, id string, priority int) (*domain.Job, error) {
	if err := s.requireAllJobs(ctx, "change a job's priority"); err != nil {
		return nil, err
	}
	if !domain.ValidPriority(priority) {
		return nil, &domain.ValidationError{Problems: []string{fmt.Sprintf("priority: an integer from %d to %d", domain.MinPriority, domain.MaxPriority)}}
	}
	if err := s.mayReorder(ctx, id); err != nil {
		return nil, err
	}
	if err := s.store.SetPriority(ctx, id, priority); err != nil {
		return nil, err
	}
	s.changes.bump()
	s.log.Info("job reprioritized", "job", id, "priority", priority)
	return s.store.GetJob(ctx, id)
}

// Pause makes the runner finish the current job, restore the baseline and wait.
func (s *Service) Pause(ctx context.Context) error {
	return s.store.SetSetting(ctx, keyPaused, time.Now().UTC().Format(time.RFC3339))
}

// Resume lets the runner take jobs again.
func (s *Service) Resume(ctx context.Context) error {
	err := s.store.DeleteSetting(ctx, keyPaused)
	s.runner.wake()
	return err
}

// UnhaltResult is the answer to an unhalt: what the runner does first now.
type UnhaltResult struct {
	// Halted is the code the runner had halted with; empty when nothing was halted.
	Halted string `json:"halted,omitempty"`
	// Message says what the runner does first, in words.
	Message string `json:"message"`
}

// Unhalt clears the halt flag after a fatal error has been looked at. The answer is worked
// out from the halt's code before the flag goes: see unhaltMessage.
func (s *Service) Unhalt(ctx context.Context) (*UnhaltResult, error) {
	code, halted, err := s.store.GetSetting(ctx, keyHalted)
	if err != nil {
		return nil, err
	}
	res := &UnhaltResult{}
	if halted {
		res.Halted = code
	}
	res.Message, err = s.unhaltMessage(ctx, code, halted)
	if err != nil {
		return nil, err
	}
	if err := s.store.DeleteSetting(ctx, keyHalted); err != nil {
		return nil, err
	}
	_ = s.store.DeleteSetting(ctx, keyHaltedDetail)
	if halted && (code == domain.CodeEngineStopFailed || code == domain.CodeEngineStop) {
		s.runner.sweepNext.Store(true) // the containers go first, before any job
	}
	s.runner.wake()
	return res, nil
}

// unhaltMessage says what the runner does first once the halt is cleared. A failed GPU clock
// restore is retried first (before any job runs), and a baseline that could not be restored
// is restored first (by the next install, or when the queue goes idle). Otherwise the queue
// goes on with the job it would run next, or with the paused job that holds the main lane. A
// paused queue runs nothing until it is resumed.
func (s *Service) unhaltMessage(ctx context.Context, code string, halted bool) (string, error) {
	if !halted {
		return "nothing was halted", nil
	}
	var what string
	switch code {
	case domain.CodeEngineStopFailed, domain.CodeEngineStop:
		what = "the engine's containers are stopped and removed first, before any job runs, and the baseline server is not started while one exists; if one still cannot be removed the queue halts again"
	case domain.CodeGPURestore:
		what = "the GPU clock restore is retried first; if it fails again the queue halts again"
	case domain.CodeRestoreSHA, domain.CodeRestoreHealth, domain.CodeRestoreProps:
		what = "the baseline unit is restored first; if it fails again the queue halts again"
	default:
		q, err := s.Queue(ctx)
		if err != nil {
			return "", err
		}
		entries, err := s.Order(ctx)
		if err != nil {
			return "", err
		}
		switch {
		case q.HeldBy != "":
			what = "the main lane stays held by paused job " + q.HeldBy + " until it is resumed or cancelled"
		case len(entries) > 0:
			what = "the queue continues with job " + entries[0].ID
		default:
			what = "the queue is empty and waits for a job"
		}
	}
	if _, paused, _ := s.store.GetSetting(ctx, keyPaused); paused {
		return "the queue is paused: nothing runs until it is resumed, and then " + what, nil
	}
	return what, nil
}

// Queue returns a snapshot of the queue and the runner. The current job is read from the
// runner and the counts from the store, one after the other. A job that starts in between
// would be neither pending nor current, and the queue would look empty and idle: the answer
// is then put together again.
func (s *Service) Queue(ctx context.Context) (*domain.QueueState, error) {
	const attempts = 3
	for i := 1; ; i++ {
		q, err := s.readQueue(ctx)
		if err != nil || i == attempts || q.CurrentJob == s.runner.snapshot().CurrentJob {
			return q, err
		}
	}
}

func (s *Service) readQueue(ctx context.Context) (*domain.QueueState, error) {
	// The counter is read before anything else: a change that happens while this answer
	// is put together then leaves the answer with the older number, and whoever follows
	// the queue asks again. Read last, a stale answer could carry the newest number and
	// stay on a page until the next change.
	seq := s.changes.Seq()
	q := s.runner.snapshot()
	q.BackgroundSlots = s.policy().BackgroundSlots
	if bgCounts, err := s.store.CountJobsIn(ctx, domain.LaneBackground); err == nil {
		q.BackgroundPending = bgCounts[domain.JobPending]
	}
	if waiting, err := s.waitingIn(ctx, domain.LaneBackground, ""); err == nil {
		for _, e := range order(waiting, "", domain.LaneBackground) {
			q.BackgroundWaiting = append(q.BackgroundWaiting, domain.BackgroundWait{ID: e.ID, Owner: e.Owner, Priority: e.Priority, Index: e.Index, Steps: e.Steps, Hold: s.runner.holds.of(e.ID)})
		}
	}
	if s.runner.bl != nil {
		q.BuildSlots = s.runner.buildSlots()
		if counts, err := s.store.CountJobsIn(ctx, domain.LaneBuild); err == nil {
			q.BuildsPending = counts[domain.JobPending]
		}
		if waiting, err := s.waitingIn(ctx, domain.LaneBuild, ""); err == nil {
			for _, e := range order(waiting, "", domain.LaneBuild) {
				q.BuildsWaiting = append(q.BuildsWaiting, domain.BackgroundWait{ID: e.ID, Owner: e.Owner, Priority: e.Priority, Index: e.Index, Steps: e.Steps, Hold: s.runner.holds.of(e.ID)})
			}
		}
		s.runner.holds.mu.Lock()
		q.BuildsHeld = s.runner.holds.builds
		s.runner.holds.mu.Unlock()
	}
	q.Memory = s.runner.memoryClaims(ctx)
	q.Cluster = s.clusterState(ctx)
	if hold := s.runner.clusterHoldOf(ctx); hold != nil {
		q.HeldFor = holdWords(hold)
	}
	q.NoModelServer = s.cfg.NoModelServer
	_, q.Paused, _ = s.store.GetSetting(ctx, keyPaused)
	q.Halted, _, _ = s.store.GetSetting(ctx, keyHalted)
	if q.Halted != "" {
		q.HaltedDetail, _, _ = s.store.GetSetting(ctx, keyHaltedDetail)
		lanes := []string{domain.LaneBackground}
		if s.runner.bl != nil {
			lanes = append(lanes, domain.LaneBuild)
		}
		q.HeldLanes = domain.HeldLanes(q.Halted, lanes...)
	}
	q.EngineSweeps = recentSweeps(ctx, s.store)
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return nil, err
	}
	q.Installed = "baseline"
	if ms.Dirty {
		q.Installed, q.InstalledJob, q.InstalledKey = "variant", ms.InstalledJob, ms.InstalledKey
		if ms.ServerStopped {
			q.Installed = "baseline" // the unit is the baseline; the server is stopped for the job
		}
		if j, err := s.store.GetJob(ctx, ms.InstalledJob); err == nil {
			q.InstalledSpec = &j.Spec.Server
		}
	}
	if ms.State != "" {
		q.Installed, q.InstalledState, q.InstalledStateSince, q.InstalledJob, q.InstalledSpec = "state", ms.State, ms.StateSince, "", nil
		if st, err := s.store.GetState(ctx, ms.State); err == nil {
			q.InstalledSpec = &st.Server
		}
	}
	// The sha256 of what is installed, shortened: the baseline's when nothing else is known.
	switch {
	case ms.InstalledSHA != "":
		q.UnitSHA = ms.InstalledSHA[:min(12, len(ms.InstalledSHA))]
	case !ms.Dirty:
		q.UnitSHA = s.cfg.BaselineSHA[:min(12, len(s.cfg.BaselineSHA))]
	}
	q.StoppedCompanions = ms.StoppedCompanions
	q.ServerStopped = ms.ServerStopped
	q.Engines = s.policy().EngineNames()
	q.Engine = s.engineStatus(ctx, ms)
	if q.CurrentJob != "" {
		if j, err := s.store.GetJob(ctx, q.CurrentJob); err == nil {
			if l := j.Spec.Lease; l != nil {
				q.Lease = &domain.LeaseNow{Job: j.ID, Holder: l.Holder, Up: j.State == domain.JobRunning && s.runner.beats.isUp(j.ID), State: j.State.String(), Since: j.StartedAt,
					DurationS: int(s.runner.leaseTTL(j) / time.Second), Transitions: l.Transitions}
				if t := s.runner.beats.last(j.ID); !t.IsZero() {
					t = t.UTC()
					q.Lease.RenewedAt = &t
				}
			}
			q.CurrentWorker = j.Run.Worker.Brief()
			q.PausePending = s.pausePending(ctx, j)
		}
	}
	if len(ms.ImageID) >= 12 && !ms.ServerStopped {
		q.InstalledImageID = ms.ImageID[:12]
	}
	q.DefaultState, _, _ = s.store.GetSetting(ctx, keyStateDefault)
	q.StateWanted, q.StateWhenIdle = wishName(readWish(ctx, s.store, keyStateWanted)), wishName(readWish(ctx, s.store, keyStateWhenIdle))
	if f := readFailure(ctx, s.store); f != nil {
		q.StateFailed, q.StateFailedCode = f.Name, f.Code
	}
	// What is really in the unit file, as the refresher last read it while no job ran. This
	// only informs: nothing is halted, posted or changed because of it. The runner's own
	// check before a job stays.
	if sha, first := s.runner.seenUnit(); sha != "" && q.CurrentJob == "" && sha != s.cfg.BaselineSHA && !slices.Contains(ms.Ours, sha) {
		q.Installed, q.InstalledJob, q.InstalledKey, q.InstalledSpec = "foreign", "", "", nil
		q.InstalledState, q.InstalledStateSince, q.UnitSHA = "", nil, q.InstalledSHA
		q.InstalledSHA, q.InstalledSeen = sha[:min(12, len(sha))], &first
	}
	if paused, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Limit: 50}); err == nil {
		for _, j := range paused {
			pj := domain.PausedJob{ID: j.ID, Server: domain.ServerHold, Lane: j.Spec.LaneName()}
			if p := j.Run.Pause; p != nil {
				pj.Server, pj.At, pj.Step = p.Server, p.At, p.Step
				pj.YieldReason, pj.YieldExit, pj.Yields = p.YieldReason, p.YieldExit, j.Run.Yields
				pj.WaitingFor, pj.WaitingSince, pj.WaitFailed = p.WaitingFor, p.WaitingSince, p.WaitFailed
			}
			_, pj.ResumeRequested, _ = s.store.GetSetting(ctx, keyJobResume+j.ID)
			if pj.Lane == domain.LaneBackground {
				// a background job holds nothing: it is listed, and does not hold the queue
				q.PausedJobs = append(q.PausedJobs, pj)
				continue
			}
			if pj.ResumeRequested && pj.Server == domain.ServerYield && !j.CancelRequested {
				q.Resuming++ // it waits for its turn, like a pending job
			}
			if pj.Server == domain.ServerHold && q.HeldBy == "" {
				q.HeldBy = j.ID
			}
			q.PausedJobs = append(q.PausedJobs, pj)
		}
	}
	if q.Reservation, err = s.resv.current(ctx); err != nil {
		return nil, err
	}
	q.Seq, q.Machine = seq, s.cfg.MachineName
	q.Labels = s.cfg.MachineLabels
	s.populateHostInventory(ctx, &q)
	q.OutputsEnabled = s.OutputsEnabled()
	q.ArtifactsEnabled = s.ArtifactsEnabled()
	q.StaleReads = s.staleReads(q.CurrentJob != "")
	q.UIBuild = s.cfg.UIBuild
	q.GPUClocks = s.runner.gpuQueue(ctx)
	q.Disk = s.disk.lines()
	if s.runner.res != nil {
		q.Resources = s.runner.res.status(ctx)
	}
	q.Version, q.StepsDetached = s.cfg.Version, s.runner.steps != nil && s.runner.steps.Detached()
	if q.Installed == "foreign" {
		// the image of a unit nobody here rendered is not known
	} else if q.InstalledSpec != nil && q.InstalledSpec.ImageTag != "" {
		q.InstalledImage = q.InstalledSpec.ImageTag
	} else if text, _, _ := s.store.GetSetting(ctx, keyBaseline); text != "" {
		if sum, err := domain.SummarizeUnit(text); err == nil {
			q.InstalledImage = sum.Image[strings.LastIndex(sum.Image, ":")+1:]
		}
	}
	counts, err := s.store.CountJobs(ctx)
	if err != nil {
		return nil, err
	}
	q.Counts = map[string]int{}
	for _, st := range domain.AllJobStates() {
		q.Counts[st.String()] = counts[st]
	}
	// each background job that works now has its own progress, as the main job has
	if len(q.Background) > 0 {
		finished := counts[domain.JobDone] + counts[domain.JobFailed] + counts[domain.JobCancelled]
		hist, now := s.history(ctx, finished), time.Now()
		for i := range q.Background {
			if j, err := s.store.GetJob(ctx, q.Background[i].ID); err == nil {
				q.Background[i].Progress = domain.ProgressOf(j, hist, now)
			}
		}
	}
	f, err := s.forecast(ctx)
	if err != nil {
		return nil, err
	}
	q.Progress, q.Run = f.job, f.run
	if w, ok := s.note.(interface {
		Waiting(context.Context) (int, string)
	}); ok {
		q.NotificationsWaiting, q.NotificationsCause = w.Waiting(ctx)
	}
	return &q, nil
}

// knownBaseline returns the baseline unit text for status displays, or "". When it is not
// stored yet it is read from the machine (a read only), at most once in 30 seconds.
func (s *Service) knownBaseline(ctx context.Context) string {
	if text, ok, _ := s.store.GetSetting(ctx, keyBaseline); ok {
		return text
	}
	s.baseMu.Lock()
	recent := time.Since(s.baseTried) < 30*time.Second
	if !recent {
		s.baseTried = time.Now()
	}
	s.baseMu.Unlock()
	if recent {
		return ""
	}
	text, _ := s.baseline(ctx)
	return text
}

// Describe returns the job format: fields, allowlisted tools, server rules, guard defaults.
func (s *Service) Describe(ctx context.Context) domain.JobFormat {
	f := domain.DescribeFormat(s.policy())
	if states, _, err := s.store.ListEngineStates(ctx, 500, 0); err == nil {
		for _, st := range states {
			f.EngineStates = append(f.EngineStates, domain.EngineStateInfo{Name: st.Name, Description: st.Description, Engine: st.Server.Engine, ImageTag: st.Server.ImageTag})
		}
	}
	return f
}

func loadMachineState(ctx context.Context, st domain.SettingStore) (domain.MachineState, error) {
	var ms domain.MachineState
	text, ok, err := st.GetSetting(ctx, keyMachine)
	if err != nil || !ok {
		return ms, err
	}
	if err := json.Unmarshal([]byte(text), &ms); err != nil {
		return ms, fmt.Errorf("stored machine state: %w", err)
	}
	return ms, nil
}

// IsValidation reports whether err is a job validation failure, and its problems.
// ValidationTitle is "invalid job" or "invalid state" for a validation error.
func ValidationTitle(err error) string {
	var ve *domain.ValidationError
	if errors.As(err, &ve) {
		return ve.Title()
	}
	return "invalid"
}

func IsValidation(err error) ([]string, bool) {
	var ve *domain.ValidationError
	if errors.As(err, &ve) {
		return ve.Problems, true
	}
	return nil, false
}

// JobSummary is the short form of a job for listings.
type JobSummary struct {
	ID          string            `json:"id"`
	Owner       string            `json:"owner"`
	Priority    int               `json:"priority"`
	Attempt     int               `json:"attempt"`
	RetryOf     string            `json:"retry_of,omitempty"`
	SubmittedBy string            `json:"submitted_by,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	State       domain.JobState   `json:"state"`
	Error       string            `json:"error,omitempty"`
	ErrorDetail string            `json:"error_detail,omitempty"` // why the job ended with its error code, when the code alone does not say
	EngineStop  string            `json:"engine_stop,omitempty"`  // how the engine container ended: "clean", "stopped", "forced" or "failed"
	Server      string            `json:"server"`                 // "baseline", "variant", "stopped", "any" or "engine"
	ServerSpec  domain.ServerSpec `json:"server_spec"`
	ServerKey   string            `json:"server_key"`
	Steps       int               `json:"steps"`
	StepsDone   int               `json:"steps_done"`
	Exits       []int             `json:"exits,omitempty"` // exit codes of the steps that ran
	Seconds     float64           `json:"seconds,omitempty"`
	SubmittedAt time.Time         `json:"submitted_at"`
	StartedAt   *time.Time        `json:"started_at,omitempty"`
	FinishedAt  *time.Time        `json:"finished_at,omitempty"`
	// ServedModels: for a job on an engine, the model ids it served (see RunRecord).
	ServedModels []string `json:"served_models,omitempty"`
	// Lane is set for a background job only; a main job's summary is as it was.
	Lane string `json:"lane,omitempty"`
	// Kind is the job's own "kind", when it set one (see JobSpec.Kind).
	Kind string `json:"kind,omitempty"`
	// EngineState is the name of the engine state the job's server block was made from.
	EngineState string `json:"engine_state,omitempty"`
	// WaitingFor and WaitingSince: the resource the job waits for, and since when.
	StartWhen string            `json:"start_when,omitempty"`
	StartWait *domain.StartWait `json:"start_wait,omitempty"`
	// Hold: why the pending job waits for memory, a quiet job or the builds.
	Hold string `json:"hold,omitempty"`
	// StartAfter: the jobs it waits for (spec.start_after), with each one's state in
	// Dependencies, and DependencyWait naming the ones not done while it is pending.
	StartAfter     []string            `json:"start_after,omitempty"`
	Dependencies   []domain.Dependency `json:"dependencies,omitempty"`
	DependencyWait string              `json:"dependency_wait,omitempty"`
	WaitingFor     string              `json:"waiting_for,omitempty"`
	WaitingSince   *time.Time          `json:"waiting_since,omitempty"`
	// Lease: for a lease a peer holds on this machine's main lane, its holder (machine/job).
	Lease string `json:"lease,omitempty"`
	// LeaseFor: the same holder, split into the head's machine and job.
	LeaseFor *LeaseFor `json:"lease_for,omitempty"`
	// Worker: for a job whose engine has a worker on a peer, where its lease stands.
	Worker *domain.WorkerBrief `json:"worker,omitempty"`
	// PausePending: set by the job list only, for a running or installing job with a graceful
	// pause that has not happened yet (see JobDetail).
	PausePending *domain.PausePending `json:"pause_pending,omitempty"`
	// Cluster: on a head, for a job of its cluster queue, where it runs (member, member job,
	// its state there) or why it waits. PlacedBy: on a member, the head and job that placed it.
	Cluster  *ClusterBrief    `json:"cluster,omitempty"`
	PlacedBy *domain.PlacedBy `json:"placed_by,omitempty"`
}

// ClusterBrief is the short form of a head's placed job.
type ClusterBrief struct {
	Lane        string `json:"lane"`
	Selector    string `json:"selector,omitempty"`
	Member      string `json:"member,omitempty"`
	MemberJob   string `json:"member_job,omitempty"`
	MemberState string `json:"member_state,omitempty"` // "unknown" while the member does not answer
	Waiting     string `json:"waiting,omitempty"`
	Placements  int    `json:"placements,omitempty"`
}

// Summarize builds the short form of a job.
func Summarize(j *domain.Job) JobSummary {
	s := JobSummary{ID: j.ID, Owner: j.Owner, SubmittedBy: j.SubmittedBy, Priority: j.Priority, Attempt: j.Attempt, RetryOf: j.RetryOf, State: j.State, Error: j.Error, ErrorDetail: j.Run.ErrorDetail, EngineStop: j.Run.EngineStop, Server: "variant", ServerSpec: j.Spec.Server,
		ServerKey: j.ServerKey, Steps: len(j.Spec.Steps), SubmittedAt: j.SubmittedAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt}
	s.ServedModels = j.Run.ServedModels
	s.Kind = j.Spec.Kind
	s.Labels = j.Spec.Labels
	if j.Spec.Lease != nil {
		s.Lease = j.Spec.Lease.Holder
		s.LeaseFor = leaseFor(j)
	}
	s.Worker = j.Run.Worker.Brief()
	if j.Spec.EngineState != nil {
		s.EngineState = j.Spec.EngineState.Name
	}
	s.WaitingFor, s.WaitingSince = j.WaitingFor, j.WaitingSince
	s.StartWhen, s.StartWait, s.Hold = j.Spec.StartWhen, j.StartWait, j.Hold
	s.StartAfter, s.Dependencies, s.DependencyWait = j.Spec.StartAfter, j.Dependencies, j.DependencyWait
	if j.Spec.Server.Baseline {
		s.Server = "baseline"
	}
	if j.Spec.Server.Stopped {
		s.Server = "stopped"
	}
	if j.Spec.Server.Engine != "" {
		s.Server = "engine"
	}
	if j.Spec.Server.Any {
		s.Server = "any"
	}
	if lane := j.Spec.LaneName(); lane != domain.LaneMain {
		s.Lane = lane
	}
	s.PlacedBy = j.Spec.PlacedBy
	if p := j.Spec.Place; p != nil {
		b := &ClusterBrief{Lane: p.Lane, Selector: p.Selector}
		if c := j.Run.Cluster; c != nil {
			b.Member, b.MemberJob, b.MemberState, b.Waiting, b.Placements = c.Member, c.MemberJob, c.MemberState, c.Waiting, c.Placements
			if c.Unknown {
				b.MemberState = "unknown"
			}
			s.Steps, s.StepsDone = c.Steps, c.StepsDone
		}
		s.Server = ""
		s.Cluster = b
	}
	for _, rec := range j.Run.Steps {
		if rec.Final() {
			s.StepsDone++
		}
		if rec.Exit != nil {
			s.Exits = append(s.Exits, *rec.Exit)
		}
	}
	if j.StartedAt != nil && j.FinishedAt != nil {
		s.Seconds = j.FinishedAt.Sub(*j.StartedAt).Round(time.Second).Seconds()
	}
	return s
}

// ParseStates turns state names into states.
func ParseStates(names []string) ([]domain.JobState, error) {
	var out []domain.JobState
	for _, n := range names {
		if n == "" {
			continue
		}
		st, err := domain.ParseJobState(n)
		if err != nil {
			return nil, &domain.ValidationError{Problems: []string{"state: one of pending, installing, running, collecting, restoring, done, failed, cancelled"}}
		}
		out = append(out, st)
	}
	return out, nil
}
