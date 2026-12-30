// SPDX-License-Identifier: Apache-2.0

// Package isolatedkata is the host backend of the isolated executor
// (ISOLATION_PROFILE_KATA_OFFLINE and KATA_INFERENCE, QEMU/KVM only): it creates the Option 2 child
// netns C, launches a Kata sandbox whose first process is the pinned host-owned
// nexus-isolated-gate, verifies host and guest before the workload is released,
// and tears everything down with independent verification.
package isolatedkata

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/isogate"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedteardown"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// Labels set on every isolated container.
const (
	LabelIsolated   = "nexus.isolated"
	LabelMemberJob  = "nexus.member_job_id"
	LabelAttempt    = "nexus.attempt"
	LabelStep       = "nexus.step"
	LabelGeneration = "nexus.sandbox_generation"

	// RuntimeHandler is the wrapped Kata shim that setns()es into C before starting.
	RuntimeHandler = "io.containerd.kata-isolated.v2"
	// GateGuestPath is where the read-only pinned gate binary appears in the guest.
	GateGuestPath = "/.nexus/nexus-isolated-gate"
	// OutputGuestPath is the step's only writable host-backed directory.
	OutputGuestPath = "/out"
	tokenEnv        = "NEXUS_GATE_TOKEN"
	vmmQEMU         = "qemu"
)

// Errors.
var (
	ErrSurfaceRefused = errors.New("isolated kata: host surface refused")
	ErrUnsupportedVMM = errors.New("isolated kata: only QEMU/KVM is supported")
	ErrNoSandbox      = errors.New("isolated kata: unknown sandbox generation")
	ErrNotVerified    = errors.New("isolated kata: sandbox is not verified, refusing to release")
	// ErrProcessIdentity: a shim, VMM or virtiofsd instance is missing or no longer the verified one.
	ErrProcessIdentity = errors.New("isolated kata: process instance not proven")
)

// Step is one offline step as the backend sees it. Every shared host surface is
// refused here again, independently of the scheduler's validation.
type Step struct {
	Name     string
	Image    string // pinned by digest
	Argv     []string
	Attempt  int
	Profile  int32 // requested isolation profile enum value
	Final    bool
	Surfaces []string // non-empty: host shares, volumes, caches, devices, remote devices, reuse, network
	// InferenceEndpoint is required for, and only allowed on, ProfileKataInference.
	InferenceEndpoint string
}

// ChildNS is the live child netns C of one sandbox generation.
type ChildNS interface {
	Path() string  // bind mount under /run/nexus/netns/isolated/<gen>
	Inode() string // "net:[<ino>]"
	DumpVsock() ([]vsockproof.VsockSocket, error)
	UnixTable() ([]byte, error)
	Close() error // closes fds; the bind mount stays until NetNS.Teardown
}

// NetNS creates and removes child namespaces (vsockproof Option 2).
type NetNS interface {
	Create(gen string) (ChildNS, error)
	// BindGate mounts the pinned gate binary at source read-only for gen, before anything is
	// started, and returns the mount's path. Teardown removes it.
	BindGate(gen, source string) (string, error)
	// Teardown removes gen's namespace and gate mounts.
	Teardown(gen string) error
	// Path is the bind-mount path of gen's child netns, known without a live handle
	// (restart reconciliation and orphan cleanup).
	Path(gen string) (string, error)
	// DumpVsockAt opens the bind-mounted child netns at path and dumps its vsock sockets.
	DumpVsockAt(path string) ([]vsockproof.VsockSocket, error)
	Orphans(live map[string]bool) ([]string, error)
	HostInode() (string, error)
	HostVsock() ([]vsockproof.VsockSocket, error)
}

// TaskSpec is what the runtime starts. Args is the gate argv; the image entrypoint
// and every image hook are ignored.
type TaskSpec struct {
	ID, Image, RuntimeHandler, NetNSPath string
	GateHostPath, OutputHostDir          string
	Args, Env                            []string
	Labels                               map[string]string
}

// Task is a started sandbox task.
type Task interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	ShimPIDFile() string
	// ResolvedImageDigest is the host-verified platform-specific OCI manifest digest the task
	// was started from ("sha256:<64 hex>"); "" when unknown, which fails verification.
	ResolvedImageDigest() string
	Wait(ctx context.Context) (exitCode int, err error)
	Kill(ctx context.Context) error
	// Close closes both ends of the stdin and stdout pipes; it is idempotent.
	Close() error
}

// IsolatedContainer is a container carrying nexus.isolated=true.
type IsolatedContainer struct {
	ID     string
	Labels map[string]string
}

// Runtime is the containerd side.
type Runtime interface {
	Start(ctx context.Context, spec TaskSpec) (Task, error)
	// Delete kills and deletes task, container and snapshot; NotFound is success.
	Delete(ctx context.Context, id string) error
	ListIsolated(ctx context.Context) ([]IsolatedContainer, error)
	// ShimPIDFile is where the shim of container id records its pid.
	ShimPIDFile(id string) string
	// RootfsLayers returns the snapshot layers of container id from containerd's metadata.
	RootfsLayers(ctx context.Context, id string) (isolatedproto.RootfsLayers, error)
	// Namespace and Snapshotter are needed by the teardown verifier.
	Namespace() string
	Snapshotter() string
}

// Config configures the launcher.
type Config struct {
	NetNS   NetNS
	Runtime Runtime
	// ScratchRoot holds one 0700 directory per generation.
	ScratchRoot string
	// StagedRoot holds the durable output archives, <memberJobID>/<gen>.tar. Teardown
	// and orphan cleanup never touch it, so it must lie outside ScratchRoot.
	StagedRoot string
	// NetNSStateRoot holds the durable per-generation child netns state (allocated,
	// verified_closed). Like StagedRoot it must lie outside ScratchRoot; empty means
	// <dir of StagedRoot>/isolated-netns-state.
	NetNSStateRoot string
	GateHostPath   string
	// ShimExe is the exact executable of the wrapped shim; ConfiguredVMM is
	// "qemu" only if containerd.IsolatedKataConfig accepted the explicit configuration.
	ShimExe, ConfiguredVMM string
	HostKernel             string
	// VirtiofsExports returns the expected virtiofsd exports (DIR[=BACKING][:ro]) of a
	// container; nil or empty fails verification closed.
	VirtiofsExports func(containerID string) []string
	ProcRoot        string
	ReportTimeout   time.Duration
	GateTimeout     time.Duration

	// BindInference binds the KATA_INFERENCE listener; nil refuses that profile.
	BindInference BindInferenceFunc
	// InferencePort is the channel port, default 1025; 1024 and below are refused.
	InferencePort uint32
	// Sysctls reads the host root vsock sysctls; default procfs under ProcRoot.
	Sysctls isolatedteardown.HostVsockSysctls

	// Overridable for tests.
	VerifyShim func(procRoot string, o vsockproof.ShimProcessOptions) (int, error)
	Verify     func(isolatedverify.Expect) (isolatedverify.Result, error)
	StartTime  func(procRoot string, pid int) (uint64, error)

	// VerifyLive, if set, verifies the live sandbox in a separate process (HelperVerifier, for a
	// daemon that is not root) instead of VerifyShim and Verify.
	// output is the generation's open output directory.
	VerifyLive func(ctx context.Context, r isolatedproto.LiveRequest, output *os.File) (isolatedverify.Result, error)
}

// Launcher implements the scheduler's IsolatedLauncher (through a thin adapter) and
// remembers every launched generation for teardown.
type Launcher struct {
	cfg Config
	mu  sync.Mutex
	sbx map[string]*Sandbox // by generation

	stagedMu sync.Mutex // serialises changes to StagedRoot
	stateMu  sync.Mutex // serialises changes to NetNSStateRoot
	verdicts map[string]listenerVerdict
}

// New returns a launcher. Launch refuses unless the configured VMM is QEMU, so a
// launcher without a verified Kata configuration can still tear down and clean orphans.
func New(cfg Config) (*Launcher, error) {
	if cfg.NetNS == nil || cfg.Runtime == nil || cfg.ScratchRoot == "" || cfg.StagedRoot == "" {
		return nil, errors.New("isolated kata: netns, runtime, scratch root and staged root are required")
	}
	if cfg.NetNSStateRoot == "" {
		cfg.NetNSStateRoot = filepath.Join(filepath.Dir(cfg.StagedRoot), "isolated-netns-state")
	}
	for _, r := range []string{cfg.StagedRoot, cfg.NetNSStateRoot} {
		if rel, err := filepath.Rel(cfg.ScratchRoot, r); err == nil && (rel == "." || filepath.IsLocal(rel)) {
			return nil, errors.New("isolated kata: staged and netns state roots must be outside the scratch root")
		}
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.InferencePort == 0 {
		cfg.InferencePort = minInferencePort
	}
	if err := vsockproof.ValidateListenerPort(cfg.InferencePort); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrChannelRefused, err)
	}
	if cfg.Sysctls == nil {
		cfg.Sysctls = isolatedteardown.HostSysctls{ProcRoot: cfg.ProcRoot}
	}
	if cfg.ReportTimeout <= 0 {
		cfg.ReportTimeout = 2 * time.Minute
	}
	if cfg.GateTimeout <= 0 {
		cfg.GateTimeout = 5 * time.Minute
	}
	if cfg.VerifyShim == nil {
		cfg.VerifyShim = vsockproof.VerifyShimProcess
	}
	if cfg.Verify == nil {
		cfg.Verify = isolatedverify.Verify
	}
	if cfg.StartTime == nil {
		cfg.StartTime = procident.StartTime
	}
	return &Launcher{cfg: cfg, sbx: map[string]*Sandbox{}, verdicts: map[string]listenerVerdict{}}, nil
}

// ContainerID is the containerd id (and snapshot key) of a generation.
func ContainerID(gen string) string { return isolatedproto.ContainerID(gen) }

func (l *Launcher) scratch(gen string) string { return filepath.Join(l.cfg.ScratchRoot, gen) }

// Launch creates C, the scratch dir and the sandbox running the gate, then reads
// the gate's framed guest report. Nothing runs user code before Release.
func (l *Launcher) Launch(ctx context.Context, memberJobID, gen string, st Step, token string) (*Sandbox, error) {
	if !isolatedproto.ValidSandboxGeneration(gen) {
		return nil, fmt.Errorf("isolated kata: invalid sandbox generation %q", gen)
	}
	if !safeComponent(memberJobID) {
		return nil, fmt.Errorf("isolated kata: invalid member job id %q", memberJobID)
	}
	if l.cfg.ConfiguredVMM != vmmQEMU {
		return nil, fmt.Errorf("%w: configured %q", ErrUnsupportedVMM, l.cfg.ConfiguredVMM)
	}
	if len(st.Surfaces) > 0 {
		return nil, fmt.Errorf("%w: %v", ErrSurfaceRefused, st.Surfaces)
	}
	if l.cfg.GateHostPath == "" {
		return nil, errors.New("isolated kata: no pinned gate binary")
	}
	if len(st.Argv) == 0 || st.Image == "" || token == "" {
		return nil, errors.New("isolated kata: step needs an image, argv and token")
	}
	if inference := st.Profile == ProfileKataInference; inference != (st.InferenceEndpoint != "") {
		return nil, fmt.Errorf("%w: profile %d with endpoint %q", ErrChannelRefused, st.Profile, st.InferenceEndpoint)
	} else if inference && l.cfg.BindInference == nil {
		return nil, fmt.Errorf("%w: no channel backend", ErrChannelRefused)
	}
	sb := &Sandbox{l: l, memberJobID: memberJobID, gen: gen, step: st, scratch: l.scratch(gen)}
	l.mu.Lock()
	if _, dup := l.sbx[gen]; dup {
		l.mu.Unlock()
		return nil, fmt.Errorf("isolated kata: generation %s already launched", gen)
	}
	l.sbx[gen] = sb
	l.mu.Unlock()

	if err := os.MkdirAll(l.cfg.ScratchRoot, 0o700); err != nil {
		return sb, err
	}
	// It may have existed with a wider mode; the output dirs below rely on it being private.
	if err := os.Chmod(l.cfg.ScratchRoot, 0o700); err != nil {
		return sb, err
	}
	if err := os.Mkdir(sb.scratch, 0o700); err != nil {
		return sb, fmt.Errorf("isolated kata: scratch: %w", err)
	}
	outDir := sb.outDir()
	if err := os.Mkdir(outDir, 0o700); err != nil {
		return sb, err
	}
	// A workload that is not root in the guest must be able to create files in /out, whatever
	// the daemon's umask; it gets no directory listing. Other host users cannot reach it: both
	// parents are 0700.
	if err := os.Chmod(outDir, 0o733); err != nil {
		return sb, err
	}
	var err error
	if sb.outInfo, err = os.Lstat(outDir); err != nil {
		return sb, err
	}
	nsPath, err := l.cfg.NetNS.Path(gen)
	if err != nil {
		return sb, fmt.Errorf("isolated kata: child netns path: %w", err)
	}
	// Write-ahead: C may exist from here on, so a vanished path is never taken as
	// proof that it was never created.
	if err := l.writeNetNSState(netnsRecord{Generation: gen, NSPath: nsPath, State: NetNSAllocated}); err != nil {
		return sb, err
	}
	ns, err := l.cfg.NetNS.Create(gen)
	if err != nil {
		return sb, fmt.Errorf("isolated kata: child netns: %w", err)
	}
	l.mu.Lock()
	sb.ns = ns
	l.mu.Unlock()
	// Kata does not carry the container's "ro" over to its virtiofs share, so the sandbox only
	// ever gets a mount that is read-only already. Verify proves that it still is in virtiofsd.
	gatePath, err := l.cfg.NetNS.BindGate(gen, l.cfg.GateHostPath)
	if err != nil {
		return sb, fmt.Errorf("isolated kata: read-only gate: %w", err)
	}
	// The listener must be bound before anything runs in C.
	channelEnv, err := sb.bindChannel(ctx)
	if err != nil {
		return sb, err
	}
	args := append([]string{GateGuestPath, "-timeout", l.cfg.GateTimeout.String(), "--"}, st.Argv...)
	task, err := l.cfg.Runtime.Start(ctx, TaskSpec{
		ID: ContainerID(gen), Image: st.Image, RuntimeHandler: RuntimeHandler, NetNSPath: ns.Path(),
		GateHostPath: gatePath, OutputHostDir: outDir,
		Args: args, Env: append([]string{tokenEnv + "=" + token}, channelEnv...),
		Labels: map[string]string{
			LabelIsolated: "true", LabelMemberJob: memberJobID, LabelAttempt: fmt.Sprint(st.Attempt),
			LabelStep: st.Name, LabelGeneration: gen,
		},
	})
	if err != nil {
		return sb, errors.Join(fmt.Errorf("isolated kata: start sandbox: %w", err), sb.revokeChannel(ctx, "launch failed"))
	}
	sb.task = task
	sb.report, sb.reportErr = readReport(ctx, task.Stdout(), l.cfg.ReportTimeout)
	if sb.reportErr != nil {
		// Never leave a gate that did not report running or its pipes open.
		if err := sb.abort(ctx); err != nil {
			sb.reportErr = errors.Join(sb.reportErr, fmt.Errorf("kill: %w", err))
		}
	}
	return sb, nil
}

func readReport(ctx context.Context, r io.Reader, timeout time.Duration) (string, error) {
	type res struct {
		s   string
		err error
	}
	ch := make(chan res, 1)
	br := bufio.NewReader(r)
	go func() {
		s, err := isogate.ReadFramedReport(br)
		ch <- res{s, err}
		if err == nil {
			// Keep draining so workload output never blocks the shim on a full pipe.
			// Ends when the pipes are closed.
			_, _ = io.Copy(io.Discard, br)
		}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case v := <-ch:
		return v.s, v.err
	case <-t.C:
		return "", errors.New("isolated kata: no guest report in time")
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Sandbox is one launched step sandbox.
type Sandbox struct {
	l                *Launcher
	memberJobID, gen string
	step             Step
	scratch          string
	outInfo          os.FileInfo // the output dir as Launch created it
	ns               ChildNS
	task             Task
	report           string
	reportErr        error

	mu      sync.Mutex
	procs   []isolatedteardown.ProcRef
	revoked bool // the release and report pipes are closed
	// verified is set only by a Verify that passed; Release refuses without it.
	verified bool
	channel  InferenceChannel
}

// revoke closes the task's pipes (gate EOF = abort if not released).
func (s *Sandbox) revoke() error {
	var err error
	if s.task != nil {
		err = s.task.Close()
	}
	s.mu.Lock()
	s.revoked = err == nil
	s.mu.Unlock()
	return err
}

func (s *Sandbox) isRevoked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked
}

// abort kills the task and closes its pipes, even if ctx is already done.
func (s *Sandbox) abort(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return s.Kill(ctx)
}

// Evidence is the ProtoJSON IsolationEvidence entry.
type Evidence struct {
	JobID              string    `json:"job_id"`
	Attempt            int       `json:"attempt"`
	Step               string    `json:"step"`
	SandboxGeneration  string    `json:"sandbox_generation"`
	RequestedProfile   int32     `json:"requested_profile"`
	ActualRuntime      string    `json:"actual_runtime"`
	ActualVMM          string    `json:"actual_vmm,omitempty"`
	ConfiguredVMM      string    `json:"configured_vmm,omitempty"`
	KVMVMActive        bool      `json:"kvm_vm_active"`
	KVMVCPUActive      bool      `json:"kvm_vcpu_active"`
	KernelIdentity     string    `json:"kernel_identity,omitempty"`
	GuestInterfaces    *strValue `json:"guest_interfaces,omitempty"`
	GuestRoutes        *strValue `json:"guest_routes,omitempty"`
	ChannelMode        string    `json:"channel_mode"`
	EnforcedEndpoint   string    `json:"enforced_inference_endpoint,omitempty"`
	ResolvedImage      string    `json:"resolved_image_digest,omitempty"`
	VerificationResult string    `json:"verification_result"`
}

type strValue struct {
	Values []string `json:"values"`
}

const (
	resultPassed = "ISOLATION_VERIFICATION_RESULT_PASSED"
	resultFailed = "ISOLATION_VERIFICATION_RESULT_FAILED"
	channelNone  = "ISOLATION_CHANNEL_MODE_NONE"
	channelOne   = "ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT"
)

// Verify runs the live host+guest verifier and returns the evidence entry.
func (s *Sandbox) Verify(ctx context.Context) (evidence, hypervisor string, err error) {
	ev := Evidence{
		JobID: s.memberJobID, Attempt: s.step.Attempt, Step: s.step.Name, SandboxGeneration: s.gen,
		RequestedProfile: s.step.Profile, ActualRuntime: "kata", ConfiguredVMM: s.l.cfg.ConfiguredVMM,
		ChannelMode: channelNone, VerificationResult: resultFailed,
	}
	res, verr := s.verify(ctx)
	if verr == nil {
		// Unknown or malformed digest fails closed: it can never qualify the attempt.
		if d := s.task.ResolvedImageDigest(); domain.ValidOCIDigest(d) {
			ev.ResolvedImage = d
		} else {
			verr = fmt.Errorf("%w: sandbox reports %q", domain.ErrImageDigestUnverified, d)
		}
	}
	if verr == nil && s.inferencePort() != 0 {
		// Bound here, before the caller can commit the release fence.
		if verr = s.bindLiveTarget(res.GuestCID, res.VMMProc); verr == nil {
			ev.ChannelMode, ev.EnforcedEndpoint = channelOne, s.step.InferenceEndpoint
		}
	}
	if verr == nil {
		ev.ActualVMM = res.VMM
		ev.KVMVMActive, ev.KVMVCPUActive = true, true
		ev.KernelIdentity = res.GuestKernel
		g, _ := isolatedverify.ParseGuestReport(s.report)
		ev.GuestInterfaces = &strValue{Values: nonNil(g.Interfaces)}
		ev.GuestRoutes = &strValue{Values: routes(g)}
		ev.VerificationResult = resultPassed
	}
	b, merr := json.Marshal(ev)
	s.mu.Lock()
	s.verified = verr == nil && merr == nil
	s.mu.Unlock()
	if merr != nil {
		return "", "", merr
	}
	if verr != nil {
		return string(b), "", verr
	}
	return string(b), res.VMM, nil
}

// routes renders the guest's raw /proc/net route lines as "<dst>/<len> dev <iface>".
func routes(g isolatedverify.GuestReport) []string {
	out := []string{}
	for _, l := range g.IPv4Routes {
		if f := strings.Fields(l); len(f) >= 8 {
			out = append(out, f[1]+"/"+f[7]+" dev "+f[0])
		}
	}
	for _, l := range g.IPv6Routes {
		if f := strings.Fields(l); len(f) >= 10 {
			out = append(out, f[0]+"/"+f[1]+" dev "+f[len(f)-1])
		}
	}
	return out
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *Sandbox) verify(ctx context.Context) (isolatedverify.Result, error) {
	if s.reportErr != nil {
		return isolatedverify.Result{}, fmt.Errorf("guest report: %w", s.reportErr)
	}
	if s.task == nil || s.ns == nil {
		return isolatedverify.Result{}, ErrNoSandbox
	}
	res, err := s.observe(ctx)
	if err != nil {
		return isolatedverify.Result{}, err
	}
	if res.VMM != vmmQEMU {
		return isolatedverify.Result{}, fmt.Errorf("%w: observed %q", ErrUnsupportedVMM, res.VMM)
	}
	// Exactly the verified instances are tracked: the channel is bound to this VMM, and
	// teardown must prove these processes gone. Without an identity neither is possible.
	for _, p := range []struct {
		what string
		ref  procident.ProcRef
	}{{"shim", res.Shim}, {"VMM", res.VMMProc}, {"virtiofsd", res.Virtiofsd}} {
		if !p.ref.Valid() {
			return isolatedverify.Result{}, fmt.Errorf("%w: verification returned no %s instance", ErrProcessIdentity, p.what)
		}
		if err := s.sameInstance(p.ref); err != nil {
			return isolatedverify.Result{}, fmt.Errorf("%s: %w", p.what, err)
		}
	}
	s.mu.Lock()
	s.procs = mergeProcs(s.procs, []procident.ProcRef{res.Shim, res.VMMProc, res.Virtiofsd})
	s.mu.Unlock()
	return res, nil
}

// sameInstance requires ref to still be the live process with this pid.
func (s *Sandbox) sameInstance(ref procident.ProcRef) error {
	now, err := s.l.cfg.StartTime(s.l.cfg.ProcRoot, ref.PID)
	if err != nil {
		return fmt.Errorf("%w: pid %d: %w", ErrProcessIdentity, ref.PID, err)
	}
	if now != ref.StartTime {
		return fmt.Errorf("%w: pid %d was reused", ErrProcessIdentity, ref.PID)
	}
	return nil
}

// shimInstance returns the exact instance of the verified shim: its start time is read between
// two verifications of the same pid.
func (s *Sandbox) shimInstance() (procident.ProcRef, error) {
	cfg := s.l.cfg
	o := vsockproof.ShimProcessOptions{ShimPIDFile: s.task.ShimPIDFile(), ExpectedExe: cfg.ShimExe}
	pid, err := cfg.VerifyShim(cfg.ProcRoot, o)
	if err != nil {
		return procident.ProcRef{}, fmt.Errorf("shim: %w", err)
	}
	start, err := cfg.StartTime(cfg.ProcRoot, pid)
	if err != nil {
		return procident.ProcRef{}, fmt.Errorf("%w: shim: %w", ErrProcessIdentity, err)
	}
	o.ShimPID = pid
	if _, err := cfg.VerifyShim(cfg.ProcRoot, o); err != nil {
		return procident.ProcRef{}, fmt.Errorf("shim: %w", err)
	}
	return procident.ProcRef{PID: pid, StartTime: start}, nil
}

func (s *Sandbox) outDir() string { return filepath.Join(s.scratch, isolatedproto.OutputDirName) }

// openOutput opens the generation's output directory, which must still be the one Launch created.
func (s *Sandbox) openOutput() (*os.File, error) {
	f, err := os.Open(s.outDir())
	if err != nil {
		return nil, fmt.Errorf("isolated kata: output dir: %w", err)
	}
	fi, err := f.Stat()
	if err == nil && (s.outInfo == nil || !os.SameFile(fi, s.outInfo)) {
		err = errors.New("isolated kata: the output dir was replaced")
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// observeByHelper verifies the sandbox through cfg.VerifyLive.
func (s *Sandbox) observeByHelper(ctx context.Context) (isolatedverify.Result, error) {
	cfg := s.l.cfg
	inode, err := parseNetNSInode(s.ns.Inode())
	if err != nil {
		return isolatedverify.Result{}, err
	}
	child, err := s.ns.DumpVsock()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	unix, err := s.ns.UnixTable()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	layers, err := cfg.Runtime.RootfsLayers(ctx, ContainerID(s.gen))
	if err != nil {
		return isolatedverify.Result{}, err
	}
	output, err := s.openOutput()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	defer func() { _ = output.Close() }()
	r := isolatedproto.LiveRequest{
		Generation: s.gen, Namespace: cfg.Runtime.Namespace(), ExpectedProfile: isolatedproto.ProfileOffline,
		ExpectedNSInode: inode, ExpectedShimExe: cfg.ShimExe,
		ExpectedExports: exports(cfg.VirtiofsExports, ContainerID(s.gen)),
		ConfiguredVMM:   cfg.ConfiguredVMM, GuestReport: s.report, HostKernel: cfg.HostKernel,
		ChildVsock: child, ChildUnix: unix, Rootfs: layers,
	}
	if port := s.inferencePort(); port != 0 {
		r.ExpectedProfile, r.ExpectedInferencePort, r.ExpectedListenerInode = isolatedproto.ProfileInference, port, s.listenerInode()
	}
	return cfg.VerifyLive(ctx, r, output)
}

// listenerInode is the inode of the listener transferred for this sandbox, 0 if unknown.
func (s *Sandbox) listenerInode() uint64 {
	if c, ok := s.ns.(interface{ ListenerInode() uint64 }); ok {
		return c.ListenerInode()
	}
	return 0
}

func parseNetNSInode(s string) (uint64, error) {
	v, ok := strings.CutPrefix(s, "net:[")
	n, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
	if !ok || err != nil || n == 0 {
		return 0, fmt.Errorf("isolated kata: child netns inode %q is unknown", s)
	}
	return n, nil
}

// observe runs the live host and guest verification.
func (s *Sandbox) observe(ctx context.Context) (isolatedverify.Result, error) {
	cfg := s.l.cfg
	if cfg.VerifyLive != nil {
		return s.observeByHelper(ctx)
	}
	shim, err := s.shimInstance()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	hostNS, err := cfg.NetNS.HostInode()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	global, err := cfg.NetNS.HostVsock()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	child, err := s.ns.DumpVsock()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	unix, err := s.ns.UnixTable()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	layers, err := cfg.Runtime.RootfsLayers(ctx, ContainerID(s.gen))
	if err != nil {
		return isolatedverify.Result{}, err
	}
	output, err := s.openOutput()
	if err != nil {
		return isolatedverify.Result{}, err
	}
	defer func() { _ = output.Close() }()
	opts := isolatedverify.MountProofs(ContainerID(s.gen), layers, cfg.GateHostPath, s.outDir())
	opts.ChildUnixTable, opts.SocketDomain, opts.ExportNSPID = unix, vsockproof.PidfdSocketDomain, shim.PID
	expect := isolatedverify.Expect{
		ProcRoot: cfg.ProcRoot, Shim: shim, ChildNetNS: s.ns.Inode(), HostNetNS: hostNS,
		ConfiguredVMM: cfg.ConfiguredVMM, RequiredVMM: vmmQEMU,
		VirtiofsExports: exports(cfg.VirtiofsExports, ContainerID(s.gen)),
		VirtiofsOpts:    opts,
		GuestReport:     s.report, HostKernel: cfg.HostKernel, ChannelMode: "NONE",
		HostListeners:     child,
		GlobalVsockInodes: vsockproof.InodeSet(global), ChildVsockInodes: vsockproof.InodeSet(child),
	}
	if port := s.inferencePort(); port != 0 {
		childMode, nsMode, g2h, err := cfg.Sysctls.Read()
		if err != nil {
			return isolatedverify.Result{}, fmt.Errorf("host vsock sysctls: %w", err)
		}
		expect.InferenceProfile, expect.InferencePort, expect.ChannelMode = true, port, "SINGLE_ENDPOINT"
		expect.ListenerInode = s.listenerInode()
		expect.HostSysctls = &isolatedverify.VsockSysctls{ChildNSMode: childMode, NSMode: nsMode, G2HFallback: g2h}
	}
	return cfg.Verify(expect)
}

// Procs returns the observed shim, VMM and virtiofsd processes.
func (s *Sandbox) Procs() []isolatedteardown.ProcRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]isolatedteardown.ProcRef(nil), s.procs...)
}

// Release writes the release line to the gate's stdin. It refuses a sandbox whose last Verify
// did not pass.
func (s *Sandbox) Release(_ context.Context, token string) error {
	if s.task == nil {
		return ErrNoSandbox
	}
	s.mu.Lock()
	verified := s.verified
	s.mu.Unlock()
	if !verified {
		return ErrNotVerified
	}
	_, err := io.WriteString(s.task.Stdin(), isogate.ReleaseLine(token))
	return err
}

// Wait waits for the workload; a non-zero exit is an error. The pipes are closed
// on return; if the wait itself fails (timeout) the task is killed.
func (s *Sandbox) Wait(ctx context.Context) error {
	if s.task == nil {
		return ErrNoSandbox
	}
	code, err := s.task.Wait(ctx)
	if err != nil {
		return errors.Join(err, s.abort(ctx))
	}
	cerr := s.revokeChannel(ctx, "step exited")
	if err := errors.Join(cerr, s.revoke()); err != nil {
		return fmt.Errorf("isolated kata: close pipes: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("isolated kata: step exited %d", code)
	}
	return nil
}

// Kill revokes the inference channel, closes the release pipe (gate EOF = abort),
// kills the task and closes the pipes.
func (s *Sandbox) Kill(ctx context.Context) error {
	cerr := s.revokeChannel(ctx, "sandbox killed")
	if s.task == nil {
		return cerr
	}
	_ = s.task.Stdin().Close()
	err := s.task.Kill(ctx)
	return errors.Join(cerr, err, s.revoke())
}

// Output archives the step's output dir deterministically into the durable staged
// archive of this generation and returns its SHA-256.
func (s *Sandbox) Output(_ context.Context) (string, error) {
	return s.l.stage(s.memberJobID, s.gen, s.outDir())
}

func exports(f func(string) []string, id string) []string {
	if f == nil {
		return nil
	}
	return f(id)
}
