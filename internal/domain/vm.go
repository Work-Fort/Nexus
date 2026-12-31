// SPDX-License-Identifier: Apache-2.0

// Package domain defines the core types and port interfaces for Nexus.
// This package has zero dependencies on infrastructure — it defines
// what the system does, not how.
package domain

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	hostShareNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostShareSubpathSegRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

// HostShare configures an operator-allowlisted host path exposed to VMs by name.
// By default mounts are read-only (Writable == false) with nosuid,nodev; setting
// Writable to true opts into read-write sharing across VMs while keeping nosuid,nodev.
type HostShare struct {
	Name          string `json:"name"`
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path"`
	AutoAttach    bool   `json:"auto_attach,omitempty"`
	Writable      bool   `json:"writable,omitempty"`
	// AllowSubpaths lets VMs attach "<name>/<subpath>", a directory below HostPath.
	AllowSubpaths bool `json:"allow_subpaths,omitempty"`
	// SubpathsOnly implies AllowSubpaths and forbids attaching the share's root.
	SubpathsOnly bool `json:"subpaths_only,omitempty"`
	// Restricted marks a share that only callers granted host-share:attach for it
	// may attach once a policy with nexus rules is in force. It can't be combined
	// with AutoAttach.
	Restricted bool `json:"restricted,omitempty"`
}

// ShareMount describes one host share attached to a VM as the VM sees it: the
// entry it was attached as, where it is mounted in the container, and whether
// the VM can write to it. It never carries the host path.
type ShareMount struct {
	Entry         string `json:"entry"`
	ContainerPath string `json:"container_path"`
	Writable      bool   `json:"writable"`
}

// HostShareOffer describes one host share a node offers, as a caller sees it:
// how it is configured and whether that caller may attach it. It never carries
// the host path.
type HostShareOffer struct {
	Name          string `json:"name" doc:"Share name, as VMs attach it"`
	ContainerPath string `json:"container_path" doc:"Where the share is mounted in a VM's container"`
	Writable      bool   `json:"writable" doc:"Whether a VM can write to the host directory (the operator configured read_only: false); otherwise it is read-only"`
	AllowSubpaths bool   `json:"allow_subpaths" doc:"Whether <share>/<subpath>, a directory below the share, may be attached"`
	SubpathsOnly  bool   `json:"subpaths_only" doc:"Whether only <share>/<subpath> may be attached, never the share's root"`
	AutoAttach    bool   `json:"auto_attach" doc:"Whether every VM on this node gets the share"`
	Restricted    bool   `json:"restricted" doc:"Whether attaching the share needs the host-share:attach permission for it"`
	Attachable    bool   `json:"attachable" doc:"Whether the caller may attach the share, or some subpaths of it (see attachable_subpaths). An unrestricted share is attachable by anyone with vm:launch on the VM"`
	// AttachableSubpaths lists the subpaths a scoped grant limits the caller to.
	AttachableSubpaths []string `json:"attachable_subpaths,omitempty" doc:"When a share_scope limits the caller to some subpaths of a restricted share, those subpaths (each attachable as <share>/<subpath>, with everything below it). Empty when the caller may attach the whole share or nothing"`
}

// Select returns the share that entry, "<name>" or "<name>/<subpath>", asks for.
// s is the configured share called <name>. For a subpath the result is named
// after the whole entry and both its paths are extended by the subpath. Select
// only looks at the names: the caller must check what is on the host.
func (s HostShare) Select(entry string) (HostShare, error) {
	_, subpath, isSub := strings.Cut(entry, "/")
	if !isSub {
		if s.SubpathsOnly {
			return HostShare{}, fmt.Errorf("host share %q can only be attached as \"%s/<subpath>\": %w", s.Name, s.Name, ErrValidation)
		}
		return s, nil
	}
	if !s.AllowSubpaths && !s.SubpathsOnly {
		return HostShare{}, fmt.Errorf("host share %q does not allow subpaths, requested %q: %w", s.Name, entry, ErrValidation)
	}
	for _, seg := range strings.Split(subpath, "/") {
		if !hostShareSubpathSegRe.MatchString(seg) {
			return HostShare{}, fmt.Errorf("host share %q: each segment of the subpath must match %s: %w", entry, hostShareSubpathSegRe.String(), ErrValidation)
		}
	}
	sub := s
	sub.Name = entry
	sub.HostPath = filepath.Join(s.HostPath, subpath)
	sub.ContainerPath = filepath.Join(s.ContainerPath, subpath)
	sub.AutoAttach = false
	if err := checkShareContainerPath(sub.Name, sub.ContainerPath); err != nil {
		return HostShare{}, err
	}
	return sub, nil
}

// SplitHostShareEntry splits entry, "<name>" or "<name>/<subpath>", into the
// share name and the subpath's segments, with the same syntax rules as Select
// and ValidateHostShare. It does not look at any configured share.
func SplitHostShareEntry(entry string) (name string, subpath []string, err error) {
	name, rest, isSub := strings.Cut(entry, "/")
	if !hostShareNameRe.MatchString(name) {
		return "", nil, fmt.Errorf("host share entry %q: the name must match %s: %w", entry, hostShareNameRe.String(), ErrValidation)
	}
	if !isSub {
		return name, nil, nil
	}
	subpath = strings.Split(rest, "/")
	for _, seg := range subpath {
		if !hostShareSubpathSegRe.MatchString(seg) {
			return "", nil, fmt.Errorf("host share entry %q: each segment of the subpath must match %s: %w", entry, hostShareSubpathSegRe.String(), ErrValidation)
		}
	}
	return name, subpath, nil
}

// ValidHostShareSubpathSegment reports whether seg is a valid segment of a
// host share subpath.
func ValidHostShareSubpathSegment(seg string) bool {
	return hostShareSubpathSegRe.MatchString(seg)
}

// ValidateHostShare checks that a configured HostShare has a safe name and clean absolute paths.
func ValidateHostShare(s HostShare) error {
	name := strings.TrimSpace(s.Name)
	if !hostShareNameRe.MatchString(name) {
		return fmt.Errorf("host share name %q must match %s: %w", s.Name, hostShareNameRe.String(), ErrValidation)
	}
	if err := validateSharePath("host_path", s.HostPath); err != nil {
		return err
	}
	if err := validateSharePath("container_path", s.ContainerPath); err != nil {
		return err
	}
	if s.SubpathsOnly && s.AutoAttach {
		return fmt.Errorf("host share %q: subpaths_only and auto_attach cannot be combined: %w", name, ErrValidation)
	}
	if s.Restricted && s.AutoAttach {
		return fmt.Errorf("host share %q: restricted and auto_attach cannot be combined: %w", name, ErrValidation)
	}
	return checkShareContainerPath(name, s.ContainerPath)
}

func checkShareContainerPath(name, containerPath string) error {
	cleaned := filepath.Clean(strings.TrimSpace(containerPath))
	switch cleaned {
	case "/", "/etc/resolv.conf", "/nexus-init.sh", "/sys/fs/cgroup":
		return fmt.Errorf("host share %q container_path %q collides with reserved path: %w", name, cleaned, ErrValidation)
	}
	return CheckNotSecretsPath(fmt.Sprintf("host share %q container_path", name), cleaned)
}

func validateSharePath(field, raw string) error {
	p := strings.TrimSpace(raw)
	if p == "" || !filepath.IsAbs(p) {
		return fmt.Errorf("host share %s %q must be an absolute path: %w", field, raw, ErrValidation)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("host share %s %q must not contain '..': %w", field, raw, ErrValidation)
		}
	}
	return nil
}

// VMState represents the lifecycle state of a VM.
type VMState string

const (
	VMStateCreated VMState = "created"
	VMStateRunning VMState = "running"
	VMStateStopped VMState = "stopped"
	// VMStatePaused is only reported, never stored: the store keeps a paused
	// VM as running with Paused set, since its task still exists.
	VMStatePaused VMState = "paused"
)

// RestartPolicy controls when a VM is automatically (re)started.
type RestartPolicy string

const (
	RestartPolicyNone   RestartPolicy = "none"
	RestartPolicyOnBoot RestartPolicy = "on-boot"
	RestartPolicyAlways RestartPolicy = "always"
)

// ValidRestartPolicy returns true if p is a recognized restart policy.
func ValidRestartPolicy(p RestartPolicy) bool {
	return p == RestartPolicyNone || p == RestartPolicyOnBoot || p == RestartPolicyAlways
}

// RestartStrategy controls the timing of automatic restarts.
type RestartStrategy string

const (
	RestartStrategyImmediate RestartStrategy = "immediate"
	RestartStrategyBackoff   RestartStrategy = "backoff"
	RestartStrategyFixed     RestartStrategy = "fixed"
)

// ValidRestartStrategy returns true if s is a recognized restart strategy.
func ValidRestartStrategy(s RestartStrategy) bool {
	return s == RestartStrategyImmediate || s == RestartStrategyBackoff || s == RestartStrategyFixed
}

// Exit reasons recorded on a VM when its main process stops.
const (
	ExitReasonExited  = "exited"  // the main process exited with code 0
	ExitReasonCrashed = "crashed" // the main process exited with a non-zero code
	ExitReasonStopped = "stopped" // the VM was stopped through the API
	// ExitReasonOOMKilled: the kernel's OOM killer ended the main process or,
	// for a Kata VM, its VMM.
	ExitReasonOOMKilled = "oom_killed"
	// ExitReasonRuntimeLost: the VMM, guest agent or shim went away, so how the
	// main process ended is not known.
	ExitReasonRuntimeLost = "runtime_lost"
)

// ExitReasonForCode maps a main-process exit code to exited or crashed.
func ExitReasonForCode(code int) string {
	if code == 0 {
		return ExitReasonExited
	}
	return ExitReasonCrashed
}

// TagDoNotReap marks a persistent VM that the idle / max-duration reaper
// skips. Policy-bound principals may only set it within their persistent
// sub-ceiling (allow_do_not_reap, max_persistent_*).
const TagDoNotReap = "do-not-reap"

// TagReserveMemory opts a VM in to keeping its declared memory reserved while
// it is stopped: with max-kata-shm-ratio set, a stopped Kata VM with this tag
// still counts in the cap, and starting it is exempt from the cap. It does not
// affect reaping (see TagDoNotReap). Policy-bound principals need
// allow_do_not_reap to set it.
const TagReserveMemory = "reserve-memory"

// HasTag reports whether tags contains tag.
func HasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

// VM represents a managed virtual machine / container.
type VM struct {
	ID     string
	NodeID string
	Owner  string
	// RunsAs is the identity that runs inside the VM, empty = not known. That
	// identity may not stop, change or delete the VM.
	RunsAs string
	// Creator is the authenticated identity that created the VM, empty when
	// there was none (the local host, a cluster peer). Only it may mint and
	// revoke the VM's exec tokens; it never changes, also not with the owner.
	Creator string
	Name    string
	Tags    []string
	// Labels are free key=value pairs set at create (see ValidateLabels).
	// Nexus gives them no meaning; they are never used for authorization.
	// AllLabels adds the labels Nexus sets itself.
	Labels map[string]string
	// ProjectID is the opaque ID of the Hive project the VM belongs to, empty
	// for none. It stands beside Owner and does not replace it.
	ProjectID string
	// Endpoints are the network endpoints the VM declares (see
	// ValidateEndpoints).
	Endpoints []VMEndpoint
	// User is the container process's numeric "UID:GID", empty = the image's
	// USER. AdditionalGIDs are supplementary numeric groups.
	User           string
	AdditionalGIDs []uint32
	// AllowRoot opts the VM in to a container that runs as uid 0, with
	// AllowRootReason saying why (audited).
	AllowRoot       bool
	AllowRootReason string
	State           VMState
	Image           string
	Runtime         string
	IP              string
	Gateway         string
	NetNSPath       string
	NetworkID       string
	DNSConfig       *DNSConfig
	RootSize        int64 // bytes, 0 = unlimited
	Cores           int
	MemoryMiB       int // memory limit in MiB, 0 = no limit
	// DeviceClasses are the hardware classes (gpu, npu, rdma) the VM claims,
	// resolved through the host inventory whenever its container is made.
	DeviceClasses   []DeviceClass
	IdleTimeoutSec  int    // 0 = disabled
	MaxDurationSec  int    // 0 = disabled
	StoppedTTLSec   int    // delete this long after stopping; 0 = disabled
	StopGraceSec    int    // seconds between the stop signal and SIGKILL; 0 = DefaultStopGrace
	LastExitCode    *int   // exit code of the main process's last exit, nil = unknown
	ExitReason      string // why the VM last stopped, an ExitReason constant; empty = n/a
	ExitDetail      string // diagnostic detail on ExitReason, see CleanExitDetail; often empty
	Shell           string // default shell for console, empty = /bin/sh
	RestartPolicy   RestartPolicy
	RestartStrategy RestartStrategy
	Init            bool   // whether init injection is enabled
	TemplateID      string // reference to provisioning template
	ScriptOverride  string // per-VM script override, empty = use template
	// NestedContainers lets the VM run containers of its own. Kata only.
	NestedContainers bool
	Env              map[string]string // user-settable environment variables
	Shares           []string          // allowlisted host shares attached to this VM: "<share>" or "<share>/<subpath>"
	// DrainDeadline is set while a stop is in progress: the stop signal was
	// sent and the VM is killed at this time if it has not exited.
	DrainDeadline *time.Time
	// StopHold keeps the VM stopped, whatever its restart policy, until it is
	// started explicitly. Every explicit stop sets it.
	StopHold bool
	// Held keeps the VM as it is: nothing starts or resumes it (no restart
	// policy, health restart, reaper or API start) until the hold is
	// released explicitly. Set by hold and interrupt.
	Held bool
	// HoldGeneration counts the VM's holds: each new hold increments it, and a
	// release must name the current one. It survives the release.
	HoldGeneration int64
	// HoldID and HoldReason are the caller's opaque hold id and reason, and
	// HeldBy the principal that set the hold; cleared on release.
	HoldID     string
	HoldReason string
	HeldBy     string
	// Paused is set while the VM's processes are frozen; the VM keeps its
	// memory and state. Only meaningful while State is running.
	Paused bool
	// HealthCheck is the VM's health check, nil = none.
	HealthCheck *HealthCheck
	Health      HealthStatus
	// RestartMaxTries limits the tries in a row to restart the VM after its main
	// process exited, under restart policy always; 0 = no limit.
	RestartMaxTries int
	RestartTries    int  // tries so far; only counted with a limit
	RestartGaveUp   bool // the limit was reached; cleared by an explicit start
	// SecretsExpected is set while the VM was last given secret files (stored;
	// the files never are).
	SecretsExpected bool
	// Secrets are the VM's secret files in the daemon's memory, without their
	// content. Filled in for callers, never stored.
	Secrets []SecretInfo
	// SecretsMissing is set when SecretsExpected is but the daemon holds no
	// secret files for the VM. Filled in for callers, never stored.
	SecretsMissing bool
	CreatedAt      time.Time
	StartedAt      *time.Time
	StoppedAt      *time.Time
}

// ValidateRunsAs checks a VM's runs_as setting: an identity name, or empty.
func ValidateRunsAs(id string) error {
	if id == "" {
		return nil
	}
	if strings.TrimSpace(id) != id || len(id) > 253 || strings.ContainsFunc(id, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return fmt.Errorf("runs_as must be an identity name without spaces or control characters, at most 253 characters: %w", ErrValidation)
	}
	return nil
}

// DefaultStopGrace is how long a VM has to exit after its stop signal when
// neither the VM nor the stop request says otherwise.
const DefaultStopGrace = 10 * time.Second

// MaxStopGraceSec is the longest stop grace period, in seconds.
const MaxStopGraceSec = 3600

// ValidateStopGraceSec checks a VM's stop_grace_sec setting; 0 means default.
func ValidateStopGraceSec(sec int) error {
	if sec < 0 || sec > MaxStopGraceSec {
		return fmt.Errorf("stop_grace_sec must be between 0 and %d: %w", MaxStopGraceSec, ErrValidation)
	}
	return nil
}

// StopGrace is the VM's configured grace period.
func (vm *VM) StopGrace() time.Duration {
	if vm.StopGraceSec > 0 {
		return time.Duration(vm.StopGraceSec) * time.Second
	}
	return DefaultStopGrace
}

// Draining reports whether the VM was told to stop and has not exited yet.
func (vm *VM) Draining() bool {
	return vm.State == VMStateRunning && vm.DrainDeadline != nil
}

// CreateVMParams holds parameters for creating a new VM.
type CreateVMParams struct {
	Owner            string
	RunsAs           string // identity that runs inside the VM; empty = not known
	Name             string
	Tags             []string
	Labels           map[string]string // free key=value labels, see ValidateLabels
	ProjectID        string            // Hive project ID, beside Owner; empty = none
	Endpoints        []VMEndpoint      // declared endpoints, see ValidateEndpoints
	User             string            // numeric "UID:GID", empty = the image's USER
	AdditionalGIDs   []uint32          // supplementary numeric GIDs
	AllowRoot        bool              // allow a container that runs as uid 0
	AllowRootReason  string            // why; required with AllowRoot
	Image            string
	Runtime          string
	NetworkID        string
	DNSConfig        *DNSConfig
	RootSize         int64 // bytes, 0 = unlimited
	Cores            int
	MemoryMiB        int           // memory limit in MiB, 0 = no limit
	DeviceClasses    []DeviceClass // hardware classes the VM claims (gpu, npu, rdma)
	IdleTimeoutSec   int
	MaxDurationSec   int
	StoppedTTLSec    int    // delete this long after stopping; 0 = default
	StopGraceSec     int    // seconds between the stop signal and SIGKILL; 0 = DefaultStopGrace
	Shell            string // default shell for console, empty = /bin/sh
	RestartPolicy    RestartPolicy
	RestartStrategy  RestartStrategy
	RestartMaxTries  int               // limit on restarts in a row after an exit; 0 = none
	HealthCheck      *HealthCheck      // optional
	Init             bool              // opt-in init injection
	NestedContainers bool              // let the VM run containers of its own; Kata only
	TemplateName     string            // optional explicit template, empty = auto-detect
	Env              map[string]string // user-settable environment variables
	Shares           []string          // allowlisted host shares to attach: "<share>" or "<share>/<subpath>"
	// Principal is the agent the VM is created for; it becomes the lessee of
	// the VM's remote device leases and is sent to the authorizer.
	Principal string
	// RemoteDevices are leased to the VM as it is created; their endpoints
	// are injected as NEXUS_DEVICE_<KIND>.
	RemoteDevices []RemoteDeviceSelector
	// SecretFiles are delivered to the VM's first run at SecretsMountPath and
	// held in the daemon's memory only.
	SecretFiles []SecretFile
	// SecretFilesOnRestart says whether automatic restarts keep the secret
	// files; empty = SecretsDrop.
	SecretFilesOnRestart SecretsOnRestart
}

// ExecResult holds the output of a command executed inside a VM.
type ExecResult struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// VMFilter constrains VM list queries.
type VMFilter struct {
	NodeID   string   // owning cluster node id
	Tags     []string // tags to match
	TagMatch string   // "all" (default, AND) or "any" (OR)
}

// Sentinel errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrInvalidState  = errors.New("invalid state transition")
	ErrValidation    = errors.New("validation error")
	ErrForbidden     = errors.New("forbidden")
	ErrUnavailable   = errors.New("service unavailable")

	// ErrInsufficientCapacity means the host lacks the memory headroom (host
	// RAM or /dev/shm) to start a VM right now; retrying later may succeed.
	ErrInsufficientCapacity = errors.New("insufficient capacity")

	// ErrShareSubpathNotFound means the host directory of a share's subpath
	// does not exist. It is an ErrValidation and has the same text.
	ErrShareSubpathNotFound = fmt.Errorf("%w", ErrValidation)

	// ErrShareNotPermitted means the caller may not attach a restricted host
	// share. It is an ErrForbidden and has the same text.
	ErrShareNotPermitted = fmt.Errorf("%w", ErrForbidden)

	// ErrExecFailed means a command could not be run in a VM, as opposed to
	// one that ran and exited non-zero. The wrapped error says why.
	ErrExecFailed = errors.New("exec failed")

	// ErrRuntimeFailed means the container runtime failed to create, start or
	// recreate a VM's container. The wrapped error carries the runtime's own
	// message, so callers can see why.
	ErrRuntimeFailed = errors.New("runtime failed")

	// ErrStorageFailed means a drive's storage could not be changed, for
	// example its volume not removed. The wrapped error carries the
	// underlying cause, so callers can see why.
	ErrStorageFailed = errors.New("storage failed")
)
