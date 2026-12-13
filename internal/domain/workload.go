// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// RuntimeKind identifies the container backend for a workload.
type RuntimeKind string

const (
	RuntimeContainerd RuntimeKind = "containerd"
	RuntimePodman     RuntimeKind = "podman"
)

// IsolationMode selects the OCI runtime isolation mode under containerd.
type IsolationMode string

const (
	IsolationRunc IsolationMode = "runc"
	IsolationKata IsolationMode = "kata"
)

// DeviceClass names a schedulable host device category.
type DeviceClass string

const (
	DeviceClassGPU  DeviceClass = "gpu"
	DeviceClassNPU  DeviceClass = "npu"
	DeviceClassRDMA DeviceClass = "rdma"
)

// WorkloadMountType identifies the mount kind inside a WorkloadSpec.
type WorkloadMountType string

const (
	MountBind  WorkloadMountType = "bind"
	MountTmpfs WorkloadMountType = "tmpfs"
	MountDrive WorkloadMountType = "drive"
)

// WorkloadMount describes a bind, tmpfs, or drive mount for a workload container.
type WorkloadMount struct {
	Type      WorkloadMountType
	Source    string
	Target    string
	ReadOnly  bool
	SizeBytes int64
}

// WorkloadDevice maps a host device into a workload container.
type WorkloadDevice struct {
	HostPath      string
	ContainerPath string
	Permissions   string
	GID           uint32
	Shared        bool
}

// ResourceLimits enforces declared resource claims on a workload container.
// MemoryBytes is always enforced with swap disabled (swap = 0).
type ResourceLimits struct {
	MemoryBytes      int64
	CPUQuota         int64
	CPUPeriod        uint64
	CPUWeight        uint64
	MemlockUnlimited bool
}

// NetworkMode controls how a workload container attaches to networking.
type NetworkMode string

const (
	NetworkDefault NetworkMode = ""
	NetworkHost    NetworkMode = "host"
	NetworkNone    NetworkMode = "none"
	NetworkNetNS   NetworkMode = "netns"
)

// NetworkSpec configures workload container networking.
type NetworkSpec struct {
	Mode           NetworkMode
	NetNSPath      string
	Publish        []string
	ResolvConfPath string
}

// WorkloadSpec describes a single run-to-completion or long-running containerized workload.
type WorkloadSpec struct {
	ID                   string
	Name                 string
	Hostname             string
	Runtime              RuntimeKind
	Isolation            IsolationMode
	Image                string
	RequireDigest        bool
	Command              []string
	Env                  []string
	WorkDir              string
	User                 string
	Mounts               []WorkloadMount
	Resources            ResourceLimits
	Devices              []WorkloadDevice
	DeviceClasses        []DeviceClass
	RequiredCapabilities []string
	Network              NetworkSpec
	LogPath              string
	StatusPath           string
	Stdout               io.Writer
	Stderr               io.Writer
	Labels               map[string]string
	StopSignal           int
	StopTimeout          time.Duration
	RunToCompletion      bool
	Detached             bool
}

// ValidateDigestRef requires an image reference pinned by sha256 digest.
func ValidateDigestRef(image string) error {
	idx := strings.LastIndex(image, "@sha256:")
	if idx <= 0 {
		return fmt.Errorf("image %q must be pinned by @sha256 digest: %w", image, ErrValidation)
	}
	digest := image[idx+len("@sha256:"):]
	if len(digest) != 64 {
		return fmt.Errorf("image %q has invalid sha256 digest length: %w", image, ErrValidation)
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return fmt.Errorf("image %q has non-hex sha256 digest: %w", image, ErrValidation)
		}
	}
	return nil
}

func validWorkloadID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return id[0] != '.' && id != ".."
}

// Validate checks a WorkloadSpec for structural validity and runtime/isolation invariants.
func (s WorkloadSpec) Validate() error {
	if !validWorkloadID(s.ID) {
		return fmt.Errorf("invalid workload id %q: %w", s.ID, ErrValidation)
	}
	if strings.TrimSpace(s.Image) == "" {
		return fmt.Errorf("workload image is required: %w", ErrValidation)
	}
	if s.RequireDigest {
		if err := ValidateDigestRef(s.Image); err != nil {
			return err
		}
	}
	switch s.Runtime {
	case "", RuntimeContainerd, RuntimePodman:
	default:
		return fmt.Errorf("unsupported runtime %q: %w", s.Runtime, ErrValidation)
	}
	switch s.Isolation {
	case "", IsolationRunc, IsolationKata:
	default:
		return fmt.Errorf("unsupported isolation mode %q: %w", s.Isolation, ErrValidation)
	}
	if s.Resources.MemoryBytes < 0 {
		return fmt.Errorf("memory limit cannot be negative: %w", ErrValidation)
	}
	if s.Resources.CPUQuota < 0 {
		return fmt.Errorf("cpu quota cannot be negative: %w", ErrValidation)
	}
	if s.Resources.CPUWeight > 10000 {
		return fmt.Errorf("cpu weight %d exceeds 10000: %w", s.Resources.CPUWeight, ErrValidation)
	}
	if s.Isolation == IsolationKata {
		if s.Runtime == RuntimePodman {
			return fmt.Errorf("kata isolation is only supported on containerd: %w", ErrValidation)
		}
		for _, cls := range s.DeviceClasses {
			switch cls {
			case DeviceClassGPU, DeviceClassNPU, DeviceClassRDMA:
				return fmt.Errorf("kata isolation does not allow device class %q: %w", cls, ErrValidation)
			}
		}
		for _, dev := range s.Devices {
			if IsCDIDevice(dev.HostPath) {
				return fmt.Errorf("kata isolation does not support CDI device %q: %w", dev.HostPath, ErrValidation)
			}
			if dev.Shared {
				return fmt.Errorf("kata isolation does not allow shared device %q: %w", dev.HostPath, ErrValidation)
			}
		}
	}
	for _, m := range s.Mounts {
		if !strings.HasPrefix(m.Target, "/") {
			return fmt.Errorf("mount target %q must be absolute: %w", m.Target, ErrValidation)
		}
		switch m.Type {
		case MountBind, MountDrive:
			if m.Source == "" {
				return fmt.Errorf("%s mount to %q requires source: %w", m.Type, m.Target, ErrValidation)
			}
		case MountTmpfs:
			if m.SizeBytes <= 0 {
				return fmt.Errorf("tmpfs mount to %q requires positive size_bytes: %w", m.Target, ErrValidation)
			}
		default:
			return fmt.Errorf("unsupported mount type %q: %w", m.Type, ErrValidation)
		}
	}
	switch s.Network.Mode {
	case NetworkDefault, NetworkHost, NetworkNone:
	case NetworkNetNS:
		if s.Network.NetNSPath == "" {
			return fmt.Errorf("netns network mode requires netns path: %w", ErrValidation)
		}
	default:
		return fmt.Errorf("unsupported network mode %q: %w", s.Network.Mode, ErrValidation)
	}
	return nil
}

// ExitRecord persists the terminal outcome of a workload process.
type ExitRecord struct {
	ExitCode   int       `json:"exit_code"`
	OOMKilled  bool      `json:"oom_killed,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Error      string    `json:"error,omitempty"`
}

// WriteExitRecord atomically persists an ExitRecord as JSON at path.
func WriteExitRecord(path string, rec ExitRecord) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create exit record dir: %w", err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal exit record: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".exit-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp exit record: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp exit record: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp exit record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp exit record: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename exit record: %w", err)
	}
	return nil
}

// ReadExitRecord reads a persisted ExitRecord JSON file from path.
func ReadExitRecord(path string) (ExitRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ExitRecord{}, err
	}
	var rec ExitRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return ExitRecord{}, fmt.Errorf("parse exit record %s: %w", path, err)
	}
	return rec, nil
}

// WorkloadState represents the observed runtime state of a workload.
type WorkloadState string

const (
	WorkloadCreated WorkloadState = "created"
	WorkloadRunning WorkloadState = "running"
	WorkloadExited  WorkloadState = "exited"
	WorkloadStopped WorkloadState = "stopped"
	WorkloadUnknown WorkloadState = "unknown"
)

// WorkloadStatus summarizes the current state of a workload container.
type WorkloadStatus struct {
	ID      string
	Runtime RuntimeKind
	State   WorkloadState
	PID     int
	Exit    *ExitRecord
	Labels  map[string]string
}

// WorkloadHandle controls a running workload started by WorkloadRuntime.Run.
type WorkloadHandle interface {
	ID() string
	Wait(ctx context.Context) (ExitRecord, error)
	Kill(ctx context.Context, sig syscall.Signal) error
	Stop(ctx context.Context, timeout time.Duration) error
}

// WorkloadRuntime is the unified container runtime port implemented by containerd and Podman adapters.
type WorkloadRuntime interface {
	Kind() RuntimeKind
	Run(ctx context.Context, spec WorkloadSpec) (WorkloadHandle, error)
	Status(ctx context.Context, id string) (WorkloadStatus, error)
	Logs(ctx context.Context, id string, tail int, maxBytes int64) ([]byte, error)
	Stop(ctx context.Context, id string, timeout time.Duration) error
	Teardown(ctx context.Context, id string) error
	List(ctx context.Context, labelFilter map[string]string) ([]WorkloadStatus, error)
}

// HostDevice describes a probed device node and optional bus/GUID identity.
type HostDevice struct {
	Path     string
	Class    DeviceClass
	Shared   bool
	IBDev    string
	PCIAddr  string
	NodeGUID string
}

// RDMADeviceSelector identifies an RDMA HCA stably across unstable uverbs indices.
type RDMADeviceSelector struct {
	PCIAddr  string
	NodeGUID string
	IBDev    string
}

func normalizeNodeGUID(guid string) string {
	s := strings.ToLower(strings.TrimSpace(guid))
	s = strings.NewReplacer(":", "", "-", "", " ", "").Replace(s)
	return s
}

func isRDMAEndpoint(d HostDevice) bool {
	return d.IBDev != "" || d.PCIAddr != "" || d.NodeGUID != "" || strings.HasPrefix(filepath.Base(d.Path), "uverbs")
}

// ResolveRDMADevice maps a stable selector (NodeGUID, PCIAddr, or IBDev) to the host's current
// uverbs device without assuming uverbsN index stability across reloads/reboots.
func (h HostInventory) ResolveRDMADevice(sel RDMADeviceSelector) (HostDevice, error) {
	var hcas []HostDevice
	for _, d := range h.Devices[DeviceClassRDMA] {
		if isRDMAEndpoint(d) {
			hcas = append(hcas, d)
		}
	}
	if len(hcas) == 0 {
		return HostDevice{}, fmt.Errorf("no RDMA verbs devices available on host: %w", ErrValidation)
	}

	wantGUID := normalizeNodeGUID(sel.NodeGUID)
	wantPCI := strings.ToLower(strings.TrimSpace(sel.PCIAddr))
	wantIB := strings.TrimSpace(sel.IBDev)

	if wantGUID != "" {
		for _, d := range hcas {
			if normalizeNodeGUID(d.NodeGUID) == wantGUID {
				return d, nil
			}
		}
		return HostDevice{}, fmt.Errorf("no RDMA device matching node_guid %q: %w", sel.NodeGUID, ErrValidation)
	}
	if wantPCI != "" {
		for _, d := range hcas {
			if strings.ToLower(strings.TrimSpace(d.PCIAddr)) == wantPCI {
				return d, nil
			}
		}
		return HostDevice{}, fmt.Errorf("no RDMA device matching pci_addr %q: %w", sel.PCIAddr, ErrValidation)
	}
	if wantIB != "" {
		for _, d := range hcas {
			if d.IBDev == wantIB {
				return d, nil
			}
		}
		return HostDevice{}, fmt.Errorf("no RDMA device matching ibdev %q: %w", sel.IBDev, ErrValidation)
	}
	if len(hcas) == 1 {
		return hcas[0], nil
	}
	return HostDevice{}, fmt.Errorf("multiple RDMA devices (%d) present; specify node_guid, pci_addr, or ibdev: %w", len(hcas), ErrValidation)
}

// HostInventory reports detected device classes, CDI devices, host capabilities, and derived labels.
type HostInventory struct {
	Devices      map[DeviceClass][]HostDevice
	CDIDevices   []string
	Capabilities map[string]bool
	Labels       map[string]string
}

// HasDeviceClass reports whether at least one device of class is available on the host.
func (h HostInventory) HasDeviceClass(class DeviceClass) bool {
	return len(h.Devices[class]) > 0
}

// HasCapability reports whether capability is present on the host.
func (h HostInventory) HasCapability(capName string) bool {
	return h.Capabilities[capName]
}

// ResolveSpec checks required capabilities and expands requested device classes into
// concrete device mappings without implicitly granting any unlisted class (such as npu).
func (h HostInventory) ResolveSpec(spec WorkloadSpec) (WorkloadSpec, error) {
	for _, capName := range spec.RequiredCapabilities {
		if !h.HasCapability(capName) {
			return WorkloadSpec{}, fmt.Errorf("required host capability %q is unavailable: %w", capName, ErrValidation)
		}
	}

	resolved := spec
	seen := make(map[string]bool, len(spec.Devices))
	devices := make([]WorkloadDevice, 0, len(spec.Devices))
	for _, d := range spec.Devices {
		seen[d.HostPath] = true
		devices = append(devices, d)
	}

	for _, cls := range spec.DeviceClasses {
		devs := h.Devices[cls]
		if len(devs) == 0 {
			return WorkloadSpec{}, fmt.Errorf("required device class %q is unavailable: %w", cls, ErrValidation)
		}
		for _, hd := range devs {
			if seen[hd.Path] {
				continue
			}
			seen[hd.Path] = true
			if IsCDIDevice(hd.Path) {
				devices = append(devices, WorkloadDevice{
					HostPath: hd.Path,
					Shared:   hd.Shared,
				})
				continue
			}
			devices = append(devices, WorkloadDevice{
				HostPath:      hd.Path,
				ContainerPath: hd.Path,
				Permissions:   "rwm",
				Shared:        hd.Shared,
			})
		}
	}

	resolved.Devices = devices
	return resolved, nil
}

// InventoryProvider probes host hardware device classes and kernel capabilities.
type InventoryProvider interface {
	Probe(ctx context.Context) (HostInventory, error)
}

// RuntimeRouter dispatches WorkloadRuntime operations to the requested backend and
// resolves host device classes and capabilities through InventoryProvider.
type RuntimeRouter struct {
	runtimes map[RuntimeKind]WorkloadRuntime
	inv      InventoryProvider
}

// NewRuntimeRouter constructs a RuntimeRouter from an optional InventoryProvider and runtimes.
func NewRuntimeRouter(inv InventoryProvider, runtimes ...WorkloadRuntime) *RuntimeRouter {
	m := make(map[RuntimeKind]WorkloadRuntime, len(runtimes))
	for _, rt := range runtimes {
		if rt != nil {
			m[rt.Kind()] = rt
		}
	}
	return &RuntimeRouter{runtimes: m, inv: inv}
}

func (r *RuntimeRouter) adapter(kind RuntimeKind) (WorkloadRuntime, error) {
	if kind == "" {
		kind = RuntimeContainerd
	}
	rt, ok := r.runtimes[kind]
	if !ok {
		return nil, fmt.Errorf("runtime %q is not registered: %w", kind, ErrValidation)
	}
	return rt, nil
}

// Run validates spec, resolves host inventory requirements, and launches the workload on spec.Runtime.
func (r *RuntimeRouter) Run(ctx context.Context, spec WorkloadSpec) (WorkloadHandle, error) {
	if spec.Runtime == "" {
		spec.Runtime = RuntimeContainerd
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	rt, err := r.adapter(spec.Runtime)
	if err != nil {
		return nil, err
	}
	if len(spec.DeviceClasses) > 0 || len(spec.RequiredCapabilities) > 0 {
		if r.inv == nil {
			return nil, fmt.Errorf("host inventory provider is required for device classes or capabilities: %w", ErrValidation)
		}
		inv, err := r.inv.Probe(ctx)
		if err != nil {
			return nil, fmt.Errorf("probe host inventory: %w", err)
		}
		spec, err = inv.ResolveSpec(spec)
		if err != nil {
			return nil, err
		}
	}
	return rt.Run(ctx, spec)
}

// Status returns the workload status from the named runtime.
func (r *RuntimeRouter) Status(ctx context.Context, kind RuntimeKind, id string) (WorkloadStatus, error) {
	rt, err := r.adapter(kind)
	if err != nil {
		return WorkloadStatus{}, err
	}
	return rt.Status(ctx, id)
}

// Logs reads captured logs from the named runtime.
func (r *RuntimeRouter) Logs(ctx context.Context, kind RuntimeKind, id string, tail int, maxBytes int64) ([]byte, error) {
	rt, err := r.adapter(kind)
	if err != nil {
		return nil, err
	}
	return rt.Logs(ctx, id, tail, maxBytes)
}

// Stop stops a workload on the named runtime.
func (r *RuntimeRouter) Stop(ctx context.Context, kind RuntimeKind, id string, timeout time.Duration) error {
	rt, err := r.adapter(kind)
	if err != nil {
		return err
	}
	return rt.Stop(ctx, id, timeout)
}

// Teardown tears down a workload on the named runtime and verifies removal.
func (r *RuntimeRouter) Teardown(ctx context.Context, kind RuntimeKind, id string) error {
	rt, err := r.adapter(kind)
	if err != nil {
		return err
	}
	return rt.Teardown(ctx, id)
}

// List returns workloads on kind, or across all registered runtimes when kind is empty.
func (r *RuntimeRouter) List(ctx context.Context, kind RuntimeKind, labelFilter map[string]string) ([]WorkloadStatus, error) {
	if kind != "" {
		rt, err := r.adapter(kind)
		if err != nil {
			return nil, err
		}
		return rt.List(ctx, labelFilter)
	}
	kinds := make([]string, 0, len(r.runtimes))
	for k := range r.runtimes {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	var all []WorkloadStatus
	for _, k := range kinds {
		items, err := r.runtimes[RuntimeKind(k)].List(ctx, labelFilter)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	return all, nil
}

// ErrWorkloadNotFound is returned when a workload cannot be located by its runtime.
var ErrWorkloadNotFound = errors.New("workload not found")
