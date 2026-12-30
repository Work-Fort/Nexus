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
	"strconv"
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

// CloudRuntimePrefix prefixes the runtime kind of a cloud pool: a pool named
// "burst" is addressed as RuntimeKind("cloud:burst").
const CloudRuntimePrefix = "cloud:"

// CloudRuntimeKind returns the runtime kind that addresses the cloud pool named pool.
func CloudRuntimeKind(pool string) RuntimeKind {
	return RuntimeKind(CloudRuntimePrefix + pool)
}

// IsCloud reports whether k addresses a cloud pool ("cloud:<pool>").
// It does not check the pool name; see ValidateCloudPoolName.
func (k RuntimeKind) IsCloud() bool {
	return strings.HasPrefix(string(k), CloudRuntimePrefix)
}

// CloudPool returns the pool name of a cloud runtime kind, or "" for a local kind.
func (k RuntimeKind) CloudPool() string {
	if !k.IsCloud() {
		return ""
	}
	return strings.TrimPrefix(string(k), CloudRuntimePrefix)
}

// IsLocal reports whether k is a local container runtime handled on this host
// (containerd, the default, or Podman).
func (k RuntimeKind) IsLocal() bool {
	switch k {
	case "", RuntimeContainerd, RuntimePodman:
		return true
	}
	return false
}

// ValidateCloudPoolName checks a cloud pool name: 1 to 32 characters of [a-z0-9-].
func ValidateCloudPoolName(name string) error {
	if name == "" || len(name) > 32 {
		return fmt.Errorf("cloud pool name %q must be 1 to 32 characters: %w", name, ErrValidation)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return fmt.Errorf("cloud pool name %q may contain only [a-z0-9-]: %w", name, ErrValidation)
		}
	}
	return nil
}

// Architecture names a CPU architecture a cloud workload runs on.
const (
	ArchAMD64 = "amd64"
	ArchARM64 = "arm64"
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
	// DeviceClassHost is any other host device node. It is a policy class
	// only: the scheduler never places by it.
	DeviceClassHost DeviceClass = "device"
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

// IsHostNetNSPath reports whether a netns path names the host (init or daemon)
// network namespace: empty, /proc/1/ns/net, /proc/self/ns/net,
// /proc/thread-self/ns/net, /proc/<1|self|daemon pid>/task/<tid>/ns/net, or any
// other path (a bind mount, another process's ns/net link) whose namespace
// identity equals the init or daemon namespace. Joining it is the same as host
// networking. A path whose namespace cannot be read is not reported as host.
func IsHostNetNSPath(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return true
	}
	c := filepath.Clean(p)
	switch c {
	case "/proc/1/ns/net", "/proc/self/ns/net", "/proc/thread-self/ns/net",
		"/proc/" + strconv.Itoa(os.Getpid()) + "/ns/net":
		return true
	}
	if parts := strings.Split(strings.TrimPrefix(c, "/"), "/"); len(parts) == 6 && parts[0] == "proc" && parts[2] == "task" && parts[4] == "ns" && parts[5] == "net" {
		switch parts[1] {
		case "1", "self", strconv.Itoa(os.Getpid()):
			return true
		}
	}
	id, err := netNSIdentity(c)
	if err != nil {
		return false
	}
	for _, host := range []string{"/proc/1/ns/net", "/proc/self/ns/net"} {
		if hid, err := netNSIdentity(host); err == nil && hid == id {
			return true
		}
	}
	return false
}

// netNSIdent identifies a network namespace by the device and inode of its
// nsfs file.
type netNSIdent struct{ dev, ino uint64 }

// netNSIdentity stats a netns path; a variable so tests never depend on the
// host's namespaces.
var netNSIdentity = func(path string) (netNSIdent, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return netNSIdent{}, err
	}
	return netNSIdent{dev: uint64(st.Dev), ino: st.Ino}, nil //nolint:unconvert // Dev width differs by arch
}

// UsesHostNetwork reports whether the workload shares the host network namespace:
// network mode host, or netns mode joining the host namespace (IsHostNetNSPath).
func (n NetworkSpec) UsesHostNetwork() bool {
	switch n.Mode {
	case NetworkHost:
		return true
	case NetworkNetNS:
		return IsHostNetNSPath(n.NetNSPath)
	}
	return false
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

	// The fields below are used by cloud runtimes. Local runtimes ignore
	// them, except that they refuse a non-empty SecretRefs and a non-nil Init.

	// Timeout is enforced by the runtime itself; required for cloud kinds.
	Timeout time.Duration
	// CPUMilli is the whole-task CPU request in thousandths of a CPU.
	CPUMilli int64
	// GPUs is the number of GPUs requested.
	GPUs int
	// DiskBytes is the ephemeral disk requested.
	DiskBytes int64
	// Architecture is ArchAMD64 (the default when empty) or ArchARM64.
	Architecture string
	// SecretRefs maps an environment variable name to a provider secret reference.
	SecretRefs map[string]string
	// Init is an optional container run to completion before the main one,
	// sharing a volume with it.
	Init *WorkloadInit
}

// WorkloadInit is a container run to completion before a workload's main
// container, sharing a volume mounted at SharedPath in both.
type WorkloadInit struct {
	Image string
	// Command replaces the image's CMD; the image's ENTRYPOINT stays, so it
	// holds arguments when the image has one.
	Command    []string
	Env        []string
	SharedPath string
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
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
	switch {
	case s.Runtime.IsLocal():
	case s.Runtime.IsCloud():
		if err := ValidateCloudPoolName(s.Runtime.CloudPool()); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported runtime %q: %w", s.Runtime, ErrValidation)
	}
	if err := s.validateCloudFields(); err != nil {
		return err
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
	if s.Runtime.IsCloud() {
		return s.validateCloudKind()
	}
	return nil
}

// validateCloudFields checks the fields added for cloud runtimes, for every kind.
// Local kinds refuse SecretRefs and Init; they ignore the other fields.
func (s WorkloadSpec) validateCloudFields() error {
	if s.Timeout < 0 {
		return fmt.Errorf("timeout cannot be negative: %w", ErrValidation)
	}
	if s.CPUMilli < 0 {
		return fmt.Errorf("cpu request cannot be negative: %w", ErrValidation)
	}
	if s.GPUs < 0 {
		return fmt.Errorf("gpu count cannot be negative: %w", ErrValidation)
	}
	if s.DiskBytes < 0 {
		return fmt.Errorf("disk request cannot be negative: %w", ErrValidation)
	}
	switch s.Architecture {
	case "", ArchAMD64, ArchARM64:
	default:
		return fmt.Errorf("unsupported architecture %q (want %s or %s): %w", s.Architecture, ArchAMD64, ArchARM64, ErrValidation)
	}
	if !s.Runtime.IsCloud() {
		if len(s.SecretRefs) > 0 {
			return fmt.Errorf("runtime %q does not support secret references: %w", s.runtimeName(), ErrValidation)
		}
		if s.Init != nil {
			return fmt.Errorf("runtime %q does not support an init container: %w", s.runtimeName(), ErrValidation)
		}
		return nil
	}
	for name, ref := range s.SecretRefs {
		if !validEnvName(name) {
			return fmt.Errorf("secret reference env name %q is invalid: %w", name, ErrValidation)
		}
		if strings.TrimSpace(ref) == "" {
			return fmt.Errorf("secret reference for %q is empty: %w", name, ErrValidation)
		}
	}
	if s.Init != nil {
		if strings.TrimSpace(s.Init.Image) == "" {
			return fmt.Errorf("init container image is required: %w", ErrValidation)
		}
		if !strings.HasPrefix(s.Init.SharedPath, "/") || filepath.Clean(s.Init.SharedPath) == "/" {
			return fmt.Errorf("init container shared path %q must be an absolute path below /: %w", s.Init.SharedPath, ErrValidation)
		}
	}
	return nil
}

func (s WorkloadSpec) runtimeName() RuntimeKind {
	if s.Runtime == "" {
		return RuntimeContainerd
	}
	return s.Runtime
}

// validateCloudKind refuses what a cloud task cannot honour.
func (s WorkloadSpec) validateCloudKind() error {
	if s.Timeout <= 0 {
		return fmt.Errorf("cloud runtime %q requires a positive timeout: %w", s.Runtime, ErrValidation)
	}
	if s.Isolation != "" {
		return fmt.Errorf("cloud runtime %q does not take an isolation mode: %w", s.Runtime, ErrValidation)
	}
	for _, m := range s.Mounts {
		if m.Type == MountBind || m.Type == MountDrive {
			return fmt.Errorf("cloud runtime %q does not allow %s mount to %q: %w", s.Runtime, m.Type, m.Target, ErrValidation)
		}
	}
	if len(s.Devices) > 0 {
		return fmt.Errorf("cloud runtime %q does not allow host devices: %w", s.Runtime, ErrValidation)
	}
	switch s.Network.Mode {
	case NetworkHost, NetworkNetNS:
		return fmt.Errorf("cloud runtime %q does not allow network mode %q: %w", s.Runtime, s.Network.Mode, ErrValidation)
	}
	if len(s.RequiredCapabilities) > 0 {
		return fmt.Errorf("cloud runtime %q does not allow required host capabilities: %w", s.Runtime, ErrValidation)
	}
	for _, cls := range s.DeviceClasses {
		if cls != DeviceClassGPU {
			return fmt.Errorf("cloud runtime %q does not allow device class %q: %w", s.Runtime, cls, ErrValidation)
		}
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
	// Reason is a short machine-readable cause beside the free-text Error
	// (for example ExitReasonCloudCapacity). Empty for an ordinary exit.
	Reason string `json:"reason,omitempty"`
}

// Exit reasons reported by cloud runtimes in ExitRecord.Reason.
const (
	ExitReasonCloudImagePull       = "cloud_image_pull"
	ExitReasonCloudSecret          = "cloud_secret"
	ExitReasonCloudCapacity        = "cloud_capacity"
	ExitReasonCloudLimits          = "cloud_limits"
	ExitReasonCloudNotBrokered     = "cloud_pool_not_brokered"
	ExitReasonCloudInterrupted     = "cloud_interrupted"
	ExitReasonCloudCredentials     = "cloud_credentials"
	ExitReasonCloudCredentialsTTL  = "cloud_credentials_ttl"
	ExitReasonCloudBudgetExhausted = "cloud_budget_exhausted"
	ExitReasonCloudPoolPaused      = "cloud_pool_paused"
	ExitReasonCloudLost            = "cloud_lost"
	ExitReasonCloudStaging         = "cloud_staging"
)

// ExitReasonTimeLimit in ExitRecord.Reason: the launcher ended the workload at the time
// limit it was given.
const ExitReasonTimeLimit = "time_limit"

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

// LogStreamer is an optional interface for runtimes whose logs are remote.
type LogStreamer interface {
	// StreamLogs writes log lines after cursor to w and returns the new cursor.
	// An empty cursor starts at the beginning. Cursors are opaque to callers.
	StreamLogs(ctx context.Context, id string, cursor string, w io.Writer) (next string, err error)
}

// InitLogReader is an optional interface for runtimes whose workloads can run
// an init container (WorkloadSpec.Init) with a log of its own.
type InitLogReader interface {
	// InitLogs returns the last tail lines of the workload's init container
	// log, at most maxBytes (0: no limit). It returns nil, nil when the
	// workload has no init container or its log does not exist.
	InitLogs(ctx context.Context, id string, tail int, maxBytes int64) ([]byte, error)
}

// WorkloadStatusDetail is a provider's own view of a workload, for display.
type WorkloadStatusDetail struct {
	ProviderID string
	State      string
	Reason     string
}

// StatusDetailer is an optional interface returning a provider's own job ID,
// state and status reason for display.
type StatusDetailer interface {
	StatusDetail(ctx context.Context, id string) (WorkloadStatusDetail, error)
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
	// cloudBroker is set on a node with a cloud account: host-network workloads
	// are refused there (ErrHostNetworkOnCloudNode).
	cloudBroker bool
	// noLocal is set on a node that runs no local workloads (scheduler.local_workloads:
	// false): Run refuses every workload but cloud kinds (ErrLocalWorkloadsDisabled).
	noLocal bool
}

// SetLocalWorkloads says whether this node runs local workloads. With false, Run
// refuses every workload whose runtime is not a cloud kind.
func (r *RuntimeRouter) SetLocalWorkloads(on bool) { r.noLocal = !on }

// LocalWorkloads reports whether this node runs local workloads (the default).
func (r *RuntimeRouter) LocalWorkloads() bool { return r == nil || !r.noLocal }

// SetCloudBroker marks this node as having a cloud account, so Run refuses
// host-network workloads, which could reach the instance metadata service.
func (r *RuntimeRouter) SetCloudBroker(on bool) { r.cloudBroker = on }

// CloudBroker reports whether SetCloudBroker(true) was called.
func (r *RuntimeRouter) CloudBroker() bool { return r != nil && r.cloudBroker }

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
	if r.noLocal && !spec.Runtime.IsCloud() {
		return nil, fmt.Errorf("workload %q (runtime %s): %w: %w", spec.ID, spec.Runtime, ErrLocalWorkloadsDisabled, ErrValidation)
	}
	if err := CheckHostNetworkAllowed(r.cloudBroker, spec.Network.UsesHostNetwork(), "workload", spec.ID); err != nil {
		return nil, err
	}
	rt, err := r.adapter(spec.Runtime)
	if err != nil {
		return nil, err
	}
	// A cloud kind skips host inventory: its adapter checks device classes
	// against what its pool declares.
	if !spec.Runtime.IsCloud() && (len(spec.DeviceClasses) > 0 || len(spec.RequiredCapabilities) > 0) {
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
