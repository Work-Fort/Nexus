// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"io"
	"time"
)

// VMStore persists VM metadata. Implementations live in internal/infra/.
type VMStore interface {
	Create(ctx context.Context, vm *VM) error
	Get(ctx context.Context, id string) (*VM, error)
	List(ctx context.Context, filter VMFilter) ([]*VM, error)
	GetByName(ctx context.Context, name string) (*VM, error)
	Resolve(ctx context.Context, ref string) (*VM, error)
	UpdateState(ctx context.Context, id string, state VMState, now time.Time) error
	UpdateRootSize(ctx context.Context, id string, rootSize int64) error
	UpdateRestartPolicy(ctx context.Context, id string, policy RestartPolicy, strategy RestartStrategy) error
	// UpdateRestartMaxTries sets the limit and clears the tries counted so far.
	UpdateRestartMaxTries(ctx context.Context, id string, maxTries int) error
	SetRestartTries(ctx context.Context, id string, tries int, gaveUp bool) error
	// UpdateHealthCheck sets the VM's health check; nil removes it.
	UpdateHealthCheck(ctx context.Context, id string, check *HealthCheck) error
	SetHealthStatus(ctx context.Context, id string, status HealthStatus) error
	UpdateShell(ctx context.Context, id, shell string) error
	UpdateNetwork(ctx context.Context, id, ip, gateway, netnsPath string) error
	UpdateEnv(ctx context.Context, id string, env map[string]string) error
	// UpdateShares replaces the VM's host shares.
	UpdateShares(ctx context.Context, id string, shares []string) error
	// UpdateImage sets the image and the init template that goes with it; an
	// empty templateID means none.
	UpdateImage(ctx context.Context, id, image, templateID string) error
	// UpdateImageAndRoot sets the image, the init template and the VM's
	// allow_root opt-in with its reason, in one update.
	UpdateImageAndRoot(ctx context.Context, id, image, templateID string, allowRoot bool, allowRootReason string) error
	// UpdateResources sets the CPU core and memory limits; 0 = none.
	UpdateResources(ctx context.Context, id string, cores, memoryMiB int) error
	UpdateStopGrace(ctx context.Context, id string, graceSec int) error
	// SetOwnerIf replaces the VM's owner with owner when its stored owner is
	// expected and it is not running. ok is false when nothing changed.
	SetOwnerIf(ctx context.Context, id, expected, owner string) (ok bool, err error)
	UpdateRunsAs(ctx context.Context, id, runsAs string) error
	// SetDrain stores the drain deadline (nil = not draining) and the stop
	// hold in one update.
	SetDrain(ctx context.Context, id string, deadline *time.Time, hold bool) error
	// SetHold stores the VM's interrupt hold: whether it is held, its
	// generation, and the hold's caller id, reason and principal.
	SetHold(ctx context.Context, id string, h VMHold) error
	// SetPaused stores whether the VM's processes are frozen. UpdateState and
	// RecordExit clear it.
	SetPaused(ctx context.Context, id string, paused bool) error
	// RecordExit marks the VM stopped at stoppedAt and stores why, with the
	// main process's exit code when known and an optional detail, in one
	// update. It also ends any drain, but keeps the stop hold.
	RecordExit(ctx context.Context, id string, exitCode *int, reason, detail string, stoppedAt time.Time) error
	// ClearExit forgets the last exit code, reason and detail.
	ClearExit(ctx context.Context, id string) error
	SetTags(ctx context.Context, vmID string, tags []string) error
	// SetSecretsExpected records whether the VM was last given secret files.
	// Only this flag is stored, never the files.
	SetSecretsExpected(ctx context.Context, id string, expected bool) error
	Delete(ctx context.Context, id string) error
}

// Runtime manages the container/VM lifecycle. Implementations live in
// internal/infra/.
type Runtime interface {
	Create(ctx context.Context, id, image, runtimeHandler string, opts ...CreateOpt) error
	// CheckCreate makes image available for Create, pulling it if it is not on
	// the host, and reports the errors Create would return for the arguments.
	// It leaves an existing container alone.
	CheckCreate(ctx context.Context, id, image, runtimeHandler string, opts ...CreateOpt) error
	// Recreate replaces a stopped container with one built from image and
	// opts, as Create would, keeping the existing writable rootfs.
	Recreate(ctx context.Context, id, image, runtimeHandler string, opts ...CreateOpt) error
	Start(ctx context.Context, id string, opts ...CreateOpt) error
	// Stop sends the container's stop signal, waits for it to exit, kills it
	// if it has not, and removes the task. By default it allows
	// DefaultStopGrace, less if ctx ends first.
	Stop(ctx context.Context, id string, opts ...StopOpt) error
	Delete(ctx context.Context, id string) error
	Exec(ctx context.Context, id string, cmd []string) (*ExecResult, error)
	ExecStream(ctx context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error)
	// ExecStreamWithOptions runs opts.Cmd and streams its output until it has
	// exited and its output is drained. A nil writer discards that stream.
	// When opts.Timeout passes it kills the command and reports TimedOut
	// without an error; when ctx ends it kills it and returns ctx's error. More
	// stdin than opts.MaxInputBytes kills it with ErrExecInputLimitExceeded;
	// output past opts.MaxOutputBytes is dropped and reported as Truncated.
	ExecStreamWithOptions(ctx context.Context, id string, opts ExecStreamOptions, stdout, stderr io.Writer) (ExecStreamResult, error)
	ExecConsole(ctx context.Context, id string, cmd []string, cols, rows uint16) (*ConsoleSession, error)
	SetSnapshotQuota(ctx context.Context, snapName string, sizeBytes int64) error
	DetectDistro(ctx context.Context, image string) (string, error)
	ExportImage(ctx context.Context, imageRef string, w io.Writer) error
	ImportImage(ctx context.Context, reader io.Reader) (string, error)
	// WatchExits calls onExit for each container whose main process exits,
	// until ctx ends. It may call it concurrently for different containers.
	WatchExits(ctx context.Context, onExit func(ExitEvent)) error
	SnapshotRootfs(ctx context.Context, containerID, snapshotName string) error
	// RestoreRootfs replaces a stopped container's writable rootfs with a copy
	// of the snapshot. A snapshot the container can't be based on (it is on
	// another snapshotter) is refused with ErrValidation, changing nothing.
	RestoreRootfs(ctx context.Context, snapshotName, containerID string) error
	// CheckCloneRootfs reports whether a new container could be restored from
	// the snapshot, with the errors RestoreRootfs would return.
	CheckCloneRootfs(ctx context.Context, snapshotName string) error
	// DeleteRootfsSnapshot removes a committed rootfs snapshot, also one left
	// on a snapshotter that its container has moved away from. A snapshot
	// that no longer exists is not an error. A snapshot that other snapshots
	// or containers still build on returns an error wrapping ErrSnapshotInUse.
	DeleteRootfsSnapshot(ctx context.Context, snapshotName string) error
	// CleanupRootfsSnapshots removes every rootfs snapshot left for the
	// container, children before parents. Snapshots another container still
	// builds on (such as a clone) are kept.
	CleanupRootfsSnapshots(ctx context.Context, containerID string) error
	TaskRunning(ctx context.Context, id string) (bool, error)
}

// VMHold is a VM's interrupt hold as stored.
type VMHold struct {
	Held       bool
	Generation int64
	ID         string
	Reason     string
	By         string
}

// Pauser is implemented by runtimes that can freeze a container's processes
// in place and thaw them again, keeping memory and state.
type Pauser interface {
	// Pause freezes the container's running task.
	Pause(ctx context.Context, id string) error
	// Resume thaws a paused task.
	Resume(ctx context.Context, id string) error
}

// StopConfig holds optional configuration for Runtime.Stop.
type StopConfig struct {
	// Grace is how long the container has to exit; 0 = DefaultStopGrace.
	Grace time.Duration
	// Control, when set, hands the timing to the caller and replaces Grace.
	Control *StopControl
}

// StopControl lets the caller of Runtime.Stop decide when to give up waiting.
// The container is killed only once Kill is closed. If ctx ends first, Stop
// returns ctx's error and leaves the container running.
type StopControl struct {
	// Kill is closed by the caller to force the container down.
	Kill <-chan struct{}
	// SkipSignal only waits: the stop signal was delivered earlier.
	SkipSignal bool
	// Signaled, when set, is called once after the stop signal was delivered.
	// It is not called when the container had already exited.
	Signaled func()
}

// StopOpt is a functional option for Runtime.Stop.
type StopOpt func(*StopConfig)

// WithStopGrace sets how long the container has to exit before it is killed.
func WithStopGrace(d time.Duration) StopOpt {
	return func(c *StopConfig) { c.Grace = d }
}

// WithStopControl hands the stop's timing to the caller.
func WithStopControl(ctl StopControl) StopOpt {
	return func(c *StopConfig) { c.Control = &ctl }
}

// CreateConfig holds optional configuration for Runtime.Create.
type CreateConfig struct {
	NetNSPath        string
	Mounts           []Mount
	TmpfsMounts      []TmpfsMount
	Devices          []DeviceInfo
	ResolvConfPath   string
	RootSize         int64    // bytes, 0 = no quota
	InitScriptPath   string   // host path to init bootstrap script
	NestedContainers bool     // allow running containers inside; Kata only
	StopSignal       int      // signal number for stopping the container; 0 = SIGTERM
	Env              []string // KEY=VALUE environment variables for the OCI spec
	Hostname         string
	Command          []string
	WorkDir          string
	MemoryBytes      int64 // hard memory limit; swap is always 0
	CPUQuota         int64
	CPUPeriod        uint64
	CPUWeight        uint64
	ReplaceLimits    bool // Start takes the memory and CPU limits from here
	// RefreshDevices, when set, makes Start replace the device-class devices
	// of a reused spec with freshly resolved ones.
	RefreshDevices   *DeviceRefresh
	MemlockUnlimited bool
	HostNetwork      bool
	// IsolatedNetwork gives the container a private network namespace of its own with only
	// the loopback interface (brought up by the OCI runtime): no CNI, no host network.
	IsolatedNetwork bool
	LogPath         string
	// RemoveMounts are container paths whose mounts Start drops from a reused
	// spec, such as SecretsMountPath when a run has no secret files.
	RemoveMounts []string
	// OnLogCapture is called once a task with a LogPath has started, with why
	// its output is not being captured, or "" if it is.
	OnLogCapture func(notCaptured string)
	// User is the process's numeric "UID:GID", overriding the image's USER;
	// empty = the image's USER (none = root).
	User string
	// AdditionalGIDs are the process's supplementary numeric groups.
	AdditionalGIDs []uint32
	// RootPolicy, when set, checks a container whose process would run as
	// uid 0: with Enforce it is refused unless RootPolicy.Allow, without it
	// it runs and is logged. Allowed ones are audited. nil = no check
	// (workloads that are not VMs).
	RootPolicy *RootPolicy
}

// RootPolicy is the check a VM's container gets for running as uid 0.
type RootPolicy struct {
	Allow  bool
	Reason string // why root is allowed, for the audit log
	// Enforce refuses a uid 0 container without Allow; otherwise it runs and
	// a warning is logged.
	Enforce bool
	// PolicyDenied records that allow_root was asked for but the caller's
	// policy limits do not grant it. Only reachable in warn mode (enforce
	// refuses the request earlier); the container logs a warning.
	PolicyDenied bool
	// VMName and Owner name the VM in the audit log.
	VMName string
	Owner  string
}

// WithUser runs the container process as user, a numeric "UID:GID",
// instead of the image's USER. Empty keeps the image's USER.
func WithUser(user string) CreateOpt {
	return func(c *CreateConfig) {
		c.User = user
	}
}

// WithAdditionalGIDs gives the container process supplementary groups.
func WithAdditionalGIDs(gids []uint32) CreateOpt {
	return func(c *CreateConfig) {
		c.AdditionalGIDs = append([]uint32(nil), gids...)
	}
}

// WithRootPolicy turns on the root check for a VM's container: one that runs
// as uid 0 is refused (ErrForbidden) unless p.Allow.
func WithRootPolicy(p RootPolicy) CreateOpt {
	return func(c *CreateConfig) {
		c.RootPolicy = &p
	}
}

// WithHostname sets the container hostname in the OCI spec.
func WithHostname(hostname string) CreateOpt {
	return func(c *CreateConfig) {
		c.Hostname = hostname
	}
}

// WithCommand overrides the image's entrypoint/cmd in the OCI spec.
func WithCommand(cmd []string) CreateOpt {
	return func(c *CreateConfig) {
		c.Command = append([]string(nil), cmd...)
	}
}

// WithWorkDir overrides the working directory in the OCI spec.
func WithWorkDir(dir string) CreateOpt {
	return func(c *CreateConfig) {
		c.WorkDir = dir
	}
}

// WithMemoryLimit sets a hard cgroup memory limit (with swap = 0).
func WithMemoryLimit(bytes int64) CreateOpt {
	return func(c *CreateConfig) {
		c.MemoryBytes = bytes
	}
}

// WithCPULimit sets cgroup CPU quota, period, and weight.
func WithCPULimit(quota int64, period, weight uint64) CreateOpt {
	return func(c *CreateConfig) {
		c.CPUQuota = quota
		c.CPUPeriod = period
		c.CPUWeight = weight
	}
}

// WithReplaceLimits makes Runtime.Start replace the container's memory and CPU
// limits with those given, where none given means no limit. Without it, Start
// keeps the limits the container has.
func WithReplaceLimits() CreateOpt {
	return func(c *CreateConfig) {
		c.ReplaceLimits = true
	}
}

// DeviceRefresh replaces the hardware-class devices of a reused container spec
// on Start, so a VM's device classes resolve to the host's current device
// nodes on every start instead of those found when its container was created.
type DeviceRefresh struct {
	// Classes are the hardware classes whose devices Start replaces: every
	// device of one of them in the spec is dropped, unless Keep names its
	// container path or a CDI device being started provides it.
	Classes []DeviceClass
	// Keep are container paths of explicitly attached devices, which stay.
	Keep []string
	// Devices are the freshly resolved device nodes, added after the drop.
	Devices []DeviceInfo
}

// WithDeviceRefresh makes Runtime.Start replace the container's device-class
// devices as r describes.
func WithDeviceRefresh(r DeviceRefresh) CreateOpt {
	return func(c *CreateConfig) {
		c.RefreshDevices = &r
	}
}

// WithTmpfsMounts adds tmpfs mounts to the container spec.
func WithTmpfsMounts(mounts []TmpfsMount) CreateOpt {
	return func(c *CreateConfig) {
		c.TmpfsMounts = append([]TmpfsMount(nil), mounts...)
	}
}

// WithMemlockUnlimited sets RLIMIT_MEMLOCK to unlimited.
func WithMemlockUnlimited() CreateOpt {
	return func(c *CreateConfig) {
		c.MemlockUnlimited = true
	}
}

// WithHostNetwork shares the host network namespace.
func WithHostNetwork() CreateOpt {
	return func(c *CreateConfig) {
		c.HostNetwork = true
	}
}

// LogMarkerSuffix names the file beside a container's log with which an external
// logger shows that it has the log open. It stays until the next start.
const LogMarkerSuffix = ".capturing"

// WithLogPath sets the file path where main container output should be captured.
func WithLogPath(path string) CreateOpt {
	return func(c *CreateConfig) {
		c.LogPath = path
	}
}

// WithLogCaptureReport sets a callback that learns, once the container has
// started, why its output is not being captured, or "" if it is.
func WithLogCaptureReport(fn func(notCaptured string)) CreateOpt {
	return func(c *CreateConfig) {
		c.OnLogCapture = fn
	}
}

// CreateOpt is a functional option for Runtime.Create.
type CreateOpt func(*CreateConfig)

// WithIsolatedNetwork gives the container a private, loopback-only network namespace.
func WithIsolatedNetwork() CreateOpt {
	return func(c *CreateConfig) {
		c.IsolatedNetwork = true
	}
}

// WithNetNS sets the network namespace path for the container.
func WithNetNS(path string) CreateOpt {
	return func(c *CreateConfig) {
		c.NetNSPath = path
	}
}

// WithEnv sets environment variables for the container (KEY=VALUE format).
func WithEnv(env []string) CreateOpt {
	return func(c *CreateConfig) {
		c.Env = env
	}
}

// NetworkInfo holds the network configuration assigned to a VM.
type NetworkInfo struct {
	IP        string
	Gateway   string
	NetNSPath string
}

// SetupConfig holds optional parameters for network setup.
type SetupConfig struct {
	PreferredIP string
	NetworkID   string
	BridgeName  string
	Subnet      string
}

// SetupOpt configures optional network setup behavior.
type SetupOpt func(*SetupConfig)

// WithPreferredIP requests a specific IP from IPAM (best-effort).
func WithPreferredIP(ip string) SetupOpt {
	return func(c *SetupConfig) { c.PreferredIP = ip }
}

// WithNetwork targets a specific bridge and subnet for VM network setup.
func WithNetwork(networkID, bridgeName, subnet string) SetupOpt {
	return func(c *SetupConfig) {
		c.NetworkID = networkID
		c.BridgeName = bridgeName
		c.Subnet = subnet
	}
}

// Network manages network namespaces and CNI for VMs.
type Network interface {
	Setup(ctx context.Context, id string, opts ...SetupOpt) (*NetworkInfo, error)
	Teardown(ctx context.Context, id string) error
	DeleteBridge(ctx context.Context, bridgeName, subnet string) error
	ResetNetwork(ctx context.Context) error
	EnsureForwarding(ctx context.Context, bridgeName string) error
	ConfigChanged() bool
	SaveConfigHash() error
}

// ErrNetworkInUse is returned when a network reset is attempted while VMs exist.
var ErrNetworkInUse = errors.New("network in use")

// ErrDriveAttached is returned when deleting a drive that is attached to a VM,
// or when attaching a drive writable while another VM holds its writable
// attachment.
var ErrDriveAttached = errors.New("drive is attached to a VM")

// ErrDeviceAttached is returned when deleting a device that is attached to a VM.
var ErrDeviceAttached = errors.New("device is attached to a VM")

// ErrTemplateInUse is returned when deleting a template referenced by VMs.
var ErrTemplateInUse = errors.New("template is referenced by VMs")

// ErrSnapshotInUse is returned when a snapshot can't be removed because other
// snapshots or containers are still based on it.
var ErrSnapshotInUse = errors.New("snapshot in use")

// ErrSnapshotNotSupported is returned when snapshots are attempted on a
// storage backend that does not support them (e.g., non-btrfs).
var ErrSnapshotNotSupported = errors.New("snapshots require btrfs storage")

// Mount describes a bind mount from host into the container.
type Mount struct {
	HostPath      string
	ContainerPath string
	ReadOnly      bool
	NoSuid        bool
	NoDev         bool
	NoExec        bool
}

// TmpfsMount describes an in-memory tmpfs mount inside the container.
type TmpfsMount struct {
	ContainerPath string
	SizeBytes     int64
}

// WithMounts appends bind mounts to the container spec.
func WithMounts(mounts []Mount) CreateOpt {
	return func(c *CreateConfig) {
		c.Mounts = append(c.Mounts, mounts...)
	}
}

// DeviceInfo describes a device to include in the OCI spec.
type DeviceInfo struct {
	HostPath      string
	ContainerPath string
	Permissions   string // "rwm", "rw", "r"
	GID           uint32
}

// WithDevices adds device mappings to the container spec.
func WithDevices(devices []DeviceInfo) CreateOpt {
	return func(c *CreateConfig) {
		c.Devices = devices
	}
}

// WithResolvConf bind-mounts a resolv.conf into the container.
func WithResolvConf(path string) CreateOpt {
	return func(c *CreateConfig) {
		c.ResolvConfPath = path
	}
}

// WithRootSize sets a btrfs quota limit on the container snapshot.
func WithRootSize(size int64) CreateOpt {
	return func(c *CreateConfig) {
		c.RootSize = size
	}
}

// WithInitScript bind-mounts an init bootstrap script into the container
// and overrides the entrypoint to run it.
func WithInitScript(path string) CreateOpt {
	return func(c *CreateConfig) {
		c.InitScriptPath = path
	}
}

// WithNestedContainers gives the container what it needs to run containers of
// its own. Runtimes other than Kata refuse it.
func WithNestedContainers() CreateOpt {
	return func(c *CreateConfig) {
		c.NestedContainers = true
	}
}

// WithStopSignal sets the signal number to use when stopping the container.
// 0 (the default) means SIGTERM. Init containers need a specific signal
// because PID 1 ignores SIGTERM (e.g. 37 = SIGRTMIN+3 for systemd).
func WithStopSignal(sig int) CreateOpt {
	return func(c *CreateConfig) {
		c.StopSignal = sig
	}
}

// DriveStore persists drive metadata.
type DriveStore interface {
	CreateDrive(ctx context.Context, d *Drive) error
	GetDrive(ctx context.Context, id string) (*Drive, error)
	GetDriveByName(ctx context.Context, name string) (*Drive, error)
	ResolveDrive(ctx context.Context, ref string) (*Drive, error)
	ListDrives(ctx context.Context) ([]*Drive, error)
	// AttachDrive adds vmID's attachment to the drive. A drive holds any
	// number of read-only attachments plus at most one writable one.
	AttachDrive(ctx context.Context, driveID, vmID string, readOnly bool) error
	// DetachDrive removes vmID's attachment from the drive.
	DetachDrive(ctx context.Context, driveID, vmID string) error
	// DetachAllDrives removes every attachment held by vmID.
	DetachAllDrives(ctx context.Context, vmID string) error
	// GetDrivesByVM returns the drives attached to vmID, each with its full
	// attachment list.
	GetDrivesByVM(ctx context.Context, vmID string) ([]*Drive, error)
	DeleteDrive(ctx context.Context, id string) error
	// UpdateDriveTier records the drive's storage tier and when it changed.
	// It returns only once the change is durable (survives a power cut):
	// tiering deletes a drive's other copy on the strength of this record.
	UpdateDriveTier(ctx context.Context, id string, tier DriveTier, updatedAt time.Time) error
	// UpdateDrivePinHot sets whether idle tiering must leave the drive hot.
	UpdateDrivePinHot(ctx context.Context, id string, pinHot bool) error
	// UpdateDriveCredentialCustody sets the drive's credential protection
	// and the one VM it is bound to.
	UpdateDriveCredentialCustody(ctx context.Context, id string, protected bool, vmID string) error
	// UpdateDriveOwner replaces the drive's owner and tags.
	UpdateDriveOwner(ctx context.Context, id, owner string, tags []string) error
	// UpdateDriveSize records the drive's new size in bytes.
	UpdateDriveSize(ctx context.Context, id string, sizeBytes uint64) error
}

// DeviceStore persists device metadata.
type DeviceStore interface {
	CreateDevice(ctx context.Context, d *Device) error
	GetDevice(ctx context.Context, id string) (*Device, error)
	GetDeviceByName(ctx context.Context, name string) (*Device, error)
	ResolveDevice(ctx context.Context, ref string) (*Device, error)
	ListDevices(ctx context.Context) ([]*Device, error)
	// AttachDevice attaches deviceID to vmID in one transaction, refusing with
	// ErrDeviceAttached when the physical device (PhysicalKey) is held
	// exclusively, or the device is exclusive and the physical device is held.
	AttachDevice(ctx context.Context, deviceID, vmID string) error
	// DetachDevice removes every attachment of deviceID.
	DetachDevice(ctx context.Context, deviceID string) error
	// DetachDeviceFromVM removes deviceID's attachment to vmID only.
	DetachDeviceFromVM(ctx context.Context, deviceID, vmID string) error
	// SetVMDeviceClasses stores the hardware classes a VM claims.
	SetVMDeviceClasses(ctx context.Context, vmID string, classes []DeviceClass) error
	DetachAllDevices(ctx context.Context, vmID string) error
	GetDevicesByVM(ctx context.Context, vmID string) ([]*Device, error)
	DeleteDevice(ctx context.Context, id string) error
}

// TemplateStore persists provisioning template metadata.
type TemplateStore interface {
	CreateTemplate(ctx context.Context, t *Template) error
	GetTemplate(ctx context.Context, id string) (*Template, error)
	GetTemplateByName(ctx context.Context, name string) (*Template, error)
	GetTemplateByDistro(ctx context.Context, distro string) (*Template, error)
	ResolveTemplate(ctx context.Context, ref string) (*Template, error)
	ListTemplates(ctx context.Context) ([]*Template, error)
	UpdateTemplate(ctx context.Context, id string, name, distro, script string) error
	DeleteTemplate(ctx context.Context, id string) error
	CountTemplateRefs(ctx context.Context, templateID string) (int, error)
}

// SnapshotStore persists snapshot metadata.
type SnapshotStore interface {
	CreateSnapshot(ctx context.Context, s *Snapshot) error
	GetSnapshot(ctx context.Context, id string) (*Snapshot, error)
	GetSnapshotByName(ctx context.Context, vmID, name string) (*Snapshot, error)
	ListSnapshots(ctx context.Context, vmID string) ([]*Snapshot, error)
	DeleteSnapshot(ctx context.Context, id string) error
}

// Storage manages the underlying volume backend (e.g. btrfs subvolumes).
type Storage interface {
	CreateVolume(ctx context.Context, name string, sizeBytes uint64) (path string, err error)
	DeleteVolume(ctx context.Context, name string) error
	// SetVolumeQuota limits a volume to sizeBytes. A volume materialised by
	// ReceiveVolume, RestoreVolume or CloneVolume has no limit until this is
	// called. It does nothing if the backend enforces no quotas or sizeBytes
	// is zero.
	SetVolumeQuota(ctx context.Context, name string, sizeBytes uint64) error
	VolumePath(name string) string
	SendVolume(ctx context.Context, name string, w io.Writer) error
	// ReceiveVolume materialises a new volume name from a send stream of
	// the subvolume name+".export-snap". With maxBytes > 0 the stream may
	// not materialise more than maxBytes; a rejected or oversized stream
	// fails with ErrValidation and leaves no volume behind.
	ReceiveVolume(ctx context.Context, name string, r io.Reader, maxBytes uint64) error
	SnapshotVolume(ctx context.Context, volumeName, snapshotName string) error
	RestoreVolume(ctx context.Context, snapshotName, volumeName string) error
	// CloneVolume materialises an existing snapshot into a brand-new
	// (non-existent) volume name. Unlike RestoreVolume, the destination
	// MUST NOT exist; the call fails if it does. This is the primitive
	// behind the CSI-shaped CloneDrive operation.
	CloneVolume(ctx context.Context, snapshotName, newVolumeName string) error
	DeleteVolumeSnapshot(ctx context.Context, snapshotName string) error
	SendVolumeSnapshot(ctx context.Context, snapshotName string, w io.Writer) error
	// SnapshotDrive takes a read-only snapshot of the drive's volume at
	// <drives dir>/.drive-snapshots/<driveID>/<snapID>, a directory never
	// mounted into a VM. Backends without snapshots fail with ErrValidation.
	SnapshotDrive(ctx context.Context, volumeName, driveID, snapID string) error
	// DeleteDriveSnapshot removes a drive snapshot. A missing one is no error.
	DeleteDriveSnapshot(ctx context.Context, driveID, snapID string) error
	// CloneFromDriveSnapshot materialises a writable copy of a drive snapshot
	// as the brand-new volume newVolumeName, which must not exist. The
	// snapshot stays read-only.
	CloneFromDriveSnapshot(ctx context.Context, driveID, snapID, newVolumeName string) error
	// RollbackFromDriveSnapshot replaces the existing volume volumeName with
	// a writable copy of a drive snapshot. The new copy is made before the
	// old volume goes, so a failure to make it leaves the volume as it was.
	// The snapshot stays read-only; the caller sets the volume's quota again.
	RollbackFromDriveSnapshot(ctx context.Context, driveID, snapID, volumeName string) error
}

// ColdDriveStore keeps drives' send streams on a cold tier (for example a
// local or NFS directory), keyed by drive ID. Streams are written whole or
// not at all, and are checked against their SHA-256 digest when read back.
type ColdDriveStore interface {
	// PutStream stores src as the drive's stream, replacing any earlier
	// one only once src is completely and durably written.
	PutStream(ctx context.Context, driveID string, src io.Reader) (sizeBytes int64, sha256Hex string, err error)
	// GetStream opens the drive's stream. The reader fails at EOF, before
	// returning io.EOF, if the data doesn't match the recorded digest, so
	// a caller must read to EOF before trusting what it received.
	GetStream(ctx context.Context, driveID string) (rc io.ReadCloser, sha256Hex string, err error)
	// DeleteStream removes the drive's stream. A missing stream is no error.
	DeleteStream(ctx context.Context, driveID string) error
	// Exists reports whether the drive has a complete stream.
	Exists(ctx context.Context, driveID string) (bool, error)
	// Ready reports whether the store is really there (for example its
	// network directory is mounted). Nothing may be offloaded, and no
	// interrupted transition settled, while it fails.
	Ready(ctx context.Context) error
	// RemoveTemp removes what an interrupted PutStream left for the drive.
	// The caller makes sure no PutStream for the drive is running.
	RemoveTemp(ctx context.Context, driveID string) error
}

// DNSConfig holds per-VM DNS resolution settings.
// Nil means use defaults (gateway as nameserver, configured domains as search).
type DNSConfig struct {
	Servers []string // nameservers (default: [gateway IP])
	Search  []string // search domains (default: configured dns-domains)
}

// DNSManager manages internal DNS for VM name resolution.
type DNSManager interface {
	Start(ctx context.Context) error
	Stop() error
	EnsureGateway(ctx context.Context, gatewayIP string) error
	RemoveGateway(ctx context.Context, gatewayIP string) error
	AddRecord(ctx context.Context, name, ip string) error
	RemoveRecord(ctx context.Context, name string) error
	GenerateResolvConf(vmID string, gatewayIP string, cfg *DNSConfig) (path string, err error)
	CleanupResolvConf(vmID string) error
}

// NoopDNSManager is a DNSManager that does nothing. Used as the default
// when DNS is not configured.
type NoopDNSManager struct{}

func (NoopDNSManager) Start(context.Context) error                                   { return nil }
func (NoopDNSManager) Stop() error                                                   { return nil }
func (NoopDNSManager) EnsureGateway(context.Context, string) error                   { return nil }
func (NoopDNSManager) RemoveGateway(context.Context, string) error                   { return nil }
func (NoopDNSManager) AddRecord(context.Context, string, string) error               { return nil }
func (NoopDNSManager) RemoveRecord(context.Context, string) error                    { return nil }
func (NoopDNSManager) GenerateResolvConf(string, string, *DNSConfig) (string, error) { return "", nil }
func (NoopDNSManager) CleanupResolvConf(string) error                                { return nil }

// ImagePullAuthorizer tells the service layer which image references may be
// private, so that a copy already in the node's image cache (pulled earlier
// by another caller with the node's registry credentials) does not let a
// caller outside its image scope run it.
type ImagePullAuthorizer interface {
	// PrivateImage reports whether ref comes from a registry trusted with
	// credentials, i.e. the image may be private.
	PrivateImage(ref string) bool
}
