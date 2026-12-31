// SPDX-License-Identifier: Apache-2.0
package domain

import "fmt"

// Policy capabilities the application layer checks.
const (
	// CapVMMetrics allows reading VM metrics endpoints.
	CapVMMetrics = "vm:metrics"
	// CapVMPreview allows reaching VMs' preview endpoints through Nexus.
	CapVMPreview = "vm:preview"
	// CapVMLogs allows reading a VM's main-process output and nothing else.
	CapVMLogs = "vm:logs"
	// CapVMPrivileged allows giving a VM more rights than usual: init mode
	// without Kata, and nested containers. It is needed in addition to vm:launch.
	CapVMPrivileged = "vm:privileged"
	// CapVMNestedContainers allows nested containers in a Kata VM, and nothing
	// else that CapVMPrivileged allows. It is needed in addition to vm:launch.
	CapVMNestedContainers = "vm:nested-containers"
	// CapHostShareAttach allows attaching a restricted host share to a VM.
	CapHostShareAttach = "host-share:attach"
	// CapDriveSnapshotAdmin allows deleting drive snapshots, changing their
	// expiry, and managing snapshot schedules and snapshot space.
	CapDriveSnapshotAdmin = "drive:snapshot-admin"
)

// NexusPolicyLimits defines resource caps enforced per principal when launching VMs/containers.
// A zero limit means unlimited. Hardware is granted per device class and per
// workload type (jobs, regular VMs, persistent VMs); no grant widens another.
type NexusPolicyLimits struct {
	MaxVMs             int `json:"max_vms"`
	MaxCores           int `json:"max_cores"`
	MaxMemoryGiB       int `json:"max_memory_gib"`
	MaxStorageGiB      int `json:"max_storage_gib"`
	MaxIdleMinutes     int `json:"max_idle_minutes,omitempty"`
	MaxDurationMinutes int `json:"max_duration_minutes,omitempty"`
	// StoppedTTLSec caps how long a stopped VM is kept before it is deleted
	// (0 = the daemon's default stopped TTL).
	StoppedTTLSec int `json:"stopped_ttl_sec,omitempty"`

	// JobDeviceClasses are the hardware classes ephemeral scheduler jobs
	// (builds, engines, workloads) may use.
	JobDeviceClasses []DeviceClass `json:"job_device_classes,omitempty"`
	// VMDeviceClasses are the hardware classes regular (not do-not-reap) VMs
	// may hold.
	VMDeviceClasses []DeviceClass `json:"vm_device_classes,omitempty"`
	// AllowPersistentHardware lets persistent (do-not-reap) VMs hold hardware
	// at all; PersistentDeviceClasses lists the classes they may hold.
	AllowPersistentHardware bool          `json:"allow_persistent_hardware,omitempty"`
	PersistentDeviceClasses []DeviceClass `json:"persistent_device_classes,omitempty"`
	// MaxPersistentHardwareVMs caps the owner's persistent VMs holding any
	// hardware, each counted once across classes (0 = no sub-cap).
	MaxPersistentHardwareVMs int `json:"max_persistent_hardware_vms,omitempty"`

	// AllowDoNotReap lets the principal tag VMs "do-not-reap" so the idle /
	// max-duration reaper skips them. Persistent VMs are bounded by the
	// MaxPersistent* sub-ceiling (aggregate over the principal's tagged VMs;
	// 0 = no extra sub-cap beyond the ordinary limits above). Without
	// AllowDoNotReap, the tag is refused.
	AllowDoNotReap         bool `json:"allow_do_not_reap,omitempty"`
	MaxPersistentVMs       int  `json:"max_persistent_vms,omitempty"`
	MaxPersistentCores     int  `json:"max_persistent_cores,omitempty"`
	MaxPersistentMemoryGiB int  `json:"max_persistent_memory_gib,omitempty"`

	// AllowRoot lets the principal create VMs with allow_root: true, whose
	// container may run as uid 0. OR'd across matching rules.
	AllowRoot bool `json:"allow_root,omitempty"`
}

// RunsAsExempt reports whether p is never refused for being the identity that
// runs in a VM: the local host and cluster peers. A client certificate without
// the agent suffix counts as a peer. Unlike a vm_scope, this does not depend on
// the policy, so that every agent is covered, also one the policy lets act on
// all VMs.
func RunsAsExempt(p Principal) bool {
	switch p.AuthMethod {
	case "loopback":
		return p.Subject == "loopback"
	case "peer_token":
		return true
	case "mtls":
		return p.PeerID != ""
	}
	return false
}

// RunsIn reports whether p is the identity that runs in a VM whose runs_as is
// runsAs, and so may not stop, change or delete that VM. The comparison is
// exact. An OIDC person runs in a VM only when runs_as names it as
// "oidc:<subject>", never by a bare name, which belongs to an agent.
func RunsIn(p Principal, runsAs string) bool {
	return runsAs != "" && !RunsAsExempt(p) && p.Identity() == runsAs
}

// HasDeviceClass reports whether classes contains c.
func HasDeviceClass(classes []DeviceClass, c DeviceClass) bool {
	for _, x := range classes {
		if x == c {
			return true
		}
	}
	return false
}

// MissingDeviceClass returns the first class in want that granted lacks, or "".
func MissingDeviceClass(granted, want []DeviceClass) DeviceClass {
	for _, c := range want {
		if !HasDeviceClass(granted, c) {
			return c
		}
	}
	return ""
}

// PolicyDeviceClasses are the hardware classes a policy may grant.
var PolicyDeviceClasses = []DeviceClass{DeviceClassGPU, DeviceClassNPU, DeviceClassRDMA, DeviceClassHost}

// OpenLimits are the limits without a policy: every hardware class for every
// workload type, persistent hardware and root allowed.
func OpenLimits() NexusPolicyLimits {
	all := func() []DeviceClass { return append([]DeviceClass(nil), PolicyDeviceClasses...) }
	return NexusPolicyLimits{
		AllowRoot: true, JobDeviceClasses: all(), VMDeviceClasses: all(),
		AllowPersistentHardware: true, PersistentDeviceClasses: all(),
	}
}

// ErrPreviewServicesOnly refuses a person who opens a VM's preview endpoint on
// Nexus itself. It is an ErrForbidden.
var ErrPreviewServicesOnly = fmt.Errorf("VM previews can't be opened directly on Nexus by a signed-in person, only by a service: %w", ErrForbidden)
