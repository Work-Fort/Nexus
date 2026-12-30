// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// Device represents a host device mapping that can be attached to a VM.
type Device struct {
	ID            string
	Name          string // user-chosen name for the device mapping
	HostPath      string // e.g. "/dev/vfio/42", "/dev/dri/renderD128"
	ContainerPath string // path inside the container
	Permissions   string // cgroup device access: "rwm", "rw", "r"
	GID           uint32 // GID for device node inside container (0 = root)
	VMID          string // an attached VM ID (the first), empty = unattached
	// VMIDs are every VM the mapping is attached to: at most one unless Shared.
	VMIDs []string
	// Class is the hardware class of the device, set from the real device
	// (HardwareClassOf) when the mapping is created, never from the caller.
	Class DeviceClass
	// Shared mappings may be attached to many VMs at once; exclusive ones to one.
	Shared bool
	// PhysicalKey names the physical device (e.g. "char:226:128"), so two
	// mappings aliasing one device share their exclusivity.
	PhysicalKey string
	CreatedAt   time.Time
}

// CreateDeviceParams holds parameters for registering a new device mapping.
type CreateDeviceParams struct {
	Name          string
	HostPath      string
	ContainerPath string
	Permissions   string
	GID           uint32
	Shared        bool
}

// VMHardware is the hardware a VM claims and, while it runs, holds. It names
// classes and mapping IDs only, never raw host paths.
type VMHardware struct {
	// DeviceClasses are the VM's declared device classes.
	DeviceClasses []DeviceClass
	// Resolved are the devices its classes resolve to; set only while running.
	Resolved []VMResolvedDevice
	// Devices are the host device mappings attached explicitly.
	Devices []VMHardwareDevice
}

// VMResolvedDevice is one device a running VM's device classes resolved to.
type VMResolvedDevice struct {
	Class  DeviceClass
	Shared bool
}

// VMHardwareDevice is an explicitly attached host device mapping.
type VMHardwareDevice struct {
	ID     string
	Name   string
	Class  DeviceClass
	Shared bool
}
