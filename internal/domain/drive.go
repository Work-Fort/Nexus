// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// Drive represents a persistent data volume backed by a btrfs subvolume.
type Drive struct {
	ID        string
	NodeID    string
	Owner     string
	Name      string
	SizeBytes uint64
	MountPath string // where it mounts inside the VM
	VMID      string // attached VM ID, empty if detached
	ReadOnly  bool   // mount mode of the current attachment; false when detached
	CreatedAt time.Time
}

// CreateDriveParams holds parameters for creating a new drive.
type CreateDriveParams struct {
	Owner     string
	Name      string // unique name
	Size      string // "1G", "500Mi", or raw bytes
	MountPath string // e.g. "/data"
}
