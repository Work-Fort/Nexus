// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// Snapshot represents a point-in-time snapshot of a VM's rootfs and drives.
// Snapshots are immutable once created.
type Snapshot struct {
	ID        string
	VMID      string
	Name      string // unique per VM
	CreatedAt time.Time
}
