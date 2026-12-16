// SPDX-License-Identifier: Apache-2.0
package domain

import "time"

// Drive represents a persistent data volume backed by a btrfs subvolume.
//
// A drive may be attached to any number of VMs read-only plus at most one
// VM writable. Attachments lists them, ordered by VM ID; it is empty when
// the drive is detached.
type Drive struct {
	ID          string            `json:"id"`
	NodeID      string            `json:"node_id,omitempty"`
	Owner       string            `json:"owner,omitempty"`
	Name        string            `json:"name"`
	SizeBytes   uint64            `json:"size_bytes"`
	MountPath   string            `json:"mount_path"` // where it mounts inside the VM
	Attachments []DriveAttachment `json:"attachments"`
	CreatedAt   time.Time         `json:"created_at"`
}

// DriveAttachment is one VM's attachment of a drive.
type DriveAttachment struct {
	VMID     string `json:"vm_id"`
	ReadOnly bool   `json:"read_only"` // mount mode for this VM
}

// Attached reports whether the drive is attached to any VM.
func (d *Drive) Attached() bool { return len(d.Attachments) > 0 }

// Attachment returns the attachment of the drive to vmID, if any.
func (d *Drive) Attachment(vmID string) (DriveAttachment, bool) {
	for _, a := range d.Attachments {
		if a.VMID == vmID {
			return a, true
		}
	}
	return DriveAttachment{}, false
}

// Writer returns the drive's writable attachment, if any.
func (d *Drive) Writer() (DriveAttachment, bool) {
	for _, a := range d.Attachments {
		if !a.ReadOnly {
			return a, true
		}
	}
	return DriveAttachment{}, false
}

// ReadOnlyFor reports whether the drive is mounted read-only in vmID.
func (d *Drive) ReadOnlyFor(vmID string) bool {
	a, _ := d.Attachment(vmID)
	return a.ReadOnly
}

// PrimaryVMID returns the writer's VM ID, else the first read-only
// attachment's VM ID, else "". It suits places that can show only one VM.
func (d *Drive) PrimaryVMID() string {
	if w, ok := d.Writer(); ok {
		return w.VMID
	}
	if len(d.Attachments) > 0 {
		return d.Attachments[0].VMID
	}
	return ""
}

// CreateDriveParams holds parameters for creating a new drive.
type CreateDriveParams struct {
	Owner     string
	Name      string // unique name
	Size      string // "1G", "500Mi", or raw bytes
	MountPath string // e.g. "/data"
}
