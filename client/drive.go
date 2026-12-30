// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// Drive represents a persistent data volume.
type Drive struct {
	ID string `json:"id"`
	// Owner and Tags decide which vm_scope covers the drive. A drive
	// without an owner is the operator's until one is assigned.
	Owner     string   `json:"owner,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Name      string   `json:"name"`
	SizeBytes uint64   `json:"size_bytes"`
	MountPath string   `json:"mount_path"`
	// VMID and ReadOnly describe the only attachment; they are unset when
	// the drive has none or several. Attachments lists every attachment.
	VMID        *string           `json:"vm_id,omitempty"`
	ReadOnly    bool              `json:"read_only,omitempty"`
	Attachments []DriveAttachment `json:"attachments"`
	CreatedAt   string            `json:"created_at"`
	// Tier is "hot", "cold", "migrating_to_cold" or "migrating_to_hot";
	// empty from a daemon without drive tiering.
	Tier string `json:"tier,omitempty"`
	// PinHot keeps the drive on the hot tier.
	PinHot        bool       `json:"pin_hot,omitempty"`
	TierUpdatedAt *time.Time `json:"tier_updated_at,omitempty"`
	// SnapshotCount is the number of live drive snapshots of this drive.
	SnapshotCount int `json:"snapshot_count,omitempty"`
	// SnapshotSpaceBytes is how much the drive's snapshots may hold beyond
	// its size.
	SnapshotSpaceBytes uint64 `json:"snapshot_space_bytes,omitempty"`
	// SnapshotSpaceFull: writes to the drive fail until an admin raises the
	// snapshot space or deletes snapshots.
	SnapshotSpaceFull bool `json:"snapshot_space_full,omitempty"`
}

// DriveAttachment is one VM's attachment of a drive. A drive may be attached
// read-only to any number of VMs plus writable to at most one.
type DriveAttachment struct {
	VMID     string `json:"vm_id"`
	ReadOnly bool   `json:"read_only"`
}

// CreateDriveParams holds parameters for creating a drive.
type CreateDriveParams struct {
	Owner     string   `json:"owner,omitempty"`
	Name      string   `json:"name"`
	Size      string   `json:"size"`
	MountPath string   `json:"mount_path"`
	Tags      []string `json:"tags,omitempty"`
}

// CreateDrive creates a new persistent data drive.
func (c *Client) CreateDrive(ctx context.Context, params CreateDriveParams) (*Drive, error) {
	resp, err := c.post(ctx, "/v1/drives", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// ListDrives returns all drives.
func (c *Client) ListDrives(ctx context.Context) ([]Drive, error) {
	resp, err := c.get(ctx, "/v1/drives")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	var drives []Drive
	if err := json.NewDecoder(resp.Body).Decode(&drives); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return drives, nil
}

// GetDrive retrieves a single drive by ID or name.
func (c *Client) GetDrive(ctx context.Context, ref string) (*Drive, error) {
	resp, err := c.get(ctx, "/v1/drives/"+url.PathEscape(ref))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// ResizeDrive changes a drive's size (such as "20G"). The drive may stay
// attached to running VMs.
func (c *Client) ResizeDrive(ctx context.Context, ref, size string) (*Drive, error) {
	resp, err := c.post(ctx, "/v1/drives/"+url.PathEscape(ref)+"/resize", map[string]string{"size": size})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// SetDrivePinHot sets or clears a drive's pin_hot flag. Pinning a cold drive
// does not stage it back immediately (see StageDriveHot).
func (c *Client) SetDrivePinHot(ctx context.Context, ref string, pin bool) (*Drive, error) {
	resp, err := c.put(ctx, "/v1/drives/"+url.PathEscape(ref)+"/pin-hot", map[string]bool{"pin_hot": pin})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// StageDriveHot stages a cold drive back to the hot tier now. It does
// nothing to a hot drive.
func (c *Client) StageDriveHot(ctx context.Context, ref string) (*Drive, error) {
	resp, err := c.post(ctx, "/v1/drives/"+url.PathEscape(ref)+"/stage-hot", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// SetDriveOwner assigns a drive's owner and replaces its tags. Only an
// operator may: a rule granting "*" or node:admin, the local host or a
// cluster peer.
// SetVMOwner hands a stopped VM to owner (PUT /v1/vms/{id}/owner). expected
// is the VM's current owner, "" for none; it is always sent.
func (c *Client) SetVMOwner(ctx context.Context, ref, owner, expected string) (*VM, error) {
	body := struct {
		Owner         string `json:"owner"`
		ExpectedOwner string `json:"expected_owner"`
	}{owner, expected}
	resp, err := c.put(ctx, "/v1/vms/"+url.PathEscape(ref)+"/owner", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VM](resp)
}

func (c *Client) SetDriveOwner(ctx context.Context, ref, owner string, tags []string) (*Drive, error) {
	body := struct {
		Owner string   `json:"owner"`
		Tags  []string `json:"tags,omitempty"`
	}{owner, tags}
	resp, err := c.put(ctx, "/v1/drives/"+url.PathEscape(ref)+"/owner", body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}

// DeleteDrive deletes a drive by ID or name.
func (c *Client) DeleteDrive(ctx context.Context, ref string) error {
	resp, err := c.del(ctx, "/v1/drives/"+url.PathEscape(ref))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// AttachDrive attaches a drive to a VM.
func (c *Client) AttachDrive(ctx context.Context, driveRef, vmRef string) error {
	return c.AttachDriveWithOptions(ctx, driveRef, vmRef, AttachDriveOptions{})
}

// AttachDriveOptions holds per-attachment settings.
type AttachDriveOptions struct {
	ReadOnly bool // mount the drive read-only for this attachment
}

// AttachDriveWithOptions attaches a drive to a VM with per-attachment settings.
func (c *Client) AttachDriveWithOptions(ctx context.Context, driveRef, vmRef string, opts AttachDriveOptions) error {
	body := map[string]any{"vm_id": vmRef}
	if opts.ReadOnly {
		body["read_only"] = true
	}
	return c.postExpectStatus(ctx, "/v1/drives/"+url.PathEscape(driveRef)+"/attach",
		body, http.StatusOK)
}

// DetachDrive detaches a drive from its only VM.
func (c *Client) DetachDrive(ctx context.Context, ref string) error {
	return c.DetachDriveFromVM(ctx, ref, "")
}

// DetachDriveFromVM detaches a drive from one VM (ID or name). vmRef may be
// empty when the drive has at most one attachment.
func (c *Client) DetachDriveFromVM(ctx context.Context, ref, vmRef string) error {
	path := "/v1/drives/" + url.PathEscape(ref) + "/detach"
	if vmRef != "" {
		path += "?vm_id=" + url.QueryEscape(vmRef)
	}
	return c.postExpectStatus(ctx, path, nil, http.StatusOK)
}

// CloneDriveParams holds parameters for cloning a drive.
type CloneDriveParams struct {
	SourceVolumeRef string `json:"source_volume_ref"`
	Name            string `json:"name"`
	MountPath       string `json:"mount_path,omitempty"`    // inherited from the source when empty
	SnapshotName    string `json:"snapshot_name,omitempty"` // retains the intermediate snapshot when set
	// AllowLive clones a source attached read-write to a running VM. The
	// result is only crash-consistent.
	AllowLive bool `json:"allow_live,omitempty"`
	// AllowFullCopy lets a source with snapshots be cloned as a full copy
	// (no data shared with it); without it such a clone fails with 409.
	AllowFullCopy bool `json:"allow_full_copy,omitempty"`
	// Tags are the new drive's tags; the source's are not copied.
	Tags []string `json:"tags,omitempty"`
}

// CloneDrive creates a copy-on-write clone of an existing drive.
func (c *Client) CloneDrive(ctx context.Context, params CloneDriveParams) (*Drive, error) {
	resp, err := c.post(ctx, "/v1/drives/clone", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[Drive](resp)
}
