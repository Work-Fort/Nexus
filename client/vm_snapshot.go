// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"net/http"
	"net/url"
)

// VMSnapshot is a snapshot of a VM's root filesystem.
type VMSnapshot struct {
	ID        string `json:"id"`
	VMID      string `json:"vm_id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func vmSnapshotsPath(vmRef string) string {
	return "/v1/vms/" + url.PathEscape(vmRef) + "/snapshots"
}

// ListVMSnapshots lists a VM's snapshots.
func (c *Client) ListVMSnapshots(ctx context.Context, vmRef string) ([]VMSnapshot, error) {
	resp, err := c.get(ctx, vmSnapshotsPath(vmRef))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	out, err := decodeJSON[[]VMSnapshot](resp)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// CreateVMSnapshot takes a snapshot of a VM.
func (c *Client) CreateVMSnapshot(ctx context.Context, vmRef, name string) (*VMSnapshot, error) {
	resp, err := c.post(ctx, vmSnapshotsPath(vmRef), map[string]string{"name": name})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[VMSnapshot](resp)
}

// RestoreVMSnapshot puts a stopped VM back to a snapshot, named by its ID or name.
func (c *Client) RestoreVMSnapshot(ctx context.Context, vmRef, snapRef string) error {
	resp, err := c.post(ctx, vmSnapshotsPath(vmRef)+"/"+url.PathEscape(snapRef)+"/restore", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// DeleteVMSnapshot deletes a VM's snapshot, named by its ID or name.
func (c *Client) DeleteVMSnapshot(ctx context.Context, vmRef, snapRef string) error {
	resp, err := c.del(ctx, vmSnapshotsPath(vmRef)+"/"+url.PathEscape(snapRef))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}
