// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Stream open: a VM lease needs vm_id and vm_instance_id (empty is never a
// wildcard), a job attempt lease needs both empty. Either violation is a
// validation error; a wrong token or peer learns nothing about the lease kind.
func TestAttachRemoteStreamTargetRules(t *testing.T) {
	r := newRemoteEnv(t)
	c := r.e.dial("alice")
	devs := c.register(adb("A"))
	l, err := r.e.m.Lease(context.Background(), LeaseRequest{DeviceID: devs[0].ID, RemoteVM: remoteTarget(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	rb, _, ok := r.e.m.RemoteBindOf(l.LeaseID)
	if !ok {
		t.Fatal("no remote bind")
	}
	full := RemoteCheck{LeaseID: rb.LeaseID, Generation: rb.Generation, DeviceID: rb.DeviceID, VMID: rb.VMID, VMInstanceID: rb.VMInstanceID, VMNodeID: "node-b", BridgeToken: rb.BridgeToken}

	for name, mut := range map[string]func(*RemoteCheck){
		"empty vm_id":          func(c *RemoteCheck) { c.VMID = "" },
		"empty vm_instance_id": func(c *RemoteCheck) { c.VMInstanceID = "" },
		"both empty":           func(c *RemoteCheck) { c.VMID, c.VMInstanceID = "", "" },
	} {
		chk := full
		mut(&chk)
		if _, err := r.e.m.AttachRemoteStream(chk, "node-b"); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("vm lease, %s: %v, want validation", name, err)
		}
	}
	bad := full
	bad.VMID, bad.BridgeToken = "", "nope"
	if _, err := r.e.m.AttachRemoteStream(bad, "node-b"); !errors.Is(err, ErrRemoteInvalidToken) {
		t.Errorf("bad token: %v, want invalid token", err)
	}
	if _, err := r.e.m.AttachRemoteStream(full, "node-b"); err != nil {
		t.Errorf("vm lease with its run: %v", err)
	}

	// Turn the lease into a job attempt lease.
	r.e.m.mu.Lock()
	lz := r.e.m.leases[l.LeaseID]
	lz.remote.bind.VMID, lz.remote.bind.VMInstanceID = "", ""
	lz.remote.bind.JobID, lz.remote.bind.AttemptID = "job-1", "att-1"
	r.e.m.mu.Unlock()
	if _, err := r.e.m.AttachRemoteStream(full, "node-b"); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("job lease with vm ids: %v, want validation", err)
	}
	job := full
	job.VMID, job.VMInstanceID = "", ""
	if _, err := r.e.m.AttachRemoteStream(job, "node-b"); err != nil {
		t.Errorf("job lease without vm ids: %v", err)
	}
	// Confirm names the job attempt exactly.
	job.JobID, job.AttemptID = "job-1", "att-2"
	if _, err := r.e.m.ConfirmRemote(job, "node-b"); !errors.Is(err, ErrRemoteMismatch) {
		t.Errorf("confirm with another attempt: %v, want mismatch", err)
	}
	job.AttemptID = "att-1"
	if _, err := r.e.m.ConfirmRemote(job, "node-b"); err != nil {
		t.Errorf("confirm with its attempt: %v", err)
	}
}
