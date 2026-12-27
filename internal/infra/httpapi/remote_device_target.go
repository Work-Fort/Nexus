// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"errors"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// peerTarget is the lease target a bridge, confirm or lease-ended call names:
// one VM run or one job attempt.
type peerTarget struct {
	VMID, VMInstanceID string
	JobID, AttemptID   string
}

func (t peerTarget) isJob() bool { return t.JobID != "" }

// hostKey is the (vm id, instance) pair the BridgeHost keys the target by:
// a job attempt is keyed by remotedev.JobBridgeKey(job_id) and attempt_id.
func (t peerTarget) hostKey() (string, string) {
	if t.isJob() {
		return remotedev.JobBridgeKey(t.JobID), t.AttemptID
	}
	return t.VMID, t.VMInstanceID
}

// resolvePeerTarget reads the lease target of a peer call that may carry the
// legacy vm_id and vm_instance_id or a typed target. Setting both is refused,
// even when they name the same VM run. Every ID of the chosen kind is
// required: an empty ID is never a wildcard.
func resolvePeerTarget(legacyVM, legacyInstance string, t *nexusv1.PeerRemoteDeviceTarget) (peerTarget, error) {
	if t == nil {
		if legacyVM == "" || legacyInstance == "" {
			return peerTarget{}, errors.New("vm_id and vm_instance_id, or target, are required")
		}
		if remotedev.IsJobBridgeKey(legacyVM) {
			return peerTarget{}, errors.New("vm_id is not a vm id")
		}
		return peerTarget{VMID: legacyVM, VMInstanceID: legacyInstance}, nil
	}
	if legacyVM != "" || legacyInstance != "" {
		return peerTarget{}, errors.New("set either target or vm_id and vm_instance_id, not both")
	}
	switch {
	case t.GetVm() != nil:
		out := peerTarget{VMID: t.GetVm().GetVmId(), VMInstanceID: t.GetVm().GetVmInstanceId()}
		if out.VMID == "" || out.VMInstanceID == "" {
			return peerTarget{}, errors.New("a vm target needs vm_id and vm_instance_id")
		}
		if remotedev.IsJobBridgeKey(out.VMID) {
			return peerTarget{}, errors.New("vm_id is not a vm id")
		}
		return out, nil
	case t.GetJob() != nil:
		out := peerTarget{JobID: t.GetJob().GetJobId(), AttemptID: t.GetJob().GetAttemptId()}
		if out.JobID == "" || out.AttemptID == "" {
			return peerTarget{}, errors.New("a job target needs job_id and attempt_id")
		}
		return out, nil
	}
	return peerTarget{}, errors.New("target has no known kind")
}


// jobTargetProto is the typed job target of a job attempt.
func jobTargetProto(jobID, attemptID string) *nexusv1.PeerRemoteDeviceTarget {
	return &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{Job: &nexusv1.PeerAttachJobTarget{JobId: jobID, AttemptId: attemptID}}}
}

// bindWireTarget is the target fields a device node sends the VM host for
// rb: a VM run keeps the legacy vm_id and vm_instance_id (older VM hosts
// read them); a job attempt is sent only as a typed job target, which an
// older VM host refuses before any side effect.
func bindWireTarget(rb remotedev.RemoteBind) (vmID, instance string, t *nexusv1.PeerRemoteDeviceTarget) {
	if rb.JobID != "" {
		return "", "", jobTargetProto(rb.JobID, rb.AttemptID)
	}
	return rb.VMID, rb.VMInstanceID, nil
}

// specWireTarget is the target fields the VM host sends the device node for
// a bridge spec (confirm, lease-ended): a job attempt's bridge, keyed
// internally by remotedev.JobBridgeKey, goes out as a typed job target.
func specWireTarget(s remotedev.BridgeSpec) (vmID, instance string, t *nexusv1.PeerRemoteDeviceTarget) {
	if jobID, ok := remotedev.SplitJobBridgeKey(s.VMID); ok {
		return "", "", jobTargetProto(jobID, s.VMInstanceID)
	}
	return s.VMID, s.VMInstanceID, nil
}
