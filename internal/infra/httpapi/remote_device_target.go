// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"errors"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
)

// peerTarget is the lease target a bridge, confirm or lease-ended call names:
// one VM run or one job attempt.
type peerTarget struct {
	VMID, VMInstanceID string
	JobID, AttemptID   string
}

func (t peerTarget) isJob() bool { return t.JobID != "" }

// resolvePeerTarget reads the lease target of a peer call that may carry the
// legacy vm_id and vm_instance_id or a typed target. Setting both is refused,
// even when they name the same VM run. Every ID of the chosen kind is
// required: an empty ID is never a wildcard.
func resolvePeerTarget(legacyVM, legacyInstance string, t *nexusv1.PeerRemoteDeviceTarget) (peerTarget, error) {
	if t == nil {
		if legacyVM == "" || legacyInstance == "" {
			return peerTarget{}, errors.New("vm_id and vm_instance_id, or target, are required")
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

// errJobBridgeUnsupported refuses job-attempt bridges on a VM host that cannot
// bind them inside the attempt's own network namespace. Binding them on a
// shared host address would let other jobs reach the device, so the call fails
// closed before any side effect.
var errJobBridgeUnsupported = errors.New("this node does not bridge job attempts: per-attempt network isolation is unavailable")
