// SPDX-License-Identifier: Apache-2.0

// Package execwire turns execution attempts into Proto's nexus/v1/job_execution_attempts.proto
// and back (a head reads its members' records).
package execwire

import (
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var roles = map[domain.ExecutionRole]nexusv1.JobExecutionRole{
	domain.ExecutionWorker: nexusv1.JobExecutionRole_JOB_EXECUTION_ROLE_WORKER,
	domain.ExecutionHead:   nexusv1.JobExecutionRole_JOB_EXECUTION_ROLE_HEAD,
}

var states = map[domain.ExecutionState]nexusv1.JobExecutionState{
	domain.ExecutionRunning:     nexusv1.JobExecutionState_JOB_EXECUTION_STATE_RUNNING,
	domain.ExecutionDone:        nexusv1.JobExecutionState_JOB_EXECUTION_STATE_DONE,
	domain.ExecutionFailed:      nexusv1.JobExecutionState_JOB_EXECUTION_STATE_FAILED,
	domain.ExecutionCancelled:   nexusv1.JobExecutionState_JOB_EXECUTION_STATE_CANCELLED,
	domain.ExecutionInterrupted: nexusv1.JobExecutionState_JOB_EXECUTION_STATE_INTERRUPTED,
	domain.ExecutionLost:        nexusv1.JobExecutionState_JOB_EXECUTION_STATE_LOST,
}

var kinds = map[domain.ExecutionPhaseKind]nexusv1.JobExecutionPhaseKind{
	domain.PhaseMixed:   nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_UNSPECIFIED,
	domain.PhaseFetch:   nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_FETCH,
	domain.PhaseInstall: nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_INSTALL,
	domain.PhaseSetup:   nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_SETUP,
	domain.PhaseCommand: nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_COMMAND,
	domain.PhaseCollect: nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_COLLECT,
	domain.PhaseRestore: nexusv1.JobExecutionPhaseKind_JOB_EXECUTION_PHASE_KIND_RESTORE,
}

var evidences = map[domain.ExecutionEvidence]nexusv1.JobExecutionEvidence{
	domain.EvidenceMeasured:    nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_MEASURED,
	domain.EvidenceApproximate: nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_APPROXIMATE,
	domain.EvidenceUnknown:     nexusv1.JobExecutionEvidence_JOB_EXECUTION_EVIDENCE_UNKNOWN,
}

// back finds the domain value of a wire value; other for one this version does not know.
func back[D comparable, W comparable](m map[D]W, w W, other D) D {
	for d, v := range m {
		if v == w {
			return d
		}
	}
	return other
}

func text(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parse(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

// List is the answer of GET /v1/jobs/{id}/execution-attempts.
func List(jobID string, list []*domain.ExecutionAttempt) *nexusv1.ListJobExecutionAttemptsResponse {
	out := &nexusv1.ListJobExecutionAttemptsResponse{JobId: jobID}
	for _, a := range list {
		m := &nexusv1.JobExecutionAttempt{AttemptId: a.ID, JobId: a.JobID, Attempt: int32(a.Attempt), RetryOf: a.RetryOf, //nolint:gosec // small numbers
			Role: roles[a.Role], HeadJobId: a.HeadJobID, MemberJobId: a.MemberJobID, NodeId: a.NodeID, TerminalState: states[a.State],
			StartedAt: text(a.StartedAt), FinishedAt: text(a.FinishedAt), Evidence: evidences[a.Evidence], EvidenceReason: a.Reason,
			AllocatedMemoryMib: a.MemoryMiB, AllocatedVcpus: a.VCPUs}
		if a.DeviceClasses != nil {
			m.AllocatedDeviceClasses = &nexusv1.ObservedStringList{Values: *a.DeviceClasses}
		}
		for _, p := range a.Phases {
			m.Phases = append(m.Phases, &nexusv1.JobExecutionPhase{PhaseId: p.ID, Phase: kinds[p.Kind], StepId: p.StepID, StepName: p.StepName,
				StartedAt: text(p.StartedAt), FinishedAt: text(p.FinishedAt), DurationMs: p.DurationMS, Evidence: evidences[p.Evidence], EvidenceReason: p.Reason})
		}
		out.Attempts = append(out.Attempts, m)
	}
	return out
}

// Attempts reads a member's answer. What this version does not know is unknown: it never
// counts as a worker, as command time or as a measurement.
func Attempts(r *nexusv1.ListJobExecutionAttemptsResponse) []*domain.ExecutionAttempt {
	out := make([]*domain.ExecutionAttempt, 0, len(r.GetAttempts()))
	for _, m := range r.GetAttempts() {
		a := &domain.ExecutionAttempt{ID: m.GetAttemptId(), JobID: m.GetJobId(), Attempt: int(m.GetAttempt()), RetryOf: m.GetRetryOf(),
			Role: back(roles, m.GetRole(), ""), HeadJobID: m.GetHeadJobId(), MemberJobID: m.GetMemberJobId(), NodeID: m.GetNodeId(),
			State: back(states, m.GetTerminalState(), ""), StartedAt: parse(m.GetStartedAt()), FinishedAt: parse(m.GetFinishedAt()),
			Evidence: back(evidences, m.GetEvidence(), domain.EvidenceUnknown), Reason: m.GetEvidenceReason(),
			MemoryMiB: m.AllocatedMemoryMib, VCPUs: m.AllocatedVcpus}
		if l := m.GetAllocatedDeviceClasses(); l != nil {
			v := append([]string{}, l.GetValues()...)
			a.DeviceClasses = &v
		}
		for _, p := range m.GetPhases() {
			a.Phases = append(a.Phases, domain.ExecutionPhase{ID: p.GetPhaseId(), Kind: back(kinds, p.GetPhase(), domain.PhaseMixed),
				StepID: p.GetStepId(), StepName: p.GetStepName(), StartedAt: parse(p.GetStartedAt()), FinishedAt: parse(p.GetFinishedAt()),
				DurationMS: p.DurationMs, Evidence: back(evidences, p.GetEvidence(), domain.EvidenceUnknown), Reason: p.GetEvidenceReason()})
		}
		out = append(out, a)
	}
	return out
}
