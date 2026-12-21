// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/batch/types"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Container names inside the task.
const (
	initContainer = "init"
	mainContainer = "main"
)

// StopReason is the reason given to TerminateJob by Stop.
const StopReason = "nexus: stopped"

// StopExitCode is the exit code recorded for a task Nexus terminated that
// reported none of its own.
const StopExitCode = 143

// MapState maps a provider job state to a WorkloadState (design 7.8).
func MapState(s types.JobStatus) domain.WorkloadState {
	switch s {
	case types.JobStatusSubmitted, types.JobStatusPending, types.JobStatusRunnable, types.JobStatusStarting:
		return domain.WorkloadCreated
	case types.JobStatusRunning:
		return domain.WorkloadRunning
	case types.JobStatusSucceeded, types.JobStatusFailed:
		return domain.WorkloadExited
	}
	return domain.WorkloadUnknown
}

func terminal(s types.JobStatus) bool {
	return s == types.JobStatusSucceeded || s == types.JobStatusFailed
}

// queueCancelReasons are the status reasons the job queue's time-limit
// actions report when they cancel a queued job.
var queueCancelReasons = []string{
	"CAPACITY:INSUFFICIENT_INSTANCE_CAPACITY",
	"MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE",
	"MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT",
	"MISCONFIGURATION:SERVICE_ROLE_PERMISSIONS",
}

// MapReason maps a provider status reason and the main container's reason to
// an ExitRecord reason (design section 10). It returns "" for an ordinary exit.
func MapReason(statusReason, containerReason string) string {
	all := statusReason + " " + containerReason
	lower := strings.ToLower(all)
	switch {
	case strings.Contains(all, "CannotPullContainerError") || strings.Contains(lower, "pull image"):
		return domain.ExitReasonCloudImagePull
	case strings.Contains(lower, "secretsmanager") || strings.Contains(lower, "ssm parameter") ||
		(strings.Contains(all, "ResourceInitializationError") && strings.Contains(lower, "secret")):
		return domain.ExitReasonCloudSecret
	case strings.Contains(lower, "host ec2") && strings.Contains(lower, "terminated"),
		strings.Contains(lower, "spot"), strings.Contains(lower, "interruption"):
		return domain.ExitReasonCloudInterrupted
	}
	for _, r := range queueCancelReasons {
		if strings.Contains(all, r) {
			return domain.ExitReasonCloudCapacity
		}
	}
	return ""
}

// isOOM reports whether a container reason is the provider's out-of-memory report.
func isOOM(containerReason string) bool {
	return strings.HasPrefix(containerReason, "OutOfMemoryError")
}

func ms(p *int64) time.Time {
	if p == nil || *p == 0 {
		return time.Time{}
	}
	return time.UnixMilli(*p).UTC()
}

// mainDetails returns the main container's exit code, reason and log stream
// from a job, whichever shape (multi-container or single container) it has.
func mainDetails(j types.JobDetail) (exit *int32, reason, stream string) {
	if j.EcsProperties != nil {
		for _, tp := range j.EcsProperties.TaskProperties {
			for _, c := range tp.Containers {
				if deref(c.Name) == mainContainer {
					return c.ExitCode, deref(c.Reason), deref(c.LogStreamName)
				}
			}
		}
	}
	if j.Container != nil {
		return j.Container.ExitCode, deref(j.Container.Reason), deref(j.Container.LogStreamName)
	}
	return nil, "", ""
}

// ExitFor builds the ExitRecord for a terminal job. It returns nil for a job
// that has not ended.
func ExitFor(j types.JobDetail) *domain.ExitRecord {
	if !terminal(j.Status) {
		return nil
	}
	code, creason, _ := mainDetails(j)
	sreason := deref(j.StatusReason)
	rec := &domain.ExitRecord{
		StartedAt:  ms(j.StartedAt),
		FinishedAt: ms(j.StoppedAt),
	}
	if code != nil {
		rec.ExitCode = int(*code)
	}
	if j.Status == types.JobStatusFailed {
		if code == nil || rec.ExitCode == 0 {
			rec.ExitCode = 1
			if sreason == StopReason {
				rec.ExitCode = StopExitCode
			}
		}
		msg := strings.TrimSpace(strings.Join(nonEmpty(sreason, creason), ": "))
		rec.Error = msg
	}
	if isOOM(creason) {
		rec.OOMKilled = true
	}
	rec.Reason = MapReason(sreason, creason)
	return rec
}

func nonEmpty(ss ...string) []string {
	var out []string
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
