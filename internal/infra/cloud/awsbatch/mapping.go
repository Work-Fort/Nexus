// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"fmt"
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
// actions report when they cancel a queued job. They are exactly the reasons
// AWS Batch accepts in jobStateTimeLimitActions; it refuses any other reason.
var queueCancelReasons = []string{
	"CAPACITY:INSUFFICIENT_INSTANCE_CAPACITY",
	"MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE",
	"MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT",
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
	case interrupted(statusReason) || interrupted(containerReason):
		return domain.ExitReasonCloudInterrupted
	}
	for _, r := range queueCancelReasons {
		if strings.Contains(all, r) {
			return domain.ExitReasonCloudCapacity
		}
	}
	return ""
}

// interrupted reports whether a reason is one of the provider's exact
// reclaim reports: an EC2 host (Spot reclaim or instance loss) is reported as
// "Host EC2 (instance i-...) terminated.", a Fargate Spot reclaim as "Your
// Spot Task was interrupted.".
func interrupted(reason string) bool {
	if strings.HasPrefix(reason, "Your Spot Task was interrupted") {
		return true
	}
	rest, ok := strings.CutPrefix(reason, "Host EC2 (instance ")
	return ok && strings.HasSuffix(strings.TrimSuffix(rest, "."), ") terminated")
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

// initExit is the stager init container's exit code, nil when it has none.
func initExit(j types.JobDetail) *int32 {
	if j.EcsProperties != nil {
		for _, tp := range j.EcsProperties.TaskProperties {
			for _, c := range tp.Containers {
				if deref(c.Name) == initContainer {
					return c.ExitCode
				}
			}
		}
	}
	return nil
}

// initStream is the stager init container's log stream, "" when the task has
// no init container. The provider reports it once the container has started;
// before that it is derived from the task ID, as the awslogs driver names it
// (<prefix>/<container>/<task id>), so a task that failed while starting its
// init container still has its log found.
func initStream(j types.JobDetail) string {
	if j.EcsProperties == nil {
		return ""
	}
	for _, tp := range j.EcsProperties.TaskProperties {
		for _, c := range tp.Containers {
			if deref(c.Name) != initContainer {
				continue
			}
			if s := deref(c.LogStreamName); s != "" {
				return s
			}
			if arn := deref(tp.TaskArn); arn != "" {
				return logStreamPrefix + "/" + initContainer + "/" + arn[strings.LastIndexByte(arn, '/')+1:]
			}
			return ""
		}
	}
	return ""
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
		if ic := initExit(j); ic != nil && *ic != 0 {
			msg = strings.TrimSpace(strings.Join(nonEmpty(msg, fmt.Sprintf("stager init exited %d", *ic)), ": "))
		}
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
