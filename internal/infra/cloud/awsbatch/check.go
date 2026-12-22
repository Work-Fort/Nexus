// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
)

// Bounds of a pool's max_queue_minutes: the provider accepts time limits of
// 600 to 86 400 seconds (design 7.8).
const (
	MinQueueMinutes = 10
	MaxQueueMinutes = 1440
)

// RequiredQueueReasons are the RUNNABLE reasons the job queue must cancel on.
func RequiredQueueReasons() []string {
	return append([]string(nil), queueCancelReasons...)
}

// QueueCheck is the outcome of checking a pool's job queue.
type QueueCheck struct {
	OK bool `json:"ok"`
	// QueueExpiry names the provider-side expiry of queued tasks:
	// "job_state_time_limit_actions" for this adapter (design 7.9).
	QueueExpiry string   `json:"queue_expiry"`
	Problems    []string `json:"problems,omitempty"`
	// Notes are limits of the adapter the operator should know about; they
	// do not fail the check.
	Notes []string `json:"notes,omitempty"`
}

// EntrypointNote is the pool check's note on image entrypoints. AWS Batch
// jobs on ECS (Fargate and EC2) take a container command but no entrypoint:
// neither the job definition's container properties nor the submission's
// overrides can set one (only EKS jobs can). The main container's command
// /nexus/bin/nexus-stager run therefore replaces the image's CMD and keeps
// its ENTRYPOINT.
const EntrypointNote = "profile images must have no ENTRYPOINT, or one that executes its arguments " +
	"(for example a script ending in exec \"$@\"): AWS Batch cannot override an image's entrypoint, " +
	"so the step command /nexus/bin/nexus-stager run is passed to it as arguments"

// CheckQueue reads the pool's job queue (DescribeJobQueues) and fails it
// unless the queue is enabled and carries, for every required reason, a
// CANCEL action on RUNNABLE whose maxTimeSeconds is at most
// maxQueueMinutes × 60. A pool that fails admits no jobs.
func (r *Runtime) CheckQueue(ctx context.Context, maxQueueMinutes int) (QueueCheck, error) {
	res := QueueCheck{QueueExpiry: "job_state_time_limit_actions", Notes: []string{EntrypointNote}}
	if maxQueueMinutes < MinQueueMinutes || maxQueueMinutes > MaxQueueMinutes {
		res.Problems = append(res.Problems, fmt.Sprintf("max_queue_minutes %d is outside %d to %d", maxQueueMinutes, MinQueueMinutes, MaxQueueMinutes))
		return res, nil
	}
	out, err := r.o.Batch.DescribeJobQueues(ctx, &batch.DescribeJobQueuesInput{JobQueues: []string{r.o.JobQueue}})
	if err != nil {
		return res, fmt.Errorf("aws batch: describe job queue: %w", err)
	}
	if len(out.JobQueues) == 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("job queue %q not found", r.o.JobQueue))
		return res, nil
	}
	q := out.JobQueues[0]
	res.Problems = append(res.Problems, CheckQueueDetail(q, maxQueueMinutes)...)
	res.OK = len(res.Problems) == 0
	return res, nil
}

// CheckQueueDetail lists what is wrong with a job queue for a pool with the
// given max_queue_minutes. Empty means the queue passes.
func CheckQueueDetail(q types.JobQueueDetail, maxQueueMinutes int) []string {
	var problems []string
	if q.State != types.JQStateEnabled {
		problems = append(problems, fmt.Sprintf("job queue state is %q, want ENABLED", q.State))
	}
	if q.Status != "" && q.Status != types.JQStatusValid && q.Status != types.JQStatusUpdating && q.Status != types.JQStatusCreating {
		problems = append(problems, fmt.Sprintf("job queue status is %q", q.Status))
	}
	limit := int32(maxQueueMinutes * 60)
	for _, reason := range queueCancelReasons {
		found := false
		for _, a := range q.JobStateTimeLimitActions {
			if aws.ToString(a.Reason) != reason || a.State != types.JobStateTimeLimitActionsStateRunnable {
				continue
			}
			if a.Action != types.JobStateTimeLimitActionsActionCancel {
				continue
			}
			found = true
			if s := aws.ToInt32(a.MaxTimeSeconds); s > limit {
				problems = append(problems, fmt.Sprintf("time limit for %s is %ds, longer than max_queue_minutes (%ds)", reason, s, limit))
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("no CANCEL action on RUNNABLE for reason %s", reason))
		}
	}
	return problems
}
