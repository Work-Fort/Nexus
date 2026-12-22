// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
)

func goodQueue(seconds int32) types.JobQueueDetail {
	q := types.JobQueueDetail{JobQueueName: aws.String("q"), State: types.JQStateEnabled, Status: types.JQStatusValid}
	for _, r := range RequiredQueueReasons() {
		q.JobStateTimeLimitActions = append(q.JobStateTimeLimitActions, types.JobStateTimeLimitAction{
			Action: types.JobStateTimeLimitActionsActionCancel, State: types.JobStateTimeLimitActionsStateRunnable,
			Reason: aws.String(r), MaxTimeSeconds: aws.Int32(seconds),
		})
	}
	return q
}

func TestCheckQueue(t *testing.T) {
	cases := []struct {
		name    string
		q       *types.JobQueueDetail
		minutes int
		ok      bool
		problem string
	}{
		{"pass", ptr(goodQueue(1800)), 30, true, ""},
		{"shorter limit passes", ptr(goodQueue(600)), 30, true, ""},
		{"longer limit", ptr(goodQueue(1801)), 30, false, "longer than max_queue_minutes"},
		{"disabled", func() *types.JobQueueDetail { q := goodQueue(600); q.State = types.JQStateDisabled; return &q }(), 30, false, "ENABLED"},
		{"missing reason", func() *types.JobQueueDetail {
			q := goodQueue(600)
			q.JobStateTimeLimitActions = q.JobStateTimeLimitActions[1:]
			return &q
		}(), 30, false, "INSUFFICIENT_INSTANCE_CAPACITY"},
		{"wrong state", func() *types.JobQueueDetail {
			q := goodQueue(600)
			q.JobStateTimeLimitActions[2].State = "RUNNING"
			return &q
		}(), 30, false, "JOB_RESOURCE_REQUIREMENT"},
		{"not found", nil, 30, false, "not found"},
		{"minutes out of range", ptr(goodQueue(600)), 5, false, "outside"},
	}
	for _, c := range cases {
		r, fb, _ := newRT(t, PlatformFargate)
		if c.q != nil {
			fb.queues = []types.JobQueueDetail{*c.q}
		}
		res, err := r.CheckQueue(context.Background(), c.minutes)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if res.OK != c.ok {
			t.Errorf("%s: ok=%v problems=%v", c.name, res.OK, res.Problems)
		}
		if c.problem != "" && !strings.Contains(strings.Join(res.Problems, "\n"), c.problem) {
			t.Errorf("%s: problems %v lack %q", c.name, res.Problems, c.problem)
		}
		if res.QueueExpiry != "job_state_time_limit_actions" {
			t.Errorf("%s: queue_expiry %q", c.name, res.QueueExpiry)
		}
		// The entrypoint limit is reported whatever the queue's state, and never
		// fails the check.
		if len(res.Notes) != 1 || res.Notes[0] != EntrypointNote || !strings.Contains(EntrypointNote, "ENTRYPOINT") {
			t.Errorf("%s: notes %v", c.name, res.Notes)
		}
	}
}

func ptr[T any](v T) *T { return &v }
