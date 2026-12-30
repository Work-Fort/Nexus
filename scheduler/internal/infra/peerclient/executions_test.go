// SPDX-License-Identifier: Apache-2.0
package peerclient

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestMemberExecutions(t *testing.T) {
	c := isoServer(t, map[string]func(http.ResponseWriter, string){
		"GET /v1/jobs/ran/execution-attempts": reply(200, `{"job_id":"ran","attempts":[{"attempt_id":"x1","job_id":"ran","attempt":1,
			"role":"JOB_EXECUTION_ROLE_WORKER","head_job_id":"h","node_id":"n","terminal_state":"JOB_EXECUTION_STATE_RUNNING",
			"started_at":"2026-01-02T03:04:05Z","evidence":"JOB_EXECUTION_EVIDENCE_UNKNOWN","evidence_reason":"running",
			"allocated_device_classes":{},"phases":[{"phase_id":"p1","phase":"JOB_EXECUTION_PHASE_KIND_COMMAND","duration_ms":"0",
			"evidence":"JOB_EXECUTION_EVIDENCE_MEASURED","evidence_reason":"not_launched"}]}]}`),
		"GET /v1/jobs/odd/execution-attempts": reply(200, `[]`),
	})
	l, err := c.MemberExecutions(context.Background(), "m1", "ran")
	if err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	a := l[0]
	if a.ID != "x1" || a.HeadJobID != "h" || a.Role != domain.ExecutionWorker || a.State != domain.ExecutionRunning || a.MemoryMiB != nil ||
		a.DeviceClasses == nil || len(*a.DeviceClasses) != 0 || len(a.Phases) != 1 || a.Phases[0].DurationMS == nil || *a.Phases[0].DurationMS != 0 {
		t.Errorf("%+v", a)
	}
	if _, err := c.MemberExecutions(context.Background(), "m1", "odd"); !errors.Is(err, domain.ErrPeerUnreachable) {
		t.Errorf("an answer of another shape: %v", err)
	}
	if l, err := c.MemberExecutions(context.Background(), "m1", "absent"); err == nil {
		t.Errorf("a member without the route or the job: %v", l)
	}
}
