// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A failed or skipped required item makes a check unhealthy; a warning on an optional one
// does not.
func TestCloudPoolCheckHealthy(t *testing.T) {
	c := &domain.CloudPoolCheck{Items: []domain.CloudPoolCheckItem{
		{Name: "credentials", Required: true, Status: domain.CheckOK},
		{Name: "queue_time_limit", Required: true, Status: domain.CheckFailed},
		{Name: "instance_metadata", Status: domain.CheckWarning},
	}}
	if c.Healthy() {
		t.Error("a failed required item left the check healthy")
	}
	c.Items[1].Status = domain.CheckOK
	if !c.Healthy() {
		t.Error("only a warning on an optional item, yet unhealthy")
	}
	c.Items[0].Status = domain.CheckSkipped
	if c.Healthy() {
		t.Error("a skipped required item left the check healthy")
	}
}

// The remote object writes its int64 fields as JSON strings, leaves empty fields out, and
// reads int64 fields from strings or numbers, also within a build run as stored in the
// job's run column.
func TestJobRemoteJSON(t *testing.T) {
	r := domain.JobRemote{Pool: "burst", QueuedSeconds: 42, RunningSeconds: 120}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"pool":"burst","queued_seconds":"42","running_seconds":"120"}`; string(b) != want {
		t.Errorf("json %s, want %s", b, want)
	}
	for _, in := range []string{string(b), `{"pool":"burst","queued_seconds":42,"running_seconds":120,"later":1}`} {
		var back domain.JobRemote
		if err := json.Unmarshal([]byte(in), &back); err != nil || back != r {
			t.Errorf("%s decoded as %+v, %v", in, back, err)
		}
	}
	run := domain.BuildRun{Runtime: "cloud:burst", Remote: &r}
	rb, _ := json.Marshal(run)
	var back domain.BuildRun
	if err := json.Unmarshal(rb, &back); err != nil || back.Remote == nil || *back.Remote != r || back.Runtime != "cloud:burst" {
		t.Errorf("build run round trip: %s → %+v, %v", rb, back, err)
	}
}
