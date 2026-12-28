// SPDX-License-Identifier: Apache-2.0
package cloudwire_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/protosample"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/cloudwire"
)

var sampleAt = time.Date(2026, 12, 17, 8, 30, 0, 0, time.UTC)

// sameAsSample fails unless m's wire form is the Proto sample, value for value.
func sameAsSample(t *testing.T, m proto.Message, sample string) {
	t.Helper()
	b, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if want := protosample.Load(t, sample); !reflect.DeepEqual(got, want) {
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		t.Errorf("%s:\n got %s\nwant %s", sample, gb, wb)
	}
}

func samplePool() *domain.CloudPool {
	return &domain.CloudPool{
		Account: "main", Provider: "aws-batch", MaxConcurrent: 4, MaxJobMinutes: 120, MaxQueueMinutes: 30,
		Limits:        domain.CloudPoolLimits{VCPUs: 16, MemoryGiB: 64, DiskGiB: 100},
		Architectures: []string{"amd64"},
		ImagePrefixes: []string{"registry.example/team/"},
		StagerImage:   "registry.example/nexus-stager@sha256:00",
		Staging:       domain.CloudPoolStaging{Kind: "s3", Bucket: "nexus-staging"},
		Price:         &domain.CloudPoolPrice{Currency: "USD", VCPUHour: 0.04},
		DailyBudget:   20,
		AWSBatch:      &domain.CloudPoolAWSBatch{JobQueue: "nexus-burst", Platform: "fargate", ExecutionRoleARN: "nexus-exec", LogGroup: "logs"},
	}
}

func sampleCheck() *domain.CloudPoolCheck {
	return &domain.CloudPoolCheck{Pool: "burst", CheckedAt: sampleAt, Items: []domain.CloudPoolCheckItem{
		{Name: "credentials", Required: true, Status: domain.CheckOK, Detail: "expires in 55m"},
		{Name: "queue_time_limit", Required: true, Status: domain.CheckFailed, Detail: "no time-limit action on the queue"},
		{Name: "instance_metadata", Status: domain.CheckWarning, Detail: "options not readable by the pool identity"},
	}}
}

func sampleStatus() domain.CloudPoolStatus {
	return domain.CloudPoolStatus{
		Running: 2, Pending: 1, Healthy: true, Brokered: true, EstimatedSpendToday: 1.25,
		Unfit:  []domain.CloudProfileMisfit{{Profile: "big-shard", Reason: "memory_gib 128 exceeds the pool limit 64"}},
		Region: "region-1", LastCheck: sampleCheck(),
	}
}

// The pool list holds the list view only: no account, region, queue, roles, bucket or check.
func TestCloudPoolListIsTheProtoWireForm(t *testing.T) {
	pools := domain.CloudPools{"burst": samplePool()}
	sameAsSample(t, cloudwire.ListCloudPools(pools, func(string) domain.CloudPoolStatus { return sampleStatus() }),
		"nexus/v1/list_cloud_pools_response.json")
}

func TestCloudPoolDetailIsTheProtoWireForm(t *testing.T) {
	sameAsSample(t, cloudwire.CloudPool("burst", samplePool(), sampleStatus(), true), "nexus/v1/cloud_pool_detail.json")
}

// A failed required item makes the check unhealthy; a warning on an optional one does not.
func TestCloudPoolCheckIsTheProtoWireForm(t *testing.T) {
	c := sampleCheck()
	if c.Healthy() {
		t.Error("a failed required item left the check healthy")
	}
	sameAsSample(t, cloudwire.CloudPoolCheck(c), "nexus/v1/cloud_pool_check.json")
	c.Items[1].Status = domain.CheckOK
	if !c.Healthy() {
		t.Error("only a warning on an optional item, yet unhealthy")
	}
	c.Items[0].Status = domain.CheckSkipped
	if c.Healthy() {
		t.Error("a skipped required item left the check healthy")
	}
}

func TestCloudUsageIsTheProtoWireForm(t *testing.T) {
	sub, start, end := sampleAt, sampleAt.Add(2*time.Minute), sampleAt.Add(12*time.Minute)
	rows := []domain.CloudUsageRow{{
		JobID: "job_41", Attempt: 1, Owner: "flow", Pool: "burst", Provider: "aws-batch", ProviderJobID: "task-0001",
		VCPUsMilli: 2000, MemoryMiB: 8192, DiskGiB: 40, Arch: "amd64",
		SubmittedAt: &sub, StartedAt: &start, FinishedAt: &end, BilledSeconds: 600, Outcome: "done",
		EstimatedCost: 0.0198, Currency: "USD",
	}}
	sameAsSample(t, cloudwire.CloudUsage(rows), "nexus/v1/cloud_usage_response.json")
}

// Totals are per currency, in currency order; rows without a price have their own total.
func TestCloudUsageTotalsPerCurrency(t *testing.T) {
	got := cloudwire.CloudUsage([]domain.CloudUsageRow{
		{JobID: "a", BilledSeconds: 10, EstimatedCost: 1, Currency: "USD"},
		{JobID: "b", BilledSeconds: 5},
		{JobID: "c", BilledSeconds: 20, EstimatedCost: 2, Currency: "USD"},
	}).GetTotals()
	if len(got) != 2 || got[0].GetCurrency() != "" || got[0].GetTasks() != 1 || got[0].GetBilledSeconds() != 5 ||
		got[1].GetCurrency() != "USD" || got[1].GetTasks() != 2 || got[1].GetBilledSeconds() != 30 || got[1].GetEstimatedCost() != 3 {
		t.Errorf("totals: %v", got)
	}
}

// The remote object encodes as the Proto JobRemoteStatus and decodes back, whether its
// int64 fields come as JSON strings (ProtoJSON) or numbers.
func TestJobRemoteIsTheProtoWireForm(t *testing.T) {
	r := domain.JobRemote{
		Pool: "burst", Provider: "aws-batch", TaskName: "nexus-job_41-1", ProviderJobID: "task-0001", LogCursor: "c1",
		State: "running", StatusReason: "Task started", QueuedSeconds: 42, RunningSeconds: 120,
		EstimatedCost: 0.004, Currency: "USD",
	}
	sameAsSample(t, cloudwire.JobRemote(&r), "nexus/v1/job_remote_status.json")
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := wire.Marshal(cloudwire.JobRemote(&r))
	if string(b) != string(want) {
		t.Errorf("json %s, want %s", b, want)
	}
	for _, in := range []string{string(b), `{"pool":"burst","queued_seconds":42,"running_seconds":120}`} {
		var back domain.JobRemote
		if err := json.Unmarshal([]byte(in), &back); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if back.Pool != "burst" || back.QueuedSeconds != 42 || back.RunningSeconds != 120 {
			t.Errorf("%s decoded as %+v", in, back)
		}
	}
	// within a build run, as stored in the job's run column
	run := domain.BuildRun{Runtime: "cloud:burst", Remote: &r}
	rb, _ := json.Marshal(run)
	var back domain.BuildRun
	if err := json.Unmarshal(rb, &back); err != nil || back.Remote == nil || *back.Remote != r || back.Runtime != "cloud:burst" {
		t.Errorf("build run round trip: %s → %+v, %v", rb, back, err)
	}
}

// The domain's own encoding of the remote object is that of the Proto message, byte for
// byte: each field set or empty, and strings that JSON encoders may escape differently.
func TestJobRemoteJSONMatchesProtoBytes(t *testing.T) {
	for _, r := range []domain.JobRemote{
		{},
		{Pool: "burst"},
		{QueuedSeconds: -1, RunningSeconds: 1 << 60, EstimatedCost: 1e-9},
		{EstimatedCost: 1e21, Currency: "USD"},
		{StatusReason: "a<b>&\"c\"\\\n\r\t\b\f\x01\x7f é"},
	} {
		want, err := wire.Marshal(cloudwire.JobRemote(&r))
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("json %s, want %s", got, want)
		}
		var back domain.JobRemote
		if err := json.Unmarshal(got, &back); err != nil || back != r {
			t.Errorf("%s decoded as %+v, %v", got, back, err)
		}
	}
}
