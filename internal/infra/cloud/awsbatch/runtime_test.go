// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	lt "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/smithy-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// fakeBatch is an in-memory BatchAPI.
type fakeBatch struct {
	mu        sync.Mutex
	jobs      []types.JobDetail
	defs      []types.JobDefinition
	queues    []types.JobQueueDetail
	submits   []*batch.SubmitJobInput
	registers int
	terminate []string
	pageSize  int
	hide      bool // ListJobs returns nothing (lagging lookup)
	clock     int64
	descErrs  []error // returned by the next DescribeJobs calls, one each
}

func (f *fakeBatch) SubmitJob(_ context.Context, in *batch.SubmitJobInput, _ ...func(*batch.Options)) (*batch.SubmitJobOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.submits = append(f.submits, in)
	f.clock++
	id := fmt.Sprintf("job-%d", len(f.jobs)+1)
	f.jobs = append(f.jobs, types.JobDetail{
		JobId: aws.String(id), JobName: in.JobName, JobQueue: in.JobQueue, Status: types.JobStatusSubmitted,
		Tags: in.Tags, CreatedAt: aws.Int64(f.clock),
	})
	return &batch.SubmitJobOutput{JobId: aws.String(id), JobName: in.JobName}, nil
}

func (f *fakeBatch) DescribeJobs(_ context.Context, in *batch.DescribeJobsInput, _ ...func(*batch.Options)) (*batch.DescribeJobsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(in.Jobs) > 100 {
		return nil, errors.New("too many jobs")
	}
	if len(f.descErrs) > 0 {
		err := f.descErrs[0]
		f.descErrs = f.descErrs[1:]
		return nil, err
	}
	out := &batch.DescribeJobsOutput{}
	for _, id := range in.Jobs {
		for _, j := range f.jobs {
			if aws.ToString(j.JobId) == id {
				out.Jobs = append(out.Jobs, j)
			}
		}
	}
	return out, nil
}

func (f *fakeBatch) ListJobs(_ context.Context, in *batch.ListJobsInput, _ ...func(*batch.Options)) (*batch.ListJobsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hide {
		return &batch.ListJobsOutput{}, nil
	}
	var all []types.JobSummary
	for _, j := range f.jobs {
		name := aws.ToString(j.JobName)
		ok := true
		for _, flt := range in.Filters {
			if aws.ToString(flt.Name) == "JOB_NAME" {
				v := flt.Values[0]
				if strings.HasSuffix(v, "*") {
					ok = strings.HasPrefix(name, strings.TrimSuffix(v, "*"))
				} else {
					ok = name == v
				}
			}
		}
		if len(in.Filters) == 0 && in.JobStatus != "" && j.Status != in.JobStatus {
			ok = false
		}
		if ok {
			all = append(all, types.JobSummary{JobId: j.JobId, JobName: j.JobName, Status: j.Status, CreatedAt: j.CreatedAt})
		}
	}
	start := 0
	if in.NextToken != nil {
		start, _ = strconv.Atoi(*in.NextToken)
	}
	size := f.pageSize
	if size == 0 {
		size = 100
	}
	end := min(start+size, len(all))
	out := &batch.ListJobsOutput{JobSummaryList: all[start:end]}
	if end < len(all) {
		out.NextToken = aws.String(strconv.Itoa(end))
	}
	return out, nil
}

func (f *fakeBatch) TerminateJob(_ context.Context, in *batch.TerminateJobInput, _ ...func(*batch.Options)) (*batch.TerminateJobOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.terminate = append(f.terminate, aws.ToString(in.JobId))
	for i := range f.jobs {
		if aws.ToString(f.jobs[i].JobId) == aws.ToString(in.JobId) && !terminal(f.jobs[i].Status) {
			f.jobs[i].Status = types.JobStatusFailed
			f.jobs[i].StatusReason = in.Reason
		}
	}
	return &batch.TerminateJobOutput{}, nil
}

func (f *fakeBatch) RegisterJobDefinition(_ context.Context, in *batch.RegisterJobDefinitionInput, _ ...func(*batch.Options)) (*batch.RegisterJobDefinitionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registers++
	arn := "arn:def/" + aws.ToString(in.JobDefinitionName) + ":1"
	f.defs = append(f.defs, types.JobDefinition{JobDefinitionName: in.JobDefinitionName, JobDefinitionArn: aws.String(arn), Revision: aws.Int32(1), Status: aws.String("ACTIVE")})
	return &batch.RegisterJobDefinitionOutput{JobDefinitionArn: aws.String(arn), JobDefinitionName: in.JobDefinitionName, Revision: aws.Int32(1)}, nil
}

func (f *fakeBatch) DescribeJobDefinitions(_ context.Context, in *batch.DescribeJobDefinitionsInput, _ ...func(*batch.Options)) (*batch.DescribeJobDefinitionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &batch.DescribeJobDefinitionsOutput{}
	for _, d := range f.defs {
		if aws.ToString(d.JobDefinitionName) == aws.ToString(in.JobDefinitionName) {
			out.JobDefinitions = append(out.JobDefinitions, d)
		}
	}
	return out, nil
}

func (f *fakeBatch) DescribeJobQueues(_ context.Context, _ *batch.DescribeJobQueuesInput, _ ...func(*batch.Options)) (*batch.DescribeJobQueuesOutput, error) {
	return &batch.DescribeJobQueuesOutput{JobQueues: f.queues}, nil
}

func (f *fakeBatch) set(id string, mut func(*types.JobDetail)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.jobs {
		if aws.ToString(f.jobs[i].JobId) == id {
			mut(&f.jobs[i])
		}
	}
}

// fakeLogs pages a fixed list of events two at a time.
type fakeLogs struct {
	events  []string
	fail    bool
	streams []string        // every stream read, in order
	missing map[string]bool // streams that do not exist
}

func (f *fakeLogs) GetLogEvents(_ context.Context, in *cloudwatchlogs.GetLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogEventsOutput, error) {
	if f.fail {
		return nil, errors.New("throttled")
	}
	f.streams = append(f.streams, aws.ToString(in.LogStreamName))
	if f.missing[aws.ToString(in.LogStreamName)] {
		return nil, &lt.ResourceNotFoundException{Message: aws.String("The specified log stream does not exist.")}
	}
	if !aws.ToBool(in.StartFromHead) {
		n := len(f.events)
		if in.Limit != nil {
			n = min(n, int(*in.Limit))
		}
		var ev []lt.OutputLogEvent
		for _, m := range f.events[len(f.events)-n:] {
			ev = append(ev, lt.OutputLogEvent{Message: aws.String(m)})
		}
		return &cloudwatchlogs.GetLogEventsOutput{Events: ev}, nil
	}
	pos := 0
	if in.NextToken != nil {
		pos, _ = strconv.Atoi(strings.TrimPrefix(*in.NextToken, "f/"))
	}
	end := min(pos+2, len(f.events))
	var ev []lt.OutputLogEvent
	for _, m := range f.events[pos:end] {
		ev = append(ev, lt.OutputLogEvent{Message: aws.String(m)})
	}
	return &cloudwatchlogs.GetLogEventsOutput{Events: ev, NextForwardToken: aws.String("f/" + strconv.Itoa(end))}, nil
}

func newRT(t *testing.T, platform string) (*Runtime, *fakeBatch, *fakeLogs) {
	t.Helper()
	fb, fl := &fakeBatch{}, &fakeLogs{}
	r, err := New(Options{
		Pool: "burst", ClusterID: "c1", NamePrefix: "nx-c1-", JobQueue: "q", Platform: platform,
		ExecutionRoleARN: "arn:exec", LogGroup: "lg", Batch: fb, Logs: fl, PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r, fb, fl
}

func spec(name string) domain.WorkloadSpec {
	return domain.WorkloadSpec{
		ID: name, Runtime: domain.CloudRuntimeKind("burst"),
		Image:     "registry.example/app@sha256:" + strings.Repeat("a", 64),
		Command:   []string{"/stage/nexus-stager", "run"},
		Env:       []string{"A=1"},
		Resources: domain.ResourceLimits{MemoryBytes: 3 << 30},
		CPUMilli:  1500, Timeout: 30 * time.Minute,
		Labels: map[string]string{"nexus.job": "j1"},
		Init: &domain.WorkloadInit{
			Image: "registry.example/nexus-stager@sha256:" + strings.Repeat("b", 64), Command: []string{"init"},
			Env: []string{"NEXUS_MANIFEST_URL=https://signed"}, SharedPath: "/stage",
		},
	}
}

func TestSubmitRequestShape(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	if _, err := r.Run(context.Background(), spec("nx-c1-j1")); err != nil {
		t.Fatal(err)
	}
	if len(fb.submits) != 1 {
		t.Fatalf("submits = %d", len(fb.submits))
	}
	in := fb.submits[0]
	if aws.ToString(in.JobName) != "nx-c1-j1" || aws.ToString(in.JobQueue) != "q" {
		t.Fatalf("name/queue: %v %v", aws.ToString(in.JobName), aws.ToString(in.JobQueue))
	}
	if in.Tags[TagCluster] != "c1" || in.Tags[TagPool] != "burst" || in.Tags["nexus.job"] != "j1" {
		t.Fatalf("tags: %v", in.Tags)
	}
	if aws.ToInt32(in.RetryStrategy.Attempts) != 1 {
		t.Fatal("retries must be 1")
	}
	if got := aws.ToInt32(in.Timeout.AttemptDurationSeconds); got != int32((45 * time.Minute).Seconds()) {
		t.Fatalf("timeout = %d", got)
	}
	cs := in.EcsPropertiesOverride.TaskProperties[0].Containers
	if len(cs) != 2 || aws.ToString(cs[0].Name) != initContainer || aws.ToString(cs[1].Name) != mainContainer {
		t.Fatalf("containers: %+v", cs)
	}
	if aws.ToString(cs[0].Environment[0].Name) != "NEXUS_MANIFEST_URL" {
		t.Fatal("manifest url not passed to init")
	}
	// 1.5 vCPU, 3 GiB plus the init share (0.25 vCPU, 128 MiB) rounds up to
	// a 2 vCPU, 4096 MiB task; the main container gets all but the init share.
	if got := reqMap(cs[0].ResourceRequirements); got[types.ResourceTypeVcpu] != "0.25" || got[types.ResourceTypeMemory] != "128" {
		t.Fatalf("init reqs: %v", got)
	}
	if got := reqMap(cs[1].ResourceRequirements); got[types.ResourceTypeVcpu] != "1.75" || got[types.ResourceTypeMemory] != "3968" {
		t.Fatalf("main reqs: %v", got)
	}
}

func reqMap(rs []types.ResourceRequirement) map[types.ResourceType]string {
	m := map[types.ResourceType]string{}
	for _, q := range rs {
		m[q.Type] = aws.ToString(q.Value)
	}
	return m
}

// taskSize sums the containers' requirements, failing when a container lacks
// a VCPU or MEMORY requirement (the provider refuses such a definition).
func taskSize(t *testing.T, what string, reqs [][]types.ResourceRequirement) Resources {
	t.Helper()
	var sum Resources
	for i, rs := range reqs {
		m := reqMap(rs)
		v, err := strconv.ParseFloat(m[types.ResourceTypeVcpu], 64)
		if err != nil || v <= 0 {
			t.Fatalf("%s: container %d has no vcpu requirement: %v", what, i, m)
		}
		mem, err := strconv.ParseInt(m[types.ResourceTypeMemory], 10, 64)
		if err != nil || mem <= 0 {
			t.Fatalf("%s: container %d has no memory requirement: %v", what, i, m)
		}
		sum.CPUMilli += int64(v*1000 + 0.5)
		sum.MemoryMiB += mem
	}
	return sum
}

func fargateSize(r Resources) bool {
	for _, c := range fargateCombos {
		if c.cpuMilli != r.CPUMilli {
			continue
		}
		for _, m := range c.memMiB {
			if m == r.MemoryMiB {
				return true
			}
		}
	}
	return false
}

// Every container in the definition and in each submission carries VCPU and
// MEMORY, and on Fargate the containers sum to a supported size that covers
// the request.
func TestEveryContainerSizedAndTaskIsFargateSize(t *testing.T) {
	for _, withInit := range []bool{true, false} {
		for _, c := range []struct{ cpu, mem int64 }{{0, 512}, {250, 512}, {250, 2048}, {1500, 3 << 10}, {4000, 30 << 10}, {8000, 16 << 10}} {
			r, fb, _ := newRT(t, PlatformFargate)
			s := spec("nx-c1-a")
			s.CPUMilli, s.Resources.MemoryBytes = c.cpu, c.mem*mib
			if !withInit {
				s.Init = nil
			}
			what := fmt.Sprintf("init=%v %dm/%dMiB", withInit, c.cpu, c.mem)
			var defReqs [][]types.ResourceRequirement
			for _, ct := range r.DefinitionInput(s).EcsProperties.TaskProperties[0].Containers {
				defReqs = append(defReqs, ct.ResourceRequirements)
			}
			if got := taskSize(t, what+" definition", defReqs); !fargateSize(got) {
				t.Fatalf("%s: definition sums to %+v, not a fargate size", what, got)
			}
			if _, err := r.Run(context.Background(), s); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			cs := fb.submits[0].EcsPropertiesOverride.TaskProperties[0].Containers
			var subReqs [][]types.ResourceRequirement
			for _, ct := range cs {
				subReqs = append(subReqs, ct.ResourceRequirements)
			}
			if got := taskSize(t, what+" submit", subReqs); !fargateSize(got) {
				t.Fatalf("%s: submission sums to %+v, not a fargate size", what, got)
			}
			main := taskSize(t, what+" main", [][]types.ResourceRequirement{cs[len(cs)-1].ResourceRequirements})
			wantCPU := c.cpu
			if wantCPU <= 0 {
				wantCPU = 1000
			}
			if main.CPUMilli < wantCPU || main.MemoryMiB < c.mem {
				t.Fatalf("%s: main container %+v is below the request", what, main)
			}
		}
	}
}

func TestMinimumAttemptDuration(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	r.o.TimeoutMargin = time.Second
	if got := r.attemptSeconds(time.Second); got != 60 {
		t.Fatalf("got %d", got)
	}
}

func TestJobDefinitionFoundRegisteredReused(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	for _, n := range []string{"nx-c1-a", "nx-c1-b"} {
		if _, err := r.Run(ctx, spec(n)); err != nil {
			t.Fatal(err)
		}
	}
	if fb.registers != 1 {
		t.Fatalf("registered %d times", fb.registers)
	}
	// A fresh runtime finds the existing definition instead of registering.
	r2, _ := New(r.o)
	if _, err := r2.Run(ctx, spec("nx-c1-c")); err != nil {
		t.Fatal(err)
	}
	if fb.registers != 1 {
		t.Fatalf("registered again: %d", fb.registers)
	}
	if !strings.HasPrefix(aws.ToString(fb.submits[2].JobDefinition), "arn:def/nexus-burst-") {
		t.Fatalf("definition: %s", aws.ToString(fb.submits[2].JobDefinition))
	}
}

func TestDefinitionHashInputs(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	base := spec("nx-c1-a")
	name := r.DefinitionName(base)
	if !strings.HasPrefix(name, "nexus-burst-") {
		t.Fatal(name)
	}
	same := base
	same.Command = []string{"other"}
	same.Env = []string{"B=2"}
	same.CPUMilli = 4000
	if r.DefinitionName(same) != name {
		t.Fatal("overridable fields must not change the definition")
	}
	for label, mut := range map[string]func(*domain.WorkloadSpec){
		"image":   func(s *domain.WorkloadSpec) { s.Image = "registry.example/app@sha256:" + strings.Repeat("c", 64) },
		"stager":  func(s *domain.WorkloadSpec) { i := *s.Init; i.Image += "x"; s.Init = &i },
		"arch":    func(s *domain.WorkloadSpec) { s.Architecture = domain.ArchARM64 },
		"secrets": func(s *domain.WorkloadSpec) { s.SecretRefs = map[string]string{"TOKEN": "arn:secret"} },
	} {
		s := base
		mut(&s)
		if r.DefinitionName(s) == name {
			t.Errorf("%s did not change the definition", label)
		}
	}
	r2, _ := New(Options{Pool: "burst", ClusterID: "c1", JobQueue: "q", ExecutionRoleARN: "arn:other", LogGroup: "lg", Batch: &fakeBatch{}, Logs: &fakeLogs{}})
	if r2.DefinitionName(base) == name {
		t.Error("role did not change the definition")
	}
}

// A definition registered before StopTimeout was set has the name hashed
// without it. It must not be reused, or its tasks keep the 30-second default.
func TestDefinitionWithoutStopTimeoutIsReplaced(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	s := spec("nx-c1-a")
	b, err := json.Marshal(r.defKey(s))
	if err != nil {
		t.Fatal(err)
	}
	var key map[string]any
	if err := json.Unmarshal(b, &key); err != nil {
		t.Fatal(err)
	}
	if key["stop_timeout_s"] != float64(120) {
		t.Fatalf("stop timeout in the definition key = %v, want 120", key["stop_timeout_s"])
	}
	// The name the previous release gave this spec's definition.
	const old = "nexus-burst-a2e03fd5768b0411"
	fb.defs = append(fb.defs, types.JobDefinition{
		JobDefinitionName: aws.String(old), JobDefinitionArn: aws.String("arn:def/" + old + ":1"),
		Revision: aws.Int32(1), Status: aws.String("ACTIVE"),
	})
	if _, err := r.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if fb.registers != 1 {
		t.Fatalf("registered %d definitions, want a new one", fb.registers)
	}
	if got := aws.ToString(fb.submits[0].JobDefinition); got != "arn:def/"+r.DefinitionName(s)+":1" || strings.Contains(got, old) {
		t.Fatalf("submitted with definition %s", got)
	}
}

func TestMainContainerStopTimeout(t *testing.T) {
	for _, platform := range []string{PlatformFargate, PlatformEC2} {
		for _, withInit := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/init=%v", platform, withInit), func(t *testing.T) {
				r, _, _ := newRT(t, platform)
				s := spec("nx-c1-a")
				if !withInit {
					s.Init = nil
				}
				cs := r.DefinitionInput(s).EcsProperties.TaskProperties[0].Containers
				main := cs[len(cs)-1]
				if aws.ToString(main.Name) != mainContainer || aws.ToInt32(main.StopTimeout) != 120 {
					t.Fatalf("container %s stop timeout = %d, want main with 120", aws.ToString(main.Name), aws.ToInt32(main.StopTimeout))
				}
			})
		}
	}
}

func TestDefinitionInputShape(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	s := spec("nx-c1-a")
	s.SecretRefs = map[string]string{"TOKEN": "arn:secret"}
	s.DiskBytes = 50 << 30
	in := r.DefinitionInput(s)
	if in.PlatformCapabilities[0] != types.PlatformCapabilityFargate {
		t.Fatal("fargate capability")
	}
	tp := in.EcsProperties.TaskProperties[0]
	if aws.ToString(tp.ExecutionRoleArn) != "arn:exec" || tp.TaskRoleArn != nil {
		t.Fatal("roles")
	}
	if aws.ToInt32(tp.EphemeralStorage.SizeInGiB) != 50 {
		t.Fatal("disk")
	}
	if len(tp.Containers) != 2 || len(tp.Volumes) != 1 {
		t.Fatalf("containers %d volumes %d", len(tp.Containers), len(tp.Volumes))
	}
	if u := aws.ToString(tp.Containers[0].User); u != "0" {
		t.Fatalf("init user = %q, want root", u)
	}
	main := tp.Containers[1]
	if aws.ToString(main.DependsOn[0].ContainerName) != initContainer || aws.ToString(main.DependsOn[0].Condition) != "SUCCESS" {
		t.Fatal("main must depend on init success")
	}
	if aws.ToString(main.Secrets[0].ValueFrom) != "arn:secret" {
		t.Fatal("secrets")
	}
	if main.LogConfiguration.Options["awslogs-group"] != "lg" {
		t.Fatal("log group")
	}
	if main.User != nil {
		t.Fatalf("main user = %q, want the image's own", aws.ToString(main.User))
	}
	s.User = "1001:1001"
	if u := aws.ToString(r.DefinitionInput(s).EcsProperties.TaskProperties[0].Containers[1].User); u != "1001:1001" {
		t.Fatalf("main user = %q, want spec.User", u)
	}
}

func TestFargateRefusesGPU(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	s := spec("nx-c1-a")
	s.GPUs = 1
	s.DeviceClasses = []domain.DeviceClass{domain.DeviceClassGPU}
	if _, err := r.Run(context.Background(), s); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v", err)
	}
	if len(fb.submits) != 0 {
		t.Fatal("submitted")
	}
}

func TestRoundResources(t *testing.T) {
	cases := []struct {
		platform string
		cpu      int64
		mem      int64 // MiB
		gpus     int
		want     Resources
		err      bool
	}{
		{PlatformFargate, 100, 256, 0, Resources{CPUMilli: 250, MemoryMiB: 512}, false},
		{PlatformFargate, 250, 3000, 0, Resources{CPUMilli: 500, MemoryMiB: 3072}, false},
		{PlatformFargate, 4000, 31000, 0, Resources{CPUMilli: 8000, MemoryMiB: 32768}, false},
		{PlatformFargate, 16000, 122881, 0, Resources{}, true},
		{PlatformEC2, 1500, 1000, 2, Resources{CPUMilli: 2000, MemoryMiB: 1000, GPUs: 2}, false},
		{PlatformEC2, 0, 0, 0, Resources{}, true},
	}
	for _, c := range cases {
		s := domain.WorkloadSpec{CPUMilli: c.cpu, GPUs: c.gpus, Resources: domain.ResourceLimits{MemoryBytes: c.mem * mib}}
		got, err := RoundResources(c.platform, s)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%s %d/%d: got %+v err %v", c.platform, c.cpu, c.mem, got, err)
		}
	}
	if (Resources{CPUMilli: 250}).VCPUString() != "0.25" {
		t.Fatal("vcpu string")
	}
}

func TestRunAdoptsExistingByName(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	if _, err := r.Run(ctx, spec("nx-c1-a")); err != nil {
		t.Fatal(err)
	}
	r2, _ := New(r.o) // a restarted daemon has no memory of the ID
	if _, err := r2.Run(ctx, spec("nx-c1-a")); err != nil {
		t.Fatal(err)
	}
	if len(fb.submits) != 1 {
		t.Fatalf("submitted %d times", len(fb.submits))
	}
}

func TestDuplicatesOldestKeptOthersTerminated(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_, _ = fb.SubmitJob(ctx, &batch.SubmitJobInput{JobName: aws.String("nx-c1-a"), JobQueue: aws.String("q"), Tags: map[string]string{TagCluster: "c1"}})
	}
	d, err := r.StatusDetail(ctx, "nx-c1-a")
	if err != nil {
		t.Fatal(err)
	}
	if d.ProviderID != "job-1" {
		t.Fatalf("adopted %s", d.ProviderID)
	}
	if strings.Join(fb.terminate, ",") != "job-2,job-3" {
		t.Fatalf("terminated %v", fb.terminate)
	}
}

func TestStatusNotFound(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	fb.hide = true
	if _, err := r.Status(context.Background(), "nx-c1-x"); !errors.Is(err, domain.ErrWorkloadNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestListByNameAcrossPages(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	fb.pageSize = 2
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_, _ = fb.SubmitJob(ctx, &batch.SubmitJobInput{JobName: aws.String(fmt.Sprintf("nx-c1-%d", i)), Tags: map[string]string{TagCluster: "c1", "nexus.job": strconv.Itoa(i % 2)}})
	}
	_, _ = fb.SubmitJob(ctx, &batch.SubmitJobInput{JobName: aws.String("nx-c1-other"), Tags: map[string]string{TagCluster: "c2"}})
	_, _ = fb.SubmitJob(ctx, &batch.SubmitJobInput{JobName: aws.String("someone-else"), Tags: map[string]string{TagCluster: "c1"}})
	fb.set("job-5", func(j *types.JobDetail) { j.Status = types.JobStatusSucceeded })
	all, err := r.List(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 { // five of ours, one finished; other cluster and other prefix excluded
		t.Fatalf("listed %d: %+v", len(all), all)
	}
	sel, _ := r.List(ctx, map[string]string{"nexus.job": "1"})
	if len(sel) != 2 {
		t.Fatalf("filtered %d", len(sel))
	}
	// Adopting by name works on a later page too.
	if _, err := r.Status(ctx, "nx-c1-4"); err != nil {
		t.Fatal(err)
	}
}

func TestStateMapping(t *testing.T) {
	for s, want := range map[types.JobStatus]domain.WorkloadState{
		types.JobStatusSubmitted: domain.WorkloadCreated, types.JobStatusPending: domain.WorkloadCreated,
		types.JobStatusRunnable: domain.WorkloadCreated, types.JobStatusStarting: domain.WorkloadCreated,
		types.JobStatusRunning: domain.WorkloadRunning, types.JobStatusSucceeded: domain.WorkloadExited,
		types.JobStatusFailed: domain.WorkloadExited, "WHAT": domain.WorkloadUnknown,
	} {
		if got := MapState(s); got != want {
			t.Errorf("%s: got %s", s, got)
		}
	}
}

func mainC(code *int32, reason string) *types.EcsPropertiesDetail {
	return &types.EcsPropertiesDetail{TaskProperties: []types.EcsTaskDetails{{Containers: []types.TaskContainerDetails{
		{Name: aws.String(initContainer), ExitCode: aws.Int32(0)},
		{Name: aws.String(mainContainer), ExitCode: code, Reason: aws.String(reason), LogStreamName: aws.String("nexus/main/x")},
	}}}}
}

// A failed stager init container is named in the error; the main container
// never ran.
func TestExitRecordNamesFailedInit(t *testing.T) {
	j := types.JobDetail{Status: types.JobStatusFailed, StatusReason: aws.String("Task failed to start"),
		EcsProperties: &types.EcsPropertiesDetail{TaskProperties: []types.EcsTaskDetails{{Containers: []types.TaskContainerDetails{
			{Name: aws.String(initContainer), ExitCode: aws.Int32(2)},
			{Name: aws.String(mainContainer)},
		}}}}}
	got := ExitFor(j)
	if got == nil || got.ExitCode != 1 || got.Error != "Task failed to start: stager init exited 2" {
		t.Fatalf("got %+v", got)
	}
}

func TestExitRecords(t *testing.T) {
	cases := []struct {
		name   string
		status types.JobStatus
		sr     string
		code   *int32
		cr     string
		want   domain.ExitRecord
		nilRec bool
	}{
		{name: "running", status: types.JobStatusRunning, nilRec: true},
		{name: "ok", status: types.JobStatusSucceeded, code: aws.Int32(0), want: domain.ExitRecord{}},
		{name: "nonzero", status: types.JobStatusFailed, sr: "Essential container in task exited", code: aws.Int32(3),
			want: domain.ExitRecord{ExitCode: 3, Error: "Essential container in task exited"}},
		{name: "oom", status: types.JobStatusFailed, code: aws.Int32(137), cr: "OutOfMemoryError: Container killed due to memory usage",
			want: domain.ExitRecord{ExitCode: 137, OOMKilled: true, Error: "OutOfMemoryError: Container killed due to memory usage"}},
		{name: "pull", status: types.JobStatusFailed, sr: "CannotPullContainerError: pull image manifest has been retried",
			want: domain.ExitRecord{ExitCode: 1, Reason: domain.ExitReasonCloudImagePull, Error: "CannotPullContainerError: pull image manifest has been retried"}},
		{name: "secret", status: types.JobStatusFailed, sr: "ResourceInitializationError: unable to pull secrets or registry auth",
			want: domain.ExitRecord{ExitCode: 1, Reason: domain.ExitReasonCloudSecret, Error: "ResourceInitializationError: unable to pull secrets or registry auth"}},
		{name: "spot", status: types.JobStatusFailed, sr: "Host EC2 (instance i-0) terminated.",
			want: domain.ExitRecord{ExitCode: 1, Reason: domain.ExitReasonCloudInterrupted, Error: "Host EC2 (instance i-0) terminated."}},
		{name: "queue limit", status: types.JobStatusFailed, sr: "CAPACITY:INSUFFICIENT_INSTANCE_CAPACITY - cancelled by time limit",
			want: domain.ExitRecord{ExitCode: 1, Reason: domain.ExitReasonCloudCapacity, Error: "CAPACITY:INSUFFICIENT_INSTANCE_CAPACITY - cancelled by time limit"}},
		{name: "stopped", status: types.JobStatusFailed, sr: StopReason,
			want: domain.ExitRecord{ExitCode: StopExitCode, Error: StopReason}},
	}
	for _, c := range cases {
		j := types.JobDetail{Status: c.status, StatusReason: aws.String(c.sr), EcsProperties: mainC(c.code, c.cr)}
		got := ExitFor(j)
		if c.nilRec {
			if got != nil {
				t.Errorf("%s: want nil", c.name)
			}
			continue
		}
		if got == nil || *got != c.want {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.want)
		}
	}
}

func TestStopTeardownWait(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	h, err := r.Run(ctx, spec("nx-c1-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Teardown(ctx, "nx-c1-a"); err == nil {
		t.Fatal("teardown of a queued task must fail")
	}
	if err := h.Stop(ctx, 0); err != nil { // queued: TerminateJob cancels it
		t.Fatal(err)
	}
	rec, err := h.Wait(ctx)
	if err != nil || rec.ExitCode != StopExitCode {
		t.Fatalf("wait: %+v %v", rec, err)
	}
	if err := r.Teardown(ctx, "nx-c1-a"); err != nil {
		t.Fatal(err)
	}
	if err := r.Stop(ctx, "nx-c1-a", 0); err != nil || len(fb.terminate) != 1 {
		t.Fatalf("second stop: %v %v", err, fb.terminate)
	}
}

func TestStopAndTeardownAgreeOnVanishedTask(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	if err := r.Stop(ctx, "nx-c1-gone", 0); err != nil {
		t.Fatalf("stop of a vanished task: %v", err)
	}
	if err := r.Teardown(ctx, "nx-c1-gone"); err != nil {
		t.Fatalf("teardown of a vanished task: %v", err)
	}
	if len(fb.terminate) != 0 {
		t.Fatalf("terminate called: %v", fb.terminate)
	}
}

func TestWaitKeepsPollingOnTransientErrors(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	h, err := r.Run(ctx, spec("nx-c1-a"))
	if err != nil {
		t.Fatal(err)
	}
	fb.set("job-1", func(j *types.JobDetail) {
		j.Status = types.JobStatusSucceeded
		j.EcsProperties = mainC(aws.Int32(0), "")
	})
	fb.mu.Lock()
	fb.descErrs = []error{
		errors.New("dial tcp: connection reset"),
		&smithy.GenericAPIError{Code: "ThrottlingException", Fault: smithy.FaultClient},
		&smithy.GenericAPIError{Code: "ServerException", Fault: smithy.FaultServer},
	}
	fb.mu.Unlock()
	rec, err := h.Wait(ctx)
	if err != nil || rec.ExitCode != 0 {
		t.Fatalf("wait: %+v %v", rec, err)
	}
}

func TestWaitReturnsTerminalErrors(t *testing.T) {
	r, fb, _ := newRT(t, PlatformFargate)
	ctx := context.Background()
	h, err := r.Run(ctx, spec("nx-c1-a"))
	if err != nil {
		t.Fatal(err)
	}
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Fault: smithy.FaultClient}
	fb.mu.Lock()
	fb.descErrs = []error{denied}
	fb.mu.Unlock()
	if _, err := h.Wait(ctx); !errors.As(err, new(smithy.APIError)) {
		t.Fatalf("err = %v, want the access-denied error", err)
	}
}

func TestInterruptedReasonsExact(t *testing.T) {
	for reason, want := range map[string]bool{
		"Host EC2 (instance i-0abc) terminated.":     true,
		"Your Spot Task was interrupted.":            true,
		"Essential container in task exited":         false,
		"spot price check failed in the user script": false,
		"interruption handler exited 1":              false,
	} {
		got := MapReason(reason, "") == domain.ExitReasonCloudInterrupted
		if got != want {
			t.Errorf("%q: interrupted=%v want %v", reason, got, want)
		}
		if got := MapReason("", reason) == domain.ExitReasonCloudInterrupted; got != want {
			t.Errorf("container %q: interrupted=%v want %v", reason, got, want)
		}
	}
}

func TestWaitHonoursContext(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	h, _ := r.Run(context.Background(), spec("nx-c1-a"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestStreamLogsPagingAndCursor(t *testing.T) {
	r, fb, fl := newRT(t, PlatformFargate)
	ctx := context.Background()
	_, _ = r.Run(ctx, spec("nx-c1-a"))
	var buf bytes.Buffer
	cur, err := r.StreamLogs(ctx, "nx-c1-a", "", &buf)
	if err != nil || cur != "" || buf.Len() != 0 {
		t.Fatalf("before start: %q %v %q", cur, err, buf.String())
	}
	fb.set("job-1", func(j *types.JobDetail) { j.Status = types.JobStatusRunning; j.EcsProperties = mainC(nil, "") })
	fl.events = []string{"l1", "l2", "l3"}
	cur, err = r.StreamLogs(ctx, "nx-c1-a", "", &buf)
	if err != nil || buf.String() != "l1\nl2\nl3\n" {
		t.Fatalf("got %q %v", buf.String(), err)
	}
	fl.events = append(fl.events, "l4", "l5")
	buf.Reset()
	cur2, err := r.StreamLogs(ctx, "nx-c1-a", cur, &buf)
	if err != nil || buf.String() != "l4\nl5\n" || cur2 == cur {
		t.Fatalf("resume: %q %v", buf.String(), err)
	}
	fl.fail = true
	if c, err := r.StreamLogs(ctx, "nx-c1-a", cur2, &buf); err == nil || c != cur2 {
		t.Fatal("a failing call must keep the cursor")
	}
	fl.fail = false
	tail, err := r.Logs(ctx, "nx-c1-a", 2, 3)
	if err != nil || string(tail) != "l5\n" {
		t.Fatalf("tail %q %v", tail, err)
	}
}

func TestRunRefusesWrongPoolAndName(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	s := spec("nx-c1-a")
	s.Runtime = domain.CloudRuntimeKind("other")
	if _, err := r.Run(context.Background(), s); !errors.Is(err, domain.ErrValidation) {
		t.Fatal("wrong pool accepted")
	}
	for _, n := range []string{"elsewhere", "nx-c1-a.b", "nx-c1-" + strings.Repeat("x", 128)} {
		if _, err := r.Run(context.Background(), spec(n)); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestMetadataAddresses(t *testing.T) {
	r, _, _ := newRT(t, PlatformFargate)
	got := strings.Join(r.MetadataAddresses(), ",")
	if got != "169.254.169.254,fd00:ec2::254" {
		t.Fatal(got)
	}
}

// lateLogs models a stream whose events show up after a first read found it
// empty, with timestamps before that read: a read from the head finds them, but
// the forward token of the empty read stays empty for good.
type lateLogs struct {
	arrived bool
	calls   []string // the token of each call ("" from the head)
}

func (f *lateLogs) GetLogEvents(_ context.Context, in *cloudwatchlogs.GetLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogEventsOutput, error) {
	tok := aws.ToString(in.NextToken)
	f.calls = append(f.calls, tok)
	switch {
	case tok == "T": // the empty read's token: never sees the late events
		return &cloudwatchlogs.GetLogEventsOutput{NextForwardToken: aws.String("T")}, nil
	case tok == "" && !f.arrived:
		return &cloudwatchlogs.GetLogEventsOutput{NextForwardToken: aws.String("T")}, nil
	case tok == "":
		return &cloudwatchlogs.GetLogEventsOutput{
			Events:           []lt.OutputLogEvent{{Message: aws.String("start")}, {Message: aws.String("end")}},
			NextForwardToken: aws.String("E"),
		}, nil
	default: // "E": the end of the stream
		return &cloudwatchlogs.GetLogEventsOutput{NextForwardToken: aws.String("E")}, nil
	}
}

func TestStreamLogsKeepsHeadAfterEmptyRead(t *testing.T) {
	fb, fl := &fakeBatch{}, &lateLogs{}
	r, err := New(Options{
		Pool: "burst", ClusterID: "c1", NamePrefix: "nx-c1-", JobQueue: "q", Platform: PlatformFargate,
		ExecutionRoleARN: "arn:exec", LogGroup: "lg", Batch: fb, Logs: fl, PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, _ = r.Run(ctx, spec("nx-c1-a"))
	fb.set("job-1", func(j *types.JobDetail) { j.Status = types.JobStatusRunning; j.EcsProperties = mainC(nil, "") })
	var buf bytes.Buffer
	cur, err := r.StreamLogs(ctx, "nx-c1-a", "", &buf)
	if err != nil || cur != "" || buf.Len() != 0 {
		t.Fatalf("empty first read: cursor %q, %v, %q (must keep the head)", cur, err, buf.String())
	}
	fl.arrived = true
	cur, err = r.StreamLogs(ctx, "nx-c1-a", cur, &buf)
	if err != nil || buf.String() != "start\nend\n" || cur != "E" {
		t.Fatalf("after the events arrived: cursor %q, %v, %q", cur, err, buf.String())
	}
	buf.Reset()
	if cur, err = r.StreamLogs(ctx, "nx-c1-a", cur, &buf); err != nil || cur != "E" || buf.Len() != 0 {
		t.Fatalf("at the end: cursor %q, %v, %q", cur, err, buf.String())
	}
}

// emptyPagesLogs returns empty pages with a new token every time.
type emptyPagesLogs struct{ n int }

func (f *emptyPagesLogs) GetLogEvents(_ context.Context, _ *cloudwatchlogs.GetLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogEventsOutput, error) {
	f.n++
	return &cloudwatchlogs.GetLogEventsOutput{NextForwardToken: aws.String("p/" + strconv.Itoa(f.n))}, nil
}

func TestStreamLogsBoundsEmptyPages(t *testing.T) {
	fb, fl := &fakeBatch{}, &emptyPagesLogs{}
	r, err := New(Options{
		Pool: "burst", ClusterID: "c1", NamePrefix: "nx-c1-", JobQueue: "q", Platform: PlatformFargate,
		ExecutionRoleARN: "arn:exec", LogGroup: "lg", Batch: fb, Logs: fl, PollInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, _ = r.Run(ctx, spec("nx-c1-a"))
	fb.set("job-1", func(j *types.JobDetail) { j.Status = types.JobStatusRunning; j.EcsProperties = mainC(nil, "") })
	cur, err := r.StreamLogs(ctx, "nx-c1-a", "x", io.Discard)
	if err != nil || cur != "x" || fl.n != maxEmptyLogPages {
		t.Fatalf("cursor %q, %v, %d pages", cur, err, fl.n)
	}
}

// InitLogs reads the init container's own stream: the one the provider
// reports, else the one the awslogs driver names from the task ID; a task
// without an init container, or whose init stream does not exist, has none.
func TestInitLogs(t *testing.T) {
	r, fb, fl := newRT(t, PlatformFargate)
	ctx := context.Background()
	_, _ = r.Run(ctx, spec("nx-c1-a"))
	fl.events = []string{"i1", "i2", "i3"}
	setInit := func(stream string) {
		fb.set("job-1", func(j *types.JobDetail) {
			j.Status = types.JobStatusFailed
			j.EcsProperties = &types.EcsPropertiesDetail{TaskProperties: []types.EcsTaskDetails{{
				TaskArn: aws.String("arn:aws:ecs:region:000000000000:task/cluster/0123abcd"),
				Containers: []types.TaskContainerDetails{
					{Name: aws.String(initContainer), ExitCode: aws.Int32(2), LogStreamName: aws.String(stream)},
					{Name: aws.String(mainContainer)},
				},
			}}}
		})
	}
	setInit("nexus/init/reported")
	got, err := r.InitLogs(ctx, "nx-c1-a", 2, 0)
	if err != nil || string(got) != "i2\ni3\n" {
		t.Fatalf("reported stream: %q %v", got, err)
	}
	if last := fl.streams[len(fl.streams)-1]; last != "nexus/init/reported" {
		t.Fatalf("read stream %q", last)
	}
	setInit("")
	if got, err = r.InitLogs(ctx, "nx-c1-a", 0, 3); err != nil || string(got) != "i3\n" {
		t.Fatalf("derived stream: %q %v", got, err)
	}
	if last := fl.streams[len(fl.streams)-1]; last != "nexus/init/0123abcd" {
		t.Fatalf("derived stream %q", last)
	}
	fl.missing = map[string]bool{"nexus/init/0123abcd": true}
	if got, err = r.InitLogs(ctx, "nx-c1-a", 0, 0); err != nil || got != nil {
		t.Fatalf("missing stream: %q %v", got, err)
	}
	fb.set("job-1", func(j *types.JobDetail) { j.EcsProperties = nil })
	n := len(fl.streams)
	if got, err = r.InitLogs(ctx, "nx-c1-a", 0, 0); err != nil || got != nil || len(fl.streams) != n {
		t.Fatalf("no init container: %q %v", got, err)
	}
}
