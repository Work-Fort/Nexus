// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	"github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	lt "github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/aws/smithy-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// BatchAPI is the subset of the AWS Batch client the adapter uses.
type BatchAPI interface {
	SubmitJob(ctx context.Context, in *batch.SubmitJobInput, opts ...func(*batch.Options)) (*batch.SubmitJobOutput, error)
	DescribeJobs(ctx context.Context, in *batch.DescribeJobsInput, opts ...func(*batch.Options)) (*batch.DescribeJobsOutput, error)
	ListJobs(ctx context.Context, in *batch.ListJobsInput, opts ...func(*batch.Options)) (*batch.ListJobsOutput, error)
	TerminateJob(ctx context.Context, in *batch.TerminateJobInput, opts ...func(*batch.Options)) (*batch.TerminateJobOutput, error)
	RegisterJobDefinition(ctx context.Context, in *batch.RegisterJobDefinitionInput, opts ...func(*batch.Options)) (*batch.RegisterJobDefinitionOutput, error)
	DescribeJobDefinitions(ctx context.Context, in *batch.DescribeJobDefinitionsInput, opts ...func(*batch.Options)) (*batch.DescribeJobDefinitionsOutput, error)
	DescribeJobQueues(ctx context.Context, in *batch.DescribeJobQueuesInput, opts ...func(*batch.Options)) (*batch.DescribeJobQueuesOutput, error)
}

// LogsAPI is the subset of the CloudWatch Logs client the adapter uses.
type LogsAPI interface {
	GetLogEvents(ctx context.Context, in *cloudwatchlogs.GetLogEventsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.GetLogEventsOutput, error)
}

// Tag keys the adapter sets on every task. Spec labels are added beside them.
const (
	TagCluster = "nexus.cluster"
	TagPool    = "nexus.pool"
)

// DefaultTimeoutMargin is added to a spec's Timeout for the provider-side
// run timeout.
const DefaultTimeoutMargin = 15 * time.Minute

// DefaultPollInterval is how often Handle.Wait polls.
const DefaultPollInterval = 10 * time.Second

// mainStopTimeoutS is how many seconds the main container has between SIGTERM
// and SIGKILL. It is the most Fargate allows, and matches its two-minute Spot
// notice. The provider's default of 30 seconds would kill the stager before an
// interrupted step has saved its work and the stager has uploaded it.
const mainStopTimeoutS int32 = 120

// logStreamPrefix is the awslogs stream prefix of every task container: a
// container's stream is <prefix>/<container name>/<task id>.
const logStreamPrefix = "nexus"

// sharedVolume is the volume the init and main containers share.
const sharedVolume = "nexus-stage"

// MetadataAddresses are the instance metadata service addresses of this
// provider, blocked from workloads on a brokering node (design 9.2).
func MetadataAddresses() []string {
	return []string{"169.254.169.254", "fd00:ec2::254"}
}

// Options configures a Runtime for one pool.
type Options struct {
	Pool      string // pool name; the runtime kind is cloud:<Pool>
	ClusterID string // tagged on every task; List returns only this cluster's tasks
	// NamePrefix is the start of every task name this cluster submits
	// (List filters on it). Spec IDs must start with it.
	NamePrefix       string
	JobQueue         string
	Platform         string // PlatformFargate (default) or PlatformEC2
	ExecutionRoleARN string
	JobRoleARN       string // empty: the task has no cloud permissions
	LogGroup         string
	AssignPublicIP   bool
	Tags             map[string]string // extra tags from the pool

	Batch BatchAPI
	Logs  LogsAPI

	TimeoutMargin time.Duration
	PollInterval  time.Duration
	Now           func() time.Time
}

// Runtime is a domain.WorkloadRuntime backed by one AWS Batch job queue.
type Runtime struct {
	o Options

	mu   sync.Mutex
	ids  map[string]string // task name → provider job ID
	defs map[string]string // definition name → ARN
}

var (
	_ domain.WorkloadRuntime = (*Runtime)(nil)
	_ domain.LogStreamer     = (*Runtime)(nil)
	_ domain.StatusDetailer  = (*Runtime)(nil)
	_ domain.InitLogReader   = (*Runtime)(nil)
)

// New returns a Runtime for the pool in o.
func New(o Options) (*Runtime, error) {
	if err := domain.ValidateCloudPoolName(o.Pool); err != nil {
		return nil, err
	}
	if o.Batch == nil || o.Logs == nil {
		return nil, errors.New("aws batch: batch and logs clients are required")
	}
	if o.JobQueue == "" || o.ExecutionRoleARN == "" || o.LogGroup == "" {
		return nil, errors.New("aws batch: job_queue, execution_role_arn and log_group are required")
	}
	if o.ClusterID == "" {
		return nil, errors.New("aws batch: cluster id is required")
	}
	if o.Platform == "" {
		o.Platform = PlatformFargate
	}
	if o.Platform != PlatformFargate && o.Platform != PlatformEC2 {
		return nil, fmt.Errorf("aws batch: unknown platform %q", o.Platform)
	}
	if o.TimeoutMargin <= 0 {
		o.TimeoutMargin = DefaultTimeoutMargin
	}
	if o.PollInterval <= 0 {
		o.PollInterval = DefaultPollInterval
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Runtime{o: o, ids: map[string]string{}, defs: map[string]string{}}, nil
}

// Kind implements domain.WorkloadRuntime.
func (r *Runtime) Kind() domain.RuntimeKind { return domain.CloudRuntimeKind(r.o.Pool) }

// MetadataAddresses returns the provider's metadata addresses (design 9.2).
func (r *Runtime) MetadataAddresses() []string { return MetadataAddresses() }

// Run finds the task named spec.ID or submits it, and returns at once.
func (r *Runtime) Run(ctx context.Context, spec domain.WorkloadSpec) (domain.WorkloadHandle, error) {
	if spec.Runtime != r.Kind() {
		return nil, fmt.Errorf("aws batch: spec runtime %q is not %q: %w", spec.Runtime, r.Kind(), domain.ErrValidation)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.ID == "" || !strings.HasPrefix(spec.ID, r.o.NamePrefix) {
		return nil, fmt.Errorf("aws batch: task name %q must start with %q: %w", spec.ID, r.o.NamePrefix, domain.ErrValidation)
	}
	if err := validJobName(spec.ID); err != nil {
		return nil, err
	}
	if _, err := r.findByName(ctx, spec.ID); err == nil {
		return r.handle(spec.ID), nil
	} else if !errors.Is(err, domain.ErrWorkloadNotFound) {
		return nil, err
	}
	in, err := r.SubmitInput(ctx, spec)
	if err != nil {
		return nil, err
	}
	out, err := r.o.Batch.SubmitJob(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("aws batch: submit %s: %w", spec.ID, err)
	}
	r.remember(spec.ID, aws.ToString(out.JobId))
	return r.handle(spec.ID), nil
}

// validJobName applies the provider's job name rule: up to 128 letters,
// digits, hyphens and underscores, starting with a letter or digit.
func validJobName(name string) error {
	if len(name) == 0 || len(name) > 128 {
		return fmt.Errorf("aws batch: task name %q must be 1 to 128 characters: %w", name, domain.ErrValidation)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !alnum && (i == 0 || (c != '-' && c != '_')) {
			return fmt.Errorf("aws batch: task name %q may hold only letters, digits, - and _: %w", name, domain.ErrValidation)
		}
	}
	return nil
}

// SubmitInput builds the SubmitJob request for spec, registering its job
// definition if needed. Exported for tests and for the smoke task.
func (r *Runtime) SubmitInput(ctx context.Context, spec domain.WorkloadSpec) (*batch.SubmitJobInput, error) {
	split, err := SplitResources(r.o.Platform, spec, spec.Init != nil)
	if err != nil {
		return nil, err
	}
	defARN, err := r.ensureDefinition(ctx, spec)
	if err != nil {
		return nil, err
	}
	containers := []types.TaskContainerOverrides{{
		Name:                 aws.String(mainContainer),
		Command:              spec.Command,
		Environment:          kv(spec.Env),
		ResourceRequirements: split.Main.requirements(),
	}}
	if spec.Init != nil {
		containers = append([]types.TaskContainerOverrides{{
			Name:                 aws.String(initContainer),
			Command:              spec.Init.Command,
			Environment:          kv(spec.Init.Env),
			ResourceRequirements: split.Init.requirements(),
		}}, containers...)
	}
	return &batch.SubmitJobInput{
		JobName:       aws.String(spec.ID),
		JobQueue:      aws.String(r.o.JobQueue),
		JobDefinition: aws.String(defARN),
		Tags:          r.tags(spec.Labels),
		PropagateTags: aws.Bool(true),
		RetryStrategy: &types.RetryStrategy{Attempts: aws.Int32(1)},
		Timeout:       &types.JobTimeout{AttemptDurationSeconds: aws.Int32(r.attemptSeconds(spec.Timeout))},
		EcsPropertiesOverride: &types.EcsPropertiesOverride{
			TaskProperties: []types.TaskPropertiesOverride{{Containers: containers}},
		},
	}, nil
}

// attemptSeconds is the provider-side run timeout: the job timeout plus the
// margin, at least 60 seconds.
func (r *Runtime) attemptSeconds(timeout time.Duration) int32 {
	s := math.Ceil((timeout + r.o.TimeoutMargin).Seconds())
	if s < 60 {
		s = 60
	}
	if s > math.MaxInt32 {
		s = math.MaxInt32
	}
	return int32(s)
}

func (r *Runtime) tags(labels map[string]string) map[string]string {
	t := map[string]string{}
	for k, v := range r.o.Tags {
		t[k] = v
	}
	for k, v := range labels {
		t[k] = v
	}
	t[TagCluster] = r.o.ClusterID
	t[TagPool] = r.o.Pool
	return t
}

func kv(env []string) []types.KeyValuePair {
	var out []types.KeyValuePair
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		out = append(out, types.KeyValuePair{Name: aws.String(k), Value: aws.String(v)})
	}
	return out
}

// definitionKey is what a job definition is keyed by: everything that cannot
// be overridden per submission.
type definitionKey struct {
	Image        string            `json:"image"`
	InitImage    string            `json:"init_image,omitempty"`
	SharedPath   string            `json:"shared_path,omitempty"`
	Platform     string            `json:"platform"`
	Architecture string            `json:"architecture"`
	ExecRole     string            `json:"exec_role"`
	JobRole      string            `json:"job_role,omitempty"`
	LogGroup     string            `json:"log_group"`
	PublicIP     bool              `json:"public_ip,omitempty"`
	DiskGiB      int32             `json:"disk_gib,omitempty"`
	WorkDir      string            `json:"work_dir,omitempty"`
	User         string            `json:"user,omitempty"`
	Secrets      map[string]string `json:"secrets,omitempty"`
	StopTimeoutS int32             `json:"stop_timeout_s"`
}

// DefinitionName returns the job definition name for spec:
// nexus-<pool>-<hash of what cannot be overridden>.
func (r *Runtime) DefinitionName(spec domain.WorkloadSpec) string {
	b, _ := json.Marshal(r.defKey(spec)) // map keys marshal sorted
	sum := sha256.Sum256(b)
	return "nexus-" + r.o.Pool + "-" + hex.EncodeToString(sum[:8])
}

func (r *Runtime) defKey(spec domain.WorkloadSpec) definitionKey {
	arch := spec.Architecture
	if arch == "" {
		arch = domain.ArchAMD64
	}
	k := definitionKey{
		Image: spec.Image, Platform: r.o.Platform, Architecture: arch,
		ExecRole: r.o.ExecutionRoleARN, JobRole: r.o.JobRoleARN, LogGroup: r.o.LogGroup,
		PublicIP: r.o.AssignPublicIP, WorkDir: spec.WorkDir, User: spec.User, Secrets: spec.SecretRefs,
		StopTimeoutS: mainStopTimeoutS,
	}
	if spec.Init != nil {
		k.InitImage = spec.Init.Image
		k.SharedPath = spec.Init.SharedPath
	}
	if r.o.Platform == PlatformFargate && spec.DiskBytes > 0 {
		gib := (spec.DiskBytes + (1<<30 - 1)) >> 30
		if gib < 21 {
			gib = 21 // the provider's minimum when set
		}
		k.DiskGiB = int32(min(gib, 200))
	}
	return k
}

func (r *Runtime) ensureDefinition(ctx context.Context, spec domain.WorkloadSpec) (string, error) {
	name := r.DefinitionName(spec)
	r.mu.Lock()
	arn, ok := r.defs[name]
	r.mu.Unlock()
	if ok {
		return arn, nil
	}
	out, err := r.o.Batch.DescribeJobDefinitions(ctx, &batch.DescribeJobDefinitionsInput{
		JobDefinitionName: aws.String(name), Status: aws.String("ACTIVE"),
	})
	if err != nil {
		return "", fmt.Errorf("aws batch: describe job definition %s: %w", name, err)
	}
	var best *types.JobDefinition
	for i := range out.JobDefinitions {
		d := &out.JobDefinitions[i]
		if best == nil || aws.ToInt32(d.Revision) > aws.ToInt32(best.Revision) {
			best = d
		}
	}
	if best != nil {
		arn = aws.ToString(best.JobDefinitionArn)
	} else {
		reg, err := r.o.Batch.RegisterJobDefinition(ctx, r.DefinitionInput(spec))
		if err != nil {
			return "", fmt.Errorf("aws batch: register job definition %s: %w", name, err)
		}
		arn = aws.ToString(reg.JobDefinitionArn)
	}
	r.mu.Lock()
	r.defs[name] = arn
	r.mu.Unlock()
	return arn, nil
}

// DefinitionInput builds the RegisterJobDefinition request for spec.
func (r *Runtime) DefinitionInput(spec domain.WorkloadSpec) *batch.RegisterJobDefinitionInput {
	k := r.defKey(spec)
	logCfg := &types.LogConfiguration{
		LogDriver: types.LogDriverAwslogs,
		Options: map[string]string{
			"awslogs-group":         r.o.LogGroup,
			"awslogs-stream-prefix": logStreamPrefix,
		},
	}
	// The definition's own resource figures are placeholders; every
	// submission overrides them with the rounded request. They are still
	// validated, so with an init container they sum to the smallest size
	// that fits both (0.5 vCPU, 1024 MiB on Fargate).
	placeholder := Resources{CPUMilli: 250, MemoryMiB: 512}
	if spec.Init != nil {
		placeholder.MemoryMiB = 1024 - initShare.MemoryMiB
	}
	baseReqs := placeholder.requirements()
	main := types.TaskContainerProperties{
		Name:                 aws.String(mainContainer),
		Image:                aws.String(spec.Image),
		Essential:            aws.Bool(true),
		LogConfiguration:     logCfg,
		ResourceRequirements: baseReqs,
		StopTimeout:          aws.Int32(k.StopTimeoutS),
	}
	if spec.User != "" {
		main.User = aws.String(spec.User)
	}
	names := make([]string, 0, len(spec.SecretRefs))
	for n := range spec.SecretRefs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		main.Secrets = append(main.Secrets, types.Secret{Name: aws.String(n), ValueFrom: aws.String(spec.SecretRefs[n])})
	}
	task := types.EcsTaskProperties{
		ExecutionRoleArn: aws.String(r.o.ExecutionRoleARN),
	}
	if r.o.JobRoleARN != "" {
		task.TaskRoleArn = aws.String(r.o.JobRoleARN)
	}
	if spec.Init != nil {
		mount := []types.MountPoint{{SourceVolume: aws.String(sharedVolume), ContainerPath: aws.String(spec.Init.SharedPath)}}
		main.MountPoints = mount
		main.DependsOn = []types.TaskContainerDependency{{ContainerName: aws.String(initContainer), Condition: aws.String("SUCCESS")}}
		init := types.TaskContainerProperties{
			Name:                 aws.String(initContainer),
			Image:                aws.String(spec.Init.Image),
			Essential:            aws.Bool(false),
			LogConfiguration:     logCfg,
			MountPoints:          mount,
			ResourceRequirements: initShare.requirements(),
			// The init container builds the shared volume and hands it to the
			// main container's user, which needs root whatever the image's USER.
			User: aws.String("0"),
		}
		task.Containers = []types.TaskContainerProperties{init, main}
		task.Volumes = []types.Volume{{Name: aws.String(sharedVolume)}}
	} else {
		task.Containers = []types.TaskContainerProperties{main}
	}
	in := &batch.RegisterJobDefinitionInput{
		JobDefinitionName: aws.String(r.DefinitionName(spec)),
		Type:              types.JobDefinitionTypeContainer,
		RetryStrategy:     &types.RetryStrategy{Attempts: aws.Int32(1)},
		Tags:              map[string]string{TagCluster: r.o.ClusterID, TagPool: r.o.Pool},
	}
	if r.o.Platform == PlatformFargate {
		in.PlatformCapabilities = []types.PlatformCapability{types.PlatformCapabilityFargate}
		cpuArch := "X86_64"
		if k.Architecture == domain.ArchARM64 {
			cpuArch = "ARM64"
		}
		task.RuntimePlatform = &types.RuntimePlatform{CpuArchitecture: aws.String(cpuArch), OperatingSystemFamily: aws.String("LINUX")}
		pub := types.AssignPublicIpDisabled
		if r.o.AssignPublicIP {
			pub = types.AssignPublicIpEnabled
		}
		task.NetworkConfiguration = &types.NetworkConfiguration{AssignPublicIp: pub}
		if k.DiskGiB > 0 {
			task.EphemeralStorage = &types.EphemeralStorage{SizeInGiB: aws.Int32(k.DiskGiB)}
		}
	} else {
		in.PlatformCapabilities = []types.PlatformCapability{types.PlatformCapabilityEc2}
	}
	in.EcsProperties = &types.EcsProperties{TaskProperties: []types.EcsTaskProperties{task}}
	return in
}

func (r *Runtime) remember(name, id string) {
	if id == "" {
		return
	}
	r.mu.Lock()
	r.ids[name] = id
	r.mu.Unlock()
}

// findByName returns the job named name, looking in every state including
// finished ones. When several share the name, the oldest is kept and the
// others are terminated at once (design 7.6).
func (r *Runtime) findByName(ctx context.Context, name string) (types.JobDetail, error) {
	r.mu.Lock()
	id := r.ids[name]
	r.mu.Unlock()
	if id != "" {
		if j, err := r.describe(ctx, id); err == nil {
			return j, nil
		} else if !errors.Is(err, domain.ErrWorkloadNotFound) {
			return types.JobDetail{}, err
		}
	}
	sums, err := r.listByName(ctx, name, false)
	if err != nil {
		return types.JobDetail{}, err
	}
	if len(sums) == 0 {
		return types.JobDetail{}, fmt.Errorf("aws batch: task %s: %w", name, domain.ErrWorkloadNotFound)
	}
	sort.SliceStable(sums, func(i, j int) bool {
		return aws.ToInt64(sums[i].CreatedAt) < aws.ToInt64(sums[j].CreatedAt)
	})
	keep := aws.ToString(sums[0].JobId)
	for _, dup := range sums[1:] {
		if terminal(dup.Status) {
			continue
		}
		_, _ = r.o.Batch.TerminateJob(ctx, &batch.TerminateJobInput{
			JobId: dup.JobId, Reason: aws.String("nexus: duplicate task"),
		})
	}
	r.remember(name, keep)
	return r.describe(ctx, keep)
}

// listByName lists jobs whose name is name (or starts with name when prefix
// is set). With a name filter the provider returns jobs in every state.
func (r *Runtime) listByName(ctx context.Context, name string, prefix bool) ([]types.JobSummary, error) {
	value := name
	if prefix {
		value += "*"
	}
	var out []types.JobSummary
	var token *string
	for {
		page, err := r.o.Batch.ListJobs(ctx, &batch.ListJobsInput{
			JobQueue:  aws.String(r.o.JobQueue),
			Filters:   []types.KeyValuesPair{{Name: aws.String("JOB_NAME"), Values: []string{value}}},
			NextToken: token,
		})
		if err != nil {
			return nil, fmt.Errorf("aws batch: list jobs: %w", err)
		}
		for _, s := range page.JobSummaryList {
			n := aws.ToString(s.JobName)
			if n == name || (prefix && strings.HasPrefix(n, name)) {
				out = append(out, s)
			}
		}
		if aws.ToString(page.NextToken) == "" {
			return out, nil
		}
		token = page.NextToken
	}
}

func (r *Runtime) describe(ctx context.Context, id string) (types.JobDetail, error) {
	out, err := r.o.Batch.DescribeJobs(ctx, &batch.DescribeJobsInput{Jobs: []string{id}})
	if err != nil {
		return types.JobDetail{}, fmt.Errorf("aws batch: describe %s: %w", id, err)
	}
	if len(out.Jobs) == 0 {
		return types.JobDetail{}, fmt.Errorf("aws batch: job %s: %w", id, domain.ErrWorkloadNotFound)
	}
	return out.Jobs[0], nil
}

func (r *Runtime) statusOf(j types.JobDetail) domain.WorkloadStatus {
	return domain.WorkloadStatus{
		ID:      aws.ToString(j.JobName),
		Runtime: r.Kind(),
		State:   MapState(j.Status),
		Exit:    ExitFor(j),
		Labels:  j.Tags,
	}
}

// Status implements domain.WorkloadRuntime. id is the task name.
func (r *Runtime) Status(ctx context.Context, id string) (domain.WorkloadStatus, error) {
	j, err := r.findByName(ctx, id)
	if err != nil {
		return domain.WorkloadStatus{}, err
	}
	return r.statusOf(j), nil
}

// StatusDetail implements domain.StatusDetailer.
func (r *Runtime) StatusDetail(ctx context.Context, id string) (domain.WorkloadStatusDetail, error) {
	j, err := r.findByName(ctx, id)
	if err != nil {
		return domain.WorkloadStatusDetail{}, err
	}
	return domain.WorkloadStatusDetail{
		ProviderID: aws.ToString(j.JobId),
		State:      string(j.Status),
		Reason:     aws.ToString(j.StatusReason),
	}, nil
}

// Logs implements domain.WorkloadRuntime: the last tail lines of the main
// container's log, at most maxBytes.
func (r *Runtime) Logs(ctx context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	j, err := r.findByName(ctx, id)
	if err != nil {
		return nil, err
	}
	_, _, stream := mainDetails(j)
	if stream == "" {
		return nil, nil
	}
	return r.tailStream(ctx, stream, tail, maxBytes)
}

// InitLogs implements domain.InitLogReader: the last tail lines of the stager
// init container's log, at most maxBytes. It is nil when the task has no
// init container or its log stream does not exist (yet).
func (r *Runtime) InitLogs(ctx context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	j, err := r.findByName(ctx, id)
	if err != nil {
		return nil, err
	}
	stream := initStream(j)
	if stream == "" {
		return nil, nil
	}
	data, err := r.tailStream(ctx, stream, tail, maxBytes)
	var nf *lt.ResourceNotFoundException
	if errors.As(err, &nf) {
		return nil, nil
	}
	return data, err
}

// tailStream reads the last tail lines of a log stream, at most maxBytes.
func (r *Runtime) tailStream(ctx context.Context, stream string, tail int, maxBytes int64) ([]byte, error) {
	in := &cloudwatchlogs.GetLogEventsInput{
		LogGroupName: aws.String(r.o.LogGroup), LogStreamName: aws.String(stream), StartFromHead: aws.Bool(false),
	}
	if tail > 0 {
		in.Limit = aws.Int32(int32(min(tail, 10000)))
	}
	out, err := r.o.Logs.GetLogEvents(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("aws batch: log events: %w", err)
	}
	var b strings.Builder
	for _, e := range out.Events {
		b.WriteString(aws.ToString(e.Message))
		b.WriteByte('\n')
	}
	data := []byte(b.String())
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		data = data[int64(len(data))-maxBytes:]
	}
	return data, nil
}

// maxEmptyLogPages bounds how many empty pages in a row one StreamLogs call
// follows before it leaves the rest to the next call.
const maxEmptyLogPages = 20

// StreamLogs implements domain.LogStreamer. The cursor is the provider's
// forward token; an empty cursor starts at the beginning of the stream.
//
// The cursor only moves past a page that returned events. A forward token from
// a page with no events is never returned: the log service can show a stream's
// events after a read has found it empty, with timestamps before that read, so
// adopting the empty read's token would skip them for good. An empty first read
// therefore keeps "" and the next call reads from the head again.
func (r *Runtime) StreamLogs(ctx context.Context, id string, cursor string, w io.Writer) (string, error) {
	j, err := r.findByName(ctx, id)
	if err != nil {
		return cursor, err
	}
	_, _, stream := mainDetails(j)
	if stream == "" {
		return cursor, nil // not started yet
	}
	tok := cursor // the token the next page is read with
	for empty := 0; ; {
		in := &cloudwatchlogs.GetLogEventsInput{
			LogGroupName: aws.String(r.o.LogGroup), LogStreamName: aws.String(stream), StartFromHead: aws.Bool(true),
		}
		if tok != "" {
			in.NextToken = aws.String(tok)
		}
		out, err := r.o.Logs.GetLogEvents(ctx, in)
		if err != nil {
			return cursor, fmt.Errorf("aws batch: log events: %w", err)
		}
		// A page is written at once, so that what w took always ends where the cursor is.
		var page strings.Builder
		for _, e := range out.Events {
			page.WriteString(aws.ToString(e.Message))
			page.WriteByte('\n')
		}
		if page.Len() > 0 {
			if _, err := io.WriteString(w, page.String()); err != nil {
				return cursor, err
			}
		}
		next := aws.ToString(out.NextForwardToken)
		if len(out.Events) > 0 {
			empty = 0
			if next != "" {
				cursor = next
			}
		} else if empty++; empty >= maxEmptyLogPages {
			return cursor, nil
		}
		// An unchanged token is the end of the stream. An empty page with a new
		// token is followed (the service may page through a gap), but its token
		// is only kept once a later page brings events.
		if next == "" || next == tok {
			return cursor, nil
		}
		tok = next
	}
}

// Stop implements domain.WorkloadRuntime: TerminateJob, which also cancels
// a queued task. Stopping a task that has already ended, or that the provider
// no longer lists, is not an error (Teardown treats a vanished task the same).
func (r *Runtime) Stop(ctx context.Context, id string, _ time.Duration) error {
	j, err := r.findByName(ctx, id)
	if errors.Is(err, domain.ErrWorkloadNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if terminal(j.Status) {
		return nil
	}
	if _, err := r.o.Batch.TerminateJob(ctx, &batch.TerminateJobInput{JobId: j.JobId, Reason: aws.String(StopReason)}); err != nil {
		return fmt.Errorf("aws batch: terminate %s: %w", id, err)
	}
	return nil
}

// Teardown implements domain.WorkloadRuntime: it confirms the task is
// terminal. Staged objects are removed by the remote runner.
func (r *Runtime) Teardown(ctx context.Context, id string) error {
	j, err := r.findByName(ctx, id)
	if errors.Is(err, domain.ErrWorkloadNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !terminal(j.Status) {
		return fmt.Errorf("aws batch: task %s is still %s", id, j.Status)
	}
	return nil
}

// List implements domain.WorkloadRuntime: the queue's non-terminal tasks
// whose name starts with this cluster's prefix, carry this cluster's tag and
// match every label in labelFilter.
func (r *Runtime) List(ctx context.Context, labelFilter map[string]string) ([]domain.WorkloadStatus, error) {
	sums, err := r.listByName(ctx, r.o.NamePrefix, true)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, s := range sums {
		if !terminal(s.Status) {
			ids = append(ids, aws.ToString(s.JobId))
		}
	}
	var out []domain.WorkloadStatus
	for len(ids) > 0 {
		n := min(len(ids), 100)
		page, err := r.o.Batch.DescribeJobs(ctx, &batch.DescribeJobsInput{Jobs: ids[:n]})
		if err != nil {
			return nil, fmt.Errorf("aws batch: describe jobs: %w", err)
		}
		ids = ids[n:]
		for _, j := range page.Jobs {
			if terminal(j.Status) || j.Tags[TagCluster] != r.o.ClusterID {
				continue
			}
			if !matches(j.Tags, labelFilter) {
				continue
			}
			out = append(out, r.statusOf(j))
		}
	}
	return out, nil
}

func matches(tags, filter map[string]string) bool {
	for k, v := range filter {
		if tags[k] != v {
			return false
		}
	}
	return true
}

func (r *Runtime) handle(name string) *handle { return &handle{r: r, name: name} }

type handle struct {
	r    *Runtime
	name string
}

func (h *handle) ID() string { return h.name }

// Wait polls until the task is terminal. Transient provider errors
// (throttling, server faults, network errors) and a task not yet listed keep
// it polling (design section 10); it returns only on a terminal error.
func (h *handle) Wait(ctx context.Context) (domain.ExitRecord, error) {
	t := time.NewTicker(h.r.o.PollInterval)
	defer t.Stop()
	for {
		st, err := h.r.Status(ctx, h.name)
		if err != nil && ctx.Err() != nil {
			return domain.ExitRecord{}, ctx.Err()
		}
		if err != nil && !errors.Is(err, domain.ErrWorkloadNotFound) && !transient(err) {
			return domain.ExitRecord{}, err
		}
		if err == nil && st.Exit != nil {
			return *st.Exit, nil
		}
		select {
		case <-ctx.Done():
			return domain.ExitRecord{}, ctx.Err()
		case <-t.C:
		}
	}
}

// Kill terminates the task; a remote task takes no signals.
func (h *handle) Kill(ctx context.Context, _ syscall.Signal) error {
	return h.r.Stop(ctx, h.name, 0)
}

func (h *handle) Stop(ctx context.Context, timeout time.Duration) error {
	return h.r.Stop(ctx, h.name, timeout)
}

// throttleCodes are provider error codes for throttling, reported with a
// client fault but worth retrying.
var throttleCodes = map[string]bool{
	"Throttling": true, "ThrottlingException": true, "ThrottledException": true,
	"TooManyRequestsException": true, "RequestLimitExceeded": true, "RequestThrottled": true,
}

// transient reports whether err is worth another poll: anything except a
// provider client fault (bad request, access denied, unknown queue), and
// throttling even though it is reported as a client fault.
func transient(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorFault() != smithy.FaultClient || throttleCodes[api.ErrorCode()]
	}
	return true
}

// NewFromConfig returns a Runtime whose Batch and Logs clients are built from
// cfg. cfg must come from the credential helper loader; the adapter never
// reads static keys or the instance metadata service itself.
func NewFromConfig(cfg aws.Config, o Options) (*Runtime, error) {
	o.Batch = batch.NewFromConfig(cfg)
	o.Logs = cloudwatchlogs.NewFromConfig(cfg)
	return New(o)
}
