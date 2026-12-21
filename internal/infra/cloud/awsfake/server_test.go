// SPDX-License-Identifier: Apache-2.0

package awsfake_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	batchtypes "github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/Work-Fort/Nexus/internal/infra/cloud/awsfake"
)

func setup(t *testing.T, opts awsfake.Options) (*awsfake.Server, aws.Config) {
	t.Helper()
	srv := awsfake.New(opts)
	t.Cleanup(srv.Close)
	cfg := aws.Config{
		Region: "us-east-1",
		// Test-only fake: these are not real credentials.
		Credentials:  credentials.NewStaticCredentialsProvider("AKIDFAKE", "fake", ""),
		BaseEndpoint: aws.String(srv.URL()),
	}
	return srv, cfg
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestJobDefinitions(t *testing.T) {
	_, cfg := setup(t, awsfake.Options{})
	c := batch.NewFromConfig(cfg)
	reg, err := c.RegisterJobDefinition(ctx(t), &batch.RegisterJobDefinitionInput{
		JobDefinitionName: aws.String("nexus-pool-a"),
		Type:              batchtypes.JobDefinitionTypeContainer,
		ContainerProperties: &batchtypes.ContainerProperties{
			Image: aws.String("registry.example/img@sha256:abc"),
		},
		Tags: map[string]string{"nexus": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToInt32(reg.Revision) != 1 || !strings.HasSuffix(aws.ToString(reg.JobDefinitionArn), "job-definition/nexus-pool-a:1") {
		t.Fatalf("register: %+v", reg)
	}
	if _, err := c.RegisterJobDefinition(ctx(t), &batch.RegisterJobDefinitionInput{
		JobDefinitionName: aws.String("nexus-pool-a"), Type: batchtypes.JobDefinitionTypeContainer,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeregisterJobDefinition(ctx(t), &batch.DeregisterJobDefinitionInput{
		JobDefinition: reg.JobDefinitionArn,
	}); err != nil {
		t.Fatal(err)
	}
	desc, err := c.DescribeJobDefinitions(ctx(t), &batch.DescribeJobDefinitionsInput{
		JobDefinitionName: aws.String("nexus-pool-a"), Status: aws.String("ACTIVE"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(desc.JobDefinitions) != 1 || aws.ToInt32(desc.JobDefinitions[0].Revision) != 2 ||
		aws.ToString(desc.JobDefinitions[0].Status) != "ACTIVE" {
		t.Fatalf("describe: %+v", desc.JobDefinitions)
	}
	all, err := c.DescribeJobDefinitions(ctx(t), &batch.DescribeJobDefinitionsInput{
		JobDefinitions: []string{"nexus-pool-a:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.JobDefinitions) != 1 || aws.ToString(all.JobDefinitions[0].Status) != "INACTIVE" ||
		aws.ToString(all.JobDefinitions[0].ContainerProperties.Image) != "registry.example/img@sha256:abc" {
		t.Fatalf("describe rev 1: %+v", all.JobDefinitions)
	}
}

func TestJobLifecycle(t *testing.T) {
	var hooked []awsfake.FakeJob
	srv, cfg := setup(t, awsfake.Options{OnSubmit: func(j awsfake.FakeJob) { hooked = append(hooked, j) }})
	c := batch.NewFromConfig(cfg)

	sub, err := c.SubmitJob(ctx(t), &batch.SubmitJobInput{
		JobName:       aws.String("nexus-run-1"),
		JobQueue:      aws.String("q1"),
		JobDefinition: aws.String("nexus-pool-a:1"),
		ContainerOverrides: &batchtypes.ContainerOverrides{
			Command:     []string{"/bin/run"},
			Environment: []batchtypes.KeyValuePair{{Name: aws.String("A"), Value: aws.String("b")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := aws.ToString(sub.JobId)
	if srv.Submissions() != 1 || len(hooked) != 1 || hooked[0].ID != id || hooked[0].Environment["A"] != "b" {
		t.Fatalf("submit: %d %+v", srv.Submissions(), hooked)
	}
	if _, err := c.SubmitJob(ctx(t), &batch.SubmitJobInput{
		JobName: aws.String("other"), JobQueue: aws.String("q1"), JobDefinition: aws.String("d:1"),
	}); err != nil {
		t.Fatal(err)
	}

	list := func(name string) []batchtypes.JobSummary {
		t.Helper()
		out, err := c.ListJobs(ctx(t), &batch.ListJobsInput{
			JobQueue: aws.String("q1"),
			Filters:  []batchtypes.KeyValuesPair{{Name: aws.String("JOB_NAME"), Values: []string{name}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.JobSummaryList
	}
	if got := list("nexus-run-1"); len(got) != 1 || aws.ToString(got[0].JobId) != id || got[0].Status != batchtypes.JobStatusSubmitted {
		t.Fatalf("list: %+v", got)
	}
	// Without filters, the default state is RUNNING: none yet.
	if out, err := c.ListJobs(ctx(t), &batch.ListJobsInput{JobQueue: aws.String("q1")}); err != nil || len(out.JobSummaryList) != 0 {
		t.Fatalf("list running: %v %+v", err, out)
	}

	if err := srv.SetState(id, awsfake.StateRunning, nil, ""); err != nil {
		t.Fatal(err)
	}
	d, err := c.DescribeJobs(ctx(t), &batch.DescribeJobsInput{Jobs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Jobs) != 1 || d.Jobs[0].Status != batchtypes.JobStatusRunning ||
		aws.ToString(d.Jobs[0].Container.LogStreamName) != "nexus/main/"+id || d.Jobs[0].StartedAt == nil {
		t.Fatalf("describe running: %+v", d.Jobs)
	}

	if _, err := c.TerminateJob(ctx(t), &batch.TerminateJobInput{JobId: aws.String(id), Reason: aws.String("cancelled")}); err != nil {
		t.Fatal(err)
	}
	d, err = c.DescribeJobs(ctx(t), &batch.DescribeJobsInput{Jobs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Jobs[0].Status != batchtypes.JobStatusFailed || aws.ToString(d.Jobs[0].StatusReason) != "cancelled" {
		t.Fatalf("describe terminated: %+v", d.Jobs[0])
	}
	if got := list("nexus-run-1"); len(got) != 1 || got[0].Status != batchtypes.JobStatusFailed {
		t.Fatalf("list after terminate: %+v", got)
	}

	// Exit records, including an OOM reason.
	other := srv.Jobs()[1].ID
	code := 137
	if err := srv.SetState(other, awsfake.StateFailed, &code, "OutOfMemoryError: Container killed due to memory usage"); err != nil {
		t.Fatal(err)
	}
	d, err = c.DescribeJobs(ctx(t), &batch.DescribeJobsInput{Jobs: []string{other}})
	if err != nil {
		t.Fatal(err)
	}
	if aws.ToInt32(d.Jobs[0].Container.ExitCode) != 137 || !strings.HasPrefix(aws.ToString(d.Jobs[0].Container.Reason), "OutOfMemoryError") {
		t.Fatalf("exit record: %+v", d.Jobs[0].Container)
	}
}

func TestJobQueues(t *testing.T) {
	srv, cfg := setup(t, awsfake.Options{})
	srv.SetQueue(awsfake.Queue{Name: "q1", TimeLimitActions: []awsfake.TimeLimitAction{{
		Reason: "stuck", State: "RUNNABLE", MaxTimeSeconds: 600, Action: "CANCEL",
	}}})
	srv.SetQueue(awsfake.Queue{Name: "q2", State: "DISABLED"})
	c := batch.NewFromConfig(cfg)
	out, err := c.DescribeJobQueues(ctx(t), &batch.DescribeJobQueuesInput{JobQueues: []string{"q1", "missing"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.JobQueues) != 1 {
		t.Fatalf("queues: %+v", out.JobQueues)
	}
	q := out.JobQueues[0]
	if q.State != batchtypes.JQStateEnabled || len(q.JobStateTimeLimitActions) != 1 ||
		q.JobStateTimeLimitActions[0].Action != batchtypes.JobStateTimeLimitActionsActionCancel ||
		aws.ToInt32(q.JobStateTimeLimitActions[0].MaxTimeSeconds) != 600 {
		t.Fatalf("queue: %+v", q)
	}
	if _, err := c.SubmitJob(ctx(t), &batch.SubmitJobInput{
		JobName: aws.String("x"), JobQueue: aws.String("q2"), JobDefinition: aws.String("d:1"),
	}); err == nil {
		t.Fatal("submit to disabled queue succeeded")
	}
}

func TestLogPaging(t *testing.T) {
	srv, cfg := setup(t, awsfake.Options{LogPageSize: 2})
	c := cloudwatchlogs.NewFromConfig(cfg)
	get := func(token *string) *cloudwatchlogs.GetLogEventsOutput {
		t.Helper()
		out, err := c.GetLogEvents(ctx(t), &cloudwatchlogs.GetLogEventsInput{
			LogGroupName: aws.String("/aws/batch/job"), LogStreamName: aws.String("nexus/main/j1"),
			NextToken: token, StartFromHead: aws.Bool(true),
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if _, err := c.GetLogEvents(ctx(t), &cloudwatchlogs.GetLogEventsInput{
		LogGroupName: aws.String("/aws/batch/job"), LogStreamName: aws.String("nope"),
	}); err == nil {
		t.Fatal("missing stream: want error")
	}
	for _, l := range []string{"a", "b", "c"} {
		srv.AppendLog("nexus/main/j1", l)
	}
	p1 := get(nil)
	if len(p1.Events) != 2 || aws.ToString(p1.Events[0].Message) != "a" {
		t.Fatalf("p1: %+v", p1.Events)
	}
	p2 := get(p1.NextForwardToken)
	if len(p2.Events) != 1 || aws.ToString(p2.Events[0].Message) != "c" {
		t.Fatalf("p2: %+v", p2.Events)
	}
	p3 := get(p2.NextForwardToken)
	if len(p3.Events) != 0 || aws.ToString(p3.NextForwardToken) != aws.ToString(p2.NextForwardToken) {
		t.Fatalf("p3: %+v token %q vs %q", p3.Events, aws.ToString(p3.NextForwardToken), aws.ToString(p2.NextForwardToken))
	}
	srv.AppendLog("nexus/main/j1", "d")
	p4 := get(p3.NextForwardToken)
	if len(p4.Events) != 1 || aws.ToString(p4.Events[0].Message) != "d" {
		t.Fatalf("p4: %+v", p4.Events)
	}
}

func TestS3Objects(t *testing.T) {
	srv, cfg := setup(t, awsfake.Options{})
	c := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	for _, k := range []string{"runs/1/in.tar", "runs/1/out.tar", "other/x"} {
		if _, err := c.PutObject(ctx(t), &s3.PutObjectInput{
			Bucket: aws.String("stage"), Key: aws.String(k), Body: strings.NewReader("data:" + k),
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := c.GetObject(ctx(t), &s3.GetObjectInput{Bucket: aws.String("stage"), Key: aws.String("runs/1/in.tar")})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if string(b) != "data:runs/1/in.tar" {
		t.Fatalf("get: %q", b)
	}
	if _, err := c.HeadObject(ctx(t), &s3.HeadObjectInput{Bucket: aws.String("stage"), Key: aws.String("nope")}); err == nil {
		t.Fatal("head missing: want error")
	}
	l, err := c.ListObjectsV2(ctx(t), &s3.ListObjectsV2Input{Bucket: aws.String("stage"), Prefix: aws.String("runs/1/")})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Contents) != 2 || aws.ToString(l.Contents[0].Key) != "runs/1/in.tar" || aws.ToInt64(l.Contents[0].Size) != int64(len("data:runs/1/in.tar")) {
		t.Fatalf("list: %+v", l.Contents)
	}
	if _, err := c.DeleteObject(ctx(t), &s3.DeleteObjectInput{Bucket: aws.String("stage"), Key: aws.String("other/x")}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteObjects(ctx(t), &s3.DeleteObjectsInput{Bucket: aws.String("stage"), Delete: &s3types.Delete{
		Objects: []s3types.ObjectIdentifier{{Key: aws.String("runs/1/in.tar")}, {Key: aws.String("runs/1/out.tar")}},
	}}); err != nil {
		t.Fatal(err)
	}
	if keys := srv.Keys("stage"); len(keys) != 0 {
		t.Fatalf("keys after delete: %v", keys)
	}
}

func postForm(t *testing.T, url, key, policy string, data []byte) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("key", key)
	_ = mw.WriteField("policy", base64.StdEncoding.EncodeToString([]byte(policy)))
	fw, err := mw.CreateFormFile("file", "out.tar")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(data)
	_ = mw.Close()
	req, err := http.NewRequestWithContext(ctx(t), http.MethodPost, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestS3PostPolicy(t *testing.T) {
	srv, _ := setup(t, awsfake.Options{})
	policy := `{"expiration":"2030-01-01T00:00:00Z","conditions":[{"bucket":"stage"},["starts-with","$key","runs/1/"],["content-length-range",1,8]]}`

	resp := postForm(t, srv.URL()+"/stage", "runs/1/out.tar", policy, []byte("small"))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ok upload: %d", resp.StatusCode)
	}
	if b, ok := srv.Object("stage", "runs/1/out.tar"); !ok || string(b) != "small" {
		t.Fatalf("stored: %q %v", b, ok)
	}

	resp = postForm(t, srv.URL()+"/stage", "runs/1/big.tar", policy, []byte("much too large"))
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "EntityTooLarge") {
		t.Fatalf("oversize: %d %s", resp.StatusCode, body)
	}
	if _, ok := srv.Object("stage", "runs/1/big.tar"); ok {
		t.Fatal("oversize object stored")
	}

	resp = postForm(t, srv.URL()+"/stage", "runs/2/out.tar", policy, []byte("x"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("key outside policy: %d", resp.StatusCode)
	}
}
