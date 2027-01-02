// SPDX-License-Identifier: Apache-2.0
package awsbatch

import (
	"bytes"
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/batch"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/awsfake"
)

// TestAgainstFakeProvider drives the adapter through the real SDK clients
// against the in-process fake provider, checking the wire shapes end to end.
func TestAgainstFakeProvider(t *testing.T) {
	srv := awsfake.New(awsfake.Options{})
	defer srv.Close()
	cfg := aws.Config{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIDFAKE", "fake", ""), // test-only fake
		BaseEndpoint: aws.String(srv.URL()),
	}
	r, err := NewFromConfig(cfg, Options{
		Pool: "burst", ClusterID: "c1", NamePrefix: "nx-c1-", JobQueue: "q",
		ExecutionRoleARN: "arn:exec", LogGroup: "lg",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	srv.SetQueue(awsfake.Queue{Name: "q"})
	res, err := r.CheckQueue(ctx, 30)
	if err != nil || res.OK {
		t.Fatalf("queue without limits must fail: %+v %v", res, err)
	}
	var acts []awsfake.TimeLimitAction
	for _, reason := range RequiredQueueReasons() {
		acts = append(acts, awsfake.TimeLimitAction{Reason: reason, State: "RUNNABLE", MaxTimeSeconds: 1800, Action: "CANCEL"})
	}
	srv.SetQueue(awsfake.Queue{Name: "q", TimeLimitActions: acts})
	if res, err = r.CheckQueue(ctx, 30); err != nil || !res.OK {
		t.Fatalf("queue check: %+v %v", res, err)
	}

	if _, err := r.Run(ctx, spec("nx-c1-a")); err != nil {
		t.Fatal(err)
	}
	defs, err := r.o.Batch.DescribeJobDefinitions(ctx, &batch.DescribeJobDefinitionsInput{
		JobDefinitionName: aws.String(r.DefinitionName(spec("nx-c1-a"))), Status: aws.String("ACTIVE"),
	})
	if err != nil || len(defs.JobDefinitions) != 1 {
		t.Fatalf("definitions %+v %v", defs, err)
	}
	cs := defs.JobDefinitions[0].EcsProperties.TaskProperties[0].Containers
	if len(cs) != 2 || aws.ToString(cs[1].Name) != mainContainer || aws.ToInt32(cs[1].StopTimeout) != 120 {
		t.Fatalf("registered containers %+v, want main with a stop timeout of 120", cs)
	}
	r2, _ := NewFromConfig(cfg, r.o) // restarted: adopts by name
	if _, err := r2.Run(ctx, spec("nx-c1-a")); err != nil {
		t.Fatal(err)
	}
	if srv.Submissions() != 1 {
		t.Fatalf("submissions = %d", srv.Submissions())
	}
	jobs := srv.Jobs()
	st, err := r2.Status(ctx, "nx-c1-a")
	if err != nil || st.State != domain.WorkloadCreated || st.Labels[TagCluster] != "c1" {
		t.Fatalf("status %+v %v", st, err)
	}
	if err := srv.SetState(jobs[0].ID, awsfake.StateRunning, nil, ""); err != nil {
		t.Fatal(err)
	}
	listed, err := r2.List(ctx, nil)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list %+v %v", listed, err)
	}
	stream := srv.Jobs()[0].LogStreamName
	srv.AppendLog(stream, "hello")
	var buf bytes.Buffer
	cur, err := r2.StreamLogs(ctx, "nx-c1-a", "", &buf)
	if err != nil || buf.String() != "hello\n" {
		t.Fatalf("logs %q %v", buf.String(), err)
	}
	srv.AppendLog(stream, "world")
	buf.Reset()
	if _, err := r2.StreamLogs(ctx, "nx-c1-a", cur, &buf); err != nil || buf.String() != "world\n" {
		t.Fatalf("resume %q %v", buf.String(), err)
	}
	code := 137
	if err := srv.SetState(jobs[0].ID, awsfake.StateFailed, &code, "OutOfMemoryError: killed"); err != nil {
		t.Fatal(err)
	}
	st, err = r2.Status(ctx, "nx-c1-a")
	if err != nil || st.Exit == nil || !st.Exit.OOMKilled || st.Exit.ExitCode != 137 {
		t.Fatalf("exit %+v %v", st.Exit, err)
	}
	if err := r2.Teardown(ctx, "nx-c1-a"); err != nil {
		t.Fatal(err)
	}
}
