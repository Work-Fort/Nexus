// SPDX-License-Identifier: Apache-2.0

//go:build cloudsmoke

package awsbatch

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/s3stage"
)

// TestCloudSmoke runs one tiny job against a real pool and a staging round
// trip. Run it with `mise run cloud:smoke`; it is never part of ci.
func TestCloudSmoke(t *testing.T) {
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Skipf("%s is not set", k)
		}
		return v
	}
	file, profile := env("NEXUS_CLOUD_SMOKE_CONFIG_FILE"), env("NEXUS_CLOUD_SMOKE_PROFILE")
	region, queue := env("NEXUS_CLOUD_SMOKE_REGION"), env("NEXUS_CLOUD_SMOKE_QUEUE")
	execRole, logGroup := env("NEXUS_CLOUD_SMOKE_EXEC_ROLE"), env("NEXUS_CLOUD_SMOKE_LOG_GROUP")
	bucket, image := env("NEXUS_CLOUD_SMOKE_BUCKET"), env("NEXUS_CLOUD_SMOKE_IMAGE")
	prefix := strings.TrimSuffix(getenv("NEXUS_CLOUD_SMOKE_PREFIX", "nexus-smoke/"), "/")
	pool := getenv("NEXUS_CLOUD_SMOKE_POOL", "smoke")
	platform := getenv("NEXUS_CLOUD_SMOKE_PLATFORM", PlatformFargate)
	maxQueue := 30
	if v := os.Getenv("NEXUS_CLOUD_SMOKE_MAX_QUEUE_MINUTES"); v != "" {
		if _, err := fmt.Sscan(v, &maxQueue); err != nil {
			t.Fatalf("NEXUS_CLOUD_SMOKE_MAX_QUEUE_MINUTES: %v", err)
		}
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		if os.Getenv(k) != "" {
			t.Fatalf("%s is set: static keys are refused; use a credential_process helper", k)
		}
	}
	requireHelper(t, file, profile)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithSharedConfigFiles([]string{file}),
		config.WithSharedCredentialsFiles([]string{}),
		config.WithSharedConfigProfile(profile),
		config.WithRegion(region),
		config.WithEC2IMDSClientEnableState(imds.ClientDisabled), // never the metadata service
	)
	if err != nil {
		t.Fatal(err)
	}

	cluster := fmt.Sprintf("smoke%d", time.Now().Unix())
	rt, err := NewFromConfig(cfg, Options{
		Pool: pool, ClusterID: cluster, NamePrefix: "nexus-" + cluster + "-", JobQueue: queue,
		Platform: platform, ExecutionRoleARN: execRole, LogGroup: logGroup, PollInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	check, err := rt.CheckQueue(ctx, maxQueue)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("queue check: ok=%v expiry=%s problems=%v", check.OK, check.QueueExpiry, check.Problems)
	if !check.OK {
		t.Fatalf("pool %s fails the queue check: %v", pool, check.Problems)
	}

	// Staging round trip.
	s3c := s3.NewFromConfig(cfg)
	store, err := s3stage.New(s3stage.Options{Bucket: bucket, Prefix: prefix + "/" + cluster, Client: s3c,
		Presign: s3.NewPresignClient(s3c), Creds: cfg.Credentials, Region: region})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("nexus smoke\n")
	if err := store.Upload(ctx, "probe", bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("upload: %v", err)
	}
	var got bytes.Buffer
	if _, err := store.Download(ctx, "probe", &got, 1024); err != nil || got.String() != string(body) {
		t.Fatalf("download: %q %v", got.String(), err)
	}
	if _, err := store.SignGet(ctx, "probe", 10*time.Minute); err != nil {
		t.Fatalf("sign get: %v", err)
	}
	if _, err := store.SignUpload(ctx, "out", 10*time.Minute, 1024); err != nil {
		t.Fatalf("sign upload: %v", err)
	}
	defer func() {
		if err := store.DeletePrefix(context.Background(), ""); err != nil {
			t.Errorf("delete prefix: %v", err)
		}
	}()

	// One tiny job.
	name := rt.o.NamePrefix + "job"
	h, err := rt.Run(ctx, domain.WorkloadSpec{
		ID: name, Runtime: domain.CloudRuntimeKind(pool), Image: image,
		Command:   []string{"/bin/sh", "-c", "echo nexus-smoke-ok"},
		Resources: domain.ResourceLimits{MemoryBytes: 512 << 20}, CPUMilli: 250, Timeout: 5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	defer func() { _ = rt.Stop(context.Background(), name, 0) }()
	rec, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if rec.ExitCode != 0 {
		t.Fatalf("job failed: %+v", rec)
	}
	var logs bytes.Buffer
	deadline := time.Now().Add(2 * time.Minute)
	for !strings.Contains(logs.String(), "nexus-smoke-ok") && time.Now().Before(deadline) {
		if _, err := rt.StreamLogs(ctx, name, "", &logs); err != nil {
			t.Logf("logs: %v", err)
		}
		time.Sleep(10 * time.Second)
	}
	if !strings.Contains(logs.String(), "nexus-smoke-ok") {
		t.Fatalf("log line not seen; got %q", logs.String())
	}
	t.Logf("pool %s: job %s succeeded", pool, name)
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// requireHelper refuses a profile that holds static keys or has no
// credential_process (a role_arn profile must chain to one).
func requireHelper(t *testing.T, file, profile string) {
	t.Helper()
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sections := map[string]map[string]string{}
	cur := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			cur = strings.TrimSpace(strings.TrimPrefix(strings.Trim(line, "[]"), "profile "))
			sections[cur] = map[string]string{}
		case cur != "":
			k, v, _ := strings.Cut(line, "=")
			sections[cur][strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	for p, seen := profile, 0; seen < 8; seen++ {
		s, ok := sections[p]
		if !ok {
			t.Fatalf("profile %q not found in the config file", p)
		}
		for _, k := range []string{"aws_access_key_id", "aws_secret_access_key", "aws_session_token"} {
			if _, bad := s[k]; bad {
				t.Fatalf("profile %q carries %s: static keys are refused", p, k)
			}
		}
		if s["credential_process"] != "" {
			return
		}
		if s["source_profile"] == "" {
			t.Fatalf("profile %q has no credential_process", p)
		}
		p = s["source_profile"]
	}
	t.Fatal("source_profile chain too long")
}
