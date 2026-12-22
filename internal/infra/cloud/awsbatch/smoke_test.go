// SPDX-License-Identifier: Apache-2.0

//go:build cloudsmoke

package awsbatch

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/credentials"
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
	publicIP := false
	if v := os.Getenv("NEXUS_CLOUD_SMOKE_ASSIGN_PUBLIC_IP"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			t.Fatalf("NEXUS_CLOUD_SMOKE_ASSIGN_PUBLIC_IP: %v", err)
		}
		publicIP = b
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"} {
		if os.Getenv(k) != "" {
			t.Logf("warning: %s is set; it is ignored, credentials come only from the profile's credential helper", k)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	prof, err := credentials.Check(file, profile, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := HelperConfig(prof, region)
	if err != nil {
		t.Fatal(err)
	}

	cluster := fmt.Sprintf("smoke%d", time.Now().Unix())
	rt, err := NewFromConfig(cfg, Options{
		Pool: pool, ClusterID: cluster, NamePrefix: "nexus-" + cluster + "-", JobQueue: queue,
		Platform: platform, ExecutionRoleARN: execRole, LogGroup: logGroup, PollInterval: 10 * time.Second,
		AssignPublicIP: publicIP,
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
