// SPDX-License-Identifier: Apache-2.0

//go:build cloudsmoke

package awsbatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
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

	if stager := os.Getenv("NEXUS_CLOUD_SMOKE_STAGER_IMAGE"); stager != "" {
		smokeInit(ctx, t, rt, store, pool, image, stager)
	}
}

// smokeInitLine is what the init job's source file holds and its main
// container prints.
const smokeInitLine = "nexus-smoke-init-ok"

// smokeInit runs one job with the stager as its init container, the task
// layout real cloud jobs use: the init container fetches a manifest and a
// packed source through pre-signed URLs and unpacks it into the shared
// volume; the main container (the plain smoke image, not the stager) checks
// that the source and the stager binary are there.
func smokeInit(ctx context.Context, t *testing.T, rt *Runtime, store *s3stage.Store, pool, image, stager string) {
	t.Helper()
	name := rt.o.NamePrefix + "init"
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte(smokeInitLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var src bytes.Buffer
	if _, err := cloudstage.PackTarZst(&src, []cloudstage.PackFile{{Name: "hello.txt", Path: filepath.Join(srcDir, "hello.txt")}}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(src.Bytes())
	if err := store.Upload(ctx, "init/src.tar.zst", bytes.NewReader(src.Bytes()), int64(src.Len())); err != nil {
		t.Fatalf("upload source: %v", err)
	}
	srcURL, err := store.SignGet(ctx, "init/src.tar.zst", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	upload := func(key string) cloudstage.Upload {
		u, err := store.SignUpload(ctx, "init/"+key, 30*time.Minute, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return cloudstage.Upload{Method: u.Method, URL: u.URL, Fields: u.Fields}
	}
	m := cloudstage.Manifest{
		Version: cloudstage.ManifestVersion, Job: "smoke-init", TaskName: name,
		Nonce: hex.EncodeToString(sum[:16]), StartDeadline: time.Now().Add(20 * time.Minute).UTC(),
		Source: cloudstage.Source{URL: srcURL, SHA256: hex.EncodeToString(sum[:])},
		// The init container reads but does not run the steps.
		Steps:     []cloudstage.Step{{Name: "noop", Argv: []string{"true"}, TimeoutS: 60, StatusUpload: upload("steps/0.json")}},
		Artifacts: cloudstage.Artifacts{Upload: upload("out.tar.zst"), IndexUpload: upload("out.json")},
	}
	mb, err := cloudstage.EncodeManifest(&m)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Upload(ctx, "init/manifest.json", bytes.NewReader(mb), int64(len(mb))); err != nil {
		t.Fatalf("upload manifest: %v", err)
	}
	manifestURL, err := store.SignGet(ctx, "init/manifest.json", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	root := cloudstage.DefaultRoot
	h, err := rt.Run(ctx, domain.WorkloadSpec{
		ID: name, Runtime: domain.CloudRuntimeKind(pool), Image: image,
		Command:   []string{"/bin/sh", "-c", fmt.Sprintf("test -x %[1]s/bin/nexus-stager && cat %[1]s/work/hello.txt", root)},
		Resources: domain.ResourceLimits{MemoryBytes: 512 << 20}, CPUMilli: 250, Timeout: 5 * time.Minute,
		Init: &domain.WorkloadInit{
			Image: stager, Command: []string{"init"},
			Env:        []string{cloudstage.ManifestEnv + "=" + manifestURL},
			SharedPath: root,
		},
	})
	if err != nil {
		t.Fatalf("run init job: %v", err)
	}
	defer func() { _ = rt.Stop(context.Background(), name, 0) }()
	rec, err := h.Wait(ctx)
	initLog, lerr := rt.InitLogs(ctx, name, 50, 16<<10)
	t.Logf("init container log (err %v):\n%s", lerr, initLog)
	if err != nil {
		t.Fatalf("wait init job: %v", err)
	}
	if rec.ExitCode != 0 {
		t.Fatalf("init job failed: %+v", rec)
	}
	var logs bytes.Buffer
	deadline := time.Now().Add(2 * time.Minute)
	for !strings.Contains(logs.String(), smokeInitLine) && time.Now().Before(deadline) {
		logs.Reset()
		if _, err := rt.StreamLogs(ctx, name, "", &logs); err != nil {
			t.Logf("logs: %v", err)
		}
		if !strings.Contains(logs.String(), smokeInitLine) {
			time.Sleep(10 * time.Second)
		}
	}
	if !strings.Contains(logs.String(), smokeInitLine) {
		t.Fatalf("staged source not seen by the main container; got %q", logs.String())
	}
	t.Logf("pool %s: init job %s succeeded", pool, name)
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
