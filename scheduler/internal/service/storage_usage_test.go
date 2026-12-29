package service_test

import (
	"context"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func storageJob(t *testing.T, e *env, id, by string, bytes int64, removed bool) {
	t.Helper()
	ctx := context.Background()
	j := &domain.Job{ID: id, Owner: "tester", Attempt: 1, State: domain.JobPending, SubmittedBy: by,
		Spec: domain.JobSpec{Build: &domain.BuildSpec{Profile: "app", URL: "https://example.invalid/r.git", Ref: "main"}}}
	if err := e.store.CreateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	j.Run.Build = &domain.BuildRun{ArtifactBytes: bytes, ArtifactsRemoved: removed}
	if err := e.store.UpdateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
}

func TestStorageUsageACL(t *testing.T) {
	e := newEnv(t)
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["alice", "bob"], "capabilities": ["build:submit"]},
		{"principals": ["root"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.policy = func() *auth.PolicyEngine { return pe }
	e.build()
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	storageJob(t, e, "ja", service.CanonicalPrincipal(auth.Principal{Subject: "alice", AuthMethod: "apikey"}), 30, false)
	storageJob(t, e, "jb", service.CanonicalPrincipal(auth.Principal{Subject: "bob", AuthMethod: "apikey"}), 500, false)
	storageJob(t, e, "jgone", "", 99, true) // retention removed it: not stored

	alice, err := e.svc.StorageUsage(as("alice"))
	if err != nil {
		t.Fatal(err)
	}
	if !alice.FortTotalsWithheld || alice.FortTotals != nil || alice.VisibleLiveBytes == nil || *alice.VisibleLiveBytes != 30 ||
		len(alice.Buckets) != 1 || alice.Buckets[0].ID != "ja" || alice.Buckets[0].EstimatedReclaimableBytes != nil {
		t.Fatalf("alice sees %+v", alice)
	}

	root, err := e.svc.StorageUsage(as("root"))
	if err != nil {
		t.Fatal(err)
	}
	if root.FortTotals == nil || *root.FortTotals.LiveBytes != 530 || *root.VisibleLiveBytes != 530 || len(root.Buckets) != 2 ||
		root.Buckets[0].ID != "jb" || root.Buckets[0].EstimatedReclaimableBytes == nil || *root.Buckets[0].EstimatedReclaimableBytes != 500 {
		t.Fatalf("root sees %+v", root)
	}

	nobody, err := e.svc.StorageUsage(as("mallory"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nobody.Buckets) != 0 || nobody.FortTotals != nil || *nobody.VisibleLiveBytes != 0 {
		t.Fatalf("mallory sees %+v", nobody)
	}

	e.svc.SetStorageUnmeasured(true)
	inc, err := e.svc.StorageUsage(as("root"))
	if err != nil {
		t.Fatal(err)
	}
	if !inc.Incomplete || inc.IncompleteReason != domain.StorageIncompleteNotMeasured || inc.FortTotals == nil || *inc.FortTotals.LiveBytes != 530 {
		t.Fatalf("unmeasured drives must make the answer incomplete: %+v", inc)
	}
}
