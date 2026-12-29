package service_test

import (
	"context"
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"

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
		root.Buckets[0].ID != "jb" || root.Buckets[0].EstimatedReclaimableBytes != nil {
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

type storageDir struct {
	snap *domain.DirectorySnapshot
	err  error
}

func (d *storageDir) Snapshot(context.Context) (*domain.DirectorySnapshot, error) {
	return d.snap, d.err
}

func storageProjectJob(t *testing.T, e *env, id, by, project string, bytes int64) {
	t.Helper()
	ctx := context.Background()
	j := &domain.Job{ID: id, Owner: "tester", Attempt: 1, State: domain.JobPending, SubmittedBy: by, HiveProjectID: project,
		Spec: domain.JobSpec{Build: &domain.BuildSpec{Profile: "app", URL: "https://example.invalid/r.git", Ref: "main"}}}
	if err := e.store.CreateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
	j.Run.Build = &domain.BuildRun{ArtifactBytes: bytes}
	if err := e.store.UpdateJob(ctx, j); err != nil {
		t.Fatal(err)
	}
}

func storageEnv(t *testing.T) (*env, func(string) context.Context, func(string) string) {
	e := newEnv(t)
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["alice", "lead", "prj", "team"], "capabilities": ["build:submit"]},
		{"principals": ["prj"], "capabilities": ["job:read:project:p1"]},
		{"principals": ["team"], "capabilities": ["job:read:team:t1"]},
		{"principals": ["root"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.policy = func() *auth.PolicyEngine { return pe }
	e.build()
	canon := func(who string) string {
		return service.CanonicalPrincipal(auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	storageProjectJob(t, e, "jp", canon("alice"), "p1", 40)
	storageProjectJob(t, e, "jq", canon("bob"), "p2", 60)
	storageProjectJob(t, e, "iso-1", canon("alice"), "p1", 7)
	return e, as, canon
}

func TestStorageUsageOversightAndQuarantine(t *testing.T) {
	e, as, canon := storageEnv(t)
	dir := &storageDir{snap: &domain.DirectorySnapshot{
		Projects:     map[string]domain.DirectoryProject{"p1": {TeamID: "t1", LeadAgentIDs: []string{"lead"}}, "p2": {TeamID: "t2"}},
		Unusable:     map[string]bool{},
		ActiveAgents: map[string]bool{"lead": true},
	}}
	e.svc.SetProjectDirectory(dir)
	for _, who := range []string{"lead", "prj", "team"} {
		got, err := e.svc.StorageUsage(as(who))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Buckets) != 1 || got.Buckets[0].ID != "jp" || *got.VisibleLiveBytes != 40 || got.FortTotals != nil {
			t.Fatalf("%s oversees p1 and sees %+v", who, got)
		}
	}
	// An isolated job never shows to a non-admin, even its submitter.
	alice, _ := e.svc.StorageUsage(as("alice"))
	if len(alice.Buckets) != 1 || alice.Buckets[0].ID != "jp" {
		t.Fatalf("alice sees %+v", alice.Buckets)
	}
	root, _ := e.svc.StorageUsage(as("root"))
	if len(root.Buckets) != 3 || root.FortTotals == nil {
		t.Fatalf("root sees %+v", root)
	}

	// Quarantined: nothing, not even as node:admin or submitter or Lead.
	for _, who := range []string{"root", "alice", "lead"} {
		dir.snap.Unusable = map[string]bool{canon(who): true, who: true}
		got, err := e.svc.StorageUsage(as(who))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Buckets) != 0 || got.FortTotals != nil || !got.FortTotalsWithheld {
			t.Fatalf("quarantined %s sees %+v", who, got)
		}
	}
	dir.snap.Unusable = map[string]bool{}

	// Directory unreachable: oversight can't be decided, so the visible sum is unknown.
	dir.err, dir.snap = errors.New("hive down"), nil
	got, err := e.svc.StorageUsage(as("lead"))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Incomplete || got.IncompleteReason != domain.StorageIncompleteStorageUnavailable || got.VisibleLiveBytes != nil || len(got.Buckets) != 0 {
		t.Fatalf("directory outage must be incomplete: %+v", got)
	}
	// node:admin still reads everything without the directory.
	if r, _ := e.svc.StorageUsage(as("root")); r.FortTotals == nil || len(r.Buckets) != 3 {
		t.Fatalf("admin during outage: %+v", r)
	}
}

func TestStorageUsageDrives(t *testing.T) {
	e, as, _ := storageEnv(t)
	reading := rootdomain.DriveStorageReading{Drives: []rootdomain.DriveStorageEntry{
		{ID: "d1", Name: "data", Bytes: 1000, Readable: true, Reclaimable: true},
		{ID: "d2", Name: "other", Bytes: 2000, Readable: false},
	}}
	var derr error
	e.svc.SetDriveStorage(func(context.Context) (rootdomain.DriveStorageReading, error) { return reading, derr })

	root, _ := e.svc.StorageUsage(as("root"))
	if root.Incomplete || root.FortTotals == nil || *root.FortTotals.LiveBytes != 3107 ||
		root.FortTotals.PendingGCBytes == nil || *root.FortTotals.PendingGCBytes != 0 ||
		root.FortTotals.EstimatedReclaimableBytes == nil || *root.FortTotals.EstimatedReclaimableBytes != 1000 {
		t.Fatalf("root totals: %+v", root.FortTotals)
	}
	var d1 *domain.StorageBucketView
	for i := range root.Buckets {
		if root.Buckets[i].ID == "d1" {
			d1 = &root.Buckets[i]
		}
	}
	if d1 == nil || d1.Kind != "drive" || d1.Name != "data" || *d1.LiveBytes != 1000 || d1.EstimatedReclaimableBytes == nil || *d1.EstimatedReclaimableBytes != 1000 {
		t.Fatalf("d1: %+v", d1)
	}

	alice, _ := e.svc.StorageUsage(as("alice"))
	var ids []string
	for _, b := range alice.Buckets {
		ids = append(ids, b.ID)
		if b.EstimatedReclaimableBytes != nil {
			t.Fatalf("alice got a reclaimable count: %+v", b)
		}
	}
	if len(ids) != 2 || *alice.VisibleLiveBytes != 1040 {
		t.Fatalf("alice sees %v (%d)", ids, *alice.VisibleLiveBytes)
	}

	// An unmeasured part: incomplete, and no pending/reclaimable count pretends to be 0.
	reading.Unmeasured = true
	inc, _ := e.svc.StorageUsage(as("root"))
	if !inc.Incomplete || inc.IncompleteReason != domain.StorageIncompleteNotMeasured ||
		inc.FortTotals.PendingGCBytes != nil || inc.FortTotals.EstimatedReclaimableBytes != nil {
		t.Fatalf("unmeasured: %+v %+v", inc, inc.FortTotals)
	}
	reading.Unmeasured, reading.Unavailable = false, true
	if u, _ := e.svc.StorageUsage(as("root")); !u.Incomplete || u.IncompleteReason != domain.StorageIncompleteStorageUnavailable {
		t.Fatalf("unavailable: %+v", u)
	}
	// Inconsistent qgroups: stale, also over a not-measured part and a node with
	// cluster peers; storage unavailable still wins over stale.
	reading.Unavailable, reading.Stale, reading.Unmeasured = false, true, true
	e.svc.SetStorageUnmeasured(true)
	if u, _ := e.svc.StorageUsage(as("root")); !u.Incomplete || u.IncompleteReason != domain.StorageIncompleteStale ||
		u.FortTotals.PendingGCBytes != nil || u.FortTotals.EstimatedReclaimableBytes != nil {
		t.Fatalf("stale: %+v %+v", u, u.FortTotals)
	}
	e.svc.SetStorageUnmeasured(false)
	reading.Unavailable = true
	if u, _ := e.svc.StorageUsage(as("root")); u.IncompleteReason != domain.StorageIncompleteStorageUnavailable {
		t.Fatalf("unavailable over stale: %+v", u)
	}
	reading.Stale, reading.Unmeasured = false, false
	reading.Unavailable, derr = false, errors.New("boom")
	if u, _ := e.svc.StorageUsage(as("root")); !u.Incomplete || u.IncompleteReason != domain.StorageIncompleteStorageUnavailable || u.FortTotals.PendingGCBytes != nil {
		t.Fatalf("failed: %+v", u)
	}
}
