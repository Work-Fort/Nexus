// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

func (e multiAttachEnv) protect(t *testing.T) {
	t.Helper()
	if _, err := e.svc.ProtectDriveCredential(context.Background(), e.drive.ID); err != nil {
		t.Fatalf("ProtectDriveCredential: %v", err)
	}
}

func wantProtected(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, app.ErrCredentialProtected) {
		t.Fatalf("%s = %v, want ErrCredentialProtected", what, err)
	}
}

func TestCustodyBackfillBindsSingleROVM(t *testing.T) {
	e := newMultiAttachEnv(t)
	vm := e.vm(t, "agent")
	e.attach(t, vm, true)
	e.protect(t)
	d, _ := e.drives.GetDrive(context.Background(), e.drive.ID)
	if !d.CredentialProtected || d.CredentialVMID != vm.ID {
		t.Fatalf("custody = %v/%q, want true/%q", d.CredentialProtected, d.CredentialVMID, vm.ID)
	}
	if !e.attachments(t)[vm.ID] {
		t.Fatal("backfill detached the VM")
	}
}

func TestCustodyBackfillRefusesSharedAndRW(t *testing.T) {
	e := newMultiAttachEnv(t)
	a := e.vm(t, "a")
	e.attach(t, a, false)
	if _, err := e.svc.ProtectDriveCredential(context.Background(), e.drive.ID); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("RW backfill = %v, want ErrInvalidState", err)
	}

	e2 := newMultiAttachEnv(t)
	x, y := e2.vm(t, "x"), e2.vm(t, "y")
	e2.attach(t, x, true)
	e2.attach(t, y, true)
	if _, err := e2.svc.ProtectDriveCredential(context.Background(), e2.drive.ID); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("shared backfill = %v, want ErrInvalidState", err)
	}
	for _, d := range []*domain.Drive{e.drive, e2.drive} {
		if d.CredentialProtected {
			t.Fatalf("drive %s marked after refusal", d.Name)
		}
	}
}

func TestCustodyAttachRules(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	e.protect(t) // detached: bound on first RO attach
	owner, other := e.vm(t, "owner"), e.vm(t, "other")

	wantProtected(t, "RW attach", e.svc.AttachDriveWithOptions(ctx, e.drive.ID, owner.ID, app.AttachDriveOptions{}))
	e.attach(t, owner, true)
	d, _ := e.drives.GetDrive(ctx, e.drive.ID)
	if d.CredentialVMID != owner.ID {
		t.Fatalf("bound VM = %q, want %q", d.CredentialVMID, owner.ID)
	}
	wantProtected(t, "second VM attach", e.svc.AttachDriveWithOptions(ctx, e.drive.ID, other.ID, app.AttachDriveOptions{ReadOnly: true}))

	// Restart of the same VM keeps working; a replacement does not.
	if err := e.svc.StartVM(ctx, owner.ID); err != nil {
		t.Fatalf("StartVM owner: %v", err)
	}
	if err := e.svc.StopVM(ctx, owner.ID); err != nil {
		t.Fatalf("StopVM: %v", err)
	}
	if err := e.svc.DetachDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	e.attach(t, owner, true) // same VM re-attaches read-only
	if err := e.svc.DetachDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	wantProtected(t, "replacement VM attach", e.svc.AttachDriveWithOptions(ctx, e.drive.ID, other.ID, app.AttachDriveOptions{ReadOnly: true}))
}

func TestCustodyRefusesCopies(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	vm := e.vm(t, "agent")
	e.attach(t, vm, true)
	e.protect(t)

	_, err := e.svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: e.drive.ID, Name: "copy"})
	wantProtected(t, "CloneDrive", err)
	wantProtected(t, "ExportVM", e.svc.ExportVM(ctx, vm.ID, false, &bytes.Buffer{}))
	_, err = e.svc.MigrateVM(ctx, vm.ID, "", "http://127.0.0.1:1", false)
	wantProtected(t, "MigrateVM", err)
}

func TestCustodyDeleteAfterDetach(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	vm := e.vm(t, "agent")
	e.attach(t, vm, true)
	e.protect(t)
	if err := e.svc.DetachDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	d, _ := e.drives.GetDrive(ctx, e.drive.ID)
	if !d.CredentialProtected {
		t.Fatal("detach cleared protection")
	}
	if err := e.svc.DeleteDrive(ctx, e.drive.ID); err != nil {
		t.Fatalf("DeleteDrive: %v", err)
	}
}

// custodyCredStore is an in-memory domain.DriveCredentialStore.
type custodyCredStore struct {
	mu sync.Mutex
	m  map[string]domain.DriveCredential
}

func (s *custodyCredStore) CreateDriveCredential(_ context.Context, c *domain.DriveCredential) (*domain.DriveCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[c.DriveID+"/"+c.EnrollmentID] = *c
	return nil, nil
}

func (s *custodyCredStore) GetDriveCredential(_ context.Context, d, e string) (*domain.DriveCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.m[d+"/"+e]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &c, nil
}

func (s *custodyCredStore) UpdateDriveCredential(_ context.Context, c *domain.DriveCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[c.DriveID+"/"+c.EnrollmentID] = *c
	return nil
}

func (s *custodyCredStore) ListDriveCredentials(_ context.Context, driveID string) ([]*domain.DriveCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.DriveCredential
	for _, c := range s.m {
		if driveID == "" || c.DriveID == driveID {
			c := c
			out = append(out, &c)
		}
	}
	return out, nil
}

type custodyIssuer struct{}

func (custodyIssuer) Capability() domain.CSRIssuerCapability {
	return domain.CSRIssuerCapability{Available: true, NodeID: "node-1"}
}
func (custodyIssuer) Sign(context.Context, domain.CredentialSignRequest) (domain.CredentialIssueResult, error) {
	return domain.CredentialIssueResult{}, domain.ErrIssuerDenied
}
func (custodyIssuer) Renew(context.Context, domain.CredentialRenewRequest) (domain.CredentialIssueResult, error) {
	return domain.CredentialIssueResult{}, domain.ErrIssuerDenied
}

func enrollParams(drive string) app.EnrollCredentialParams {
	return app.EnrollCredentialParams{IdempotencyKey: "k1", DriveID: drive, EnrollmentID: "e1", NodeID: "node-1",
		PrincipalID: "p1", SubjectCommonName: "agent", EnrollmentToken: "t"}
}

// The mock volume path doesn't exist, so making the key fails: the drive
// must already be protected by then.
func TestEnrollProtectsBeforeKey(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	app.WithDriveCredentials(&custodyCredStore{m: map[string]domain.DriveCredential{}}, custodyIssuer{}, nil)(e.svc)
	vm := e.vm(t, "agent")
	e.attach(t, vm, true)
	if _, err := e.svc.EnrollDriveCredential(ctx, enrollParams(e.drive.ID)); err == nil {
		t.Fatal("enrollment made a key on a missing volume")
	}
	d, _ := e.drives.GetDrive(ctx, e.drive.ID)
	if !d.CredentialProtected || d.CredentialVMID != vm.ID {
		t.Fatalf("custody after failed enrollment = %v/%q, want true/%q", d.CredentialProtected, d.CredentialVMID, vm.ID)
	}
}

func TestEnrollRefusesSharedAndRW(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	app.WithDriveCredentials(&custodyCredStore{m: map[string]domain.DriveCredential{}}, custodyIssuer{}, nil)(e.svc)
	a, b := e.vm(t, "a"), e.vm(t, "b")
	e.attach(t, a, false)
	if _, err := e.svc.EnrollDriveCredential(ctx, enrollParams(e.drive.ID)); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("RW enrollment = %v, want ErrInvalidState", err)
	}
	e.attach(t, b, true)
	if _, err := e.svc.EnrollDriveCredential(ctx, enrollParams(e.drive.ID)); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("shared enrollment = %v, want ErrInvalidState", err)
	}
	if d, _ := e.drives.GetDrive(ctx, e.drive.ID); d.CredentialProtected {
		t.Fatal("refused enrollment marked the drive")
	}
}

// Enrollment races attach, clone and export on a real store: whatever the
// order, a protected drive never ends up attached to a second VM. Run with
// -race.
func TestEnrollRacesDriveOperations(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		store, err := sqlite.Open(":memory:")
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
			app.WithStorage(store, newMockStorage()),
			app.WithDriveCredentials(&custodyCredStore{m: map[string]domain.DriveCredential{}}, custodyIssuer{}, nil))
		d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "secret", Size: "1G", MountPath: "/secret"})
		if err != nil {
			t.Fatalf("CreateDrive: %v", err)
		}
		a, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "a", Image: "alpine:latest"})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}
		b, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "b", Image: "alpine:latest"})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}
		if err := svc.AttachDriveWithOptions(ctx, d.ID, a.ID, app.AttachDriveOptions{ReadOnly: true}); err != nil {
			t.Fatalf("attach: %v", err)
		}
		var wg sync.WaitGroup
		var attachErr, cloneErr, exportErr error
		wg.Add(4)
		go func() { defer wg.Done(); _, _ = svc.EnrollDriveCredential(ctx, enrollParams(d.ID)) }()
		go func() {
			defer wg.Done()
			attachErr = svc.AttachDriveWithOptions(ctx, d.ID, b.ID, app.AttachDriveOptions{ReadOnly: true})
		}()
		go func() {
			defer wg.Done()
			_, cloneErr = svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: d.ID, Name: "copy"})
		}()
		go func() { defer wg.Done(); exportErr = svc.ExportVM(ctx, a.ID, false, &bytes.Buffer{}) }()
		wg.Wait()
		cur, err := store.GetDrive(ctx, d.ID)
		if err != nil {
			t.Fatalf("GetDrive: %v", err)
		}
		// A clone or export that ran before protection copied a drive with
		// no key yet; once protected, nothing else may mount it.
		_, _ = cloneErr, exportErr
		if cur.CredentialProtected && len(cur.Attachments) != 1 {
			t.Fatalf("protected drive attached to %d VMs (attach err %v)", len(cur.Attachments), attachErr)
		}
		_ = store.Close()
	}
}

func TestCustodyRefusesSnapshotsAndSchedules(t *testing.T) {
	e := newDriveSnapEnv(t)
	d := e.drive(t, "secret", "me")
	if err := e.store.UpdateDriveCredentialCustody(context.Background(), d.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "secret"})
	wantProtected(t, "CreateDriveSnapshot", err)
	p := hourly("sec-hourly")
	p.Drive = ptr("secret")
	_, err = e.svc.CreateDriveSnapshotSchedule(asCaller("root"), p)
	wantProtected(t, "CreateDriveSnapshotSchedule", err)
}

func TestCustodyEnrollRefusesSnapshotted(t *testing.T) {
	e := newDriveSnapEnv(t)
	app.WithDriveCredentials(&custodyCredStore{m: map[string]domain.DriveCredential{}}, custodyIssuer{}, nil)(e.svc)
	e.drive(t, "secret", "me")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EnrollDriveCredential(asCaller("root"), enrollParams("secret")); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("enrollment of a snapshotted drive = %v, want ErrInvalidState", err)
	}
	if _, err := e.svc.ProtectDriveCredential(asCaller("root"), "secret"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("backfill of a snapshotted drive = %v, want ErrInvalidState", err)
	}
}

func TestCustodySkipsColdTiering(t *testing.T) {
	e := newTierEnv(t, false)
	ctx := context.Background()
	d := e.drive(t, "secret")
	if _, err := e.svc.ProtectDriveCredential(ctx, d.ID); err != nil {
		t.Fatalf("ProtectDriveCredential: %v", err)
	}
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d protected drives", n)
	}
	if got := e.tier(t, d.ID); got != domain.DriveTierHot {
		t.Fatalf("tier = %s, want hot", got)
	}
}
