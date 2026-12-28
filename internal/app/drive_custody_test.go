// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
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

// dirStorage is fakeStorage whose volumes live in a real directory, so a
// credential can be written to and renewed on the drive.
type dirStorage struct {
	*fakeStorage
	dir string
}

func (s dirStorage) VolumePath(name string) string { return filepath.Join(s.dir, name) }

// newCustodyEnv is a node with drive snapshots, schedules and drive
// credentials (issuer always refusing) on a real store.
func newCustodyEnv(t *testing.T) (*app.VMService, infra.Store, dirStorage, *custodyCredStore) {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	fs := dirStorage{fakeStorage: newFakeStorage(), dir: t.TempDir()}
	creds := &custodyCredStore{m: map[string]domain.DriveCredential{}}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, fs), app.WithDriveSnapshotStore(store), app.WithDriveSnapshotScheduleStore(store),
		app.WithDriveCredentials(creds, custodyIssuer{}, nil))
	return svc, store, fs, creds
}

// A legacy drive that was never enrolled nor marked is not protected,
// whatever its name: clone, snapshot and read-write attach work as before.
func TestCustodyLegacyUnenrolledDriveUnaffected(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _ := newCustodyEnv(t)
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "foo-secrets", Size: "1G", MountPath: "/secrets"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	if d.CredentialProtected {
		t.Fatal("new drive is protected")
	}
	if _, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{DriveRef: d.ID}); err != nil {
		t.Fatalf("CreateDriveSnapshot: %v", err)
	}
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: d.ID, Name: "foo-secrets-copy"}); err != nil {
		t.Fatalf("CloneDrive: %v", err)
	}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "worker", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if err := svc.AttachDriveWithOptions(ctx, d.ID, vm.ID, app.AttachDriveOptions{}); err != nil {
		t.Fatalf("read-write attach: %v", err)
	}
	cur, _ := store.GetDrive(ctx, d.ID)
	if cur.CredentialProtected || cur.CredentialVMID != "" {
		t.Fatalf("custody = %v/%q, want false/\"\"", cur.CredentialProtected, cur.CredentialVMID)
	}
}

// selfSignedCSR is a signing request PEM for a fresh P-256 key.
func selfSignedCSR(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// A renewal the issuer refuses marks the credential FAILED while its key and
// certificate stay on the drive: the drive stays protected and nothing may
// copy, move, delete or hand it to another VM.
func TestCustodyFailedRenewalKeepsProtection(t *testing.T) {
	ctx := context.Background()
	svc, store, fs, creds := newCustodyEnv(t)
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "agent-secrets", Size: "1G", MountPath: "/secrets"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	dir := fs.VolumePath(d.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{app.CredentialKeyFile, app.CredentialCertFile} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("leaf"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "agent", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	other, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "replacement", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if err := svc.AttachDriveWithOptions(ctx, d.ID, vm.ID, app.AttachDriveOptions{ReadOnly: true}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if _, err := svc.ProtectDriveCredential(ctx, d.ID); err != nil {
		t.Fatalf("ProtectDriveCredential: %v", err)
	}
	// An enrolled credential well past two thirds of its life.
	now := time.Now().UTC()
	creds.m[d.ID+"/e1"] = domain.DriveCredential{DriveID: d.ID, EnrollmentID: "e1", NodeID: "node-1", PrincipalID: "p1",
		Status: domain.DriveCredentialEnrolled, CSRPEM: selfSignedCSR(t), CertSerial: "01",
		NotBefore: now.Add(-23 * time.Hour), NotAfter: now.Add(time.Hour)}

	svc.RenewDriveCredentials(ctx)

	if c := creds.m[d.ID+"/e1"]; c.Status != domain.DriveCredentialFailed {
		t.Fatalf("credential status = %s, want FAILED", c.Status)
	}
	if _, err := os.Stat(filepath.Join(dir, app.CredentialKeyFile)); err != nil {
		t.Fatalf("leaf key gone after refused renewal: %v", err)
	}
	cur, _ := store.GetDrive(ctx, d.ID)
	if !cur.CredentialProtected || cur.CredentialVMID != vm.ID {
		t.Fatalf("custody = %v/%q, want true/%q", cur.CredentialProtected, cur.CredentialVMID, vm.ID)
	}

	_, err = svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: d.ID, Name: "copy"})
	wantProtected(t, "CloneDrive", err)
	_, err = svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{DriveRef: d.ID})
	wantProtected(t, "CreateDriveSnapshot", err)
	wantProtected(t, "ExportVM", svc.ExportVM(ctx, vm.ID, false, &bytes.Buffer{}))
	_, err = svc.MigrateVM(ctx, vm.ID, "", "http://127.0.0.1:1", false)
	wantProtected(t, "MigrateVM", err)
	wantProtected(t, "replacement VM attach", svc.AttachDriveWithOptions(ctx, d.ID, other.ID, app.AttachDriveOptions{ReadOnly: true}))

	if err := svc.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	if err := svc.DeleteDrive(ctx, d.ID); err == nil {
		t.Fatal("DeleteDrive removed a drive whose FAILED credential was never retired")
	}
	wantProtected(t, "replacement VM attach after detach", svc.AttachDriveWithOptions(ctx, d.ID, other.ID, app.AttachDriveOptions{ReadOnly: true}))
	if cur, _ := store.GetDrive(ctx, d.ID); !cur.CredentialProtected {
		t.Fatal("protection lost after refused operations")
	}
}

// A first attachment that fails to recreate the container undoes the
// binding to that VM but keeps the drive protected.
func TestCustodyFirstBindRollsBack(t *testing.T) {
	ctx := context.Background()
	e := newMultiAttachEnv(t)
	e.protect(t)
	vm := e.vm(t, "agent")
	e.rt.mu.Lock()
	e.rt.createErr = errors.New("boom")
	e.rt.mu.Unlock()
	if err := e.svc.AttachDriveWithOptions(ctx, e.drive.ID, vm.ID, app.AttachDriveOptions{ReadOnly: true}); err == nil {
		t.Fatal("attach succeeded with a failing runtime")
	}
	d, _ := e.drives.GetDrive(ctx, e.drive.ID)
	if !d.CredentialProtected || d.CredentialVMID != "" || len(d.Attachments) != 0 {
		t.Fatalf("custody = %v/%q with %d attachments, want true/\"\" with none",
			d.CredentialProtected, d.CredentialVMID, len(d.Attachments))
	}
}

// A caller who may not use a protected drive is refused for that, not told
// the drive holds a credential.
func TestCustodyAttachAuthorizesFirst(t *testing.T) {
	e := newDriveSnapEnv(t)
	d := e.drive(t, "secret", "someone-else")
	if err := e.store.UpdateDriveCredentialCustody(context.Background(), d.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	vm, err := e.svc.CreateVM(asCaller("me"), domain.CreateVMParams{Name: "box", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	err = e.svc.AttachDriveWithOptions(asCaller("me"), "secret", vm.ID, app.AttachDriveOptions{})
	if !errors.Is(err, domain.ErrForbidden) || errors.Is(err, app.ErrCredentialProtected) {
		t.Fatalf("attach = %v, want ErrForbidden without custody detail", err)
	}
}
