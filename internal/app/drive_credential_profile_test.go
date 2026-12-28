// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

var profileTestNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// profileIssuer records its calls. It answers with err when set, else it
// approves with a certificate for the request's key, or stays PENDING.
type profileIssuer struct {
	t       *testing.T
	now     *time.Time
	approve bool
	err     error
	down    bool
	signs   []domain.CredentialSignRequest
	renews  []domain.CredentialRenewRequest
}

func (f *profileIssuer) Capability() domain.CSRIssuerCapability {
	if f.down {
		return domain.CSRIssuerCapability{NodeID: "node-1", UnavailableReason: "down"}
	}
	return domain.CSRIssuerCapability{Available: true, NodeID: "node-1"}
}

func (f *profileIssuer) Sign(_ context.Context, req domain.CredentialSignRequest) (domain.CredentialIssueResult, error) {
	f.signs = append(f.signs, req)
	return f.answer(req.CSRPEM)
}

func (f *profileIssuer) Renew(_ context.Context, req domain.CredentialRenewRequest) (domain.CredentialIssueResult, error) {
	f.renews = append(f.renews, req)
	return f.answer(req.CSRPEM)
}

// answer issues a 24 hour certificate from the fake clock's now.
func (f *profileIssuer) answer(csrPEM string) (domain.CredentialIssueResult, error) {
	if f.err != nil {
		return domain.CredentialIssueResult{}, f.err
	}
	if !f.approve {
		return domain.CredentialIssueResult{Outcome: domain.CredentialOutcomePending}, nil
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		f.t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(1000 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		f.t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(len(f.signs) + len(f.renews) + 1)), Subject: csr.Subject,
		NotBefore: *f.now, NotAfter: f.now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeApproved, Certificate: &domain.IssuedCertificate{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CAPEM:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
	}}, nil
}

func (f *profileIssuer) wantUnused(t *testing.T, name string) {
	t.Helper()
	if len(f.signs) != 0 || len(f.renews) != 0 {
		t.Fatalf("%s issuer called: %d signs, %d renews", name, len(f.signs), len(f.renews))
	}
}

type profileEnv struct {
	svc        *app.VMService
	creds      *custodyCredStore
	now        time.Time
	def, app   *profileIssuer
	drive      *domain.Drive
	dir        string
	driveStore domain.DriveStore
}

// newProfileEnv is a node with a default issuer, an "app" profile and one
// drive in a real directory.
func newProfileEnv(t *testing.T) *profileEnv {
	t.Helper()
	svc, store, fs, creds := newCustodyEnv(t)
	e := &profileEnv{svc: svc, creds: creds, now: profileTestNow, driveStore: store}
	e.def = &profileIssuer{t: t, now: &e.now, approve: true}
	e.app = &profileIssuer{t: t, now: &e.now, approve: true}
	e.configure(map[string]app.CredentialIssuer{"app": e.app})
	d, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{Name: "agent-secrets", Size: "1G", MountPath: "/secrets"})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	e.drive, e.dir = d, fs.VolumePath(d.Name)
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return e
}

// configure (re)builds the credential setup over the same store, as a
// restarted node with these profiles would.
func (e *profileEnv) configure(profiles map[string]app.CredentialIssuer) {
	app.WithDriveCredentials(e.creds, e.def, func() time.Time { return e.now })(e.svc)
	app.WithCredentialIssuerProfiles(profiles)(e.svc)
}

func (e *profileEnv) params(profile string) app.EnrollCredentialParams {
	p := enrollParams(e.drive.ID)
	p.IssuerProfile = profile
	return p
}

func (e *profileEnv) enroll(t *testing.T, profile string) *domain.DriveCredential {
	t.Helper()
	c, err := e.svc.EnrollDriveCredential(context.Background(), e.params(profile))
	if err != nil {
		t.Fatalf("EnrollDriveCredential: %v", err)
	}
	return c
}

func (e *profileEnv) stored(t *testing.T) domain.DriveCredential {
	t.Helper()
	c, err := e.creds.GetDriveCredential(context.Background(), e.drive.ID, "e1")
	if err != nil {
		t.Fatalf("GetDriveCredential: %v", err)
	}
	return *c
}

func (e *profileEnv) files(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range entries {
		b, err := os.ReadFile(filepath.Join(e.dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name()] = string(b)
	}
	return out
}

func TestProfileEnrollUsesNamedIssuer(t *testing.T) {
	e := newProfileEnv(t)
	got := e.enroll(t, "app")
	if len(e.app.signs) != 1 || e.app.signs[0].EnrollmentToken != "t" {
		t.Fatalf("app signs = %d", len(e.app.signs))
	}
	e.def.wantUnused(t, "default")
	if got.Status != domain.DriveCredentialEnrolled || got.IssuerProfile != "app" {
		t.Fatalf("answer = %s/%q", got.Status, got.IssuerProfile)
	}
	if c := e.stored(t); c.IssuerProfile != "app" {
		t.Fatalf("stored profile = %q, want app", c.IssuerProfile)
	}
}

func TestProfileUnknownFailsClosed(t *testing.T) {
	e := newProfileEnv(t)
	_, err := e.svc.EnrollDriveCredential(context.Background(), e.params("nope"))
	if !errors.Is(err, domain.ErrUnknownIssuerProfile) {
		t.Fatalf("err = %v, want ErrUnknownIssuerProfile", err)
	}
	e.def.wantUnused(t, "default")
	e.app.wantUnused(t, "app")
	if len(e.creds.m) != 0 {
		t.Fatalf("records created: %d", len(e.creds.m))
	}
	if f := e.files(t); len(f) != 0 {
		t.Fatalf("%d files made on the drive", len(f))
	}
	d, err := e.driveStore.GetDrive(context.Background(), e.drive.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.CredentialProtected {
		t.Fatal("refused enrollment marked the drive")
	}
}

func TestProfileChangeIsIdempotencyConflict(t *testing.T) {
	for _, tc := range []struct{ name, first, second string }{
		{"named to default", "app", ""},
		{"named to other", "app", "other"},
		{"default to named", "", "app"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newProfileEnv(t)
			other := &profileIssuer{t: t, now: &e.now}
			e.configure(map[string]app.CredentialIssuer{"app": e.app, "other": other})
			e.def.approve, e.app.approve = false, false // stays PENDING
			e.enroll(t, tc.first)
			before, signs := e.stored(t), len(e.def.signs)+len(e.app.signs)
			_, err := e.svc.EnrollDriveCredential(context.Background(), e.params(tc.second))
			if !errors.Is(err, app.ErrIdempotencyConflict) {
				t.Fatalf("err = %v, want ErrIdempotencyConflict", err)
			}
			other.wantUnused(t, "other")
			if n := len(e.def.signs) + len(e.app.signs); n != signs {
				t.Fatalf("sign calls = %d, want %d", n, signs)
			}
			if !reflect.DeepEqual(e.stored(t), before) {
				t.Fatal("record changed by a conflicting request")
			}
		})
	}
}

func TestProfilePendingRecoveryUsesStoredIssuer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		recover func(*testing.T, *profileEnv)
	}{
		{"enroll retry", func(t *testing.T, e *profileEnv) { e.enroll(t, "app") }},
		{"renewal pass", func(_ *testing.T, e *profileEnv) { e.svc.RenewDriveCredentials(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newProfileEnv(t)
			e.app.err = errors.New("connection reset")
			if got := e.enroll(t, "app"); got.Status != domain.DriveCredentialPending {
				t.Fatalf("status = %s, want PENDING", got.Status)
			}
			e.app.err = nil
			tc.recover(t, e)
			e.def.wantUnused(t, "default")
			if len(e.app.signs) != 2 {
				t.Fatalf("app signs = %d, want 2", len(e.app.signs))
			}
			again := e.app.signs[1]
			if again.EnrollmentToken != "" || again.CSRPEM != e.app.signs[0].CSRPEM {
				t.Fatal("recovery did not resend the stored request without the token")
			}
			if c := e.stored(t); c.Status != domain.DriveCredentialEnrolled || c.IssuerProfile != "app" {
				t.Fatalf("stored = %s/%q", c.Status, c.IssuerProfile)
			}
		})
	}
}

func TestProfileRemovedLeavesCredentialAlone(t *testing.T) {
	for _, status := range []string{domain.DriveCredentialPending, domain.DriveCredentialEnrolled} {
		t.Run(status, func(t *testing.T) {
			e := newProfileEnv(t)
			e.app.approve = status == domain.DriveCredentialEnrolled
			if got := e.enroll(t, "app"); got.Status != status {
				t.Fatalf("status = %s, want %s", got.Status, status)
			}
			before, files := e.stored(t), e.files(t)
			signs, renews := len(e.app.signs), len(e.app.renews)

			e.configure(nil)
			e.now = e.now.Add(20 * time.Hour) // past two thirds of the lifetime
			e.svc.RenewDriveCredentials(context.Background())

			e.def.wantUnused(t, "default")
			if len(e.app.signs) != signs || len(e.app.renews) != renews {
				t.Fatal("removed profile's issuer was called")
			}
			if !reflect.DeepEqual(e.stored(t), before) {
				t.Fatalf("record changed: %+v", e.stored(t))
			}
			if !reflect.DeepEqual(e.files(t), files) {
				t.Fatal("drive files changed")
			}
			_, err := e.svc.EnrollDriveCredential(context.Background(), e.params("app"))
			if !errors.Is(err, domain.ErrUnknownIssuerProfile) {
				t.Fatalf("retry err = %v, want ErrUnknownIssuerProfile", err)
			}
			e.def.wantUnused(t, "default")
		})
	}
}

func TestProfileRenewalUsesStoredIssuer(t *testing.T) {
	e := newProfileEnv(t)
	enrolled := e.enroll(t, "app")
	e.now = e.now.Add(20 * time.Hour)
	e.svc.RenewDriveCredentials(context.Background())

	e.def.wantUnused(t, "default")
	if len(e.app.signs) != 1 || len(e.app.renews) != 1 {
		t.Fatalf("app calls = %d signs, %d renews, want 1 and 1", len(e.app.signs), len(e.app.renews))
	}
	if got := e.app.renews[0].CurrentCertSerial; got != enrolled.CertSerial {
		t.Fatalf("current serial = %q, want %q", got, enrolled.CertSerial)
	}
	c := e.stored(t)
	if c.Status != domain.DriveCredentialEnrolled || c.IssuerProfile != "app" || !c.LastRenewedAt.Equal(e.now) {
		t.Fatalf("stored = %s/%q renewed %v", c.Status, c.IssuerProfile, c.LastRenewedAt)
	}
}

func TestProfileCapabilityListsAvailable(t *testing.T) {
	e := newProfileEnv(t)
	issuer := func(down bool) *profileIssuer { return &profileIssuer{t: t, now: &e.now, down: down} }
	e.configure(map[string]app.CredentialIssuer{"zeta": issuer(false), "app": e.app, "down": issuer(true)})
	c := e.svc.CSRIssuer()
	if !c.Available || !slices.Equal(c.IssuerProfiles, []string{"app", "zeta"}) {
		t.Fatalf("capability = %+v", c)
	}
}

// A node whose default (Hive) issuer is unavailable or absent still enrolls
// through an available named profile, and never through the default.
func TestProfileStarportOnlyNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		def  func(e *profileEnv) app.CredentialIssuer
	}{
		{"default down", func(e *profileEnv) app.CredentialIssuer { e.def.down = true; return e.def }},
		{"no default", func(*profileEnv) app.CredentialIssuer { return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newProfileEnv(t)
			app.WithDriveCredentials(e.creds, tc.def(e), func() time.Time { return e.now })(e.svc)
			app.WithCredentialIssuerProfiles(map[string]app.CredentialIssuer{"app": e.app})(e.svc)
			c := e.svc.CSRIssuer()
			if !c.Available || c.NodeID != "node-1" || !slices.Equal(c.IssuerProfiles, []string{"app"}) {
				t.Fatalf("capability = %+v", c)
			}
			if _, err := e.svc.EnrollDriveCredential(context.Background(), e.params("")); !errors.Is(err, domain.ErrIssuerUnavailable) {
				t.Fatalf("default enroll err = %v, want unavailable", err)
			}
			if len(e.creds.m) != 0 {
				t.Fatal("refused default enrollment stored a record")
			}
			got := e.enroll(t, "app")
			if got.Status != domain.DriveCredentialEnrolled || got.IssuerProfile != "app" || len(e.app.signs) != 1 {
				t.Fatalf("answer = %s/%q, app signs %d", got.Status, got.IssuerProfile, len(e.app.signs))
			}
			e.def.wantUnused(t, "default")
		})
	}
}

// A renewal whose reply was lost (or answered not yet) is retried with the
// identical (current_cert_serial, csr_fingerprint), keeping the credential
// ENROLLED and the pending key in place.
func TestProfileRenewalLostReplyReplaysIdentical(t *testing.T) {
	e := newProfileEnv(t)
	enrolled := e.enroll(t, "app")
	e.now = e.now.Add(20 * time.Hour)
	e.app.err = errors.New("connection reset")
	e.svc.RenewDriveCredentials(context.Background())
	if c := e.stored(t); c.Status != domain.DriveCredentialEnrolled || c.CertSerial != enrolled.CertSerial {
		t.Fatalf("after lost reply: %s serial %s", c.Status, c.CertSerial)
	}
	if _, ok := e.files(t)["client.key.pending"]; !ok {
		t.Fatal("pending key dropped after a lost renewal reply")
	}
	e.app.err = nil
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.app.renews) != 2 {
		t.Fatalf("renews = %d, want 2", len(e.app.renews))
	}
	a, b := e.app.renews[0], e.app.renews[1]
	if a.CurrentCertSerial != enrolled.CertSerial || b.CurrentCertSerial != a.CurrentCertSerial ||
		b.CSRFingerprint != a.CSRFingerprint || b.CSRPEM != a.CSRPEM {
		t.Fatalf("retry differs: %+v vs %+v", a, b)
	}
	if c := e.stored(t); c.Status != domain.DriveCredentialEnrolled || c.CertSerial == enrolled.CertSerial {
		t.Fatalf("after retry: %s serial %s", c.Status, c.CertSerial)
	}
	e.def.wantUnused(t, "default")
}

// RETIRED (a definite refusal) ends the credential on sign and on renewal,
// with no fallback to the default issuer.
func TestProfileRetiredTerminates(t *testing.T) {
	retired := fmt.Errorf("enrollment retired: %w", domain.ErrIssuerDenied)
	t.Run("sign", func(t *testing.T) {
		e := newProfileEnv(t)
		e.app.err = retired
		if _, err := e.svc.EnrollDriveCredential(context.Background(), e.params("app")); !errors.Is(err, domain.ErrIssuerDenied) {
			t.Fatalf("err = %v, want denial", err)
		}
		if c := e.stored(t); c.Status != domain.DriveCredentialFailed {
			t.Fatalf("status = %s, want FAILED", c.Status)
		}
		if _, ok := e.files(t)["client.key.pending"]; ok {
			t.Fatal("pending key kept after RETIRED")
		}
		e.app.err = nil
		e.svc.RenewDriveCredentials(context.Background())
		if len(e.app.signs) != 1 {
			t.Fatalf("signs = %d after RETIRED, want 1", len(e.app.signs))
		}
		e.def.wantUnused(t, "default")
	})
	t.Run("renew", func(t *testing.T) {
		e := newProfileEnv(t)
		enrolled := e.enroll(t, "app")
		e.now = e.now.Add(20 * time.Hour)
		e.app.err = retired
		e.svc.RenewDriveCredentials(context.Background())
		c := e.stored(t)
		if c.Status != domain.DriveCredentialFailed || c.CertSerial != enrolled.CertSerial {
			t.Fatalf("stored = %s serial %s", c.Status, c.CertSerial)
		}
		if _, ok := e.files(t)["client.key.pending"]; ok {
			t.Fatal("pending key kept after RETIRED")
		}
		e.app.err = nil
		e.svc.RenewDriveCredentials(context.Background())
		if len(e.app.renews) != 1 {
			t.Fatalf("renews = %d after RETIRED, want 1", len(e.app.renews))
		}
		e.def.wantUnused(t, "default")
	})
}

// A validating profile refuses a bad subject before the drive is marked or
// keyed and before any record exists.
type validatingProfile struct {
	*profileIssuer
	err error
}

func (v validatingProfile) ValidateCredentialRequest(string, []string, []string) error { return v.err }

func TestProfilePreflightValidationNoSideEffects(t *testing.T) {
	e := newProfileEnv(t)
	e.configure(map[string]app.CredentialIssuer{"app": validatingProfile{profileIssuer: e.app, err: errors.New("bad san")}})
	_, err := e.svc.EnrollDriveCredential(context.Background(), e.params("app"))
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want validation", err)
	}
	e.app.wantUnused(t, "app")
	if len(e.creds.m) != 0 || len(e.files(t)) != 0 {
		t.Fatal("side effects after a refused subject")
	}
	if d, _ := e.driveStore.GetDrive(context.Background(), e.drive.ID); d.CredentialProtected {
		t.Fatal("drive marked")
	}
}
