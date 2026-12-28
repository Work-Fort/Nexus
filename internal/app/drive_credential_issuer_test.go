// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// stubIssuer is a domain.CredentialIssuer answering with a fixed result. It
// imports no Hive types.
type stubIssuer struct {
	res    domain.CredentialIssueResult
	err    error
	signs  []domain.CredentialSignRequest
	renews []domain.CredentialRenewRequest
}

func (f *stubIssuer) Capability() domain.CSRIssuerCapability {
	return domain.CSRIssuerCapability{Available: true, NodeID: "node-1"}
}

func (f *stubIssuer) Sign(_ context.Context, req domain.CredentialSignRequest) (domain.CredentialIssueResult, error) {
	f.signs = append(f.signs, req)
	return f.res, f.err
}

func (f *stubIssuer) Renew(_ context.Context, req domain.CredentialRenewRequest) (domain.CredentialIssueResult, error) {
	f.renews = append(f.renews, req)
	return f.res, f.err
}

// memCredStore is an in-memory domain.DriveCredentialStore.
type memCredStore struct {
	m       map[string]domain.DriveCredential
	updates int
}

func (s *memCredStore) CreateDriveCredential(_ context.Context, c *domain.DriveCredential) (*domain.DriveCredential, error) {
	k := c.DriveID + "/" + c.EnrollmentID
	if prev, ok := s.m[k]; ok {
		return &prev, nil
	}
	s.m[k] = *c
	return nil, nil
}

func (s *memCredStore) GetDriveCredential(_ context.Context, d, e string) (*domain.DriveCredential, error) {
	c, ok := s.m[d+"/"+e]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &c, nil
}

func (s *memCredStore) UpdateDriveCredential(_ context.Context, c *domain.DriveCredential) error {
	s.updates++
	s.m[c.DriveID+"/"+c.EnrollmentID] = *c
	return nil
}

func (s *memCredStore) ListDriveCredentials(context.Context, string) ([]*domain.DriveCredential, error) {
	var out []*domain.DriveCredential
	for _, c := range s.m {
		out = append(out, &c)
	}
	return out, nil
}

var credTestNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type credFixture struct {
	svc   *VMService
	iss   *stubIssuer
	store *memCredStore
	dir   string
	rec   *domain.DriveCredential
}

// newCredFixture makes a pending key and request on a drive directory and a
// stored PENDING record for them.
func newCredFixture(t *testing.T) *credFixture {
	t.Helper()
	dir := t.TempDir()
	csrPEM, fp, err := makeKeyAndCSR(dir, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agt-1"}})
	if err != nil {
		t.Fatal(err)
	}
	iss := &stubIssuer{}
	store := &memCredStore{m: map[string]domain.DriveCredential{}}
	svc := &VMService{}
	WithDriveCredentials(store, iss, func() time.Time { return credTestNow })(svc)
	rec := &domain.DriveCredential{DriveID: "drv-1", EnrollmentID: "enr-1", NodeID: "node-1", PrincipalID: "agt-1",
		Status: domain.DriveCredentialPending, CSRPEM: csrPEM, CSRFingerprint: fp, CertSerial: "0a"}
	if _, err := store.CreateDriveCredential(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	return &credFixture{svc: svc, iss: iss, store: store, dir: dir, rec: rec}
}

// issue signs the fixture's request with a fresh test CA.
func (f *credFixture) issue(t *testing.T, meta bool) (*domain.IssuedCertificate, *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: credTestNow.Add(-time.Hour), NotAfter: credTestNow.Add(1000 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	csr, err := parseCSR(f.rec.CSRPEM)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0x2b), Subject: csr.Subject,
		NotBefore: credTestNow, NotAfter: credTestNow.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	c := &domain.IssuedCertificate{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CAPEM:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
	}
	if meta {
		c.CertSerial, c.CertSHA256 = "serial-from-issuer", "sha-from-issuer"
		c.NotBefore, c.NotAfter = credTestNow.Add(time.Minute), credTestNow.Add(48*time.Hour)
	}
	return c, crt
}

func (f *credFixture) exists(name string) bool {
	_, err := os.Stat(filepath.Join(f.dir, name))
	return err == nil
}

func TestSignCredentialPassesRequest(t *testing.T) {
	f := newCredFixture(t)
	f.iss.res = domain.CredentialIssueResult{Outcome: domain.CredentialOutcomePending}
	if _, err := f.svc.signCredential(context.Background(), f.rec, f.dir, "example-single-use"); err != nil {
		t.Fatal(err)
	}
	want := domain.CredentialSignRequest{EnrollmentToken: "example-single-use", EnrollmentID: "enr-1", NodeID: "node-1",
		PrincipalID: "agt-1", DriveID: "drv-1", CSRPEM: f.rec.CSRPEM, CSRFingerprint: f.rec.CSRFingerprint}
	if len(f.iss.signs) != 1 || f.iss.signs[0] != want {
		t.Fatalf("sign requests = %+v", f.iss.signs)
	}
}

func TestSignCredentialOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		res         domain.CredentialIssueResult
		err         error
		wantStatus  string
		wantErr     error
		wantPending bool // client.key.pending still on the drive
		wantSaved   bool
	}{
		{"pending", domain.CredentialIssueResult{Outcome: domain.CredentialOutcomePending}, nil, domain.DriveCredentialPending, nil, true, false},
		{"approved without certificate", domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeApproved}, nil, domain.DriveCredentialPending, nil, true, false},
		{"unknown", domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeUnknown}, nil, domain.DriveCredentialUnknownOutcome, nil, true, true},
		{"rejected", domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeRejected}, nil, domain.DriveCredentialFailed, nil, false, true},
		{"unrecognised outcome", domain.CredentialIssueResult{Outcome: domain.CredentialOutcome(42)}, nil, domain.DriveCredentialFailed, nil, false, true},
		{"denied", domain.CredentialIssueResult{}, domain.ErrIssuerDenied, domain.DriveCredentialFailed, domain.ErrIssuerDenied, false, true},
		{"lost reply", domain.CredentialIssueResult{}, errors.New("connection reset"), domain.DriveCredentialPending, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredFixture(t)
			f.iss.res, f.iss.err = tc.res, tc.err
			got, err := f.svc.signCredential(context.Background(), f.rec, f.dir, "tok")
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if got != nil && got.Status != tc.wantStatus {
				t.Fatalf("status = %s, want %s", got.Status, tc.wantStatus)
			}
			stored, _ := f.store.GetDriveCredential(context.Background(), "drv-1", "enr-1")
			if stored.Status != tc.wantStatus {
				t.Fatalf("stored status = %s, want %s", stored.Status, tc.wantStatus)
			}
			if (f.store.updates > 0) != tc.wantSaved {
				t.Fatalf("saved = %d updates, want saved %v", f.store.updates, tc.wantSaved)
			}
			if f.exists(credentialPendingFile) != tc.wantPending {
				t.Fatalf("pending key present = %v, want %v", !tc.wantPending, tc.wantPending)
			}
			if f.exists(CredentialKeyFile) || f.exists(CredentialCertFile) {
				t.Fatal("credential installed without an approved certificate")
			}
		})
	}
}

func TestSignCredentialInstallsCertificate(t *testing.T) {
	for _, meta := range []bool{true, false} {
		f := newCredFixture(t)
		cert, crt := f.issue(t, meta)
		f.iss.res = domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeApproved, Certificate: cert}
		got, err := f.svc.signCredential(context.Background(), f.rec, f.dir, "tok")
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != domain.DriveCredentialEnrolled || !got.LastRenewedAt.IsZero() {
			t.Fatalf("meta=%v: %+v", meta, got)
		}
		if f.exists(credentialPendingFile) || !f.exists(CredentialKeyFile) || !f.exists(CredentialCertFile) || !f.exists(CredentialCAFile) {
			t.Fatalf("meta=%v: drive files not installed", meta)
		}
		if meta {
			if got.CertSerial != "serial-from-issuer" || got.CertSHA256 != "sha-from-issuer" ||
				!got.NotBefore.Equal(cert.NotBefore) || !got.NotAfter.Equal(cert.NotAfter) {
				t.Fatalf("issuer metadata not kept: %+v", got)
			}
		} else {
			// The certificate itself fills in missing metadata.
			if got.CertSerial != "2b" || got.CertSHA256 == "" || !got.NotBefore.Equal(crt.NotBefore) || !got.NotAfter.Equal(crt.NotAfter) {
				t.Fatalf("fallback metadata: %+v", got)
			}
		}
	}
}

func TestApplyIssuedRenewalOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		outcome     domain.CredentialOutcome
		wantStatus  string
		wantPending bool
	}{
		{"pending fails the renewal", domain.CredentialOutcomePending, domain.DriveCredentialFailed, true},
		{"rejected keeps the pending key", domain.CredentialOutcomeRejected, domain.DriveCredentialFailed, true},
		{"unknown is fenced", domain.CredentialOutcomeUnknown, domain.DriveCredentialUnknownOutcome, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCredFixture(t)
			f.rec.Status = domain.DriveCredentialEnrolled
			got, err := f.svc.applyIssued(context.Background(), f.rec, f.dir, domain.CredentialIssueResult{Outcome: tc.outcome}, true)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.wantStatus || f.store.updates != 1 {
				t.Fatalf("status = %s (updates %d), want %s", got.Status, f.store.updates, tc.wantStatus)
			}
			if f.exists(credentialPendingFile) != tc.wantPending {
				t.Fatalf("pending key present = %v", !tc.wantPending)
			}
		})
	}

	t.Run("approved renews", func(t *testing.T) {
		f := newCredFixture(t)
		f.rec.Status = domain.DriveCredentialEnrolled
		cert, _ := f.issue(t, true)
		got, err := f.svc.applyIssued(context.Background(), f.rec, f.dir,
			domain.CredentialIssueResult{Outcome: domain.CredentialOutcomeApproved, Certificate: cert}, true)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != domain.DriveCredentialEnrolled || !got.LastRenewedAt.Equal(credTestNow) {
			t.Fatalf("renewed = %+v", got)
		}
	})
}
