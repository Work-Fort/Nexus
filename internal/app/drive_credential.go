// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Host-local drive credentials (workfort.nexus.v1 drive_credential_api.proto).
// The node makes the private key on the drive itself; it never leaves the
// host and is in no answer, log, database row or replicated state. Only a
// signing request goes to the issuer named in this node's configuration.

// Files a credential puts in the root of its drive.
const (
	CredentialKeyFile     = "client.key"
	CredentialCertFile    = "client.crt"
	CredentialCAFile      = "ca.crt"
	credentialPendingFile = "client.key.pending"
)

// ErrIssuerDenied is the issuer refusing a call (DELEGATION_DENIED).
var ErrIssuerDenied = domain.ErrIssuerDenied

// CSRIssuerCapability is workfort.nexus.v1.CsrIssuerCapability.
type CSRIssuerCapability = domain.CSRIssuerCapability

// CredentialIssuer signs and renews drive credentials (domain.CredentialIssuer).
// A refusal returns an error wrapping ErrIssuerDenied; any other error means
// the outcome of the call is not known (a lost reply).
type CredentialIssuer = domain.CredentialIssuer

type driveCredentials struct {
	store  domain.DriveCredentialStore
	issuer CredentialIssuer
	// profiles are the operator-configured named issuers. A credential
	// enrolled through one always goes back to it; nothing falls back to
	// issuer.
	profiles map[string]CredentialIssuer
	now      func() time.Time
	mu       sync.Mutex
	locks    map[string]*credLock
}

// credLock serializes work on one drive's credentials; entries are dropped
// when nobody holds or waits for them.
type credLock struct {
	mu   sync.Mutex
	refs int
}

// WithDriveCredentials enables host-local drive credentials kept in store and
// signed by issuer. now is the clock (nil: time.Now).
func WithDriveCredentials(store domain.DriveCredentialStore, issuer CredentialIssuer, now func() time.Time) func(*VMService) {
	return func(s *VMService) {
		if now == nil {
			now = time.Now
		}
		s.creds = &driveCredentials{store: store, issuer: issuer, now: now, locks: map[string]*credLock{}}
	}
}

// WithCredentialIssuerProfiles adds operator-configured named issuers that an
// enrollment may choose with issuer_profile. Apply after WithDriveCredentials.
func WithCredentialIssuerProfiles(profiles map[string]CredentialIssuer) func(*VMService) {
	return func(s *VMService) {
		if s.creds == nil {
			return
		}
		s.creds.profiles = make(map[string]CredentialIssuer, len(profiles))
		for name, iss := range profiles {
			if name != "" && iss != nil {
				s.creds.profiles[name] = iss
			}
		}
	}
}

// issuerFor returns the issuer of a profile ("" is the default issuer). An
// unknown or unconfigured profile fails closed: it never falls back to the
// default issuer.
func (dc *driveCredentials) issuerFor(profile string) (CredentialIssuer, error) {
	if profile == "" {
		if dc.issuer == nil {
			return nil, fmt.Errorf("no_issuer: %w", domain.ErrIssuerUnavailable)
		}
		return dc.issuer, nil
	}
	iss, ok := dc.profiles[profile]
	if !ok {
		return nil, fmt.Errorf("issuer profile %q: %w: %w", profile, domain.ErrUnknownIssuerProfile, domain.ErrIssuerUnavailable)
	}
	return iss, nil
}

func (dc *driveCredentials) lock(driveID string) func() {
	dc.mu.Lock()
	l, ok := dc.locks[driveID]
	if !ok {
		l = &credLock{}
		dc.locks[driveID] = l
	}
	l.refs++
	dc.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		dc.mu.Lock()
		if l.refs--; l.refs == 0 {
			delete(dc.locks, driveID)
		}
		dc.mu.Unlock()
	}
}

// NodeID is this node's ID once consensus has set it ("" before).
func (s *VMService) NodeID() string { return s.nodeID() }

// CSRIssuer reports whether this node can enroll drive credentials.
// IssuerProfiles lists the named profiles whose issuer is available now.
func (s *VMService) CSRIssuer() CSRIssuerCapability {
	if s.creds == nil {
		return CSRIssuerCapability{UnavailableReason: "no_issuer"}
	}
	c := CSRIssuerCapability{UnavailableReason: "no_issuer"}
	if s.creds.issuer != nil {
		c = s.creds.issuer.Capability()
	}
	names := make([]string, 0, len(s.creds.profiles))
	for name := range s.creds.profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pc := s.creds.profiles[name].Capability()
		if !pc.Available {
			continue
		}
		c.IssuerProfiles = append(c.IssuerProfiles, name)
		if !c.Available {
			c.Available, c.NodeID, c.UnavailableReason = true, pc.NodeID, ""
		}
	}
	return c
}

// EnrollCredentialParams is workfort.nexus.v1.EnrollDriveCredentialRequest.
type EnrollCredentialParams struct {
	IdempotencyKey    string   `json:"idempotency_key"`
	DriveID           string   `json:"drive_id"`
	EnrollmentID      string   `json:"enrollment_id"`
	NodeID            string   `json:"node_id"`
	PrincipalID       string   `json:"principal_id"`
	SubjectCommonName string   `json:"subject_common_name"`
	DNSSANs           []string `json:"dns_sans"`
	URISANs           []string `json:"uri_sans"`
	// IssuerProfile names an operator-configured issuer profile ("" for the
	// default issuer). It is part of the request hash and stored with the
	// credential.
	IssuerProfile string `json:"issuer_profile,omitempty"`
	// EnrollmentToken is SECRET: memory only, never stored, logged or returned.
	EnrollmentToken string `json:"-"`
}

func (p EnrollCredentialParams) hash() string {
	q := p
	q.IdempotencyKey, q.EnrollmentToken = "", ""
	b, _ := json.Marshal(q)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// credentialDrive resolves a drive on this node and its directory.
func (s *VMService) credentialDrive(ctx context.Context, ref string, caps []string) (*domain.Drive, string, error) {
	if s.driveStore == nil || s.storage == nil {
		return nil, "", fmt.Errorf("drives not enabled: %w", domain.ErrUnavailable)
	}
	d, err := s.driveStore.ResolveDrive(ctx, ref)
	if err != nil {
		return nil, "", err
	}
	if caps != nil {
		if err := s.authorizeDrive(ctx, d, caps...); err != nil {
			return nil, "", err
		}
	}
	if err := s.checkLocalNode("drive "+d.Name, d.NodeID); err != nil {
		return nil, "", err
	}
	return d, s.storage.VolumePath(d.Name), nil
}

// requireHot refuses a drive whose data isn't on this node's disk (offloaded
// to a colder tier), so nothing is written to a missing drive path.
func requireHot(d *domain.Drive) error {
	if t := d.EffectiveTier(); t != domain.DriveTierHot {
		return fmt.Errorf("drive %s is in the %s tier; bring it back first: %w", d.Name, t, domain.ErrInvalidState)
	}
	return nil
}

// EnrollDriveCredential makes a key on the drive and has its certificate
// signed. The answer may still be PENDING; a lost reply is recovered later
// with the same key and signing request, never a second one.
func (s *VMService) EnrollDriveCredential(ctx context.Context, p EnrollCredentialParams) (*domain.DriveCredential, error) {
	if s.creds == nil {
		return nil, fmt.Errorf("drive credentials not enabled: %w", domain.ErrIssuerUnavailable)
	}
	p.IssuerProfile = strings.TrimSpace(p.IssuerProfile)
	issuer, err := s.creds.issuerFor(p.IssuerProfile)
	if err != nil {
		return nil, err
	}
	ic := issuer.Capability()
	if !ic.Available {
		return nil, fmt.Errorf("%s: %w", ic.UnavailableReason, domain.ErrIssuerUnavailable)
	}
	if p.NodeID != ic.NodeID {
		// No key is made and the issuer is not called.
		return nil, fmt.Errorf("enrollment is for node %q, not this node: %w", p.NodeID, domain.ErrForbidden)
	}
	for name, v := range map[string]string{"idempotency_key": p.IdempotencyKey, "drive_id": p.DriveID,
		"enrollment_id": p.EnrollmentID, "principal_id": p.PrincipalID, "subject_common_name": p.SubjectCommonName} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%s is required: %w", name, domain.ErrValidation)
		}
	}
	// The issuer checks the subject before any custody, key or record.
	if v, ok := issuer.(domain.CredentialRequestValidator); ok {
		if err := v.ValidateCredentialRequest(p.SubjectCommonName, p.DNSSANs, p.URISANs); err != nil {
			if !errors.Is(err, domain.ErrValidation) {
				err = fmt.Errorf("%w: %w", err, domain.ErrValidation)
			}
			return nil, err
		}
	}
	uris := make([]*url.URL, 0, len(p.URISANs))
	for _, u := range p.URISANs {
		pu, err := url.Parse(u)
		if err != nil {
			return nil, fmt.Errorf("uri_sans: %w", domain.ErrValidation)
		}
		uris = append(uris, pu)
	}
	d, dir, err := s.credentialDrive(ctx, p.DriveID, driveChangeCaps)
	if err != nil {
		return nil, err
	}
	// Nothing may attach, snapshot, clone, export, offload, move or delete
	// the drive while it is checked, marked and keyed.
	hold, err := s.holdCustody(ctx, d)
	if err != nil {
		return nil, err
	}
	defer hold.unlock()
	d = hold.drive
	if err := requireHot(d); err != nil {
		return nil, err
	}
	unlock := s.creds.lock(d.ID)
	defer unlock()

	// The drive by name or by ID is the same request.
	p.DriveID = d.ID
	hash := p.hash()
	existing, err := s.creds.store.GetDriveCredential(ctx, d.ID, p.EnrollmentID)
	switch {
	case err == nil:
		if existing.IdempotencyKey != p.IdempotencyKey || existing.RequestHash != hash {
			return nil, ErrIdempotencyConflict
		}
		if existing.Status != domain.DriveCredentialPending {
			return existing, nil
		}
		// Recover a lost reply with the stored request, without the token.
		return s.signCredential(ctx, existing, dir, "")
	case !errors.Is(err, domain.ErrNotFound):
		return nil, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	all, err := s.creds.store.ListDriveCredentials(ctx, d.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	for _, c := range all {
		if c.IdempotencyKey == p.IdempotencyKey && c.EnrollmentID != p.EnrollmentID {
			return nil, ErrIdempotencyConflict
		}
	}
	// A fresh enrollment needs its token; only a recovery of a PENDING one
	// goes without. Checked before a key or a record is made.
	if strings.TrimSpace(p.EnrollmentToken) == "" {
		return nil, fmt.Errorf("enrollment_token is required: %w", domain.ErrValidation)
	}
	for _, c := range all {
		if c.Status != domain.DriveCredentialRetired {
			return nil, fmt.Errorf("drive %s holds credential %s; retire it first: %w", d.ID, c.EnrollmentID, domain.ErrInvalidState)
		}
	}

	// Protected durably before any key exists; it stays protected until the
	// drive is deleted.
	if err := s.protectDriveLocked(ctx, d); err != nil {
		return nil, err
	}
	csrPEM, fp, err := makeKeyAndCSR(dir, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: p.SubjectCommonName}, DNSNames: p.DNSSANs, URIs: uris,
	})
	if err != nil {
		return nil, err
	}
	now := s.creds.now().UTC()
	rec := &domain.DriveCredential{
		DriveID: d.ID, EnrollmentID: p.EnrollmentID, NodeID: ic.NodeID, PrincipalID: p.PrincipalID,
		IssuerProfile: p.IssuerProfile, IdempotencyKey: p.IdempotencyKey, RequestHash: hash, Status: domain.DriveCredentialPending,
		CSRFingerprint: fp, CSRPEM: csrPEM, CreatedAt: now, UpdatedAt: now,
	}
	// Persist before the issuer is asked.
	if prior, err := s.creds.store.CreateDriveCredential(ctx, rec); err != nil {
		_ = os.Remove(filepath.Join(dir, credentialPendingFile))
		return nil, fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	} else if prior != nil {
		return prior, nil
	}
	return s.signCredential(ctx, rec, dir, p.EnrollmentToken)
}

// signCredential asks the issuer to sign rec's stored request and records the
// outcome. token is empty for a recovery.
func (s *VMService) signCredential(ctx context.Context, rec *domain.DriveCredential, dir, token string) (*domain.DriveCredential, error) {
	// Always the issuer of the stored profile: never another one.
	issuer, err := s.creds.issuerFor(rec.IssuerProfile)
	if err != nil {
		log.Warn("drive credential signing: issuer profile not configured; staying pending",
			"drive", rec.DriveID, "enrollment", rec.EnrollmentID, "profile", rec.IssuerProfile)
		return nil, err
	}
	res, err := issuer.Sign(ctx, domain.CredentialSignRequest{
		EnrollmentToken: token, EnrollmentID: rec.EnrollmentID, NodeID: rec.NodeID, PrincipalID: rec.PrincipalID,
		DriveID: rec.DriveID, CSRPEM: rec.CSRPEM, CSRFingerprint: rec.CSRFingerprint,
	})
	ctx = context.WithoutCancel(ctx)
	switch {
	case errors.Is(err, ErrIssuerDenied):
		rec.Status = domain.DriveCredentialFailed
		_ = os.Remove(filepath.Join(dir, credentialPendingFile))
		if uerr := s.saveCredential(ctx, rec); uerr != nil {
			return nil, uerr
		}
		return nil, err
	case err != nil:
		// Outcome not known: stay PENDING and ask again later, same request.
		log.Warn("drive credential signing: reply lost, will reconcile", "drive", rec.DriveID, "enrollment", rec.EnrollmentID, "err", err)
		return rec, nil
	}
	return s.applyIssued(ctx, rec, dir, res, false)
}

// applyIssued records an issuer answer (and, when approved, its certificate)
// on rec.
func (s *VMService) applyIssued(ctx context.Context, rec *domain.DriveCredential, dir string,
	res domain.CredentialIssueResult, renewal bool) (*domain.DriveCredential, error) {
	switch res.Outcome {
	case domain.CredentialOutcomeApproved:
		cert := res.Certificate
		if cert == nil {
			return rec, nil
		}
		crt, err := installCredential(dir, rec.CSRPEM, cert)
		if err != nil {
			return nil, err
		}
		rec.Status = domain.DriveCredentialEnrolled
		rec.CertSerial, rec.CertSHA256 = cert.CertSerial, cert.CertSHA256
		if rec.CertSerial == "" {
			rec.CertSerial = crt.SerialNumber.Text(16)
		}
		if rec.CertSHA256 == "" {
			sum := sha256.Sum256(crt.Raw)
			rec.CertSHA256 = hex.EncodeToString(sum[:])
		}
		// The certificate itself is the fallback for missing metadata, so the
		// renewal schedule always has a lifetime.
		rec.NotBefore, rec.NotAfter = crt.NotBefore.UTC(), crt.NotAfter.UTC()
		if ts := cert.NotBefore; ts.Unix() > 0 {
			rec.NotBefore = ts.UTC()
		}
		if ts := cert.NotAfter; ts.Unix() > 0 {
			rec.NotAfter = ts.UTC()
		}
		if renewal {
			rec.LastRenewedAt = s.creds.now().UTC()
		}
	case domain.CredentialOutcomeUnknown:
		// Fenced: nothing is asked for again.
		rec.Status = domain.DriveCredentialUnknownOutcome
	case domain.CredentialOutcomePending:
		if !renewal {
			return rec, nil
		}
		rec.Status = domain.DriveCredentialFailed
	default:
		rec.Status = domain.DriveCredentialFailed
		if !renewal {
			_ = os.Remove(filepath.Join(dir, credentialPendingFile))
		}
	}
	if err := s.saveCredential(ctx, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *VMService) saveCredential(ctx context.Context, rec *domain.DriveCredential) error {
	rec.UpdatedAt = s.creds.now().UTC()
	if err := s.creds.store.UpdateDriveCredential(ctx, rec); err != nil {
		return fmt.Errorf("%w: %w", err, domain.ErrUnavailable)
	}
	return nil
}

// GetDriveCredential returns the public state of a credential.
func (s *VMService) GetDriveCredential(ctx context.Context, driveRef, enrollmentID string) (*domain.DriveCredential, error) {
	if s.creds == nil {
		return nil, fmt.Errorf("drive credentials not enabled: %w", domain.ErrIssuerUnavailable)
	}
	if strings.TrimSpace(enrollmentID) == "" {
		return nil, fmt.Errorf("enrollment_id is required: %w", domain.ErrValidation)
	}
	d, _, err := s.credentialDrive(ctx, driveRef, driveReadCaps)
	if err != nil {
		return nil, err
	}
	return s.creds.store.GetDriveCredential(ctx, d.ID, enrollmentID)
}

// RetireDriveCredential stops renewal on this node and removes the
// credential from the drive. It doesn't revoke the certificate. A drive whose
// credentials are all retired counts as unused for conditional cleanup.
func (s *VMService) RetireDriveCredential(ctx context.Context, driveRef, enrollmentID, idempotencyKey string) (*domain.DriveCredential, error) {
	if s.creds == nil {
		return nil, fmt.Errorf("drive credentials not enabled: %w", domain.ErrIssuerUnavailable)
	}
	for name, v := range map[string]string{"idempotency_key": idempotencyKey, "enrollment_id": enrollmentID} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("%s is required: %w", name, domain.ErrValidation)
		}
	}
	d, dir, err := s.credentialDrive(ctx, driveRef, driveChangeCaps)
	if err != nil {
		return nil, err
	}
	unlock := s.creds.lock(d.ID)
	defer unlock()
	rec, err := s.creds.store.GetDriveCredential(ctx, d.ID, enrollmentID)
	if err != nil {
		return nil, err
	}
	if rec.Status == domain.DriveCredentialRetired {
		return rec, nil
	}
	for _, f := range []string{CredentialKeyFile, CredentialCertFile, CredentialCAFile, credentialPendingFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove %s: %w", f, err)
		}
	}
	rec.Status = domain.DriveCredentialRetired
	if err := s.saveCredential(ctx, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// driveHasActiveCredential reports whether a credential that isn't retired
// is on the drive.
func (s *VMService) driveHasActiveCredential(ctx context.Context, driveID string) (bool, error) {
	if s.creds == nil {
		return false, nil
	}
	all, err := s.creds.store.ListDriveCredentials(ctx, driveID)
	if err != nil {
		return false, err
	}
	for _, c := range all {
		if c.Status != domain.DriveCredentialRetired {
			return true, nil
		}
	}
	return false, nil
}

// RenewDriveCredentials runs one pass over this node's credentials: it
// reconciles PENDING ones and renews ENROLLED ones past two thirds of their
// lifetime. It stops renewing a credential the issuer refuses.
func (s *VMService) RenewDriveCredentials(ctx context.Context) {
	if s.creds == nil {
		return
	}
	all, err := s.creds.store.ListDriveCredentials(ctx, "")
	if err != nil {
		log.Warn("drive credentials: list failed", "err", err)
		return
	}
	now := s.creds.now()
	for _, c := range all {
		// Each credential goes to the issuer of its own stored profile. A
		// profile that is gone (or unavailable) leaves it alone: no fallback.
		issuer, err := s.creds.issuerFor(c.IssuerProfile)
		if err != nil {
			if c.Status == domain.DriveCredentialPending || c.Status == domain.DriveCredentialEnrolled {
				log.Warn("drive credential: issuer profile not configured", "drive", c.DriveID,
					"enrollment", c.EnrollmentID, "profile", c.IssuerProfile)
			}
			continue
		}
		if ic := issuer.Capability(); !ic.Available || c.NodeID != ic.NodeID {
			continue
		}
		switch c.Status {
		case domain.DriveCredentialPending:
			s.reconcileCredential(ctx, c)
		case domain.DriveCredentialEnrolled:
			life := c.NotAfter.Sub(c.NotBefore)
			if life <= 0 || now.Before(c.NotBefore.Add(life*2/3)) {
				continue
			}
			if err := s.renewCredential(ctx, c); err != nil {
				log.Warn("drive credential renewal failed", "drive", c.DriveID, "enrollment", c.EnrollmentID, "err", err)
			}
		}
	}
}

func (s *VMService) reconcileCredential(ctx context.Context, c *domain.DriveCredential) {
	d, dir, err := s.credentialDrive(ctx, c.DriveID, nil)
	if err != nil || requireHot(d) != nil {
		return
	}
	unlock := s.creds.lock(c.DriveID)
	defer unlock()
	cur, err := s.creds.store.GetDriveCredential(ctx, c.DriveID, c.EnrollmentID)
	if err != nil || cur.Status != domain.DriveCredentialPending {
		return
	}
	if _, err := s.signCredential(ctx, cur, dir, ""); err != nil {
		log.Warn("drive credential reconcile failed", "drive", c.DriveID, "enrollment", c.EnrollmentID, "err", err)
	}
}

func (s *VMService) renewCredential(ctx context.Context, c *domain.DriveCredential) error {
	d, dir, err := s.credentialDrive(ctx, c.DriveID, nil)
	if err != nil {
		return err
	}
	if err := requireHot(d); err != nil {
		return err
	}
	unlock := s.creds.lock(c.DriveID)
	defer unlock()
	rec, err := s.creds.store.GetDriveCredential(ctx, c.DriveID, c.EnrollmentID)
	if err != nil || rec.Status != domain.DriveCredentialEnrolled {
		return err
	}
	issuer, err := s.creds.issuerFor(rec.IssuerProfile)
	if err != nil {
		return err
	}
	// A pending key that matches the stored request is a retry of a renewal
	// whose reply was lost: send the same request again.
	if !pendingKeyMatches(dir, rec.CSRPEM) {
		tmpl, err := templateFromCSR(rec.CSRPEM)
		if err != nil {
			return err
		}
		csrPEM, fp, err := makeKeyAndCSR(dir, tmpl)
		if err != nil {
			return err
		}
		rec.CSRPEM, rec.CSRFingerprint = csrPEM, fp
		// Persist before the issuer is asked.
		if err := s.saveCredential(ctx, rec); err != nil {
			return err
		}
	}
	res, err := issuer.Renew(ctx, domain.CredentialRenewRequest{
		EnrollmentID: rec.EnrollmentID, NodeID: rec.NodeID, PrincipalID: rec.PrincipalID, DriveID: rec.DriveID,
		CSRPEM: rec.CSRPEM, CSRFingerprint: rec.CSRFingerprint, CurrentCertSerial: rec.CertSerial,
	})
	switch {
	case errors.Is(err, ErrIssuerDenied):
		// Stop renewing; the current certificate stays until it is retired.
		_ = os.Remove(filepath.Join(dir, credentialPendingFile))
		rec.Status = domain.DriveCredentialFailed
		return s.saveCredential(context.WithoutCancel(ctx), rec)
	case err != nil:
		return err
	}
	_, err = s.applyIssued(context.WithoutCancel(ctx), rec, dir, res, true)
	return err
}

// RunDriveCredentialRenewal runs RenewDriveCredentials every interval until
// ctx ends.
func (s *VMService) RunDriveCredentialRenewal(ctx context.Context, interval time.Duration) {
	if s.creds == nil || interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	s.RenewDriveCredentials(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.RenewDriveCredentials(ctx)
		}
	}
}

// makeKeyAndCSR makes a P-256 key in dir/client.key.pending (0600) and a
// signing request for tmpl. It returns the request PEM and its fingerprint
// (SHA-256 of the DER, lowercase hex).
func makeKeyAndCSR(dir string, tmpl *x509.CertificateRequest) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", "", fmt.Errorf("create csr: %w", err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("marshal key: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(dir, credentialPendingFile),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), hex.EncodeToString(sum[:]), nil
}

func parseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode([]byte(csrPEM))
	if b == nil {
		return nil, errors.New("stored csr is not PEM")
	}
	return x509.ParseCertificateRequest(b.Bytes)
}

func templateFromCSR(csrPEM string) (*x509.CertificateRequest, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	return &x509.CertificateRequest{Subject: pkix.Name{CommonName: csr.Subject.CommonName}, DNSNames: csr.DNSNames, URIs: csr.URIs}, nil
}

func readKeyPublic(path string) (crypto.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("key can't sign")
	}
	return signer.Public(), nil
}

type pubEqualer interface{ Equal(crypto.PublicKey) bool }

func samePublic(a, b crypto.PublicKey) bool {
	e, ok := a.(pubEqualer)
	return ok && e.Equal(b)
}

func pendingKeyMatches(dir, csrPEM string) bool {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return false
	}
	pub, err := readKeyPublic(filepath.Join(dir, credentialPendingFile))
	return err == nil && samePublic(pub, csr.PublicKey)
}

// installCredential puts cert and its CA on the drive and moves the pending
// key in place. The certificate must be for the stored request's key; a
// recovery after the key moved finds it as client.key. It returns the parsed
// certificate.
func installCredential(dir, csrPEM string, cert *domain.IssuedCertificate) (*x509.Certificate, error) {
	csr, err := parseCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode([]byte(cert.CertificatePEM))
	if blk == nil {
		return nil, fmt.Errorf("issued certificate is not PEM: %w", domain.ErrValidation)
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("issued certificate: %w", err)
	}
	if !samePublic(crt.PublicKey, csr.PublicKey) {
		return nil, fmt.Errorf("issued certificate is not for this node's key: %w", domain.ErrValidation)
	}
	// An empty or malformed CA never replaces ca.crt.
	if !hasPEMCertificate(cert.CAPEM) {
		return nil, fmt.Errorf("issued CA is not a PEM certificate: %w", domain.ErrValidation)
	}
	if err := writeCredentialFiles(dir, csr, cert); err != nil {
		return nil, err
	}
	return crt, nil
}

// hasPEMCertificate reports whether s holds at least one parseable PEM
// certificate.
func hasPEMCertificate(s string) bool {
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return false
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err == nil {
			return true
		}
	}
}

func writeCredentialFiles(dir string, csr *x509.CertificateRequest, cert *domain.IssuedCertificate) error {
	pending := filepath.Join(dir, credentialPendingFile)
	keyPath := filepath.Join(dir, CredentialKeyFile)
	if pub, err := readKeyPublic(pending); err == nil && samePublic(pub, csr.PublicKey) {
		if err := writeFileAtomic(filepath.Join(dir, CredentialCertFile), []byte(cert.CertificatePEM), 0o644); err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(dir, CredentialCAFile), []byte(cert.CAPEM), 0o644); err != nil {
			return err
		}
		if err := os.Rename(pending, keyPath); err != nil {
			return fmt.Errorf("install key: %w", err)
		}
		return syncDir(dir)
	}
	if pub, err := readKeyPublic(keyPath); err != nil || !samePublic(pub, csr.PublicKey) {
		return fmt.Errorf("the key of this request is gone from the drive: %w", domain.ErrInvalidState)
	}
	if err := writeFileAtomic(filepath.Join(dir, CredentialCertFile), []byte(cert.CertificatePEM), 0o644); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, CredentialCAFile), []byte(cert.CAPEM), 0o644)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	name := tmp.Name()
	defer os.Remove(name) //nolint:errcheck // gone after a successful rename
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	return f.Sync()
}
