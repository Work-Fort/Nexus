// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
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
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// dirStorage keeps volumes as real directories so credential files land.
type dirStorage struct {
	*handlerFakeStorage
	base string
}

func (s *dirStorage) CreateVolume(ctx context.Context, name string, size uint64) (string, error) {
	if err := os.MkdirAll(filepath.Join(s.base, name), 0o700); err != nil {
		return "", err
	}
	return s.handlerFakeStorage.CreateVolume(ctx, name, size)
}
func (s *dirStorage) VolumePath(name string) string { return filepath.Join(s.base, name) }

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeIssuer is Hive's node enrollment API backed by a test CA. It signs at
// most once per (enrollment, fingerprint) and per current serial, like Hive.
type fakeIssuer struct {
	mu        sync.Mutex
	cap       app.CSRIssuerCapability
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
	caPEM     string
	clock     *fakeClock
	issued    map[string]*hivev1.IssuedAgentCertificate
	issues    int
	signCalls []*hivev1.SignAgentEnrollmentCSRRequest
	renews    []*hivev1.RenewAgentCertificateRequest
	// onSign: "" signs; "lost" signs but loses the reply; "unknown" answers
	// UNKNOWN_OUTCOME; "deny" refuses.
	onSign  string
	onRenew string
	// persisted, when set, is checked at the first sign call.
	persisted func() bool
	sawSaved  bool
	// stripMeta answers certificates without serial, hash or validity.
	stripMeta bool
}

func newFakeIssuer(t *testing.T, clk *fakeClock) *fakeIssuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().Add(1000 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &fakeIssuer{cap: app.CSRIssuerCapability{Available: true, NodeID: "node-1"}, caKey: key, caCert: ca,
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), clock: clk,
		issued: map[string]*hivev1.IssuedAgentCertificate{}}
}

func (f *fakeIssuer) Capability() app.CSRIssuerCapability {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cap
}

func (f *fakeIssuer) sign(csrPEM string) (*hivev1.IssuedAgentCertificate, error) {
	b, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	f.issues++
	now := f.clock.Now().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + f.issues)), Subject: csr.Subject,
		DNSNames: csr.DNSNames, URIs: csr.URIs, NotBefore: now, NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		return nil, err
	}
	if f.stripMeta {
		return &hivev1.IssuedAgentCertificate{
			CertificatePem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CaPem: f.caPEM}, nil
	}
	sum := sha256.Sum256(der)
	return &hivev1.IssuedAgentCertificate{
		CertificatePem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), CaPem: f.caPEM,
		CertSerial: tmpl.SerialNumber.Text(16), CertSha256: hex.EncodeToString(sum[:]),
		NotBefore: timestamppb.New(tmpl.NotBefore), NotAfter: timestamppb.New(tmpl.NotAfter),
	}, nil
}

var errLost = errors.New("connection reset")

func (f *fakeIssuer) Sign(_ context.Context, req *hivev1.SignAgentEnrollmentCSRRequest) (*hivev1.SignAgentEnrollmentCSRResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.persisted != nil && len(f.signCalls) == 0 {
		f.sawSaved = f.persisted()
	}
	f.signCalls = append(f.signCalls, req)
	id := req.GetEnrollmentId() + "/" + req.GetCsrFingerprint()
	switch f.onSign {
	case "deny":
		return nil, app.ErrIssuerDenied
	case "unknown":
		return &hivev1.SignAgentEnrollmentCSRResponse{EnrollmentId: req.GetEnrollmentId(),
			Status: hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_UNKNOWN_OUTCOME}, nil
	}
	c, ok := f.issued[id]
	if !ok {
		if req.GetEnrollmentToken() == "" {
			return nil, app.ErrIssuerDenied // enroll-empty-token
		}
		var err error
		if c, err = f.sign(req.GetCsrPem()); err != nil {
			return nil, err
		}
		f.issued[id] = c
	}
	if f.onSign == "lost" {
		f.onSign = ""
		return nil, errLost
	}
	return &hivev1.SignAgentEnrollmentCSRResponse{EnrollmentId: req.GetEnrollmentId(),
		Status: hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, Certificate: c}, nil
}

func (f *fakeIssuer) Renew(_ context.Context, req *hivev1.RenewAgentCertificateRequest) (*hivev1.RenewAgentCertificateResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renews = append(f.renews, req)
	switch f.onRenew {
	case "deny":
		return nil, app.ErrIssuerDenied
	case "unknown":
		return &hivev1.RenewAgentCertificateResponse{Status: hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_UNKNOWN_OUTCOME}, nil
	}
	id := "renew/" + req.GetCurrentCertSerial()
	c, ok := f.issued[id]
	if !ok {
		var err error
		if c, err = f.sign(req.GetCsrPem()); err != nil {
			return nil, err
		}
		f.issued[id] = c
	}
	if f.onRenew == "lost" {
		f.onRenew = ""
		return nil, errLost
	}
	return &hivev1.RenewAgentCertificateResponse{EnrollmentId: req.GetEnrollmentId(),
		Status: hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, Certificate: c}, nil
}

type credEnv struct {
	h      http.Handler
	svc    *app.VMService
	store  domain.DriveCredentialStore
	sql    domain.DriveStore
	issuer *fakeIssuer
	clock  *fakeClock
	base   string
}

func newCredEnv(t *testing.T) *credEnv {
	t.Helper()
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	clk := &fakeClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	iss := newFakeIssuer(t, clk)
	base := t.TempDir()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, &dirStorage{handlerFakeStorage: newHandlerFakeStorage(), base: base}),
		app.WithKeyedStore(store), app.WithDriveCredentials(store, iss, clk.Now),
		app.WithSecretFS(&memSecretFS{files: map[string][]domain.SecretFile{}}))
	health := app.NewHealthService()
	health.Start(context.Background())
	return &credEnv{h: httpapi.NewHandler(svc, health), svc: svc, store: store, sql: store, issuer: iss, clock: clk, base: base}
}

// keyedDrive makes a drive with a keyed create and returns its ID.
func (e *credEnv) keyedDrive(t *testing.T) string {
	t.Helper()
	d := mustCreated[keyedDriveResp](t, keyedDo(e.h, "", "POST", "/v1/keyed/drives",
		`{"idempotency_key":"k-drv","name":"drv-sec","size":"1Mi","mount_path":"/secrets"}`))
	return d.Drive.ID
}

func enrollBody(driveID, node, token string) string {
	b, _ := json.Marshal(map[string]any{"idempotency_key": "k-enr", "drive_id": driveID, "enrollment_id": "enr-1",
		"node_id": node, "principal_id": "agt-1", "subject_common_name": "agt-1", "dns_sans": []string{"agt-1"},
		"enrollment_token": token})
	return string(b)
}

type credResp struct {
	Credential struct {
		DriveID        string `json:"drive_id"`
		EnrollmentID   string `json:"enrollment_id"`
		NodeID         string `json:"node_id"`
		Status         string `json:"status"`
		CSRFingerprint string `json:"csr_fingerprint"`
		CertSerial     string `json:"cert_serial"`
		CertSHA256     string `json:"cert_sha256"`
		NotAfter       string `json:"not_after"`
		LastRenewedAt  string `json:"last_renewed_at"`
	} `json:"credential"`
}

func mustCred(t *testing.T, rec interface {
	Result() *http.Response
}, raw []byte, code int) credResp {
	t.Helper()
	if got := rec.Result().StatusCode; got != code {
		t.Fatalf("status %d, want %d: %s", got, code, raw)
	}
	var r credResp
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *credEnv) noSecrets(t *testing.T, raw string) {
	t.Helper()
	if strings.Contains(raw, "example-single-use") || strings.Contains(raw, "PRIVATE KEY") {
		t.Fatalf("secret in answer: %s", raw)
	}
}

// Vector enroll-node-mismatch-receive.
func TestDriveCredentialNodeMismatchRefused(t *testing.T) {
	e := newCredEnv(t)
	e.issuer.cap = app.CSRIssuerCapability{Available: true, NodeID: "node-2"}
	id := e.keyedDrive(t)
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use")),
		http.StatusForbidden, "DELEGATION_DENIED")
	if len(e.issuer.signCalls) != 0 {
		t.Fatal("issuer was called")
	}
	if _, err := os.Stat(filepath.Join(e.base, "drv-sec", "client.key.pending")); !os.IsNotExist(err) {
		t.Fatal("a key was made")
	}
}

// Vector enroll-shared-certificate-unavailable, and the other open codes.
func TestDriveCredentialUnavailableRefused(t *testing.T) {
	for _, reason := range []string{"no_issuer", "no_enrollment_certificate", "shared_certificate", "node_mismatch"} {
		t.Run(reason, func(t *testing.T) {
			e := newCredEnv(t)
			e.issuer.cap = app.CSRIssuerCapability{UnavailableReason: reason}
			id := e.keyedDrive(t)
			expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use")),
				http.StatusServiceUnavailable, "UNAVAILABLE")
			if got := e.svc.CSRIssuer(); got.Available || got.UnavailableReason != reason {
				t.Fatalf("capability = %+v", got)
			}
		})
	}
}

func TestDriveCredentialEnrollPersistsBeforeDispatchAndInstalls(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	e.issuer.persisted = func() bool {
		c, err := e.store.GetDriveCredential(context.Background(), id, "enr-1")
		return err == nil && c.Status == domain.DriveCredentialPending && c.CSRFingerprint != ""
	}
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	e.noSecrets(t, rec.Body.String())
	r := mustCred(t, rec, rec.Body.Bytes(), http.StatusOK)
	if r.Credential.Status != "DRIVE_CREDENTIAL_STATUS_ENROLLED" || r.Credential.CertSerial == "" || r.Credential.NotAfter == "" {
		t.Fatalf("credential = %+v", r.Credential)
	}
	if !e.issuer.sawSaved {
		t.Fatal("issuer was called before the record was stored")
	}
	call := e.issuer.signCalls[0]
	if call.GetAgentId() != "agt-1" || call.GetNodeId() != "node-1" || call.GetDriveId() != id {
		t.Fatalf("sign request = %v", call)
	}
	b, _ := pem.Decode([]byte(call.GetCsrPem()))
	sum := sha256.Sum256(b.Bytes)
	if call.GetCsrFingerprint() != hex.EncodeToString(sum[:]) || r.Credential.CSRFingerprint != call.GetCsrFingerprint() {
		t.Fatal("fingerprint is not the SHA-256 of the DER request")
	}
	dir := filepath.Join(e.base, "drv-sec")
	st, err := os.Stat(filepath.Join(dir, "client.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("client.key: %v %v", st, err)
	}
	for _, f := range []string{"client.crt", "ca.crt"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	// The key pairs with the installed certificate.
	keyPEM, _ := os.ReadFile(filepath.Join(dir, "client.key"))
	kb, _ := pem.Decode(keyPEM)
	k, _ := x509.ParsePKCS8PrivateKey(kb.Bytes)
	crtPEM, _ := os.ReadFile(filepath.Join(dir, "client.crt"))
	cb, _ := pem.Decode(crtPEM)
	crt, _ := x509.ParseCertificate(cb.Bytes)
	if !k.(*ecdsa.PrivateKey).PublicKey.Equal(crt.PublicKey) {
		t.Fatal("installed certificate is not for the drive's key")
	}
	// Nothing secret is in the database row.
	c, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	if raw, _ := json.Marshal(c); strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), "example-single-use") {
		t.Fatal("secret stored")
	}
	// Replay answers the stored state; another request under it conflicts.
	again := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	if mustCred(t, again, again.Body.Bytes(), http.StatusOK).Credential.CertSerial != r.Credential.CertSerial || e.issuer.issues != 1 {
		t.Fatal("replay issued again")
	}
	other := strings.Replace(enrollBody(id, "node-1", "x"), `"agt-1","subject`, `"agt-2","subject`, 1)
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", other), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	// Status read.
	st2 := keyedDo(e.h, "", "GET", "/v1/drives/"+id+"/credential?enrollment_id=enr-1", "")
	if mustCred(t, st2, st2.Body.Bytes(), http.StatusOK).Credential.Status != "DRIVE_CREDENTIAL_STATUS_ENROLLED" {
		t.Fatal("status read")
	}
}

// A lost reply leaves PENDING; recovery fetches the issued certificate with
// the same request and no token, never a second key or issuance.
func TestDriveCredentialLostReplyRecovered(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	e.issuer.onSign = "lost"
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	if mustCred(t, rec, rec.Body.Bytes(), http.StatusOK).Credential.Status != "DRIVE_CREDENTIAL_STATUS_PENDING" {
		t.Fatalf("after lost reply: %s", rec.Body)
	}
	pending, _ := os.ReadFile(filepath.Join(e.base, "drv-sec", "client.key.pending"))
	// The renewal loop reconciles it (as after a restart).
	e.svc.RenewDriveCredentials(context.Background())
	c, err := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	if err != nil || c.Status != domain.DriveCredentialEnrolled {
		t.Fatalf("after reconcile: %+v %v", c, err)
	}
	if e.issuer.issues != 1 || len(e.issuer.signCalls) != 2 {
		t.Fatalf("issues=%d calls=%d", e.issuer.issues, len(e.issuer.signCalls))
	}
	first, second := e.issuer.signCalls[0], e.issuer.signCalls[1]
	if second.GetEnrollmentToken() != "" || second.GetCsrFingerprint() != first.GetCsrFingerprint() || second.GetCsrPem() != first.GetCsrPem() {
		t.Fatal("recovery did not resend the same request without the token")
	}
	key, _ := os.ReadFile(filepath.Join(e.base, "drv-sec", "client.key"))
	if string(key) != string(pending) {
		t.Fatal("a second key was made")
	}
}

func TestDriveCredentialUnknownOutcomeFenced(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	e.issuer.onSign = "unknown"
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	if mustCred(t, rec, rec.Body.Bytes(), http.StatusOK).Credential.Status != "DRIVE_CREDENTIAL_STATUS_UNKNOWN_OUTCOME" {
		t.Fatalf("got %s", rec.Body)
	}
	e.issuer.onSign = ""
	e.svc.RenewDriveCredentials(context.Background())
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	if len(e.issuer.signCalls) != 1 || e.issuer.issues != 0 {
		t.Fatalf("reissued after UNKNOWN_OUTCOME: calls=%d", len(e.issuer.signCalls))
	}
}

func TestDriveCredentialRenewal(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	before, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	// Not due yet.
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 0 {
		t.Fatal("renewed early")
	}
	e.clock.Add(17 * time.Hour)
	// A lost reply is retried with the same request and current serial.
	e.issuer.onRenew = "lost"
	e.svc.RenewDriveCredentials(context.Background())
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 2 || e.issuer.issues != 2 {
		t.Fatalf("renews=%d issues=%d", len(e.issuer.renews), e.issuer.issues)
	}
	r0, r1 := e.issuer.renews[0], e.issuer.renews[1]
	if r0.GetCurrentCertSerial() != before.CertSerial || r1.GetCsrFingerprint() != r0.GetCsrFingerprint() {
		t.Fatal("retry was not the same renewal")
	}
	after, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	if after.Status != domain.DriveCredentialEnrolled || after.CertSerial == before.CertSerial || after.LastRenewedAt.IsZero() {
		t.Fatalf("after renewal: %+v", after)
	}
	// Vector enroll-old-host-denied: a refusal stops renewal for good.
	e.clock.Add(17 * time.Hour)
	e.issuer.onRenew = "deny"
	e.svc.RenewDriveCredentials(context.Background())
	e.clock.Add(17 * time.Hour)
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 3 {
		t.Fatalf("renewed after DELEGATION_DENIED: %d", len(e.issuer.renews))
	}
}

func TestDriveCredentialRenewalUnknownOutcome(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	e.clock.Add(17 * time.Hour)
	e.issuer.onRenew = "unknown"
	e.svc.RenewDriveCredentials(context.Background())
	c, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	if c.Status != domain.DriveCredentialUnknownOutcome {
		t.Fatalf("status %s", c.Status)
	}
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 1 {
		t.Fatal("renewed after UNKNOWN_OUTCOME")
	}
}

// A drive with an active credential is used; once retired, conditional
// cleanup removes it.
func TestDriveCredentialRetireEnablesConditionalCleanup(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	expectCode(t, condDelete(e.h, "drives", id, "k-drv", "1"), http.StatusConflict, "RESOURCE_IN_USE")
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential/retire", `{"idempotency_key":"k-ret","enrollment_id":"enr-1"}`)
	if mustCred(t, rec, rec.Body.Bytes(), http.StatusOK).Credential.Status != "DRIVE_CREDENTIAL_STATUS_RETIRED" {
		t.Fatalf("retire: %s", rec.Body)
	}
	for _, f := range []string{"client.key", "client.crt", "ca.crt"} {
		if _, err := os.Stat(filepath.Join(e.base, "drv-sec", f)); !os.IsNotExist(err) {
			t.Fatalf("%s still on the drive", f)
		}
	}
	// Retired credentials are not renewed.
	e.clock.Add(30 * time.Hour)
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 0 {
		t.Fatal("renewed a retired credential")
	}
	if got := condDelete(e.h, "drives", id, "k-drv", "1"); got.Code != http.StatusOK {
		t.Fatalf("cleanup after retire: %d %s", got.Code, got.Body)
	}
}

// A fresh enrollment without a token is refused before a key or a record is
// made; recovering a PENDING one goes without.
func TestDriveCredentialFreshEnrollNeedsToken(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", ""))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(e.base, "drv-sec", "client.key.pending")); !os.IsNotExist(err) {
		t.Fatal("a key was made")
	}
	if _, err := e.store.GetDriveCredential(context.Background(), id, "enr-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("a record was made: %v", err)
	}
	if len(e.issuer.signCalls) != 0 {
		t.Fatal("issuer was called")
	}
	// Lost reply, then the caller retries without the token: recovered.
	e.issuer.onSign = "lost"
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	again := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", ""))
	if mustCred(t, again, again.Body.Bytes(), http.StatusOK).Credential.Status != "DRIVE_CREDENTIAL_STATUS_ENROLLED" || e.issuer.issues != 1 {
		t.Fatalf("recovery: %s", again.Body)
	}
}

func TestDriveCredentialIdempotencyConflicts(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	// By name first, then by ID: the same request.
	byName := strings.Replace(enrollBody(id, "node-1", "example-single-use"), `"drive_id":"`+id+`"`, `"drive_id":"drv-sec"`, 1)
	first := keyedDo(e.h, "", "POST", "/v1/drives/drv-sec/credential", byName)
	mustCred(t, first, first.Body.Bytes(), http.StatusOK)
	byID := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	mustCred(t, byID, byID.Body.Bytes(), http.StatusOK)
	// Same enrollment under another key.
	otherKey := strings.Replace(enrollBody(id, "node-1", "x"), `"k-enr"`, `"k-other"`, 1)
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", otherKey), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	// Same key for another enrollment.
	otherEnr := strings.Replace(enrollBody(id, "node-1", "x"), `"enr-1"`, `"enr-2"`, 1)
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", otherEnr), http.StatusConflict, "IDEMPOTENCY_CONFLICT")
	if e.issuer.issues != 1 {
		t.Fatalf("issues=%d", e.issuer.issues)
	}
}

func TestDriveCredentialRequiredFields(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	if rec := keyedDo(e.h, "", "GET", "/v1/drives/"+id+"/credential", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("get without enrollment_id: %d %s", rec.Code, rec.Body)
	}
	if rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential/retire", `{"enrollment_id":"enr-1"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("retire without idempotency_key: %d %s", rec.Code, rec.Body)
	}
	if c, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1"); c.Status != domain.DriveCredentialEnrolled {
		t.Fatalf("status %s", c.Status)
	}
}

// Enrolling writes only to a drive whose data is on this node's disk.
func TestDriveCredentialColdDriveRefused(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	if err := e.sql.UpdateDriveTier(context.Background(), id, domain.DriveTierCold, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	expectCode(t, keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use")),
		http.StatusConflict, "RESOURCE_IN_USE")
	if len(e.issuer.signCalls) != 0 {
		t.Fatal("issuer was called")
	}
}

// A malformed CA in an answer never replaces ca.crt.
func TestDriveCredentialBadCAKeepsInstalled(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	dir := filepath.Join(e.base, "drv-sec")
	caBefore, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	crtBefore, _ := os.ReadFile(filepath.Join(dir, "client.crt"))
	before, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	e.issuer.caPEM = "not a certificate"
	e.clock.Add(17 * time.Hour)
	e.svc.RenewDriveCredentials(context.Background())
	caAfter, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	crtAfter, _ := os.ReadFile(filepath.Join(dir, "client.crt"))
	if string(caAfter) != string(caBefore) || string(crtAfter) != string(crtBefore) {
		t.Fatal("credential files replaced by an answer with a bad CA")
	}
	after, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	if after.CertSerial != before.CertSerial || after.Status != domain.DriveCredentialEnrolled {
		t.Fatalf("after: %+v", after)
	}
}

// Missing metadata in the answer comes from the certificate itself, so the
// renewal schedule still works.
func TestDriveCredentialMetadataFallback(t *testing.T) {
	e := newCredEnv(t)
	id := e.keyedDrive(t)
	e.issuer.stripMeta = true
	rec := keyedDo(e.h, "", "POST", "/v1/drives/"+id+"/credential", enrollBody(id, "node-1", "example-single-use"))
	mustCred(t, rec, rec.Body.Bytes(), http.StatusOK)
	c, _ := e.store.GetDriveCredential(context.Background(), id, "enr-1")
	crtPEM, _ := os.ReadFile(filepath.Join(e.base, "drv-sec", "client.crt"))
	b, _ := pem.Decode(crtPEM)
	crt, _ := x509.ParseCertificate(b.Bytes)
	sum := sha256.Sum256(crt.Raw)
	if c.CertSerial != crt.SerialNumber.Text(16) || c.CertSHA256 != hex.EncodeToString(sum[:]) ||
		!c.NotBefore.Equal(crt.NotBefore) || !c.NotAfter.Equal(crt.NotAfter) {
		t.Fatalf("metadata = %+v", c)
	}
	e.clock.Add(17 * time.Hour)
	e.svc.RenewDriveCredentials(context.Background())
	if len(e.issuer.renews) != 1 {
		t.Fatalf("renews=%d", len(e.issuer.renews))
	}
}
