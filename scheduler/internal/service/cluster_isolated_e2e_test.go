package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/peerclient"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// e2eCA is a throwaway in-memory certificate authority.
type e2eCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func e2eNewCA(t *testing.T) *e2eCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &e2eCA{cert: cert, key: key, pool: pool}
}

func (ca *e2eCA) leaf(t *testing.T, serial int64, name string, usage x509.ExtKeyUsage, ips ...net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// e2eStoreT is the store surface the e2e test needs (a port view of the SQLite adapter).
type e2eStoreT interface {
	domain.Store
	domain.IsolatedLedger
	service.IsolatedHeadStore
	CreateIsolatedHeadJob(ctx context.Context, id string, raw []byte, iso domain.IsolationReq, in domain.IsolatedHeadIntent, submittedBy ...string) error
	DB() *sql.DB
}

func e2eStore(t *testing.T, name string) e2eStoreT {
	t.Helper()
	s, err := sqlite.Open(filepath.Join(t.TempDir(), name+".db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// e2eFixture is one head and one member joined by real mutual TLS.
type e2eFixture struct {
	member, head e2eStoreT
	client, evil *peerclient.Client
	coord        *service.IsolatedHeadCoordinator
	noCaps       atomic.Bool

	mu       sync.Mutex
	requests []string
}

func (f *e2eFixture) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *e2eFixture) posts() (n int) {
	for _, r := range f.seen() {
		if strings.HasPrefix(r, http.MethodPost+" ") {
			n++
		}
	}
	return n
}

func e2eSetup(t *testing.T) *e2eFixture {
	t.Helper()
	f := &e2eFixture{member: e2eStore(t, "member"), head: e2eStore(t, "head")}

	dir := t.TempDir()
	base, sha := testkit.Baseline(t)
	if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	mach, err := machine.NewFake(dir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	policy := testkit.Policy(1)
	policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterMember}
	svc, _ := service.New(service.Config{MachineName: "member-a", Policy: policy, BaselineSHA: sha, BaselineSlots: 4,
		BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second}, service.Deps{Store: f.member, Machine: mach, Log: log})
	svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	svc.SetIsolatedCapabilityAdvertiser(func(context.Context) []domain.IsolatedCapability {
		if f.noCaps.Load() {
			return nil
		}
		return []domain.IsolatedCapability{{Profile: domain.IsolationProfileKataOffline, Token: "isolation.v1.kata_offline",
			VMM: "qemu", VsockNetnsVerified: true}}
	})

	allow, err := domain.NewAllowlist([]string{"127.0.0.1"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	httpapi.RegisterCluster(mux, svc, allow)
	handler := httpapi.WithMiddleware(mux, log)

	ca := e2eNewCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		handler.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool,
		Certificates: []tls.Certificate{ca.leaf(t, 2, "member-a", x509.ExtKeyUsageServerAuth, net.ParseIP("127.0.0.1"))}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	newClient := func(cert tls.Certificate) *peerclient.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.pool,
			Certificates: []tls.Certificate{cert}}}
		t.Cleanup(tr.CloseIdleConnections)
		return peerclient.New(map[string]string{"member-a": srv.URL}, tr)
	}
	f.client = newClient(ca.leaf(t, 3, "head-1", x509.ExtKeyUsageClientAuth))
	f.evil = newClient(ca.leaf(t, 4, "head-evil", x509.ExtKeyUsageClientAuth))
	f.coord = service.NewIsolatedHeadCoordinator(f.head, f.client, "head-1", func() string { return domain.ClusterHead })
	return f
}

var e2eIso = domain.IsolationReq{Profile: domain.IsolationProfileKataOffline}

func e2eRaw(id string) []byte {
	return []byte(`{"id":"` + id + `","isolation":{"profile":1}}`)
}

// e2eHeadJob stores a fresh head job and returns its raw document.
func (f *e2eFixture) e2eHeadJob(ctx context.Context, t *testing.T, id string) []byte {
	t.Helper()
	raw := e2eRaw(id)
	in := domain.IsolatedHeadIntent{HeadJob: id, HeadGeneration: 1, Version: 1, RetriesLeft: 1}
	if err := f.head.CreateIsolatedHeadJob(ctx, id, raw, e2eIso, in); err != nil {
		t.Fatal(err)
	}
	return raw
}

// e2eBinding builds by hand the binding and member raw of an attempt of headJob's generation 1.
func e2eBinding(t *testing.T, headJob string, attempt uint32) (domain.IsolatedBinding, []byte) {
	t.Helper()
	id := domain.IsolatedMemberJobID("head-1", headJob, 1, attempt)
	raw, err := domain.IsolatedMemberRaw(e2eRaw(headJob), id)
	if err != nil {
		t.Fatal(err)
	}
	return domain.IsolatedBinding{Head: "head-1", HeadJob: headJob, HeadGeneration: 1, Member: "member-a",
		MemberJobID: id, Attempt: attempt, JobDigest: domain.JobDigest(raw), Isolation: e2eIso}, raw
}

func (f *e2eFixture) history(ctx context.Context, t *testing.T, headJob string) []domain.IsolatedHistoryEntry {
	t.Helper()
	h, err := f.head.IsolatedHistory(ctx, headJob, 1)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// memberAttempts counts the member's ledger rows of a head job.
func (f *e2eFixture) memberAttempts(ctx context.Context, t *testing.T, headJob string) (n int) {
	t.Helper()
	if err := f.member.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM isolated_placement_attempts WHERE head_job = ?", headJob).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestIsolatedPlacementE2E drives the head coordinator against a member's real routes over
// mutual TLS. The subtests share one head and member and run in order.
func TestIsolatedPlacementE2E(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)
	f := e2eSetup(t)
	raw := f.e2eHeadJob(ctx, t, "job-1")
	memberID := domain.IsolatedMemberJobID("head-1", "job-1", 1, 1)

	t.Run("dispatch admits", func(t *testing.T) {
		in, err := f.coord.Dispatch(ctx, "job-1", "member-a", raw, e2eIso)
		if err != nil {
			t.Fatal(err)
		}
		if in.Uncertain || in.Binding == nil || in.Binding.MemberJobID != memberID || in.Attempt != 1 {
			t.Fatalf("intent: %+v %+v", in, in.Binding)
		}
		h := f.history(ctx, t, "job-1")
		if len(h) != 1 || h[0].Outcome != string(domain.AdmitAdmitted) || h[0].Resolved == nil ||
			h[0].Resolved.Status != domain.IsolatedAdmitted || !h[0].Binding.Equal(*in.Binding) {
			t.Fatalf("head history: %+v", h)
		}
		if state, err := f.member.IsolatedJobState(ctx, memberID); err != nil || state == "" {
			t.Fatalf("member job: %q %v", state, err)
		}
		if n := f.memberAttempts(ctx, t, "job-1"); n != 1 {
			t.Fatalf("member attempts = %d", n)
		}
	})

	t.Run("resolve admitted active", func(t *testing.T) {
		in, err := f.coord.Resolve(ctx, "job-1")
		if err != nil {
			t.Fatal(err)
		}
		if in.Uncertain || in.Completed {
			t.Fatalf("intent: %+v", in)
		}
		h := f.history(ctx, t, "job-1")
		if len(h) != 1 || h[0].Outcome != string(domain.ResolveAdmittedActive) {
			t.Fatalf("head history: %+v", h)
		}
	})

	t.Run("cancel then dispatch refused", func(t *testing.T) {
		in, err := f.coord.Cancel(ctx, "job-1")
		if err != nil {
			t.Fatal(err)
		}
		h := f.history(ctx, t, "job-1")
		if len(h) != 1 || (h[0].Outcome != string(domain.CancelRequested) && h[0].Outcome != string(domain.CancelAlreadyTerminal)) {
			t.Fatalf("head history: %+v", h)
		}
		// CANCEL_REQUESTED: still stopping, so the attempt stays uncertain
		if !in.CancelRequested || in.Uncertain != (h[0].Outcome == string(domain.CancelRequested)) {
			t.Fatalf("intent: %+v", in)
		}
		if _, err := f.coord.Requeue(ctx, "job-1"); err == nil {
			t.Fatal("requeue allowed while the cancelled attempt has not settled with verified cleanup")
		}
		posts := f.posts()
		if _, err := f.coord.Dispatch(ctx, "job-1", "member-a", raw, e2eIso); !errors.Is(err, service.ErrIsolatedDispatchDenied) {
			t.Fatalf("dispatch after cancel: %v", err)
		}
		if got := f.posts(); got != posts {
			t.Fatalf("a refused dispatch sent %d POSTs", got-posts)
		}
	})

	t.Run("no capability sends nothing", func(t *testing.T) {
		raw2 := f.e2eHeadJob(ctx, t, "job-2")
		f.noCaps.Store(true)
		defer f.noCaps.Store(false)
		posts := f.posts()
		if _, err := f.coord.Dispatch(ctx, "job-2", "member-a", raw2, e2eIso); !errors.Is(err, service.ErrIsolatedNoCapability) {
			t.Fatalf("dispatch: %v", err)
		}
		if h := f.history(ctx, t, "job-2"); len(h) != 0 {
			t.Fatalf("head history: %+v", h)
		}
		if got := f.posts(); got != posts {
			t.Fatalf("sent %d POSTs", got-posts)
		}
		if n := f.memberAttempts(ctx, t, "job-2"); n != 0 {
			t.Fatalf("member attempts = %d", n)
		}
	})

	t.Run("wrong client identity is refused", func(t *testing.T) {
		b, memberRaw := e2eBinding(t, "job-evil", 1)
		res, err := f.evil.AdmitIsolated(ctx, "member-a", b, memberRaw)
		// the request reached the member (TLS accepted it) and was refused for its identity
		if !errors.Is(err, peerclient.ErrIsolatedAnswer) || !strings.Contains(err.Error(), "not the authenticated peer") {
			t.Fatalf("evil admit: %+v %v", res, err)
		}
		if n := f.memberAttempts(ctx, t, "job-evil"); n != 0 {
			t.Fatalf("member attempts = %d", n)
		}
		if _, err := f.member.IsolatedJobState(ctx, b.MemberJobID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("member job: %v", err)
		}
	})

	t.Run("fence before admit", func(t *testing.T) {
		b, memberRaw := e2eBinding(t, "job-3", 1)
		r, err := f.client.ResolveOrFenceIsolated(ctx, "member-a", b)
		if err != nil || r.Outcome != domain.ResolveFencedNeverAdmitted || r.Attempt == nil ||
			r.Attempt.Status != domain.IsolatedFencedNeverAdmitted || !r.Attempt.Binding.Equal(b) {
			t.Fatalf("fence: %+v %v", r, err)
		}
		a, err := f.client.AdmitIsolated(ctx, "member-a", b, memberRaw)
		if err != nil || a.Outcome != domain.AdmitFenced || a.Attempt == nil ||
			a.Attempt.Status != domain.IsolatedFencedNeverAdmitted {
			t.Fatalf("late admit: %+v %v", a, err)
		}
		if _, err := f.member.IsolatedJobState(ctx, b.MemberJobID); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("a fenced attempt left a job: %v", err)
		}
	})
}
