package service_test

// End-to-end proof of the trusted fixture harness with a fake host: a real head API and mutual-TLS
// v2 placement, real SQLite on both sides, both real loops, and the real Kata launcher, teardown
// and inference proxy over a fake containerd and fake child namespaces.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedkata/helpertest"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	schedik "github.com/Work-Fort/Nexus/scheduler/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/machine"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/peerclient"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// The split helpers of a test are this test binary, run under their names.
func init() { helpertest.Main() }

type harnessE2E struct {
	t          *testing.T
	api        *httptest.Server
	headStore  e2eStoreT
	memStore   e2eStoreT
	member     *service.Service
	coord      *service.IsolatedHeadCoordinator
	client     *peerclient.Client
	events     *eventLog
	host       *e2eHost
	helpers    helpertest.Fake // split helpers only
	guestCalls atomic.Int32    // inference calls the released workload got a 200 for
	upstream   atomic.Int32
	streaming  chan struct{} // one entry per upstream stream that has begun
	guest      func() string // address of the guest's channel, "" without one
	lnClosed   atomic.Bool   // the last channel's listener has been closed
}

// closeTrackedLn reports when Close has returned.
type closeTrackedLn struct {
	net.Listener
	closed *atomic.Bool
}

func (l closeTrackedLn) Close() error {
	err := l.Listener.Close()
	l.closed.Store(true)
	return err
}

func harnessFixtures(head string) *service.TrustedFixtureHarness {
	img := "img@sha256:" + reconDigest
	return &service.TrustedFixtureHarness{
		AllowedSubmitters: []string{"apikey:alice"}, AllowedDiscoveryPeers: []string{head},
		Fixtures: map[string]domain.TrustedFixture{
			"offline": {Name: "offline", Profile: domain.FixtureProfileKataOffline, Image: img,
				Steps: []domain.TrustedFixtureStep{{Name: "build", Tool: "make", Argv: []string{"make"}},
					{Name: "test", Tool: "make", Argv: []string{"make", "test"}}}},
			"inference": {Name: "inference", Profile: domain.FixtureProfileKataInference, InferenceEndpoint: "main", Image: img,
				Steps: []domain.TrustedFixtureStep{{Name: "eval", Tool: "eval", Argv: []string{"eval", "--n", "1"}}}},
		},
	}
}

const (
	offlineWorkload   = `"isolation":{"profile":1},"steps":[{"tool":"make","args":["make"]},{"tool":"make","args":["make","test"]}]`
	inferenceWorkload = `"isolation":{"profile":2,"inference_endpoint":"main"},"steps":[{"tool":"eval","args":["eval","--n","1"]}]`
)

// newHarnessE2E is a member whose daemon does the privileged steps in process.
func newHarnessE2E(t *testing.T) *harnessE2E { return newHarnessE2EMode(t, false) }

// inBothModes runs test on a member that does the privileged steps in process and on one that
// does them through the two split helpers.
func inBothModes(t *testing.T, test func(t *testing.T, h *harnessE2E)) {
	for name, split := range map[string]bool{"in process": false, "split helpers": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, newHarnessE2EMode(t, split))
		})
	}
}

func newHarnessE2EMode(t *testing.T, split bool) *harnessE2E {
	t.Helper()
	const headName = "head-1"
	h := &harnessE2E{t: t, headStore: e2eStore(t, "head"), memStore: e2eStore(t, "member"), events: &eventLog{}, host: newE2EHost(t),
		streaming: make(chan struct{}, 4)}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newService := func(name string, d service.Deps, cl *domain.ClusterSettings) *service.Service {
		dir := t.TempDir()
		base, sha := testkit.Baseline(t)
		if err := os.WriteFile(filepath.Join(dir, "gufo.container"), []byte(base), 0o600); err != nil {
			t.Fatal(err)
		}
		mach, err := machine.NewFake(dir)
		if err != nil {
			t.Fatal(err)
		}
		d.Machine, d.Log = mach, log
		policy := testkit.Policy(1)
		policy.Cluster = cl
		svc, _ := service.New(service.Config{MachineName: name, Policy: policy, BaselineSHA: sha, BaselineSlots: 4,
			BaselineNCtx: 204800, ResultsRoot: dir, IdlePoll: time.Second}, d)
		return svc
	}

	// The inference upstream behind the member's real proxy.
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.upstream.Add(1)
		if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: 1\n\n")
			w.(http.Flusher).Flush()
			h.streaming <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ceil := inferenceCeilings()
	c := ceil["main"]
	c.Origin, c.CAFile, c.IdleTimeout = up.URL, ca, 5*time.Second
	ceil["main"] = c

	// Member: harness, probe and advertiser as the composition root wires them.
	h.member = newService("member-a", service.Deps{Store: h.memStore}, &domain.ClusterSettings{Role: domain.ClusterMember})
	hostOK := func(context.Context) (string, error) { return "qemu", nil }
	fx := harnessFixtures(headName)
	h.member.SetInferenceCeilings(ceil)
	h.member.SetTrustedFixtureHarness(fx)
	h.member.HoldIsolatedUntilReconciled()
	h.member.SetIsolatedCapabilityProbe(service.HarnessCapabilityProbe(fx, ceil, hostOK))
	h.member.SetIsolatedCapabilityAdvertiser(service.HarnessCapabilityAdvertiser(fx, ceil, hostOK))
	var guestMu sync.Mutex
	guestAddr := ""
	listen := func(string, uint32) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	var netns *ik.HelperNetNS
	if split {
		h.helpers = helpertest.Install(t)
		netns = &ik.HelperNetNS{Bin: h.helpers.NetNSBin(), Root: h.host.nsRoot, Identify: helpertest.Identify,
			VerifyGate: func(string, string) error { return nil }}
		h.host.hostVerify = ik.HelperVerifier{Bin: h.helpers.VerifyBin()}.VerifyTeardown
		listen = func(nsPath string, port uint32) (net.Listener, error) {
			f, err := netns.Listen(nsPath, port)
			if err != nil {
				return nil, err
			}
			defer func() { _ = f.Close() }()
			return net.FileListener(f)
		}
	}
	binder := schedik.InferenceBinder{Ceilings: ceil, Grants: h.memStore.(domain.ChannelGrantStore),
		Getenv: func(string) string { return "host-secret" },
		Listen: func(nsPath string, port uint32) (net.Listener, error) {
			l, err := listen(nsPath, port)
			if err != nil {
				return nil, err
			}
			guestMu.Lock()
			guestAddr = l.Addr().String()
			guestMu.Unlock()
			h.lnClosed.Store(false)
			return cidLn{Listener: closeTrackedLn{Listener: l, closed: &h.lnClosed}, cid: e2eGuestCID}, nil
		}}
	h.guest = func() string {
		guestMu.Lock()
		defer guestMu.Unlock()
		return guestAddr
	}
	h.host.rt.onWait = func() {
		addr := h.guest()
		if addr != "" && e2eRequest(t, addr, `{"model":"small","max_tokens":10,"messages":[]}`) == http.StatusOK {
			h.guestCalls.Add(1)
		}
	}
	st := newE2EStack(t, h.host, &e2eSink{objects: map[string]bool{}}, func(c *ik.Config) {
		c.BindInference, c.Sysctls = binder.Bind, e2eSysctls{}
		c.Verify = func(isolatedverify.Expect) (isolatedverify.Result, error) {
			return isolatedverify.Result{Shim: helpertest.Shim, VMMProc: helpertest.VMM, Virtiofsd: helpertest.Virtiofsd, VMM: "qemu", GuestKernel: "6.12.1-kata", GuestCID: e2eGuestCID}, nil
		}
		if split {
			c.NetNS, c.VerifyLive = netns, ik.HelperVerifier{Bin: h.helpers.VerifyBin()}.VerifyLive
			c.ShimExe, c.VirtiofsExports = isolatedproto.KataShimExe, isolatedproto.VirtiofsExports
			c.VerifyShim, c.Verify = nil, nil // never used: no live process exists here
		}
	})

	allow, err := domain.NewAllowlist([]string{"127.0.0.1"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	memMux := http.NewServeMux()
	httpapi.RegisterCluster(memMux, h.member, allow)
	pki := e2eNewCA(t)
	memSrv := httptest.NewUnstartedServer(httpapi.WithMiddleware(memMux, log))
	memSrv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.pool,
		Certificates: []tls.Certificate{pki.leaf(t, 2, "member-a", x509.ExtKeyUsageServerAuth, net.ParseIP("127.0.0.1"))}}
	memSrv.StartTLS()
	t.Cleanup(memSrv.Close)
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pki.pool,
		Certificates: []tls.Certificate{pki.leaf(t, 3, headName, x509.ExtKeyUsageClientAuth)}}}
	t.Cleanup(tr.CloseIdleConnections)
	h.client = peerclient.New(map[string]string{"member-a": memSrv.URL}, tr)

	// Head: the public API with a policy, the static coordinator and the event sink.
	pe, err := auth.ParsePolicy([]byte(`{"acls":[{"action":"allow","src":["*"],"methods":["*"],"paths":["/v1/jobs"]}],
		"nexus":[{"principals":["admin"],"capabilities":["node:admin"]},{"principals":["alice","bob"],"capabilities":["build:submit"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	head := newService(headName, service.Deps{Store: h.headStore, Events: h.events,
		AuthPolicy: authz.Provider(func() *auth.PolicyEngine { return pe })},
		&domain.ClusterSettings{Role: domain.ClusterHead, Self: headName, Members: []string{headName, "member-a"}})
	head.SetTrustedFixtureHarness(harnessFixtures(headName))
	h.coord = head.NewIsolatedHead(h.headStore, h.client)
	head.SetIsolatedHead(h.coord)
	mux := http.NewServeMux()
	httpapi.Register(mux, head, h.headStore, "test")
	h.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := auth.Principal{Subject: r.Header.Get("As"), AuthMethod: "apikey"}
		mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	}))
	t.Cleanup(h.api.Close)

	// Nothing is advertised until startup reconciliation has run.
	if caps, err := h.client.Capabilities(context.Background(), "member-a"); err != nil || len(caps) != 0 {
		t.Fatalf("advertised before reconciliation: %+v %v", caps, err)
	}
	if err := h.member.ReconcileIsolated(context.Background(), st.ops); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var loops sync.WaitGroup
	const poll = 20 * time.Millisecond
	loops.Go(func() {
		h.member.RunIsolatedMember(ctx, service.IsolatedRun{Launcher: schedik.Launcher{L: st.l}, Ops: st.ops, Sink: st.ops}, poll)
	})
	loops.Go(func() {
		head.RunIsolatedHead(ctx, service.IsolatedHeadLoop{Poll: poll, PlaceWithin: 200 * time.Millisecond})
	})
	t.Cleanup(func() { cancel(); loops.Wait() })
	return h
}

func (h *harnessE2E) do(method, path, as, body string) (int, []byte) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.api.URL+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("As", as)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (h *harnessE2E) submit(id, workload string) {
	h.t.Helper()
	code, b := h.do(http.MethodPost, "/v1/jobs", "alice", `{"id":"`+id+`","owner":"alice","labels":{"run":"`+id+`"},`+workload+`}`)
	if code != http.StatusCreated || !strings.Contains(string(b), `"`+id+`"`) {
		h.t.Fatalf("submit %s: %d %s", id, code, b)
	}
}

func (h *harnessE2E) read(id, as string) (*nexusv1.Job, string) {
	h.t.Helper()
	code, b := h.do(http.MethodGet, "/v1/jobs/"+id, as, "")
	if code != http.StatusOK {
		h.t.Fatalf("GET %s as %s: %d %s", id, as, code, b)
	}
	var j nexusv1.Job
	if err := protojson.Unmarshal(b, &j); err != nil {
		h.t.Fatal(err)
	}
	return &j, string(b)
}

// finished waits for the n-th job.finished of id.
func (h *harnessE2E) finished(id string, n int) *nexusv1.JobFinished {
	h.t.Helper()
	// Long enough for the race detector on a busy machine: the split helpers of a test are runs of
	// this test binary.
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if evs, _ := h.events.of(id); len(evs) >= n {
			f, ok := evs[n-1].Payload.(*nexusv1.JobFinished)
			if !ok || evs[n-1].JobID != id || f.GetJobId() != id || f.GetMeta().GetSubject() != id || evs[n-1].Labels["run"] != id {
				h.t.Fatalf("event %d of %s: %+v", n, id, evs[n-1])
			}
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("no job.finished %d of %s", n, id)
	return nil
}

// noOrdinaryJobs: neither side ever stored an ordinary job.
func (h *harnessE2E) noOrdinaryJobs() {
	h.t.Helper()
	for name, st := range map[string]e2eStoreT{"head": h.headStore, "member": h.memStore} {
		var n int
		if err := st.DB().QueryRowContext(context.Background(), "SELECT COUNT(*) FROM jobs").Scan(&n); err != nil || n != 0 {
			h.t.Fatalf("%s holds %d ordinary jobs: %v", name, n, err)
		}
	}
}

func (h *harnessE2E) sandboxes() int {
	h.host.rt.mu.Lock()
	defer h.host.rt.mu.Unlock()
	return len(h.host.rt.started)
}

func TestTrustedFixtureHarnessEndToEnd(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		workload, channel string
		steps             int
		split             bool
	}{
		"offline":                  {offlineWorkload, "ISOLATION_CHANNEL_MODE_NONE", 2, false},
		"inference":                {inferenceWorkload, "ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT", 1, false},
		"offline, split helpers":   {offlineWorkload, "ISOLATION_CHANNEL_MODE_NONE", 2, true},
		"inference, split helpers": {inferenceWorkload, "ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT", 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarnessE2EMode(t, c.split)
			name, _, _ := strings.Cut(name, ",")
			id := "run-" + name
			h.submit(id, c.workload)
			if f := h.finished(id, 1); f.GetState() != "done" || f.GetError() != "" {
				t.Fatalf("job.finished: %v", f)
			}
			// The submitter reads the authoritative, attempt-bound snapshot, redacted.
			j, body := h.read(id, "alice")
			if j.GetId() != id || j.GetState() != "done" || j.GetAttempt() != 1 || j.GetSinkReceipt().GetDigest() == "" ||
				len(j.GetIsolationEvidence()) != c.steps || len(j.GetSpec().GetSteps()) != 0 || j.GetResolvedSourceCommit() != "" {
				t.Fatalf("submitter's snapshot: %s", body)
			}
			memberID := domain.IsolatedMemberJobID("head-1", id, 1, 1)
			for _, e := range j.GetIsolationEvidence() {
				if e.GetJobId() != memberID || e.GetAttempt() != 1 || e.GetChannelMode().String() != c.channel {
					t.Fatalf("evidence not bound to the attempt: %v", e)
				}
			}
			if admin, body := h.read(id, "admin"); len(admin.GetSpec().GetSteps()) != c.steps {
				t.Fatalf("admin's snapshot: %s", body)
			}
			if code, _ := h.do(http.MethodGet, "/v1/jobs/"+id, "bob", ""); code != http.StatusForbidden {
				t.Fatalf("another caller read the job: %d", code)
			}
			if name == "inference" && (h.guestCalls.Load() != 1 || h.upstream.Load() != 1) {
				t.Fatalf("released workload's inference calls %d, upstream %d", h.guestCalls.Load(), h.upstream.Load())
			}
			if name == "offline" && h.upstream.Load() != 0 {
				t.Fatal("an offline job reached the upstream")
			}
			// What started is the pinned template behind the gate, and everything is torn down.
			h.host.rt.mu.Lock()
			started, live := h.host.rt.started, len(h.host.rt.live)
			h.host.rt.mu.Unlock()
			if len(started) != c.steps || live != 0 {
				t.Fatalf("started %d sandboxes, %d left", len(started), live)
			}
			for _, s := range started {
				if s.Image != "img@sha256:"+reconDigest || s.Args[0] != ik.GateGuestPath || s.Labels[ik.LabelMemberJob] != memberID {
					t.Fatalf("started %+v", s)
				}
			}
			if c.split {
				h.splitHelpersUsed(c.steps, name == "inference")
			}
			h.noOrdinaryJobs()
		})
	}
}

// splitHelpersUsed: every step's namespace was created, inspected before its removal and torn
// down by the netns helper, both verifications ran in the verify helper with the exact live
// instances, and only an inference step got a listener.
func (h *harnessE2E) splitHelpersUsed(steps int, inference bool) {
	h.t.Helper()
	ops := map[string]int{}
	inspected := map[string]bool{}
	for _, c := range h.helpers.Calls() {
		op, gen, _ := strings.Cut(c, ":")
		ops[op]++
		switch op {
		case "inspect":
			inspected[gen] = true
		case "create", "listen":
			inspected[gen] = false
		case "teardown":
			if !inspected[gen] {
				h.t.Errorf("%s was unmounted without observing its listeners", gen)
			}
		case "verify-teardown":
			r, err := h.helpers.TeardownRequest(gen)
			if err != nil || !slices.Equal(r.ExpectedProcs, []procident.ProcRef{helpertest.Shim, helpertest.VMM, helpertest.Virtiofsd}) {
				h.t.Errorf("teardown of %s verified %+v, %v", gen, r.ExpectedProcs, err)
			}
		}
	}
	listens := 0
	if inference {
		listens = 1
	}
	if ops["create"] != steps || ops["verify-live"] != steps || ops["teardown"] < steps || ops["verify-teardown"] < steps || ops["listen"] != listens {
		h.t.Errorf("helper operations: %v", ops)
	}
}

// Refused submits are never stored, dispatched or turned into ordinary jobs.
func TestTrustedFixtureHarnessRefusesOtherWorkloads(t *testing.T) {
	t.Parallel()
	h := newHarnessE2E(t)
	for name, c := range map[string]struct{ as, body string }{
		"unlisted submitter": {"bob", offlineWorkload},
		"altered argv":       {"alice", strings.Replace(offlineWorkload, `"test"`, `"test","-k"`, 1)},
		"extra step":         {"alice", strings.Replace(offlineWorkload, `]}]`, `]},{"tool":"make","args":["x"]}]`, 1)},
		"reordered steps":    {"alice", `"isolation":{"profile":1},"steps":[{"tool":"make","args":["make","test"]},{"tool":"make","args":["make"]}]`},
		"altered inputs":     {"alice", strings.Replace(offlineWorkload, `"args":["make"]`, `"args":["make"],"inputs":["/etc"]`, 1)},
		"unlisted image":     {"alice", strings.Replace(offlineWorkload, `"args":["make"]`, `"args":["make"],"image":"img@sha256:`+strings.Repeat("0", 64)+`"`, 1)},
		"source-backed":      {"alice", `"source_commit":"abc",` + offlineWorkload},
		"extra top level":    {"alice", `"start_after":["x"],` + offlineWorkload},
		"other endpoint":     {"alice", strings.Replace(inferenceWorkload, `"main"`, `"other"`, 1)},
	} {
		id := "bad-" + strings.ReplaceAll(name, " ", "-")
		if code, b := h.do(http.MethodPost, "/v1/jobs", c.as, `{"id":"`+id+`",`+c.body+`}`); code < 400 || code >= 500 {
			t.Errorf("%s: %d %s", name, code, b)
		}
		if code, _ := h.do(http.MethodGet, "/v1/jobs/"+id, "admin", ""); code != http.StatusNotFound {
			t.Errorf("%s: stored (%d)", name, code)
		}
	}
	h.submit("dup", offlineWorkload)
	if code, _ := h.do(http.MethodPost, "/v1/jobs", "alice", `{"id":"dup",`+offlineWorkload+`}`); code != http.StatusConflict {
		t.Errorf("duplicate id: %d", code)
	}
	h.finished("dup", 1)
	if h.sandboxes() != 2 {
		t.Errorf("sandboxes started: %d, want the 2 steps of the one accepted job", h.sandboxes())
	}
	h.noOrdinaryJobs()
}

// A helper that fails before the release fails the job without starting the workload. The member
// goes on serving after a verified cleanup; after a failed create it is unknown whether a
// namespace existed, which quarantines it.
func TestSplitHelperFailureStartsNoWorkload(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{helpertest.FaultCreate, helpertest.FaultListen, helpertest.FaultTwoFDs, helpertest.FaultForeignInode,
		helpertest.FaultVerify, helpertest.FaultNoVMMIdentity} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			h := newHarnessE2EMode(t, true)
			h.helpers.SetFault(t, fault)
			h.submit("faulty", inferenceWorkload)
			if f := h.finished("faulty", 1); f.GetState() != "failed" {
				t.Fatalf("job.finished: %v", f)
			}
			if h.guestCalls.Load() != 0 || h.upstream.Load() != 0 {
				t.Fatal("the workload ran")
			}
			h.helpers.SetFault(t, "")
			h.submit("healthy", inferenceWorkload)
			want := "done"
			if fault == helpertest.FaultCreate {
				want = "failed"
			}
			if f := h.finished("healthy", 1); f.GetState() != want {
				t.Fatalf("job.finished: %v", f)
			}
			h.noOrdinaryJobs()
		})
	}
}

// A teardown that is not verified quarantines the member: it advertises nothing, and the next job
// fails closed instead of running anywhere.
func TestTrustedFixtureHarnessTeardownFailureQuarantines(t *testing.T) {
	t.Parallel()
	stuck := func(_ *testing.T, h *harnessE2E) {
		h.host.rt.mu.Lock()
		h.host.rt.stuck = true
		h.host.rt.mu.Unlock()
	}
	fault := func(f string) func(*testing.T, *harnessE2E) {
		return func(t *testing.T, h *harnessE2E) { h.helpers.SetFault(t, f) }
	}
	for name, c := range map[string]struct {
		split  bool
		breaks func(*testing.T, *harnessE2E)
	}{
		"runtime":                {false, stuck},
		"runtime, split helpers": {true, stuck},
		"unmount helper fails":   {true, fault(helpertest.FaultTeardown)},
		"verify helper fails":    {true, fault(helpertest.FaultHostTeardown)},
		"listener state unknown": {true, fault(helpertest.FaultInspect)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarnessE2EMode(t, c.split)
			c.breaks(t, h)
			testTeardownFailureQuarantines(t, h)
		})
	}
}

func testTeardownFailureQuarantines(t *testing.T, h *harnessE2E) {
	h.submit("stuck", offlineWorkload)
	if f := h.finished("stuck", 1); f.GetState() != "failed" || strings.Contains(f.GetError(), "teardown") {
		t.Fatalf("job.finished: %v", f)
	}
	if caps, err := h.client.Capabilities(context.Background(), "member-a"); err != nil || len(caps) != 0 {
		t.Fatalf("quarantined member advertises %+v %v", caps, err)
	}
	ran := h.sandboxes()
	h.submit("next", offlineWorkload)
	if f := h.finished("next", 1); f.GetState() != "failed" {
		t.Fatalf("job.finished: %v", f)
	}
	if j, _ := h.read("next", "admin"); j.GetError() != domain.CodeIsolationUnavailable {
		t.Fatalf("error %q", j.GetError())
	}
	if h.sandboxes() != ran {
		t.Fatal("a job ran on a quarantined member")
	}
	if _, err := h.coord.Requeue(context.Background(), "stuck"); err == nil {
		t.Fatal("requeued without a verified cleanup")
	}
	h.noOrdinaryJobs()
}

// A job.finished of generation 1 delivered again after a requeue names the same job; the read it
// triggers returns the current generation, never generation 1's outcome.
func TestTrustedFixtureHarnessDuplicateFinishedAcrossRequeue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarnessE2E(t)
	setExit := func(code int) { h.host.rt.mu.Lock(); h.host.rt.exit = code; h.host.rt.mu.Unlock() }
	setExit(1)
	h.submit("again", offlineWorkload)
	if f := h.finished("again", 1); f.GetState() != "failed" {
		t.Fatalf("generation 1: %v", f)
	}
	if j, body := h.read("again", "alice"); j.GetState() != "failed" || strings.Contains(body, "isolated_step_failed") {
		t.Fatalf("generation 1 snapshot: %s", body)
	}
	setExit(0)
	if _, err := h.coord.Requeue(ctx, "again"); err != nil {
		t.Fatal(err)
	}
	if f := h.finished("again", 2); f.GetState() != "done" {
		t.Fatalf("generation 2: %v", f)
	}
	evs, _ := h.events.of("again")
	if err := h.events.Emit(ctx, domain.JobEvent{Type: evs[0].Type, At: evs[0].At, Labels: evs[0].Labels, JobID: evs[0].JobID,
		Payload: evs[0].Payload}); err != nil { // the delayed duplicate
		t.Fatal(err)
	}
	dup := h.finished("again", 3)
	j, body := h.read(dup.GetJobId(), "alice")
	if dup.GetState() != "failed" || j.GetState() != "done" || j.GetSinkReceipt().GetDigest() == "" {
		t.Fatalf("after a stale %s event: %s", dup.GetState(), body)
	}
	want := domain.IsolatedMemberJobID("head-1", "again", 2, 1)
	for _, e := range j.GetIsolationEvidence() {
		if e.GetJobId() != want {
			t.Fatalf("evidence of another generation: %v", e)
		}
	}
}

// Member start checks the stored job itself: pins that changed since the admission refuse it
// before any launch, as a failure before execution.
func TestHarnessPreExecutePinsStoredWorkload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, _ := reconEnv(t)
	be.svc.SetTrustedFixtureHarness(testHarness())
	b, raw := isoFixtureReq(be, "pins", fixtureSteps)
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %+v %v", res, err)
	}
	h := testHarness()
	f := h.Fixtures["ci"]
	f.Steps = []domain.TrustedFixtureStep{f.Steps[0], {Name: "test", Tool: "make", Argv: []string{"make", "check"}}}
	h.Fixtures["ci"] = f
	be.svc.SetTrustedFixtureHarness(h)
	if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); err == nil {
		t.Fatal("a job matching no current fixture was claimed")
	}
	if a := record(t, be, b); a.JobState != domain.JobFailed.String() || !a.FailedPreExecution {
		t.Fatalf("record: %+v", a)
	}
}

// Without the harness both loops return at once: nothing is executed or dispatched.
func TestIsolatedLoopsOffByDefault(t *testing.T) {
	t.Parallel()
	be, _ := reconEnv(t)
	l := &fakeLauncher{}
	run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true}, Sink: &fakeIsoSink{}}
	be.svc.RunIsolatedMember(context.Background(), run, time.Millisecond)
	be.svc.RunIsolatedHead(context.Background(), service.IsolatedHeadLoop{Poll: time.Millisecond})
	if len(l.launched) != 0 {
		t.Fatal("launched without the harness")
	}
}

// A listed peer that skips the head's checks and posts straight to the member's v2 admission
// route is held to the same pins: nothing is admitted, stored as an ordinary job or started.
func TestTrustedFixtureHarnessDirectPeerAdmission(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarnessE2E(t)
	for name, c := range map[string]struct {
		workload string
		iso      domain.IsolationReq
	}{
		"altered argv":   {strings.Replace(offlineWorkload, `"test"`, `"test","-k"`, 1), domain.IsolationReq{Profile: 1}},
		"altered inputs": {strings.Replace(offlineWorkload, `"args":["make"]`, `"args":["make"],"inputs":["/etc"]`, 1), domain.IsolationReq{Profile: 1}},
		"extra step":     {strings.Replace(offlineWorkload, `]}]`, `]},{"tool":"make","args":["x"]}]`, 1), domain.IsolationReq{Profile: 1}},
		"reordered": {`"isolation":{"profile":1},"steps":[{"tool":"make","args":["make","test"]},{"tool":"make","args":["make"]}]`,
			domain.IsolationReq{Profile: 1}},
		"unlisted image": {strings.Replace(offlineWorkload, `"args":["make"]`, `"args":["make"],"image":"img@sha256:`+strings.Repeat("0", 64)+`"`, 1),
			domain.IsolationReq{Profile: 1}},
		"extra top level": {`"guards":[],` + offlineWorkload, domain.IsolationReq{Profile: 1}},
		"other endpoint": {strings.Replace(inferenceWorkload, `"main"`, `"other"`, 1),
			domain.IsolationReq{Profile: 2, InferenceEndpoint: "other"}},
	} {
		job := "direct-" + strings.ReplaceAll(name, " ", "-")
		id := domain.IsolatedMemberJobID("head-1", job, 1, 1)
		raw := []byte(`{"id":"` + id + `",` + c.workload + `}`)
		b := domain.IsolatedBinding{Head: "head-1", HeadJob: job, HeadGeneration: 1, Member: "member-a", MemberJobID: id,
			Attempt: 1, JobDigest: domain.JobDigest(raw), Isolation: c.iso}
		if res, err := h.client.AdmitIsolated(ctx, "member-a", b, raw); err == nil && res.Outcome == domain.AdmitAdmitted {
			t.Errorf("%s: admitted", name)
		}
	}
	// The same route admits the verbatim workload, so the refusals above are the pins' doing.
	id := domain.IsolatedMemberJobID("head-1", "direct-ok", 1, 1)
	raw := []byte(`{"id":"` + id + `",` + offlineWorkload + `}`)
	b := domain.IsolatedBinding{Head: "head-1", HeadJob: "direct-ok", HeadGeneration: 1, Member: "member-a", MemberJobID: id,
		Attempt: 1, JobDigest: domain.JobDigest(raw), Isolation: domain.IsolationReq{Profile: 1}}
	if res, err := h.client.AdmitIsolated(ctx, "member-a", b, raw); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("verbatim: %+v %v", res, err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		res, err := h.client.ResolveOrFenceIsolated(ctx, "member-a", b)
		if err == nil && res.Attempt != nil && strings.EqualFold(res.Attempt.JobState, "done") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("verbatim job did not finish: %+v %v", res, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.sandboxes() != 2 {
		t.Fatalf("sandboxes started: %d, want 2", h.sandboxes())
	}
	h.noOrdinaryJobs()
}
