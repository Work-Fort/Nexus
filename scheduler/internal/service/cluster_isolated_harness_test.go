package service_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const fixtureSteps = `[{"name":"build","tool":"make","args":["make"]},{"name":"test","tool":"make","args":["make","test"]}]`

func testHarness() *service.TrustedFixtureHarness {
	return &service.TrustedFixtureHarness{
		AllowedSubmitters:     []string{"apikey:alice"},
		AllowedDiscoveryPeers: []string{"head"},
		Fixtures: map[string]domain.TrustedFixture{"ci": {Name: "ci", Profile: domain.FixtureProfileKataOffline,
			Image: "img@sha256:" + reconDigest, Steps: []domain.TrustedFixtureStep{
				{Name: "build", Tool: "make", Argv: []string{"make"}},
				{Name: "test", Tool: "make", Argv: []string{"make", "test"}},
			}}},
	}
}

func isoFixtureReq(be *buildEnv, headJob, steps string) (domain.IsolatedBinding, []byte) {
	id := domain.IsolatedMemberJobID("head", headJob, 1, 1)
	raw := []byte(fmt.Sprintf(`{"id":%q,"isolation":{"profile":1},"steps":%s}`, id, steps))
	return domain.IsolatedBinding{Head: "head", HeadJob: headJob, HeadGeneration: 1, Member: be.cfg.MachineName,
		MemberJobID: id, Attempt: 1, JobDigest: domain.JobDigest(raw), Isolation: domain.IsolationReq{Profile: 1}}, raw
}

func allowProbe(context.Context, domain.IsolationReq) (bool, string) { return true, "" }

// Direct peer admission (Gate 1) under the harness: the verbatim fixture is admitted; altered
// argv, an extra step, reordered steps, altered inputs and an extra field are refused (fenced,
// never an ordinary job).
func TestHarnessAdmissionPinsWorkload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.member()
	be.svc.SetIsolatedCapabilityProbe(allowProbe)
	be.svc.SetTrustedFixtureHarness(testHarness())
	b, raw := isoFixtureReq(be, "ok", fixtureSteps)
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("verbatim fixture: %+v %v", res, err)
	}
	for name, steps := range map[string]string{
		"altered argv":   strings.Replace(fixtureSteps, `["make","test"]`, `["make","test","-j99"]`, 1),
		"extra step":     strings.Replace(fixtureSteps, `]}]`, `]},{"name":"x","tool":"make","args":["sh"]}]`, 1),
		"reordered":      `[{"name":"test","tool":"make","args":["make","test"]},{"name":"build","tool":"make","args":["make"]}]`,
		"altered inputs": strings.Replace(fixtureSteps, `"args":["make"]`, `"args":["make"],"inputs":["/etc"]`, 1),
		"altered tool":   strings.Replace(fixtureSteps, `"tool":"make"`, `"tool":"sh"`, 1),
		"no steps":       `[]`,
	} {
		b, raw := isoFixtureReq(be, "bad-"+strings.ReplaceAll(name, " ", "-"), steps)
		res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
		if err == nil && res.Outcome == domain.AdmitAdmitted {
			t.Errorf("%s: admitted", name)
		}
		if _, err := be.store.GetJob(ctx, b.MemberJobID); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: fell back to an ordinary job: %v", name, err)
		}
	}
}

// Discovery under the harness is peer-scoped: a listed peer sees capabilities, an unlisted one
// none; a quarantined node advertises none and refuses admission and start.
func TestHarnessDiscoveryPeerScopedAndQuarantine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.member()
	h := testHarness()
	host := func(context.Context) (string, error) { return "qemu", nil }
	be.svc.SetTrustedFixtureHarness(h)
	be.svc.SetIsolatedCapabilityProbe(service.HarnessCapabilityProbe(h, nil, host))
	be.svc.SetIsolatedCapabilityAdvertiser(service.HarnessCapabilityAdvertiser(h, nil, host))
	if _, caps, err := be.svc.IsolatedCapabilities(ctx, "head"); err != nil || len(caps) != 1 ||
		!domain.IsolatedCapabilitiesCover(caps, domain.IsolationReq{Profile: domain.IsolationProfileKataOffline}) {
		t.Fatalf("listed peer: %+v %v", caps, err)
	}
	if _, caps, err := be.svc.IsolatedCapabilities(ctx, "stranger"); err != nil || len(caps) != 0 {
		t.Fatalf("unlisted peer: %+v %v", caps, err)
	}
	b, raw := isoFixtureReq(be, "q1", fixtureSteps)
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %+v %v", res, err)
	}
	be.svc.QuarantineIsolated("test")
	if _, caps, _ := be.svc.IsolatedCapabilities(ctx, "head"); len(caps) != 0 {
		t.Fatalf("quarantined node advertises %+v", caps)
	}
	if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); !errors.Is(err, domain.ErrIsolationUnavailable) {
		t.Fatalf("start while quarantined: %v", err)
	}
	b2, raw2 := isoFixtureReq(be, "q2", fixtureSteps)
	if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b2, raw2, false, false); err != nil || res.Outcome != domain.AdmitRefusedCapability {
		t.Fatalf("admit while quarantined: %+v %v", res, err)
	}
}

// The harness probe refuses a non-qemu host, a failing host check and an isolation no fixture
// enables (KATA_INFERENCE here).
func TestHarnessProbe(t *testing.T) {
	t.Parallel()
	h := testHarness()
	ctx := context.Background()
	off := domain.IsolationReq{Profile: domain.IsolationProfileKataOffline}
	if ok, _ := service.HarnessCapabilityProbe(h, nil, func(context.Context) (string, error) { return "qemu", nil })(ctx, off); !ok {
		t.Fatal("qemu host refused")
	}
	if ok, _ := service.HarnessCapabilityProbe(h, nil, func(context.Context) (string, error) { return "firecracker", nil })(ctx, off); ok {
		t.Fatal("non-qemu host accepted")
	}
	if ok, _ := service.HarnessCapabilityProbe(h, nil, func(context.Context) (string, error) { return "", errors.New("no gate") })(ctx, off); ok {
		t.Fatal("failing host check accepted")
	}
	inf := domain.IsolationReq{Profile: domain.IsolationProfileKataInference, InferenceEndpoint: "main"}
	if ok, _ := service.HarnessCapabilityProbe(h, nil, func(context.Context) (string, error) { return "qemu", nil })(ctx, inf); ok {
		t.Fatal("unfixtured inference accepted")
	}
	if caps := service.HarnessCapabilityAdvertiser(h, nil, func(context.Context) (string, error) { return "", errors.New("x") })(ctx); len(caps) != 0 {
		t.Fatalf("advertised with a failing host: %+v", caps)
	}
}

// Member start: a launch plan that differs from every fixture (altered argv, extra step,
// reordered, other image) fails before any sandbox is launched.
func TestHarnessStartPinsWorkload(t *testing.T) {
	t.Parallel()
	alter := map[string]func([]service.IsolatedOfflineStep) []service.IsolatedOfflineStep{
		"altered argv": func(s []service.IsolatedOfflineStep) []service.IsolatedOfflineStep {
			s[1].Argv = []string{"make", "test", "-j99"}
			return s
		},
		"extra step": func(s []service.IsolatedOfflineStep) []service.IsolatedOfflineStep {
			s[1].Final = false
			return append(s, service.IsolatedOfflineStep{Name: "x", Image: s[0].Image, Argv: []string{"sh"}, Profile: s[0].Profile, Final: true})
		},
		"reordered": func(s []service.IsolatedOfflineStep) []service.IsolatedOfflineStep {
			s[0], s[1] = s[1], s[0]
			s[0].Final, s[1].Final = false, true
			return s
		},
		"other image": func(s []service.IsolatedOfflineStep) []service.IsolatedOfflineStep {
			s[0].Image = "img@sha256:" + strings.Repeat("0", 64)
			return s
		},
	}
	for name, f := range alter {
		be, _ := reconEnv(t)
		be.svc.SetTrustedFixtureHarness(testHarness())
		b, raw := isoFixtureReq(be, "s", fixtureSteps)
		if res, err := be.svc.AdmitIsolatedPlacement(context.Background(), "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
			t.Fatalf("%s admit: %+v %v", name, res, err)
		}
		if err := be.svc.PreExecuteIsolated(context.Background(), b.MemberJobID); err != nil {
			t.Fatal(err)
		}
		l := &fakeLauncher{b: b}
		run := service.IsolatedRun{Launcher: l, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
			Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
		if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, f(twoSteps()), run); err == nil {
			t.Fatalf("%s: run succeeded", name)
		}
		if len(l.released) != 0 || len(l.launched) != 0 {
			t.Fatalf("%s: launched %v released %v", name, l.launched, l.released)
		}
		if a := record(t, be, b); a.JobState != domain.JobFailed.String() {
			t.Fatalf("%s: record %+v", name, a)
		}
	}
	// The verbatim plan runs.
	be, _ := reconEnv(t)
	be.svc.SetTrustedFixtureHarness(testHarness())
	b, raw := isoFixtureReq(be, "ok", fixtureSteps)
	if res, err := be.svc.AdmitIsolatedPlacement(context.Background(), "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %+v %v", res, err)
	}
	if err := be.svc.PreExecuteIsolated(context.Background(), b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	run := service.IsolatedRun{Launcher: &fakeLauncher{b: b}, Ops: &fakeOps{teardownOK: true, uploads: map[string]string{}},
		Sink: &fakeIsoSink{}, PolicyAllows: allowPolicy, NewGeneration: seqGen()}
	if err := be.svc.RunIsolatedOffline(context.Background(), b.MemberJobID, twoSteps(), run); err != nil {
		t.Fatalf("verbatim plan: %v", err)
	}
}

// Head submit: default off refuses; with the harness, an unlisted submitter, a source-backed
// job, altered argv, an extra step and a missing static head are refused, and a verbatim job by
// an allowed submitter is stored as an isolated job only.
func TestSubmitIsolatedFixture(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "head"
	be.cfg.Policy.Cluster = &domain.ClusterSettings{Role: domain.ClusterHead}
	be.build()
	alice := rootdomain.WithPrincipal(context.Background(), rootdomain.Principal{AuthMethod: "apikey", Subject: "alice"})
	bob := rootdomain.WithPrincipal(context.Background(), rootdomain.Principal{AuthMethod: "apikey", Subject: "bob"})
	doc := func(id, steps string) []byte {
		return []byte(fmt.Sprintf(`{"id":%q,"isolation":{"profile":1},"steps":%s}`, id, steps))
	}
	if _, err := be.svc.SubmitIsolatedFixture(alice, doc("h0", fixtureSteps)); err == nil {
		t.Fatal("default off: accepted")
	}
	be.svc.SetTrustedFixtureHarness(testHarness())
	if _, err := be.svc.SubmitIsolatedFixture(alice, doc("h0", fixtureSteps)); err == nil {
		t.Fatal("no static head: accepted")
	}
	be.svc.SetIsolatedHead(be.svc.NewIsolatedHead(nil, nil))
	for name, c := range map[string]struct {
		ctx context.Context
		raw []byte
	}{
		"unlisted submitter": {bob, doc("h1", fixtureSteps)},
		"unauthenticated":    {context.Background(), doc("h2", fixtureSteps)},
		"source-backed":      {alice, []byte(`{"id":"h3","isolation":{"profile":1},"source_commit":"abc","steps":` + fixtureSteps + `}`)},
		"altered argv":       {alice, doc("h4", strings.Replace(fixtureSteps, `["make"]`, `["make","-k"]`, 1))},
		"extra step":         {alice, doc("h5", strings.Replace(fixtureSteps, `]}]`, `]},{"tool":"make","args":["x"]}]`, 1))},
		"other profile":      {alice, []byte(`{"id":"h6","isolation":{"profile":2,"inference_endpoint":"main"},"steps":` + fixtureSteps + `}`)},
	} {
		if _, err := be.svc.SubmitIsolatedFixture(c.ctx, c.raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	id, err := be.svc.SubmitIsolatedFixture(alice, doc("h7", fixtureSteps))
	if err != nil || id != "h7" {
		t.Fatalf("verbatim fixture: %q %v", id, err)
	}
	if _, err := be.store.GetJob(context.Background(), "h7"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("isolated job visible as an ordinary job: %v", err)
	}
	if !be.svc.HasIsolatedJob(context.Background(), "h7") {
		t.Error("isolated head job not stored")
	}
}
