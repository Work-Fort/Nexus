package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestParseIsolationReqEnums(t *testing.T) {
	ok := map[string]domain.IsolationReq{
		`{"profile":"ISOLATION_PROFILE_KATA_OFFLINE"}`: {Profile: 1},
		`{"profile":1}`: {Profile: 1},
		`{"profile":"ISOLATION_PROFILE_KATA_INFERENCE","inferenceEndpoint":"e"}`: {Profile: 2, InferenceEndpoint: "e"},
		`{"profile":2,"inference_endpoint":"e","required_vmm":"qemu"}`:           {Profile: 2, InferenceEndpoint: "e", RequiredVMM: "qemu"},
	}
	for in, want := range ok {
		got, err := domain.ParseIsolationReq(json.RawMessage(in))
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{`{"profile":0}`, `{"profile":99}`, `{"profile":"ISOLATION_PROFILE_UNSPECIFIED"}`,
		`{"profile":"NOPE"}`, `{"profile":1,"inference_endpoint":"e"}`, `{"profile":2}`, `{"profile":1,"x":1}`, `[]`} {
		if _, err := domain.ParseIsolationReq(json.RawMessage(in)); err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
}

func reworkBinding(raw func(id string) string) (domain.IsolatedBinding, []byte) {
	b := domain.IsolatedBinding{Head: "h", HeadJob: "j", HeadGeneration: 1, Member: "m", Attempt: 1,
		Isolation: domain.IsolationReq{Profile: 1}}
	b.MemberJobID = domain.IsolatedMemberJobID(b.Head, b.HeadJob, 1, 1)
	r := []byte(raw(b.MemberJobID))
	b.JobDigest = domain.JobDigest(r)
	return b, r
}

func TestValidateIsolatedBindingStrict(t *testing.T) {
	b, raw := reworkBinding(func(id string) string {
		return `{"id":"` + id + `","isolation":{"profile":"ISOLATION_PROFILE_KATA_OFFLINE"}}`
	})
	if err := domain.ValidateIsolatedBinding(b, raw, "m"); err != nil {
		t.Fatalf("enum name: %v", err)
	}
	for _, extra := range []string{`"device_classes":["gpu"]`, `"remote_devices":[]`, `"lease":{}`, `"build":{}`, `"unknown_key":1`} {
		b, raw := reworkBinding(func(id string) string { return `{"id":"` + id + `","isolation":{"profile":1},` + extra + `}` })
		if err := domain.ValidateIsolatedBinding(b, raw, "m"); err == nil {
			t.Errorf("%s accepted", extra)
		}
	}
	bad := b
	bad.JobDigest = "sha256:xyz"
	if domain.ValidateIsolatedBindingShape(bad) == nil {
		t.Error("bad digest accepted")
	}
	bad = b
	bad.Isolation.Profile = 0
	if domain.ValidateIsolatedBindingShape(bad) == nil {
		t.Error("profile 0 accepted")
	}
}

func TestReplacementAllowedRework(t *testing.T) {
	b, _ := reworkBinding(func(id string) string { return "{}" })
	fence := &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}
	fenced := string(domain.ResolveFencedNeverAdmitted)
	if !domain.ReplacementAllowed(fenced, fence, nil, true, false) {
		t.Fatal("clean fence refused")
	}
	if domain.ReplacementAllowed(fenced, fence, nil, true, true) {
		t.Fatal("operator cancel must block even after a fence")
	}
	if domain.ReplacementAllowed(fenced, fence, nil, false, false) {
		t.Fatal("no retries left must block")
	}
	bogus := *fence
	bogus.SinkReceipt = "{}"
	if domain.ReplacementAllowed(fenced, &bogus, nil, true, false) {
		t.Fatal("fence with an admitted-only field accepted")
	}
	term := string(domain.ResolveAdmittedTerminal)
	cancelled := &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "cancelled",
		CleanupStatus: domain.CleanupVerified, FailedPreExecution: false, ReplaySafe: true}
	if domain.ReplacementAllowed(term, cancelled, nil, true, false) {
		t.Fatal("member-cancelled attempt retried")
	}
	failed := &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "failed", CleanupStatus: domain.CleanupVerified}
	if domain.ReplacementAllowed(term, failed, nil, true, false) {
		t.Fatal("side effects not excluded")
	}
	if domain.ReplacementAllowed(fenced, fence, []domain.StoredIsolatedAttempt{*cancelled}, true, false) {
		t.Fatal("cancelled prior attempt must block replacement")
	}
	pre := *failed
	pre.FailedPreExecution, pre.SinkReceipt = true, "{}"
	if domain.ReplacementAllowed(term, &pre, nil, true, false) {
		t.Fatal("pre-execution failure with a sink receipt accepted")
	}
}

func TestApplyResolutionMismatchKeepsUncertainty(t *testing.T) {
	b, _ := reworkBinding(func(id string) string { return "{}" })
	in := domain.IsolatedHeadIntent{HeadJob: b.HeadJob, HeadGeneration: 1, Attempt: 1, Uncertain: true, RetriesLeft: 2, Binding: &b}
	a := &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}
	for _, o := range []string{string(domain.ResolveMismatch), string(domain.AdmitConflictMismatch), "BOGUS"} {
		out, ok := domain.ApplyIsolatedResolution(in, domain.AnswerConclusive, o, a, nil)
		if ok || !out.Uncertain {
			t.Errorf("%s cleared uncertainty or allowed replacement", o)
		}
	}
	// FENCED outcome with an admitted record contradicts itself
	adm := &domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedAdmitted, JobState: "running"}
	if out, _ := domain.ApplyIsolatedResolution(in, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted), adm, nil); !out.Uncertain {
		t.Error("contradictory fence cleared uncertainty")
	}
	// an other_attempts entry from another head job fails closed
	other := domain.StoredIsolatedAttempt{Binding: b, Status: domain.IsolatedFencedNeverAdmitted}
	other.Binding.HeadJob = "x"
	if out, _ := domain.ApplyIsolatedResolution(in, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted), a, []domain.StoredIsolatedAttempt{other}); !out.Uncertain {
		t.Error("foreign other_attempts entry accepted")
	}
	if out, ok := domain.ApplyIsolatedResolution(in, domain.AnswerConclusive, string(domain.ResolveFencedNeverAdmitted), a, nil); out.Uncertain || !ok {
		t.Error("clean fence not applied")
	}
}
