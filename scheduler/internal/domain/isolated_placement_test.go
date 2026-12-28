package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestIsolatedMemberJobIDBoundedAndScoped(t *testing.T) {
	headJob := strings.Repeat("j", 48)
	if !domain.ValidID(headJob) {
		t.Fatal("48-char head job id should be valid")
	}
	id := domain.IsolatedMemberJobID("head-a", headJob, 1, 1)
	for _, got := range []string{id, domain.IsolatedMemberJobID("head-a", headJob, 1<<63, 1<<32-1)} {
		if len(got) > 48 || !domain.ValidID(got) {
			t.Errorf("member job id %q (len %d) is not a bounded valid id", got, len(got))
		}
	}
	if id != domain.IsolatedMemberJobID("head-a", headJob, 1, 1) {
		t.Error("id is not deterministic")
	}
	for name, other := range map[string]string{
		"head":       domain.IsolatedMemberJobID("head-b", headJob, 1, 1),
		"generation": domain.IsolatedMemberJobID("head-a", headJob, 2, 1),
		"attempt":    domain.IsolatedMemberJobID("head-a", headJob, 1, 2),
	} {
		if other == id {
			t.Errorf("a different %s gave the same id %q", name, id)
		}
	}
}

func isolatedBinding(raw func(id string) string) (domain.IsolatedBinding, []byte) {
	b := domain.IsolatedBinding{Head: "head-a", HeadJob: "job1", HeadGeneration: 1, Member: "member-b", Attempt: 1,
		Isolation: domain.IsolationReq{Profile: 1}}
	b.MemberJobID = domain.IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt)
	doc := []byte(raw(b.MemberJobID))
	b.JobDigest = domain.JobDigest(doc)
	return b, doc
}

func TestValidateIsolatedBinding(t *testing.T) {
	good := func(id string) string { return `{"id":"` + id + `","isolation":{"profile":1}}` }
	with := func(extra string) func(string) string {
		return func(id string) string { return `{"id":"` + id + `","isolation":{"profile":1},` + extra + `}` }
	}
	for _, tc := range []struct {
		name string
		raw  func(string) string
		edit func(*domain.IsolatedBinding)
		want string // a substring of the problem; "" means accepted
	}{
		{name: "accepted", raw: good},
		{name: "network none", raw: with(`"network":"none"`)},
		{name: "wrong member", raw: good, edit: func(b *domain.IsolatedBinding) { b.Member = "other" }, want: "binding.member"},
		{name: "wrong digest", raw: good, edit: func(b *domain.IsolatedBinding) { b.JobDigest = domain.JobDigest([]byte("x")) }, want: "job_digest"},
		{name: "raw id", raw: func(string) string { return `{"id":"other","isolation":{"profile":1}}` }, want: "raw_job.id"},
		{name: "host_shares", raw: with(`"host_shares":[]`), want: "raw_job.host_shares"},
		{name: "network host", raw: with(`"network":"host"`), want: "raw_job.network"},
		{name: "network null", raw: with(`"network":null`), want: "raw_job.network"},
		{name: "network number", raw: with(`"network":0`), want: "raw_job.network"},
		{name: "isolation mismatch", raw: good, edit: func(b *domain.IsolatedBinding) { b.Isolation.Profile = 2 }, want: "raw_job.isolation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, raw := isolatedBinding(tc.raw)
			if tc.edit != nil {
				tc.edit(&b)
			}
			err := domain.ValidateIsolatedBinding(b, raw, "member-b")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			var ve *domain.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("want a ValidationError, got %v", err)
			}
			if got := strings.Join(ve.Problems, "; "); !strings.Contains(got, tc.want) {
				t.Errorf("problems %q lack %q", got, tc.want)
			}
		})
	}
}

func TestRawJobHasIsolation(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"isolation":{"profile":1}}`: true,
		`{"isolation":null}`:          true,
		`{"id":"j1"}`:                 false,
		`{"x":{"isolation":1}}`:       false,
		`not json`:                    false,
	} {
		if got := domain.RawJobHasIsolation([]byte(raw)); got != want {
			t.Errorf("RawJobHasIsolation(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestIsolatedReplacementAllowed(t *testing.T) {
	terminal := string(domain.ResolveAdmittedTerminal)
	verified := domain.StoredIsolatedAttempt{Status: domain.IsolatedAdmitted, JobState: "failed", CleanupStatus: domain.CleanupVerified,
		ErrorCode: domain.CodeIsolationUnavailable}
	pre, safe, unknown, otherCode := verified, verified, verified, verified
	otherCode.FailedPreExecution, otherCode.ErrorCode = true, "exit_nonzero"
	pre.FailedPreExecution = true
	safe.ReplaySafe = true
	unknown.CleanupStatus, unknown.FailedPreExecution, unknown.ReplaySafe = domain.CleanupUnknown, true, true
	for _, tc := range []struct {
		name            string
		a               domain.StoredIsolatedAttempt
		retries, cancel bool
		want            bool
	}{
		{"verified cleanup alone", verified, true, false, false},
		{"failed pre-execution", pre, true, false, true},
		{"replay safe", safe, true, false, true},
		{"cancel requested", pre, true, true, false},
		{"no retries", pre, false, false, false},
		{"cleanup unknown", unknown, true, false, false},
		{"error code the head does not retry", otherCode, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := domain.ReplacementAllowed(terminal, &tc.a, nil, tc.retries, tc.cancel); got != tc.want {
				t.Errorf("ReplacementAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}
