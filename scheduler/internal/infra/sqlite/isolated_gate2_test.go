package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func available(domain.IsolationReq) bool { return true }

// A cancel requested on a pending job wins over Gate 2: the job is cancelled, never claimed.
func TestIsolatedGate2CancelBeforeCheck(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	cr, err := s.CancelIsolated(ctx, b)
	if err != nil || cr.Outcome != domain.CancelRequested {
		t.Fatalf("cancel: %+v %v", cr, err)
	}
	if err := s.PreExecuteIsolated(ctx, b.MemberJobID, available); !errors.Is(err, domain.ErrIsolatedCancelled) {
		t.Fatalf("gate 2 after cancel: %v", err)
	}
	a := isoResolve(t, s, b, domain.ResolveAdmittedTerminal).Attempt
	if a.JobState != domain.JobCancelled.String() || a.FailedPreExecution || a.CleanupStatus != domain.CleanupVerified {
		t.Fatalf("cancelled record: %+v", a)
	}
	if err := s.PreExecuteIsolated(ctx, b.MemberJobID, available); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("gate 2 on a cancelled job: %v", err)
	}
}

// Simultaneous Gate 2 checks: exactly one caller claims the job; every other one is refused.
func TestIsolatedGate2SingleClaim(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, filepath.Join(t.TempDir(), "n.db"))
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	var mu sync.Mutex
	var wg sync.WaitGroup
	wins, refused := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.PreExecuteIsolated(ctx, b.MemberJobID, available)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, domain.ErrAlreadyFinished):
				refused++
			default:
				t.Errorf("gate 2: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || refused != 7 {
		t.Fatalf("wins %d, refused %d", wins, refused)
	}
	if st, err := s.IsolatedJobState(ctx, b.MemberJobID); err != nil || st != domain.JobRunning.String() {
		t.Fatalf("state %q %v", st, err)
	}
}

// A claimed job survives a restart claimed: Gate 2 never launches it again and resolve reports
// it active, so nothing is redispatched blindly.
func TestIsolatedGate2ClaimSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "n.db")
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	if err := s.PreExecuteIsolated(ctx, b.MemberJobID, available); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = openIsolated(t, path)
	if err := s.PreExecuteIsolated(ctx, b.MemberJobID, available); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("relaunch after restart: %v", err)
	}
	isoResolve(t, s, b, domain.ResolveAdmittedActive)
	isoAdmit(t, s, b, raw, domain.AdmitAlreadyAdmitted)
}

// Gate 2 is bound to an admitted attempt: a fenced id has no job to launch.
func TestIsolatedGate2NeedsAdmittedAttempt(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, _ := isoBinding(1)
	isoResolve(t, s, b, domain.ResolveFencedNeverAdmitted)
	if err := s.PreExecuteIsolated(ctx, b.MemberJobID, available); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("gate 2 on a fence: %v", err)
	}
}

// A completion needs a sink receipt on the member too; the head would never adopt one without.
func TestIsolatedDoneNeedsReceipt(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	sqlite.Claim(t, s, b.MemberJobID)
	if err := s.RecordIsolatedEvidence(ctx, b.MemberJobID, sqlite.EvidenceJSON(t, b.MemberJobID, sqlite.Passed), "", sqlite.Hypervisor); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolated(ctx, b.MemberJobID, "done", "", false, domain.CleanupVerified); err == nil {
		t.Fatal("finished done without a sink receipt")
	}
	if st, err := s.IsolatedJobState(ctx, b.MemberJobID); err != nil || st == domain.JobDone.String() {
		t.Fatalf("state %q %v", st, err)
	}
}

// A head's raw job is validated before it is stored: duplicate or aliased keys, keys an
// isolated job may not have, a null network and an isolation other than the bound one.
func TestIsolatedHeadRawValidated(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	iso := domain.IsolationReq{Profile: 1}
	for name, raw := range map[string]string{
		"duplicate id":      `{"id":"hj","id":"other","isolation":{"profile":1}}`,
		"duplicate nested":  `{"id":"hj","isolation":{"profile":1,"profile":2}}`,
		"aliased isolation": `{"id":"hj","isolation":{"profile":1,"required_vmm":"a","requiredVmm":"b"}}`,
		"null network":      `{"id":"hj","network":null,"isolation":{"profile":1}}`,
		"host network":      `{"id":"hj","network":"host","isolation":{"profile":1}}`,
		"volumes":           `{"id":"hj","volumes":[],"isolation":{"profile":1}}`,
		"other isolation":   `{"id":"hj","isolation":{"profile":2,"inference_endpoint":"http://x"}}`,
		"no isolation":      `{"id":"hj"}`,
		"not an object":     `[]`,
		"trailing value":    `{"id":"hj","isolation":{"profile":1}} {}`,
	} {
		err := s.CreateIsolatedHeadJob(ctx, "hj", []byte(raw), iso, domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, Version: 1})
		var ve *domain.ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := isoCount(t, s, "SELECT COUNT(*) FROM isolated_jobs"); n != 0 {
		t.Fatalf("%d invalid head jobs stored", n)
	}
	if _, err := domain.IsolatedMemberRaw([]byte(`{"id":"a","id":"b"}`), "iso-x.p1"); err == nil {
		t.Fatal("member raw rewrite hid a duplicate id")
	}
}
