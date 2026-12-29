package domain_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestQualifyingEvidence(t *testing.T) {
	dg := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	ev := func(attempt int64, step, gen, digest string, result int64) domain.IsolationEvidenceFacts {
		return domain.IsolationEvidenceFacts{JobID: "j", Attempt: attempt, Step: step, SandboxGeneration: gen,
			ResolvedImageDigest: digest, Result: result}
	}
	const passed, failed = 1, 2
	// Two attempts: the earlier one's evidence is kept for audit, never qualifies the retry.
	history := []domain.IsolationEvidenceFacts{ev(1, "build", "g1", dg("a"), passed), ev(2, "build", "g2", dg("b"), passed)}
	if e, err := domain.QualifyingEvidence(history, "j", 2, "build", ""); err != nil || e.SandboxGeneration != "g2" || e.ResolvedImageDigest != dg("b") {
		t.Errorf("retry qualified by %v %v", e, err)
	}
	if _, err := domain.QualifyingEvidence(history, "j", 3, "build", ""); err == nil {
		t.Error("an attempt without evidence qualified")
	}
	if _, err := domain.QualifyingEvidence(history, "other", 2, "build", ""); err == nil {
		t.Error("another job's evidence qualified")
	}
	// Two sandbox generations of one step: ambiguous unless the producing one is named.
	two := []domain.IsolationEvidenceFacts{ev(1, "build", "g1", dg("a"), passed), ev(1, "build", "g2", dg("b"), passed)}
	if _, err := domain.QualifyingEvidence(two, "j", 1, "build", ""); !errors.Is(err, domain.ErrAmbiguousSandboxGeneration) {
		t.Errorf("two generations: %v", err)
	}
	if e, err := domain.QualifyingEvidence(two, "j", 1, "build", "g2"); err != nil || e.ResolvedImageDigest != dg("b") {
		t.Errorf("named producing generation: %v %v", e, err)
	}
	if _, err := domain.QualifyingEvidence(two, "j", 1, "build", "g3"); err == nil {
		t.Error("an unknown producing generation qualified")
	}
	dup := []domain.IsolationEvidenceFacts{ev(1, "build", "g1", dg("a"), passed), ev(1, "build", "g1", dg("b"), passed)}
	if _, err := domain.QualifyingEvidence(dup, "j", 1, "build", "g1"); !errors.Is(err, domain.ErrAmbiguousSandboxGeneration) {
		t.Errorf("one generation, two entries: %v", err)
	}
	// A failed generation beside a passed one doesn't make it ambiguous; failed never qualifies.
	mixed := []domain.IsolationEvidenceFacts{ev(1, "build", "g1", dg("a"), failed), ev(1, "build", "g2", dg("b"), passed)}
	if e, err := domain.QualifyingEvidence(mixed, "j", 1, "build", ""); err != nil || e.SandboxGeneration != "g2" {
		t.Errorf("failed + passed: %v %v", e, err)
	}
	for name, d := range map[string]string{"missing": "", "tag": "app:latest", "upper": "sha256:" + strings.Repeat("A", 64)} {
		if _, err := domain.QualifyingEvidence([]domain.IsolationEvidenceFacts{ev(1, "build", "g1", d, passed)}, "j", 1, "build", ""); !errors.Is(err, domain.ErrImageDigestUnverified) {
			t.Errorf("%s digest qualified: %v", name, err)
		}
	}
	if _, err := domain.QualifyingEvidence([]domain.IsolationEvidenceFacts{ev(1, "build", "", dg("a"), passed)}, "j", 1, "build", ""); err == nil {
		t.Error("evidence without a generation qualified")
	}
}
