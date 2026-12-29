package domain

import (
	"errors"
	"fmt"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// ErrImageDigestUnverified: the platform-specific OCI manifest digest a sandbox was started from
// could not be verified, so the attempt cannot qualify.
var ErrImageDigestUnverified = rootdomain.ErrImageDigestUnverified

// ErrAmbiguousSandboxGeneration: two sandbox generations of one step carry passed evidence and
// nothing binds the output to one of them, so certification fails.
var ErrAmbiguousSandboxGeneration = errors.New("isolated sandbox: ambiguous sandbox generation")

// ValidOCIDigest reports whether d is "sha256:" followed by 64 lowercase hex digits.
func ValidOCIDigest(d string) bool { return rootdomain.ValidOCIDigest(d) }

// QualifyingEvidence returns the one passed evidence entry that may qualify the output of step
// in attempt: entries of other attempts are kept for audit and never qualify. When producing is
// set it names the sandbox generation that produced the output and only that entry qualifies.
// When it is empty and passed evidence of two generations of the step exist, certification
// fails with ErrAmbiguousSandboxGeneration. No passed entry: ErrImageDigestUnverified or an error.
func QualifyingEvidence(evs []IsolationEvidenceFacts, jobID string, attempt int64, step, producing string) (IsolationEvidenceFacts, error) {
	var found []IsolationEvidenceFacts
	gens := map[string]bool{}
	for _, e := range evs {
		if e.JobID != jobID || e.Attempt != attempt || e.Step != step || e.Result != isoResultPassed {
			continue
		}
		gens[e.SandboxGeneration] = true
		if producing == "" || e.SandboxGeneration == producing {
			found = append(found, e)
		}
	}
	switch {
	case producing == "" && len(gens) > 1:
		return IsolationEvidenceFacts{}, fmt.Errorf("%w: step %q of attempt %d has %d sandbox generations", ErrAmbiguousSandboxGeneration, step, attempt, len(gens))
	case len(found) == 0:
		return IsolationEvidenceFacts{}, fmt.Errorf("no passed isolation evidence for step %q of attempt %d", step, attempt)
	case len(found) > 1:
		return IsolationEvidenceFacts{}, fmt.Errorf("%w: generation %q of step %q has %d evidence entries", ErrAmbiguousSandboxGeneration, found[0].SandboxGeneration, step, len(found))
	}
	e := found[0]
	if e.SandboxGeneration == "" {
		return IsolationEvidenceFacts{}, fmt.Errorf("%w: no sandbox generation", ErrAmbiguousSandboxGeneration)
	}
	if !ValidOCIDigest(e.ResolvedImageDigest) {
		return IsolationEvidenceFacts{}, fmt.Errorf("%w: evidence carries %q", ErrImageDigestUnverified, e.ResolvedImageDigest)
	}
	return e, nil
}
