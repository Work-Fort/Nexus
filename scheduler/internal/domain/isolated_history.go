package domain

import (
	"errors"
	"fmt"
	"strings"
)

// IsolatedHistoryEntry is one attempt of a head job's generation as the head recorded it: the
// binding it dispatched (written before the network call) and, once a conclusive answer arrived,
// the member's stored attempt. The head keeps every attempt of a generation across all members,
// so a fence on one member never resets what an earlier member reported.
type IsolatedHistoryEntry struct {
	Binding  IsolatedBinding        `json:"binding"`
	Outcome  string                 `json:"outcome,omitempty"` // last conclusive outcome name ("" while unresolved)
	Resolved *StoredIsolatedAttempt `json:"resolved,omitempty"`
}

// ErrIsolatedHistoryRegression: an update would move a recorded attempt backwards (fenced to
// admitted, admitted to fenced, terminal to live, between terminal states, or drop or change a
// terminal attempt's recorded facts).
var ErrIsolatedHistoryRegression = errors.New("isolated head: attempt history may not regress")

// IsolatedHistoryMonotonic reports whether next may replace prev as the recorded resolution of
// one attempt. History only moves forward: no resolution is ever dropped, a fenced record never
// becomes admitted (and vice versa), and a terminal record is frozen except that cleanup may move
// to verified. The only change allowed on a terminal record is CleanupStatus becoming verified.
func IsolatedHistoryMonotonic(prev, next *StoredIsolatedAttempt) error {
	if prev == nil {
		return nil
	}
	if next == nil {
		return fmt.Errorf("%w: attempt %d: resolution dropped", ErrIsolatedHistoryRegression, prev.Binding.Attempt)
	}
	if !prev.Binding.Equal(next.Binding) {
		return fmt.Errorf("%w: attempt %d: binding changed", ErrIsolatedHistoryRegression, prev.Binding.Attempt)
	}
	if prev.Status != next.Status {
		return fmt.Errorf("%w: attempt %d: status %s -> %s", ErrIsolatedHistoryRegression, prev.Binding.Attempt, prev.Status, next.Status)
	}
	if prev.Status != IsolatedAdmitted {
		if *prev != *next {
			return fmt.Errorf("%w: attempt %d: fenced record changed", ErrIsolatedHistoryRegression, prev.Binding.Attempt)
		}
		return nil
	}
	ps, ns := strings.ToLower(prev.JobState), strings.ToLower(next.JobState)
	if !IsolatedStateTerminal(ps) {
		return nil // a live attempt may advance to anything admitted
	}
	if ns != ps {
		return fmt.Errorf("%w: attempt %d: terminal state %q -> %q", ErrIsolatedHistoryRegression, prev.Binding.Attempt, prev.JobState, next.JobState)
	}
	if prev.CleanupStatus != next.CleanupStatus && !(prev.CleanupStatus != CleanupVerified && next.CleanupStatus == CleanupVerified) {
		return fmt.Errorf("%w: attempt %d: cleanup %q -> %q", ErrIsolatedHistoryRegression, prev.Binding.Attempt, prev.CleanupStatus, next.CleanupStatus)
	}
	if prev.ErrorCode != next.ErrorCode || prev.FailedPreExecution != next.FailedPreExecution || prev.SinkReceipt != next.SinkReceipt ||
		prev.IsolationEvidence != next.IsolationEvidence || prev.VerifiedHypervisor != next.VerifiedHypervisor {
		return fmt.Errorf("%w: attempt %d: terminal facts changed", ErrIsolatedHistoryRegression, prev.Binding.Attempt)
	}
	return nil
}

// IsolatedHistoryEntryMonotonic applies IsolatedHistoryMonotonic to two history entries of the
// same attempt: an entry that was resolved can never go back to unresolved.
func IsolatedHistoryEntryMonotonic(prev, next IsolatedHistoryEntry) error {
	if !prev.Binding.Equal(next.Binding) {
		return fmt.Errorf("%w: attempt %d: binding changed", ErrIsolatedHistoryRegression, prev.Binding.Attempt)
	}
	return IsolatedHistoryMonotonic(prev.Resolved, next.Resolved)
}
