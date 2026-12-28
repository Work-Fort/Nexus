package domain

// IsolatedHistoryEntry is one attempt of a head job's generation as the head recorded it: the
// binding it dispatched (written before the network call) and, once a conclusive answer arrived,
// the member's stored attempt. The head keeps every attempt of a generation across all members,
// so a fence on one member never resets what an earlier member reported.
type IsolatedHistoryEntry struct {
	Binding  IsolatedBinding        `json:"binding"`
	Outcome  string                 `json:"outcome,omitempty"` // last conclusive outcome name ("" while unresolved)
	Resolved *StoredIsolatedAttempt `json:"resolved,omitempty"`
}
