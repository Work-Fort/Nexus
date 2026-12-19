// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

// ErrPolicyConflict reports an optimistic-concurrency failure: the active policy revision is not
// the revision the caller expected to replace.
var ErrPolicyConflict = errors.New("policy revision conflict")

// PolicyRevision is one immutable revision of the runtime authorization policy (HuJSON). The
// active policy is the revision with the highest number.
type PolicyRevision struct {
	Revision  int64     `json:"revision"`
	RawPolicy string    `json:"raw_policy,omitempty"`
	SHA256    string    `json:"sha256"`
	UpdatedBy string    `json:"updated_by"`
	Comment   string    `json:"comment"`
	CreatedAt time.Time `json:"created_at"`
}

// PolicyStore persists runtime authorization policy revisions.
type PolicyStore interface {
	// GetActivePolicy returns the newest revision, or ErrNotFound when none is stored.
	GetActivePolicy(ctx context.Context) (PolicyRevision, error)
	// PutPolicyRevision appends rev as the next revision and returns it with its number set.
	// When expected is not nil, the newest stored revision must equal *expected (0 = none
	// stored yet), else ErrPolicyConflict is returned and nothing is written.
	PutPolicyRevision(ctx context.Context, rev PolicyRevision, expected *int64) (PolicyRevision, error)
	// ListPolicyRevisions returns revisions newest first, without RawPolicy.
	ListPolicyRevisions(ctx context.Context) ([]PolicyRevision, error)
	// GetPolicyRevision returns one revision including RawPolicy, or ErrNotFound.
	GetPolicyRevision(ctx context.Context, revision int64) (PolicyRevision, error)
}
