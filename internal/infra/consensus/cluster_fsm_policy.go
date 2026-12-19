// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrPolicyRevisionConflict reports that an OpSetPolicy command named an expected revision that
// is no longer the active one; the command is not applied.
var ErrPolicyRevisionConflict = errors.New("policy revision conflict")

// ClusterPolicyRevision is one replicated, immutable runtime authorization policy revision.
// The active policy is the revision with the highest number.
type ClusterPolicyRevision struct {
	Revision  int64  `json:"revision"`
	RawPolicy string `json:"raw_policy,omitempty"`
	SHA256    string `json:"sha256"`
	UpdatedBy string `json:"updated_by"`
	Comment   string `json:"comment"`
	CreatedAt string `json:"created_at"`
}

// SetPolicyPayload is the OpSetPolicy command payload. The FSM assigns Revision (the newest
// stored revision + 1) deterministically. When ExpectedRevision is set and differs from the newest
// stored revision (0 = none), the command is rejected without changing state.
type SetPolicyPayload struct {
	RawPolicy        string `json:"raw_policy"`
	SHA256           string `json:"sha256"`
	UpdatedBy        string `json:"updated_by"`
	Comment          string `json:"comment"`
	CreatedAt        string `json:"created_at"`
	ExpectedRevision *int64 `json:"expected_revision,omitempty"`
}

// PolicyObserver is told about the active policy revision whenever OpSetPolicy applies or a
// snapshot restores (ok is false when the restored state holds no policy). It runs after the
// FSM lock is released, so it may read the FSM.
type PolicyObserver func(rev ClusterPolicyRevision, ok bool)

// SetPolicyObserver registers fn as the policy observer (nil removes it).
func (f *ClusterFSM) SetPolicyObserver(fn PolicyObserver) {
	f.observerMu.Lock()
	f.policyObserver = fn
	f.observerMu.Unlock()
}

func (f *ClusterFSM) notifyPolicy(rev ClusterPolicyRevision, ok bool) {
	f.observerMu.RLock()
	fn := f.policyObserver
	f.observerMu.RUnlock()
	if fn != nil {
		fn(rev, ok)
	}
}

func (f *ClusterFSM) applySetPolicy(payload json.RawMessage) (ClusterPolicyRevision, error) {
	var p SetPolicyPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return ClusterPolicyRevision{}, fmt.Errorf("decode policy payload: %w", err)
	}
	if p.RawPolicy == "" {
		return ClusterPolicyRevision{}, errors.New("policy payload has no raw_policy")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tx, err := f.db.Begin()
	if err != nil {
		return ClusterPolicyRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var latest int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(revision), 0) FROM cluster_policy_revisions`).Scan(&latest); err != nil {
		return ClusterPolicyRevision{}, err
	}
	if p.ExpectedRevision != nil && *p.ExpectedRevision != latest {
		return ClusterPolicyRevision{}, fmt.Errorf("active revision is %d, expected %d: %w", latest, *p.ExpectedRevision, ErrPolicyRevisionConflict)
	}
	rev := ClusterPolicyRevision{
		Revision:  latest + 1,
		RawPolicy: p.RawPolicy,
		SHA256:    p.SHA256,
		UpdatedBy: p.UpdatedBy,
		Comment:   p.Comment,
		CreatedAt: p.CreatedAt,
	}
	if _, err := tx.Exec(
		`INSERT INTO cluster_policy_revisions(revision, raw_policy, sha256, updated_by, comment, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		rev.Revision, rev.RawPolicy, rev.SHA256, rev.UpdatedBy, rev.Comment, rev.CreatedAt,
	); err != nil {
		return ClusterPolicyRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return ClusterPolicyRevision{}, err
	}
	return rev, nil
}

const clusterPolicyColumns = `revision, raw_policy, sha256, updated_by, comment, created_at`

func scanClusterPolicy(sc interface{ Scan(...any) error }) (ClusterPolicyRevision, error) {
	var rec ClusterPolicyRevision
	err := sc.Scan(&rec.Revision, &rec.RawPolicy, &rec.SHA256, &rec.UpdatedBy, &rec.Comment, &rec.CreatedAt)
	return rec, err
}

// ActivePolicy returns the newest replicated policy revision (ok false when none is stored).
func (f *ClusterFSM) ActivePolicy() (ClusterPolicyRevision, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, err := scanClusterPolicy(f.db.QueryRow(
		`SELECT ` + clusterPolicyColumns + ` FROM cluster_policy_revisions ORDER BY revision DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterPolicyRevision{}, false, nil
	}
	if err != nil {
		return ClusterPolicyRevision{}, false, err
	}
	return rec, true, nil
}

// PolicyRevision returns one replicated policy revision including its raw policy.
func (f *ClusterFSM) PolicyRevision(revision int64) (ClusterPolicyRevision, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, err := scanClusterPolicy(f.db.QueryRow(
		`SELECT `+clusterPolicyColumns+` FROM cluster_policy_revisions WHERE revision = ?`, revision))
	if errors.Is(err, sql.ErrNoRows) {
		return ClusterPolicyRevision{}, false, nil
	}
	if err != nil {
		return ClusterPolicyRevision{}, false, err
	}
	return rec, true, nil
}

// ListPolicyRevisions returns replicated policy revisions newest first, without raw policies.
func (f *ClusterFSM) ListPolicyRevisions() ([]ClusterPolicyRevision, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.policyRevisionsLocked(false)
}

// policyRevisionsLocked lists revisions; withRaw includes the raw policy and sorts ascending (for
// deterministic snapshots), otherwise newest first without it.
func (f *ClusterFSM) policyRevisionsLocked(withRaw bool) ([]ClusterPolicyRevision, error) {
	q := `SELECT revision, '', sha256, updated_by, comment, created_at FROM cluster_policy_revisions ORDER BY revision DESC`
	if withRaw {
		q = `SELECT ` + clusterPolicyColumns + ` FROM cluster_policy_revisions ORDER BY revision ASC`
	}
	rows, err := f.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ClusterPolicyRevision
	for rows.Next() {
		rec, err := scanClusterPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
