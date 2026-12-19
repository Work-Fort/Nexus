// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var _ domain.PolicyStore = (*Store)(nil)

const policyColumns = `revision, raw_policy, sha256, updated_by, comment, created_at`

func scanPolicyRevision(sc interface{ Scan(...any) error }) (domain.PolicyRevision, error) {
	var rev domain.PolicyRevision
	var created string
	if err := sc.Scan(&rev.Revision, &rev.RawPolicy, &rev.SHA256, &rev.UpdatedBy, &rev.Comment, &created); err != nil {
		return domain.PolicyRevision{}, err
	}
	rev.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return rev, nil
}

// GetActivePolicy returns the newest policy revision.
func (s *Store) GetActivePolicy(ctx context.Context) (domain.PolicyRevision, error) {
	rev, err := scanPolicyRevision(s.db.QueryRowContext(ctx,
		`SELECT `+policyColumns+` FROM policy_revisions ORDER BY revision DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.PolicyRevision{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.PolicyRevision{}, fmt.Errorf("get active policy: %w", err)
	}
	return rev, nil
}

// PutPolicyRevision appends rev in one transaction, checking expected against the newest revision.
func (s *Store) PutPolicyRevision(ctx context.Context, rev domain.PolicyRevision, expected *int64) (domain.PolicyRevision, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.PolicyRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var latest int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision), 0) FROM policy_revisions`).Scan(&latest); err != nil {
		return domain.PolicyRevision{}, fmt.Errorf("read latest policy revision: %w", err)
	}
	if expected != nil && *expected != latest {
		return domain.PolicyRevision{}, fmt.Errorf("active revision is %d, expected %d: %w", latest, *expected, domain.ErrPolicyConflict)
	}
	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = time.Now().UTC()
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO policy_revisions (raw_policy, sha256, updated_by, comment, created_at) VALUES (?, ?, ?, ?, ?)`,
		rev.RawPolicy, rev.SHA256, rev.UpdatedBy, rev.Comment, rev.CreatedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return domain.PolicyRevision{}, fmt.Errorf("insert policy revision: %w", err)
	}
	if rev.Revision, err = res.LastInsertId(); err != nil {
		return domain.PolicyRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.PolicyRevision{}, err
	}
	return rev, nil
}

// ListPolicyRevisions returns revision metadata newest first.
func (s *Store) ListPolicyRevisions(ctx context.Context) ([]domain.PolicyRevision, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT revision, '', sha256, updated_by, comment, created_at FROM policy_revisions ORDER BY revision DESC`)
	if err != nil {
		return nil, fmt.Errorf("list policy revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []domain.PolicyRevision{}
	for rows.Next() {
		rev, err := scanPolicyRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	return out, rows.Err()
}

// GetPolicyRevision returns one revision including its raw policy.
func (s *Store) GetPolicyRevision(ctx context.Context, revision int64) (domain.PolicyRevision, error) {
	rev, err := scanPolicyRevision(s.db.QueryRowContext(ctx,
		`SELECT `+policyColumns+` FROM policy_revisions WHERE revision = ?`, revision))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.PolicyRevision{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.PolicyRevision{}, fmt.Errorf("get policy revision %d: %w", revision, err)
	}
	return rev, nil
}
