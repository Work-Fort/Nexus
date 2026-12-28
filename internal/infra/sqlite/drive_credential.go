// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

var _ domain.DriveCredentialStore = (*Store)(nil)

const driveCredentialCols = `drive_id, enrollment_id, node_id, principal_id, idempotency_key, request_hash,
	status, csr_fingerprint, csr_pem, cert_serial, cert_sha256, not_before, not_after, last_renewed_at,
	created_at, updated_at, issuer_profile`

// driveCredentialTime stores a zero time as the empty string.
func driveCredentialTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeFormat)
}

func scanDriveCredential(row interface{ Scan(...any) error }) (*domain.DriveCredential, error) {
	var c domain.DriveCredential
	var notBefore, notAfter, renewed, created, updated string
	if err := row.Scan(&c.DriveID, &c.EnrollmentID, &c.NodeID, &c.PrincipalID, &c.IdempotencyKey, &c.RequestHash,
		&c.Status, &c.CSRFingerprint, &c.CSRPEM, &c.CertSerial, &c.CertSHA256, &notBefore, &notAfter, &renewed,
		&created, &updated, &c.IssuerProfile); err != nil {
		return nil, err
	}
	// An empty string fails to parse and leaves the zero time.
	c.NotBefore, _ = time.Parse(timeFormat, notBefore)
	c.NotAfter, _ = time.Parse(timeFormat, notAfter)
	c.LastRenewedAt, _ = time.Parse(timeFormat, renewed)
	c.CreatedAt, _ = time.Parse(timeFormat, created)
	c.UpdatedAt, _ = time.Parse(timeFormat, updated)
	return &c, nil
}

// CreateDriveCredential inserts c, or returns the record already stored for
// its drive and enrollment.
func (s *Store) CreateDriveCredential(ctx context.Context, c *domain.DriveCredential) (*domain.DriveCredential, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO drive_credentials (`+driveCredentialCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		c.DriveID, c.EnrollmentID, c.NodeID, c.PrincipalID, c.IdempotencyKey, c.RequestHash,
		c.Status, c.CSRFingerprint, c.CSRPEM, c.CertSerial, c.CertSHA256, driveCredentialTime(c.NotBefore),
		driveCredentialTime(c.NotAfter), driveCredentialTime(c.LastRenewedAt),
		driveCredentialTime(c.CreatedAt), driveCredentialTime(c.UpdatedAt), c.IssuerProfile)
	if err != nil {
		return nil, fmt.Errorf("create drive credential: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil, nil
	}
	return s.GetDriveCredential(ctx, c.DriveID, c.EnrollmentID)
}

// GetDriveCredential returns one record.
func (s *Store) GetDriveCredential(ctx context.Context, driveID, enrollmentID string) (*domain.DriveCredential, error) {
	c, err := scanDriveCredential(s.db.QueryRowContext(ctx, `SELECT `+driveCredentialCols+` FROM drive_credentials
		WHERE drive_id = ? AND enrollment_id = ?`, driveID, enrollmentID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("drive credential %s/%s: %w", driveID, enrollmentID, domain.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("get drive credential: %w", err)
	}
	return c, nil
}

// UpdateDriveCredential replaces the mutable fields of a record.
func (s *Store) UpdateDriveCredential(ctx context.Context, c *domain.DriveCredential) error {
	res, err := s.db.ExecContext(ctx, `UPDATE drive_credentials SET status = ?, csr_fingerprint = ?, csr_pem = ?,
		cert_serial = ?, cert_sha256 = ?, not_before = ?, not_after = ?, last_renewed_at = ?, updated_at = ?
		WHERE drive_id = ? AND enrollment_id = ?`,
		c.Status, c.CSRFingerprint, c.CSRPEM, c.CertSerial, c.CertSHA256, driveCredentialTime(c.NotBefore),
		driveCredentialTime(c.NotAfter), driveCredentialTime(c.LastRenewedAt), driveCredentialTime(c.UpdatedAt),
		c.DriveID, c.EnrollmentID)
	if err != nil {
		return fmt.Errorf("update drive credential: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update drive credential: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("drive credential %s/%s: %w", c.DriveID, c.EnrollmentID, domain.ErrNotFound)
	}
	return nil
}

// ListDriveCredentials returns the records of a drive ("" for all).
func (s *Store) ListDriveCredentials(ctx context.Context, driveID string) ([]*domain.DriveCredential, error) {
	query := `SELECT ` + driveCredentialCols + ` FROM drive_credentials`
	var args []any
	if driveID != "" {
		query += ` WHERE drive_id = ?`
		args = append(args, driveID)
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY created_at, drive_id, enrollment_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("list drive credentials: %w", err)
	}
	defer rows.Close()
	var out []*domain.DriveCredential
	for rows.Next() {
		c, err := scanDriveCredential(rows)
		if err != nil {
			return nil, fmt.Errorf("scan drive credential: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
