// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"time"
)

// Statuses of a drive credential (workfort.nexus.v1.DriveCredentialStatus,
// without the DRIVE_CREDENTIAL_STATUS_ prefix).
const (
	DriveCredentialPending        = "PENDING"
	DriveCredentialEnrolled       = "ENROLLED"
	DriveCredentialUnknownOutcome = "UNKNOWN_OUTCOME"
	DriveCredentialFailed         = "FAILED"
	DriveCredentialRetired        = "RETIRED"
)

// Errors of drive credentials.
var (
	// ErrCredentialFenced: the issuer could not say whether it signed; the
	// credential is fenced and no reissue is attempted.
	ErrCredentialFenced = errors.New("credential outcome unknown; reissue fenced")
	// ErrIssuerUnavailable: this node can't enroll drive credentials.
	ErrIssuerUnavailable = errors.New("csr issuer unavailable")
)

// CSRIssuerCapability is workfort.nexus.v1.CsrIssuerCapability: whether
// this node can enroll drive credentials.
type CSRIssuerCapability struct {
	Available         bool   `json:"available"`
	NodeID            string `json:"node_id,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

// DriveCredential is the stored, non-secret state of a credential on a drive.
// It never holds a key, a token, or a certificate body.
type DriveCredential struct {
	DriveID      string
	EnrollmentID string
	NodeID       string
	PrincipalID  string
	// IdempotencyKey of the enroll call that created the record.
	IdempotencyKey string
	// RequestHash covers the enroll request without its key and token.
	RequestHash    string
	Status         string
	CSRFingerprint string
	// CSRPEM is the public signing request, kept so a recovery sends the very
	// same request. It contains no secret.
	CSRPEM        string
	CertSerial    string
	CertSHA256    string
	NotBefore     time.Time
	NotAfter      time.Time
	LastRenewedAt time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Active reports whether the credential still sits on, or may still land on,
// its drive: anything but retired or failed.
func (c *DriveCredential) Active() bool {
	return c.Status != DriveCredentialRetired && c.Status != DriveCredentialFailed
}

// DriveCredentialStore keeps drive credential records.
type DriveCredentialStore interface {
	// CreateDriveCredential inserts c. When (DriveID, EnrollmentID) exists it
	// returns the stored record and inserts nothing.
	CreateDriveCredential(ctx context.Context, c *DriveCredential) (existing *DriveCredential, err error)
	// GetDriveCredential returns one record, or ErrNotFound.
	GetDriveCredential(ctx context.Context, driveID, enrollmentID string) (*DriveCredential, error)
	// UpdateDriveCredential replaces the mutable fields (status, csr, cert
	// metadata, times) of an existing record.
	UpdateDriveCredential(ctx context.Context, c *DriveCredential) error
	// ListDriveCredentials returns the records of a drive ("" for all).
	ListDriveCredentials(ctx context.Context, driveID string) ([]*DriveCredential, error)
}
