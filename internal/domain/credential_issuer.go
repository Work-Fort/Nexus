// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"time"
)

// ErrIssuerDenied is the issuer definitely refusing a call. Any other issuer
// error means the outcome of the call is not known (a lost reply).
var ErrIssuerDenied = fmt.Errorf("issuer refused: %w", ErrForbidden)

// CredentialSignRequest asks the issuer to sign a drive credential's first
// certificate. EnrollmentToken is SECRET and empty when a lost reply is
// recovered.
type CredentialSignRequest struct {
	EnrollmentToken string
	EnrollmentID    string
	NodeID          string
	PrincipalID     string
	DriveID         string
	CSRPEM          string
	CSRFingerprint  string
}

// CredentialRenewRequest asks the issuer for a new certificate for an
// enrolled drive credential.
type CredentialRenewRequest struct {
	EnrollmentID      string
	NodeID            string
	PrincipalID       string
	DriveID           string
	CSRPEM            string
	CSRFingerprint    string
	CurrentCertSerial string
}

// CredentialOutcome is the issuer's answer about a signing or renewal.
type CredentialOutcome int

const (
	// CredentialOutcomeRejected: the issuer won't issue (also any answer the
	// adapter does not recognise).
	CredentialOutcomeRejected CredentialOutcome = iota
	// CredentialOutcomeApproved: a certificate was issued.
	CredentialOutcomeApproved
	// CredentialOutcomePending: the request waits (for example for a person).
	CredentialOutcomePending
	// CredentialOutcomeUnknown: the issuer can't tell whether it signed.
	CredentialOutcomeUnknown
)

func (o CredentialOutcome) String() string {
	switch o {
	case CredentialOutcomeApproved:
		return "approved"
	case CredentialOutcomePending:
		return "pending"
	case CredentialOutcomeUnknown:
		return "unknown"
	default:
		return "rejected"
	}
}

// IssuedCertificate is a certificate to install on a drive. Serial, SHA-256
// and validity are optional metadata (zero when the issuer gave none); the
// certificate itself is the fallback.
type IssuedCertificate struct {
	CertificatePEM string
	CAPEM          string
	CertSerial     string
	CertSHA256     string
	NotBefore      time.Time
	NotAfter       time.Time
}

// CredentialIssueResult is the issuer's answer. Certificate is set only when
// Outcome is CredentialOutcomeApproved (and may still be nil).
type CredentialIssueResult struct {
	Outcome     CredentialOutcome
	Certificate *IssuedCertificate
}

// CredentialIssuer signs and renews drive credentials. A refusal returns an
// error wrapping ErrIssuerDenied; any other error means the outcome of the
// call is not known.
type CredentialIssuer interface {
	Capability() CSRIssuerCapability
	Sign(ctx context.Context, req CredentialSignRequest) (CredentialIssueResult, error)
	Renew(ctx context.Context, req CredentialRenewRequest) (CredentialIssueResult, error)
}

// CredentialRequestValidator is an optional CredentialIssuer extension that
// checks an enrollment's subject before any key, drive mark or record
// exists. An error wraps ErrValidation.
type CredentialRequestValidator interface {
	ValidateCredentialRequest(commonName string, dnsSANs, uriSANs []string) error
}
