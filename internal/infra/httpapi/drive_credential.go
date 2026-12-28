// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// Host-local drive credentials (workfort.nexus.v1 drive_credential_api.proto).
// Refused calls answer workfort.common.v1.ProvisioningError.

// driveCredentialBody is workfort.nexus.v1.DriveCredential.
type driveCredentialBody struct {
	DriveID        string `json:"drive_id"`
	EnrollmentID   string `json:"enrollment_id"`
	NodeID         string `json:"node_id"`
	IssuerProfile  string `json:"issuer_profile,omitempty"`
	Status         string `json:"status" doc:"DRIVE_CREDENTIAL_STATUS_*"`
	CSRFingerprint string `json:"csr_fingerprint,omitempty"`
	CertSerial     string `json:"cert_serial,omitempty"`
	CertSHA256     string `json:"cert_sha256,omitempty"`
	NotBefore      string `json:"not_before,omitempty"`
	NotAfter       string `json:"not_after,omitempty"`
	LastRenewedAt  string `json:"last_renewed_at,omitempty"`
}

func protoTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func toDriveCredentialBody(c *domain.DriveCredential) driveCredentialBody {
	return driveCredentialBody{
		DriveID: c.DriveID, EnrollmentID: c.EnrollmentID, NodeID: c.NodeID, IssuerProfile: c.IssuerProfile,
		Status: "DRIVE_CREDENTIAL_STATUS_" + c.Status, CSRFingerprint: c.CSRFingerprint,
		CertSerial: c.CertSerial, CertSHA256: c.CertSHA256,
		NotBefore: protoTime(c.NotBefore), NotAfter: protoTime(c.NotAfter), LastRenewedAt: protoTime(c.LastRenewedAt),
	}
}

// DriveCredentialOutput is EnrollDriveCredentialResponse,
// GetDriveCredentialStatusResponse and RetireDriveCredentialResponse.
type DriveCredentialOutput struct {
	Body struct {
		Credential driveCredentialBody `json:"credential"`
	}
}

// EnrollDriveCredentialInput is POST /v1/drives/{drive_id}/credential.
type EnrollDriveCredentialInput struct {
	DriveID string `path:"drive_id"`
	Body    struct {
		IdempotencyKey    string   `json:"idempotency_key"`
		DriveID           string   `json:"drive_id,omitempty"`
		EnrollmentID      string   `json:"enrollment_id"`
		NodeID            string   `json:"node_id"`
		PrincipalID       string   `json:"principal_id"`
		SubjectCommonName string   `json:"subject_common_name"`
		DNSSANs           []string `json:"dns_sans,omitempty"`
		URISANs           []string `json:"uri_sans,omitempty"`
		IssuerProfile     string   `json:"issuer_profile,omitempty" doc:"Operator-configured issuer profile advertised in csr_issuer.issuer_profiles; empty for the default issuer"`
		EnrollmentToken   string   `json:"enrollment_token,omitempty" doc:"SECRET single-use token; kept in memory only"`
	}
}

// GetDriveCredentialInput is GET /v1/drives/{drive_id}/credential.
type GetDriveCredentialInput struct {
	DriveID      string `path:"drive_id"`
	EnrollmentID string `query:"enrollment_id"`
}

// RetireDriveCredentialInput is POST /v1/drives/{drive_id}/credential/retire.
type RetireDriveCredentialInput struct {
	DriveID string `path:"drive_id"`
	Body    struct {
		IdempotencyKey string `json:"idempotency_key"`
		DriveID        string `json:"drive_id,omitempty"`
		EnrollmentID   string `json:"enrollment_id"`
	}
}

// ProtectDriveInput is POST /v1/drives/{drive_id}/credential/protect.
type ProtectDriveInput struct {
	DriveID string `path:"drive_id"`
}

// DriveCustodyOutput is a drive's credential custody state.
type DriveCustodyOutput struct {
	Body struct {
		DriveID             string `json:"drive_id"`
		CredentialProtected bool   `json:"credential_protected"`
		CredentialVMID      string `json:"credential_vm_id,omitempty"`
	}
}

// mapCredentialError maps an error of a credential route to a
// ProvisioningError.
func mapCredentialError(err error) error {
	switch {
	case errors.Is(err, domain.ErrUnknownIssuerProfile):
		return newProvisioningError(http.StatusServiceUnavailable, "UNAVAILABLE", "the issuer profile is not configured on this node")
	case errors.Is(err, domain.ErrIssuerUnavailable):
		return newProvisioningError(http.StatusServiceUnavailable, "UNAVAILABLE", "this node can't enroll drive credentials")
	case errors.Is(err, domain.ErrForbidden):
		return newProvisioningError(http.StatusForbidden, "DELEGATION_DENIED", "refused")
	case errors.Is(err, app.ErrIdempotencyConflict):
		return newProvisioningError(http.StatusConflict, "IDEMPOTENCY_CONFLICT", "the enrollment was asked for with a different request")
	case errors.Is(err, domain.ErrInvalidState):
		return newProvisioningError(http.StatusConflict, "RESOURCE_IN_USE", err.Error())
	case errors.Is(err, domain.ErrUnavailable):
		return newProvisioningError(http.StatusServiceUnavailable, "UNAVAILABLE", "the service is unavailable; retry with the same key")
	}
	return mapDomainError(err)
}

func credentialOutput(c *domain.DriveCredential) *DriveCredentialOutput {
	out := &DriveCredentialOutput{}
	out.Body.Credential = toDriveCredentialBody(c)
	return out
}

func samePathID(path, body string) error {
	if body != "" && body != path {
		return newProvisioningError(http.StatusBadRequest, "INVALID_CONTEXT", fmt.Sprintf("drive_id %q in the body is not the path's %q", body, path))
	}
	return nil
}

func registerDriveCredentialRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID: "enroll-drive-credential",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{drive_id}/credential",
		Summary:     "Make a key on a drive and have its certificate signed by this node's issuer",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, in *EnrollDriveCredentialInput) (*DriveCredentialOutput, error) {
		if err := samePathID(in.DriveID, in.Body.DriveID); err != nil {
			return nil, err
		}
		c, err := svc.EnrollDriveCredential(ctx, app.EnrollCredentialParams{
			IdempotencyKey: in.Body.IdempotencyKey, DriveID: in.DriveID, EnrollmentID: in.Body.EnrollmentID,
			NodeID: in.Body.NodeID, PrincipalID: in.Body.PrincipalID, SubjectCommonName: in.Body.SubjectCommonName,
			DNSSANs: in.Body.DNSSANs, URISANs: in.Body.URISANs, IssuerProfile: in.Body.IssuerProfile, EnrollmentToken: in.Body.EnrollmentToken,
		})
		in.Body.EnrollmentToken = ""
		if err != nil {
			return nil, mapCredentialError(err)
		}
		return credentialOutput(c), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "get-drive-credential",
		Method:      http.MethodGet,
		Path:        "/v1/drives/{drive_id}/credential",
		Summary:     "Get the public state of a drive credential",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, in *GetDriveCredentialInput) (*DriveCredentialOutput, error) {
		c, err := svc.GetDriveCredential(ctx, in.DriveID, in.EnrollmentID)
		if err != nil {
			return nil, mapCredentialError(err)
		}
		return credentialOutput(c), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "retire-drive-credential",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{drive_id}/credential/retire",
		Summary:     "Stop renewing a drive credential and remove it from the drive",
		Tags:        []string{"Drives"},
	}, func(ctx context.Context, in *RetireDriveCredentialInput) (*DriveCredentialOutput, error) {
		if err := samePathID(in.DriveID, in.Body.DriveID); err != nil {
			return nil, err
		}
		c, err := svc.RetireDriveCredential(ctx, in.DriveID, in.Body.EnrollmentID, in.Body.IdempotencyKey)
		if err != nil {
			return nil, mapCredentialError(err)
		}
		return credentialOutput(c), nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "protect-drive-credential",
		Method:      http.MethodPost,
		Path:        "/v1/drives/{drive_id}/credential/protect",
		Summary:     "Mark a drive that already holds a secret as credential protected",
		Description: "For drives that predate drive credentials. The drive then never leaves this node " +
			"(no snapshot, clone, export, cold tier or migration) and mounts read-only in its one VM. " +
			"A shared, read-write, cold or snapshotted drive is refused. Protection is kept until the drive is deleted.",
		Tags: []string{"Drives"},
	}, func(ctx context.Context, in *ProtectDriveInput) (*DriveCustodyOutput, error) {
		d, err := svc.ProtectDriveCredential(ctx, in.DriveID)
		if err != nil {
			return nil, mapCredentialError(err)
		}
		out := &DriveCustodyOutput{}
		out.Body.DriveID, out.Body.CredentialProtected, out.Body.CredentialVMID = d.ID, d.CredentialProtected, d.CredentialVMID
		return out, nil
	})
}
