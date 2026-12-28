// SPDX-License-Identifier: Apache-2.0
package hiveissuer

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Translation between the domain's issuer port and workfort.hive.v1. Hive
// types never leave this package.

func toHiveSign(r domain.CredentialSignRequest) *hivev1.SignAgentEnrollmentCSRRequest {
	return &hivev1.SignAgentEnrollmentCSRRequest{
		EnrollmentToken: r.EnrollmentToken, EnrollmentId: r.EnrollmentID, NodeId: r.NodeID, AgentId: r.PrincipalID,
		DriveId: r.DriveID, CsrPem: r.CSRPEM, CsrFingerprint: r.CSRFingerprint,
	}
}

func toHiveRenew(r domain.CredentialRenewRequest) *hivev1.RenewAgentCertificateRequest {
	return &hivev1.RenewAgentCertificateRequest{
		EnrollmentId: r.EnrollmentID, NodeId: r.NodeID, AgentId: r.PrincipalID, DriveId: r.DriveID,
		CsrPem: r.CSRPEM, CsrFingerprint: r.CSRFingerprint, CurrentCertSerial: r.CurrentCertSerial,
	}
}

// outcomeFromHive maps Hive's enrollment status to the domain outcome.
// UNSPECIFIED, FAILED, the revocation states and any value this build does
// not know are a rejection.
func outcomeFromHive(s hivev1.AgentEnrollmentStatus) domain.CredentialOutcome {
	switch s {
	case hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED:
		return domain.CredentialOutcomeApproved
	case hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_PENDING,
		hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_WAITING_FOR_USER:
		return domain.CredentialOutcomePending
	case hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_UNKNOWN_OUTCOME:
		return domain.CredentialOutcomeUnknown
	default:
		return domain.CredentialOutcomeRejected
	}
}

func certFromHive(c *hivev1.IssuedAgentCertificate) *domain.IssuedCertificate {
	if c == nil {
		return nil
	}
	out := &domain.IssuedCertificate{
		CertificatePEM: c.GetCertificatePem(), CAPEM: c.GetCaPem(),
		CertSerial: c.GetCertSerial(), CertSHA256: c.GetCertSha256(),
	}
	if ts := c.GetNotBefore(); ts != nil {
		out.NotBefore = timeFromHive(ts)
	}
	if ts := c.GetNotAfter(); ts != nil {
		out.NotAfter = timeFromHive(ts)
	}
	return out
}

func timeFromHive(ts *timestamppb.Timestamp) time.Time {
	return ts.AsTime().UTC()
}

func resultFromHive(s hivev1.AgentEnrollmentStatus, c *hivev1.IssuedAgentCertificate) domain.CredentialIssueResult {
	res := domain.CredentialIssueResult{Outcome: outcomeFromHive(s)}
	if res.Outcome == domain.CredentialOutcomeApproved {
		res.Certificate = certFromHive(c)
	}
	return res
}
