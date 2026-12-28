// SPDX-License-Identifier: Apache-2.0
package hiveissuer

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	hivev1 "github.com/Work-Fort/Proto/gen/go/workfort/hive/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestOutcomeFromHive(t *testing.T) {
	for _, tc := range []struct {
		in   hivev1.AgentEnrollmentStatus
		want domain.CredentialOutcome
	}{
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_UNSPECIFIED, domain.CredentialOutcomeRejected},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_PENDING, domain.CredentialOutcomePending},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, domain.CredentialOutcomeApproved},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_UNKNOWN_OUTCOME, domain.CredentialOutcomeUnknown},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_FAILED, domain.CredentialOutcomeRejected},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_REVOCATION_PENDING, domain.CredentialOutcomeRejected},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_REVOKED, domain.CredentialOutcomeRejected},
		{hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_WAITING_FOR_USER, domain.CredentialOutcomePending},
		// A value this build doesn't know (a newer Hive) is a rejection.
		{hivev1.AgentEnrollmentStatus(99), domain.CredentialOutcomeRejected},
		{hivev1.AgentEnrollmentStatus(-1), domain.CredentialOutcomeRejected},
	} {
		if got := outcomeFromHive(tc.in); got != tc.want {
			t.Errorf("outcomeFromHive(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	// Every value Hive defines is covered above.
	for v := range hivev1.AgentEnrollmentStatus_name {
		if v > 7 {
			t.Errorf("new Hive status %v: map it in outcomeFromHive and add it here", hivev1.AgentEnrollmentStatus(v))
		}
	}
}

func TestResultFromHive(t *testing.T) {
	nb := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(24 * time.Hour)
	cert := &hivev1.IssuedAgentCertificate{CertificatePem: "crt", CaPem: "ca", CertSerial: "0a", CertSha256: "ff",
		NotBefore: timestamppb.New(nb), NotAfter: timestamppb.New(na)}

	got := resultFromHive(hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, cert)
	want := domain.IssuedCertificate{CertificatePEM: "crt", CAPEM: "ca", CertSerial: "0a", CertSHA256: "ff", NotBefore: nb, NotAfter: na}
	if got.Outcome != domain.CredentialOutcomeApproved || got.Certificate == nil || *got.Certificate != want {
		t.Fatalf("enrolled = %+v", got)
	}
	// Missing metadata stays zero, so the app falls back to the certificate.
	got = resultFromHive(hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, &hivev1.IssuedAgentCertificate{CertificatePem: "crt"})
	if c := got.Certificate; c == nil || !c.NotBefore.IsZero() || !c.NotAfter.IsZero() || c.CertSerial != "" {
		t.Fatalf("no metadata = %+v", got.Certificate)
	}
	if got := resultFromHive(hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_ENROLLED, nil); got.Certificate != nil {
		t.Fatalf("enrolled without certificate = %+v", got)
	}
	// A certificate on any other answer is not passed on.
	if got := resultFromHive(hivev1.AgentEnrollmentStatus_AGENT_ENROLLMENT_STATUS_PENDING, cert); got.Outcome != domain.CredentialOutcomePending || got.Certificate != nil {
		t.Fatalf("pending = %+v", got)
	}
}

func TestRequestsToHive(t *testing.T) {
	s := toHiveSign(domain.CredentialSignRequest{EnrollmentToken: "tok", EnrollmentID: "enr", NodeID: "n", PrincipalID: "p",
		DriveID: "d", CSRPEM: "csr", CSRFingerprint: "fp"})
	if s.GetEnrollmentToken() != "tok" || s.GetEnrollmentId() != "enr" || s.GetNodeId() != "n" || s.GetAgentId() != "p" ||
		s.GetDriveId() != "d" || s.GetCsrPem() != "csr" || s.GetCsrFingerprint() != "fp" {
		t.Fatalf("sign = %v", s)
	}
	r := toHiveRenew(domain.CredentialRenewRequest{EnrollmentID: "enr", NodeID: "n", PrincipalID: "p", DriveID: "d",
		CSRPEM: "csr", CSRFingerprint: "fp", CurrentCertSerial: "0a"})
	if r.GetEnrollmentId() != "enr" || r.GetNodeId() != "n" || r.GetAgentId() != "p" || r.GetDriveId() != "d" ||
		r.GetCsrPem() != "csr" || r.GetCsrFingerprint() != "fp" || r.GetCurrentCertSerial() != "0a" {
		t.Fatalf("renew = %v", r)
	}
}
