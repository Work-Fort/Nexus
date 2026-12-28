package sqlite

import (
	"context"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func EvidenceJSON(t *testing.T, jobID string, result nexusv1.IsolationVerificationResult) string {
	t.Helper()
	b, err := protojson.Marshal(&nexusv1.IsolationEvidence{JobId: jobID,
		RequestedProfile:   nexusv1.IsolationProfile_ISOLATION_PROFILE_KATA_OFFLINE,
		VerificationResult: result})
	if err != nil {
		t.Fatal(err)
	}
	return "[" + string(b) + "]"
}

func ReceiptJSON(t *testing.T) string {
	t.Helper()
	b, err := protojson.Marshal(&nexusv1.OutputSinkReceipt{Type: "blob-store", Ref: "upload-1",
		Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const Passed = nexusv1.IsolationVerificationResult_ISOLATION_VERIFICATION_RESULT_PASSED

// recordPassed gives a pending job the evidence a completion needs.
func RecordPassed(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.RecordIsolatedEvidence(context.Background(), id, EvidenceJSON(t, id, Passed), "", ""); err != nil {
		t.Fatal(err)
	}
}
