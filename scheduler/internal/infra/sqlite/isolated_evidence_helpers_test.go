package sqlite

import (
	"context"
	"strconv"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func EvidenceJSON(t *testing.T, jobID string, result nexusv1.IsolationVerificationResult) string {
	t.Helper()
	e := &nexusv1.IsolationEvidence{JobId: jobID,
		RequestedProfile:   nexusv1.IsolationProfile_ISOLATION_PROFILE_KATA_OFFLINE,
		VerificationResult: result}
	if result == Passed {
		// passed evidence carries the observed execution, bound to the attempt
		attempt := 1
		if i := strings.LastIndex(jobID, ".p"); i >= 0 {
			if n, err := strconv.Atoi(jobID[i+2:]); err == nil {
				attempt = n
			}
		}
		e.Attempt, e.Step, e.SandboxGeneration = int32(attempt), "build", "sbx-1"
		e.ConfiguredRuntime, e.ActualRuntime = "kata", "kata"
		e.ConfiguredVmm, e.ActualVmm = Hypervisor, Hypervisor
		e.KvmVmActive, e.KvmVcpuActive = proto.Bool(true), proto.Bool(true)
		e.GuestInterfaces = &nexusv1.ObservedStringList{Values: []string{"lo"}}
		e.GuestRoutes = &nexusv1.ObservedStringList{Values: []string{"127.0.0.0/8 dev lo"}}
		e.ChannelMode = nexusv1.IsolationChannelMode_ISOLATION_CHANNEL_MODE_NONE
	}
	b, err := protojson.Marshal(e)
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

// Hypervisor is the VMM the passed evidence observed; record it as the verified hypervisor.
const Hypervisor = "qemu"

const Passed = nexusv1.IsolationVerificationResult_ISOLATION_VERIFICATION_RESULT_PASSED

// recordPassed gives a pending job the evidence a completion needs.
func RecordPassed(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.RecordIsolatedEvidence(context.Background(), id, EvidenceJSON(t, id, Passed), ReceiptJSON(t), Hypervisor); err != nil {
		t.Fatal(err)
	}
}
