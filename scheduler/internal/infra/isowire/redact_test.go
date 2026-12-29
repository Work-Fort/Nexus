package isowire_test

import (
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
)

func TestRedactEvidence(t *testing.T) {
	full := &nexusv1.IsolationEvidence{JobId: "j", Attempt: 1, Step: "s", SandboxGeneration: "g",
		KernelIdentity: "6.18.0-host", EffectiveExports: &nexusv1.ObservedStringList{Values: []string{"/out rw"}},
		GuestInterfaces: &nexusv1.ObservedStringList{Values: []string{"lo"}}, GuestRoutes: &nexusv1.ObservedStringList{},
		VerificationDetail: "shim pid 42 on 10.0.0.5", CleanupDetail: "/run/x", ChannelDetail: "vsock 3:1024",
		EnforcedInferenceEndpoint: "coder", ResolvedImageDigest: "sha256:" + strings.Repeat("a", 64)}
	admin := isowire.RedactEvidence([]*nexusv1.IsolationEvidence{full}, true)[0]
	if admin.GetKernelIdentity() == "" || admin.EffectiveExports == nil || admin.GetVerificationDetail() == "" || admin == full {
		t.Errorf("node:admin lost detail or shares the record: %v", admin)
	}
	r := isowire.RedactEvidence([]*nexusv1.IsolationEvidence{full}, false)[0]
	if r.GetKernelIdentity() != "" || r.EffectiveExports != nil || r.GetVerificationDetail() != "" ||
		r.GetCleanupDetail() != "" || r.GetChannelDetail() != "" {
		t.Errorf("raw host detail left for a reader: %v", r)
	}
	if r.GetEnforcedInferenceEndpoint() != "coder" || r.GetResolvedImageDigest() != full.GetResolvedImageDigest() ||
		len(r.GuestInterfaces.GetValues()) != 1 || r.GuestRoutes == nil {
		t.Errorf("redaction dropped observations: %v", r)
	}
	if full.GetKernelIdentity() == "" || full.EffectiveExports == nil {
		t.Error("redaction changed the stored record")
	}
	// Absent, never an observed empty list, on the wire.
	b, _ := protojson.Marshal(r)
	if strings.Contains(string(b), "effectiveExports") || strings.Contains(string(b), "kernelIdentity") {
		t.Errorf("redacted fields on the wire: %s", b)
	}
	// Unobserved guest lists stay absent.
	bare := isowire.RedactEvidence([]*nexusv1.IsolationEvidence{{JobId: "j"}}, false)[0]
	if bare.GuestInterfaces != nil || bare.GuestRoutes != nil || bare.EffectiveExports != nil {
		t.Errorf("absent lists became lists: %v", bare)
	}
	for _, raw := range []string{"10.0.0.5", "10.0.0.5:8080", "http://10.0.0.5:8080/v1", "host.internal:443", "[::1]:80", "/run/sock", ""} {
		full.EnforcedInferenceEndpoint = raw
		if got := isowire.RedactEvidence([]*nexusv1.IsolationEvidence{full}, false)[0].GetEnforcedInferenceEndpoint(); got != "" {
			t.Errorf("raw endpoint %q left for a reader as %q", raw, got)
		}
	}
	if isowire.RedactEvidence(nil, false) != nil {
		t.Error("nil evidence became a list")
	}
}
