package isowire

import (
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/proto"
)

// LogicalEndpointName reports whether s is a logical endpoint name (as in
// IsolationRequirement.inference_endpoint), never a raw host address or URL: letters, digits,
// '.', '_' and '-' only, starting with a letter or digit, not an IP address.
func LogicalEndpointName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || (i > 0 && (r == '.' || r == '_' || r == '-'))
		if !ok {
			return false
		}
	}
	// a dotted all-numeric name is an IPv4 address
	return strings.Trim(s, "0123456789.") != ""
}

// RedactEvidence returns the evidence a reader may see. A node:admin reader gets a copy of all
// of it. Anyone else never sees raw host details: kernel_identity, effective_exports and the
// verification, cleanup and channel details are left out, and enforced_inference_endpoint is
// kept only as a logical endpoint name. A left-out list stays absent (nil), never an observed
// empty list, so a reader can't take the redaction for an observation; the observed guest
// lists (guest_interfaces, guest_routes) are kept exactly as observed, absent when unobserved.
func RedactEvidence(evs []*nexusv1.IsolationEvidence, admin bool) []*nexusv1.IsolationEvidence {
	if evs == nil {
		return nil
	}
	out := make([]*nexusv1.IsolationEvidence, 0, len(evs))
	for _, e := range evs {
		c := proto.Clone(e).(*nexusv1.IsolationEvidence)
		if !admin {
			c.KernelIdentity = ""
			c.EffectiveExports = nil
			c.VerificationDetail = ""
			c.CleanupDetail = ""
			c.ChannelDetail = ""
			if !LogicalEndpointName(c.EnforcedInferenceEndpoint) {
				c.EnforcedInferenceEndpoint = ""
			}
		}
		out = append(out, c)
	}
	return out
}
