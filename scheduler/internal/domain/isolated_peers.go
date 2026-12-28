package domain

import (
	"context"
	"slices"
)

// IsolatedCapability mirrors workfort.nexus.v1.IsolatedCapability.
type IsolatedCapability struct {
	Profile            int32    `json:"profile"`
	Token              string   `json:"capability_token,omitempty"`
	VMM                string   `json:"vmm,omitempty"`
	VsockNetnsVerified bool     `json:"vsock_netns_verified,omitempty"`
	InferenceEndpoints []string `json:"inference_endpoints,omitempty"`
}

// IsolationCapabilityToken is the versioned capability token of a known profile ("" otherwise).
func IsolationCapabilityToken(profile int32) string {
	switch profile {
	case IsolationProfileKataOffline:
		return "isolation.v1.kata_offline"
	case IsolationProfileKataInference:
		return "isolation.v1.kata_inference"
	}
	return ""
}

// Covers reports whether one advertised capability satisfies req on every field: a known
// profile equal to req's, the exact versioned token of that profile, a verified vsock netns
// separation, the required VMM (when req names one), and for KATA_INFERENCE the requested
// endpoint among the allowed ones (KATA_OFFLINE entries must list none). Anything else is no
// capability.
func (c IsolatedCapability) Covers(req IsolationReq) bool {
	tok := IsolationCapabilityToken(c.Profile)
	if tok == "" || c.Profile != req.Profile || c.Token != tok || !c.VsockNetnsVerified || c.VMM == "" {
		return false
	}
	if req.RequiredVMM != "" && req.RequiredVMM != c.VMM {
		return false
	}
	switch c.Profile {
	case IsolationProfileKataOffline:
		return len(c.InferenceEndpoints) == 0 && req.InferenceEndpoint == ""
	case IsolationProfileKataInference:
		return req.InferenceEndpoint != "" && slices.Contains(c.InferenceEndpoints, req.InferenceEndpoint)
	}
	return false
}

// IsolatedCapabilitiesCover reports whether any advertised capability covers req.
func IsolatedCapabilitiesCover(caps []IsolatedCapability, req IsolationReq) bool {
	for _, c := range caps {
		if c.Covers(req) {
			return true
		}
	}
	return false
}

// IsolatedClusterPeers is the head's port to members' typed v2 isolated routes. Every method
// returns a conclusive typed answer or an error; any error (transport, timeout, 5xx, untyped
// 404/409, unknown fields, unknown enum numbers) is ambiguous and never clears uncertainty.
type IsolatedClusterPeers interface {
	// Capabilities returns the member's verified isolated capabilities; the answer's machine
	// must equal member, otherwise it is an error (no placement).
	Capabilities(ctx context.Context, member string) ([]IsolatedCapability, error)
	AdmitIsolated(ctx context.Context, member string, b IsolatedBinding, raw []byte) (*IsolatedAdmitResult, error)
	ResolveOrFenceIsolated(ctx context.Context, member string, b IsolatedBinding) (*IsolatedResolveResult, error)
	CancelIsolated(ctx context.Context, member string, b IsolatedBinding) (*IsolatedCancelResult, error)
}
