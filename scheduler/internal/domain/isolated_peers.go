package domain

import "context"

// IsolatedCapability mirrors workfort.nexus.v1.IsolatedCapability (profile number + VMM).
type IsolatedCapability struct {
	Profile int32  `json:"profile"`
	VMM     string `json:"vmm,omitempty"`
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
