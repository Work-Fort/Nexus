// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"sync/atomic"
)

// StorePolicyHolder holds the database-backed runtime authorization policy and swaps it
// atomically when a new revision is stored or replicated. Until a database revision exists it
// falls back to Legacy (the deprecated auth.policy_url / auth.policy_file holder), so existing
// deployments keep working until the policy is seeded.
type StorePolicyHolder struct {
	current atomic.Pointer[storedPolicy]
	// Legacy returns the legacy policy engine (nil = none); consulted only while no database
	// revision is active.
	Legacy func() *PolicyEngine
}

type storedPolicy struct {
	engine   *PolicyEngine
	revision int64
	sha256   string
}

// PolicySHA256 returns the hex SHA-256 digest of a raw policy document.
func PolicySHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Engine returns the active database policy engine, else the legacy engine (or nil).
func (h *StorePolicyHolder) Engine() *PolicyEngine {
	if h == nil {
		return nil
	}
	if sp := h.current.Load(); sp != nil {
		return sp.engine
	}
	if h.Legacy != nil {
		return h.Legacy()
	}
	return nil
}

// LegacyPolicy returns the legacy policy document in force while no database revision is
// active, or nil. The first revision replaces it, so it is what that write is compared with.
func (h *StorePolicyHolder) LegacyPolicy() []byte {
	if h == nil || h.current.Load() != nil || h.Legacy == nil {
		return nil
	}
	pe := h.Legacy()
	if pe == nil {
		return nil
	}
	return append([]byte(nil), pe.raw...)
}

// Active reports the database revision currently in force (ok false while none is).
func (h *StorePolicyHolder) Active() (revision int64, sha string, ok bool) {
	if h == nil {
		return 0, "", false
	}
	sp := h.current.Load()
	if sp == nil {
		return 0, "", false
	}
	return sp.revision, sp.sha256, true
}

// SetRevision parses raw and swaps it in as the active revision. Callers deliver revisions in
// order (Raft applies serially; the standalone service serializes writes). On a parse error the
// active policy is left untouched.
func (h *StorePolicyHolder) SetRevision(revision int64, raw []byte) error {
	pe, err := ParsePolicy(raw)
	if err != nil {
		return err
	}
	h.current.Store(&storedPolicy{engine: pe, revision: revision, sha256: PolicySHA256(raw)})
	return nil
}

// Clear drops the database policy (for example after restoring a snapshot that holds none), so
// the legacy policy, if any, applies again.
func (h *StorePolicyHolder) Clear() {
	h.current.Store(nil)
}
