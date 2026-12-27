// SPDX-License-Identifier: Apache-2.0
package daemon

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

// TestAuthActiveFunc: an unauthenticated cluster (no auth section, no peer
// token, empty policy holder) is not "auth on", even though the middleware is
// installed; configured auth, a peer token or a runtime DB policy is.
func TestAuthActiveFunc(t *testing.T) {
	holder := &auth.StorePolicyHolder{}
	if authActiveFunc(&config.Config{}, "", holder.Engine)() {
		t.Fatal("unauthenticated cluster must not count as auth on")
	}
	if !authActiveFunc(&config.Config{}, "tok", holder.Engine)() {
		t.Fatal("peer token must count as auth on")
	}
	if !authActiveFunc(&config.Config{Auth: &config.AuthConfig{RequireAuth: true}}, "", nil)() {
		t.Fatal("require_auth must count as auth on")
	}
	var engine *auth.PolicyEngine
	live := authActiveFunc(&config.Config{}, "", func() *auth.PolicyEngine { return engine })
	if live() {
		t.Fatal("no policy yet")
	}
	engine = &auth.PolicyEngine{}
	if !live() {
		t.Fatal("a runtime DB policy must turn auth on without restart")
	}
}
