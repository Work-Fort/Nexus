// SPDX-License-Identifier: Apache-2.0
package config

import (
	"strings"
	"testing"
)

func TestAuthWarningsUserChosenSubjectClaim(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		claim   string
		enabled bool
		warn    bool
	}{
		{"", true, false},
		{"sub", true, false},
		{"preferred_username", true, true},
		{"name", true, true},
		{"email", true, true},
		{"preferred_username", false, false},
	} {
		c := &Config{Auth: &AuthConfig{OIDC: &AuthOIDCConfig{Enabled: tc.enabled, SubjectClaim: tc.claim}}}
		got := c.AuthWarnings()
		if (len(got) > 0) != tc.warn {
			t.Fatalf("claim %q enabled=%v: warnings %v, want warning=%v", tc.claim, tc.enabled, got, tc.warn)
		}
		if tc.warn && !strings.Contains(got[0], "auth.oidc.subject_claim") {
			t.Fatalf("warning should name the key: %q", got[0])
		}
	}
	if (&Config{}).AuthWarnings() != nil {
		t.Fatal("no auth block: no warning")
	}
}
