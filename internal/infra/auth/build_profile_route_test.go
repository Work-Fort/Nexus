// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"net/http"
	"slices"
	"testing"
)

func TestBuildProfileRoutesCapabilities(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/config/builds/profiles"},
		{http.MethodGet, "/v1/config/builds/profiles/app"},
		{http.MethodPut, "/v1/config/builds/profiles/app"},
		{http.MethodDelete, "/v1/config/builds/profiles/app"},
	} {
		caps, anyRead := capabilitiesForHTTP(tc.method, tc.path)
		if anyRead || !slices.Equal(caps, []string{CapBuildProfile, CapNodeAdmin}) {
			t.Errorf("%s %s = %v (any read %v), want build:profile or node:admin", tc.method, tc.path, caps, anyRead)
		}
	}
	// the whole builds block stays node:admin
	if caps, _ := capabilitiesForHTTP(http.MethodPut, "/v1/config/builds"); !slices.Equal(caps, []string{CapNodeAdmin}) {
		t.Errorf("PUT /v1/config/builds = %v, want node:admin only", caps)
	}
}
