// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"net/http"
	"testing"
)

// GET /v1/storage/usage is a read for any caller with a nexus rule: the handler
// filters by job read access and keeps Fort-wide totals for node:admin.
func TestStorageUsageRouteIsAnyRead(t *testing.T) {
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		caps, anyRead := capabilitiesForHTTP(m, "/v1/storage/usage")
		if caps != nil || !anyRead {
			t.Fatalf("%s /v1/storage/usage: caps %v anyRead %v", m, caps, anyRead)
		}
	}
	if caps, anyRead := capabilitiesForHTTP(http.MethodPost, "/v1/storage/usage"); anyRead || len(caps) == 0 {
		t.Fatalf("POST /v1/storage/usage must not be an any-read: %v %v", caps, anyRead)
	}
}
