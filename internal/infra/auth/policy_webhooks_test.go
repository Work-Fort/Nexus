// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"net/http"
	"slices"
	"testing"
)

// The webhook subscription routes ask node:admin for every method, GET included; the other
// admin routes keep their key-admin capabilities.
func TestCapabilitiesForWebhookAdminRoutes(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/webhooks"},
		{http.MethodPost, "/v1/admin/webhooks"},
		{http.MethodGet, "/v1/admin/webhooks/wh_1"},
		{http.MethodDelete, "/v1/admin/webhooks/wh_1"},
		{http.MethodPost, "/v1/admin/webhooks/wh_1/replay"},
		{http.MethodGet, "/v1/admin/webhooks/wh_1/deliveries"},
	} {
		caps, anyRead := capabilitiesForHTTP(tc.method, tc.path)
		if anyRead || !slices.Equal(caps, []string{"node:admin"}) {
			t.Errorf("%s %s: caps %v anyRead %v, want [node:admin] false", tc.method, tc.path, caps, anyRead)
		}
	}
	if caps, _ := capabilitiesForHTTP(http.MethodGet, "/v1/admin/keys"); slices.Contains(caps, "node:admin") {
		t.Errorf("admin keys caps changed: %v", caps)
	}
	if caps, _ := capabilitiesForHTTP(http.MethodGet, "/v1/admin/webhooksx"); slices.Equal(caps, []string{"node:admin"}) {
		t.Errorf("a path that only starts like the webhook routes got node:admin: %v", caps)
	}
}
