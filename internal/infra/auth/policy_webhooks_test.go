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

// Only the replay (POST) and the deliveries (GET, HEAD) of one subscription are owner routes.
func TestWebhookOwnerRoutes(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodPost, "/v1/admin/webhooks/wh_1/replay", true},
		{http.MethodGet, "/v1/admin/webhooks/wh_1/deliveries", true},
		{http.MethodHead, "/v1/admin/webhooks/wh_1/deliveries", true},
		{http.MethodGet, "/v1/admin/webhooks/wh_1/replay", false},
		{http.MethodPost, "/v1/admin/webhooks/wh_1/deliveries", false},
		{http.MethodDelete, "/v1/admin/webhooks/wh_1/replay", false},
		{http.MethodGet, "/v1/admin/webhooks/wh_1", false},
		{http.MethodDelete, "/v1/admin/webhooks/wh_1", false},
		{http.MethodGet, "/v1/admin/webhooks", false},
		{http.MethodPost, "/v1/admin/webhooks", false},
		{http.MethodPost, "/v1/admin/webhooks//replay", false},
		{http.MethodPost, "/v1/admin/webhooks/wh_1/x/replay", false},
		{http.MethodPost, "/v1/admin/webhooks/wh_1/../../keys/replay", false},
		{http.MethodPost, "/v1/admin/keys/wh_1/replay", false},
	} {
		if got := webhookOwnerRoute(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
