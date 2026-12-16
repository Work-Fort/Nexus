// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"context"
	"net/http"
	"path"
	"strings"
)

// A webhook subscription may name an owner: a principal subject that may replay the
// subscription's events and read its deliveries without node:admin. Whether the principal
// owns the subscription is known only to the handler (the owner is in the database), so the
// middleware lets an authenticated caller without node:admin through to those two routes
// only, marked with WebhookOwnerCheck; the handler then refuses every subscription the
// subject does not own.

type webhookOwnerKey struct{}

// webhookOwnerRoute reports whether method and p are the replay or the deliveries of one
// webhook subscription.
func webhookOwnerRoute(method, p string) bool {
	rest, ok := strings.CutPrefix(path.Clean(p), "/v1/admin/webhooks/")
	if !ok {
		return false
	}
	id, action, ok := strings.Cut(rest, "/")
	if !ok || id == "" || strings.Contains(action, "/") {
		return false
	}
	switch action {
	case "replay":
		return method == http.MethodPost
	case "deliveries":
		return method == http.MethodGet || method == http.MethodHead
	}
	return false
}

func withWebhookOwnerCheck(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, webhookOwnerKey{}, subject)
}

// WebhookOwnerCheck reports whether the request reached a webhook owner route (replay,
// deliveries) without node:admin, and the subject it came with: the handler must serve it
// only for a subscription whose owner is that subject.
func WebhookOwnerCheck(ctx context.Context) (subject string, required bool) {
	subject, required = ctx.Value(webhookOwnerKey{}).(string)
	return subject, required
}
