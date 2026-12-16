// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/webhooks"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// keyPrincipals validates API keys against a fixed set: key hash -> principal.
type keyPrincipals map[string]auth.Principal

func (k keyPrincipals) ValidateAPIKey(_ context.Context, raw string) (auth.Principal, error) {
	if p, ok := k[auth.HashAPIKey(raw)]; ok {
		return p, nil
	}
	return auth.Principal{}, auth.ErrInvalidAPIKey
}

// A subscription's owner may replay it and read its deliveries without node:admin, and
// nothing else: not another's subscription, not one without an owner, not the other admin
// routes; and the secret is never in what it gets. With an auth policy, and with API keys
// alone (no policy: the admin routes are for loopback callers otherwise).
func TestWebhookOwnerMayReplayAndReadDeliveriesOfItsOwnSubscriptionOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := sqlite.Open(filepath.Join(dir, "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hooks := webhooks.New(store.DB(), store, nil, log)
	svc, _ := service.New(service.Config{Policy: testkit.Policy(1)}, service.Deps{Store: store, Log: log, Events: hooks, Webhooks: hooks})
	mux := http.NewServeMux()
	httpapi.RegisterAdminWebhooks(mux, svc)

	ctx := context.Background()
	create := func(owner string) domain.CreatedWebhook {
		t.Helper()
		c, err := hooks.CreateWebhook(ctx, domain.WebhookInput{URL: "https://receiver.example/hook", Owner: owner})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	mine, theirs, nobodys := create("flow-agent"), create("someone-else"), create("")
	if mine.Owner != "flow-agent" {
		t.Fatalf("owner not kept: %+v", mine.WebhookSubscription)
	}
	if got, err := hooks.GetWebhook(ctx, mine.ID); err != nil || got.Owner != "flow-agent" {
		t.Fatalf("owner not stored: %+v %v", got, err)
	}
	if _, err := hooks.CreateWebhook(ctx, domain.WebhookInput{URL: "https://receiver.example/hook", Owner: " padded"}); err == nil {
		t.Error("an owner with surrounding spaces was accepted")
	}

	keys := keyPrincipals{}
	key := func(subject string) string {
		raw, hash, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[hash] = auth.Principal{Subject: subject, AuthMethod: "apikey"}
		return raw
	}
	ownerKey, adminKey := key("flow-agent"), key("an-admin")
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["flow-agent"], "capabilities": ["build:submit"]},
		{"principals": ["an-admin"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	type route struct{ method, path string }
	ownerRoutes := func(id string) []route {
		return []route{{"POST", "/v1/admin/webhooks/" + id + "/replay?after=0"}, {"GET", "/v1/admin/webhooks/" + id + "/deliveries"}}
	}
	adminOnly := []route{
		{"GET", "/v1/admin/webhooks"}, {"POST", "/v1/admin/webhooks"}, {"GET", "/v1/admin/webhooks/" + mine.ID},
		{"DELETE", "/v1/admin/webhooks/" + mine.ID},
	}
	for name, cfg := range map[string]auth.MiddlewareConfig{
		"policy":        {APIKeys: keys, Policy: pe, AllowLoopback: true},
		"api keys only": {APIKeys: keys, AllowLoopback: true},
	} {
		h := auth.Middleware(cfg, mux)
		do := func(rt route, raw string) (int, string) {
			body := ""
			if rt.method == "POST" && !strings.Contains(rt.path, "/replay") {
				body = `{"url":"https://receiver.example/new"}`
			}
			req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(body))
			req.RemoteAddr = "192.0.2.10:40000" // not loopback
			req.Header.Set("Authorization", "Bearer "+raw)
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			return rw.Code, rw.Body.String()
		}
		for _, rt := range ownerRoutes(mine.ID) {
			code, body := do(rt, ownerKey)
			if code != http.StatusOK && code != http.StatusAccepted {
				t.Errorf("%s: owner %s %s: %d %s", name, rt.method, rt.path, code, body)
			}
			if strings.Contains(body, mine.Secret) || strings.Contains(body, `"secret"`) {
				t.Errorf("%s: owner %s %s got the secret: %s", name, rt.method, rt.path, body)
			}
		}
		refused := append(append(ownerRoutes(theirs.ID), ownerRoutes(nobodys.ID)...), ownerRoutes("wh_nobody")...)
		if name == "policy" {
			// without a policy, the admin routes other than the owner's are refused before
			// the key is looked at: a remote caller is not an admin there
			refused = append(refused, adminOnly...)
		} else {
			for _, rt := range adminOnly {
				if code, body := do(rt, ownerKey); code != http.StatusForbidden {
					t.Errorf("%s: owner %s %s: %d %s, want 403", name, rt.method, rt.path, code, body)
				}
			}
		}
		for _, rt := range refused {
			if code, body := do(rt, ownerKey); code != http.StatusForbidden {
				t.Errorf("%s: owner %s %s: %d %s, want 403", name, rt.method, rt.path, code, body)
			}
		}
		if code, _ := do(ownerRoutes(mine.ID)[0], "nxk_not_a_key"); code != http.StatusUnauthorized {
			t.Errorf("%s: a bad key on the owner route: %d, want 401", name, code)
		}
		if name == "policy" {
			// an admin still reaches every subscription's routes, the list included
			for _, rt := range append(append(ownerRoutes(theirs.ID), ownerRoutes(nobodys.ID)...), route{"GET", "/v1/admin/webhooks"}) {
				if code, body := do(rt, adminKey); code != http.StatusOK && code != http.StatusAccepted {
					t.Errorf("admin %s %s: %d %s", rt.method, rt.path, code, body)
				}
			}
			code, body := do(route{"GET", "/v1/admin/webhooks/" + mine.ID}, adminKey)
			var got map[string]any
			_ = json.Unmarshal([]byte(body), &got)
			if code != http.StatusOK || got["owner"] != "flow-agent" || strings.Contains(body, mine.Secret) {
				t.Errorf("admin get: %d %s", code, body)
			}
		}
	}
}
