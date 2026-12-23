// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestNewHiveAuthzUnsetIsTrustedMode(t *testing.T) {
	h, err := NewHiveAuthz(HiveAuthzConfig{})
	if err != nil || h != nil {
		t.Fatalf("unset: %v, %v", h, err)
	}
	if _, err := NewHiveAuthz(HiveAuthzConfig{URL: "ftp://x"}); err == nil {
		t.Fatal("non-http url accepted")
	}
	if _, err := NewHiveAuthz(HiveAuthzConfig{URL: "https://authz.example", CertFile: "c.pem"}); err == nil {
		t.Fatal("cert without key accepted")
	}
}

func TestHiveAuthzRequestAndAnswers(t *testing.T) {
	type seen struct {
		body map[string]any
		auth string
	}
	var got []seen
	answer := func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(map[string]any{"allowed": true}) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/authz/check" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, seen{body: body, auth: r.Header.Get("Authorization")})
		answer(w)
	}))
	defer srv.Close()

	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("svc-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := NewHiveAuthz(HiveAuthzConfig{URL: srv.URL + "/", TokenFile: tok})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ok, _, err := h.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{Principal: "agent-1", Kind: "adb", Serial: "S1", Owner: "alice", CallerAuthorization: "Bearer user"})
	if err != nil || !ok {
		t.Fatalf("allowed: %v %v", ok, err)
	}
	b := got[0].body
	res := b["resource"].(map[string]any)
	if b["capability"] != "device:use" || b["principal"] != "agent-1" || res["type"] != "device" || res["kind"] != "adb" || res["serial"] != "S1" || res["owner"] != "alice" {
		t.Fatalf("body = %v", b)
	}
	if got[0].auth != "Bearer svc-token" {
		t.Fatalf("with a principal Nexus uses its own identity, got %q", got[0].auth)
	}

	// Without a principal, the principal field is left out and the caller's
	// credentials are forwarded.
	if _, _, err := h.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{Kind: "adb", Serial: "S1", Owner: "alice", CallerAuthorization: "Bearer user"}); err != nil {
		t.Fatal(err)
	}
	if _, has := got[1].body["principal"]; has || got[1].auth != "Bearer user" {
		t.Fatalf("standalone: body %v auth %q", got[1].body, got[1].auth)
	}

	answer = func(w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": false, "reason": "not your phone"})
	}
	if ok, reason, err := h.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{Kind: "adb", Serial: "S1"}); ok || reason != "not your phone" || err != nil {
		t.Fatalf("deny: %v %q %v", ok, reason, err)
	}

	answer = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true})
	}
	if ok, reason, err := h.CheckDeviceUse(ctx, domain.RemoteDeviceAuthzRequest{Kind: "adb", Serial: "S1"}); ok || reason == "" || err != nil {
		t.Fatalf("non-2xx must deny: %v %q %v", ok, reason, err)
	}
}

// Hive's answer is read with the generated CheckAuthzResponse: the wire form
// (defaults left out, unknown keys) and today's hand-written JSON read alike.
func TestHiveAuthzAnswerForms(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		allowed    bool
		reason     string
	}{
		{"today, allowed", `{"allowed":true,"reason":"owner"}`, true, "owner"},
		{"wire, allowed", `{"allowed":true,"reason":"owner","added_later":7}`, true, "owner"},
		{"today, denied", `{"allowed":false,"reason":""}`, false, "not allowed"},
		{"wire, denied with defaults left out", `{}`, false, "not allowed"},
		{"today, denied with reason", `{"allowed":false,"reason":"not_granted"}`, false, "not_granted"},
		{"wire, denied with reason", `{"reason":"not_granted"}`, false, "not_granted"},
		{"not an answer", `{"allowed":"yes"}`, false, "not allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			h, err := NewHiveAuthz(HiveAuthzConfig{URL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			ok, reason, err := h.CheckDeviceUse(context.Background(), domain.RemoteDeviceAuthzRequest{Principal: "p", Kind: "adb"})
			if err != nil || ok != tc.allowed || reason != tc.reason {
				t.Errorf("got %v %q %v, want %v %q", ok, reason, err, tc.allowed, tc.reason)
			}
		})
	}
}
