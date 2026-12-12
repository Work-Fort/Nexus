// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func TestWithMiddlewareWebSocketUpgradeWithGzip(t *testing.T) {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true },
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/vms/{id}/console", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "vm-1" {
			http.Error(w, "bad id", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("cols") != "100" || r.URL.Query().Get("rows") != "30" {
			http.Error(w, "missing query", http.StatusBadRequest)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer func() { _ = ws.Close() }()

		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if err := ws.WriteMessage(mt, data); err != nil {
				return
			}
		}
	})

	srv := httptest.NewServer(WithMiddleware(mux, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/vms/vm-1/console?cols=100&rows=30"
	hdr := http.Header{"Accept-Encoding": []string{"gzip"}}
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("websocket dial failed (status=%d): %v", status, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("uname -a\n")); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	mt, gotBin, err := conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(gotBin) != "uname -a\n" {
		t.Fatalf("read binary = (%d, %q, %v)", mt, string(gotBin), err)
	}

	resize := `{"type":"resize","cols":120,"rows":40}`
	if err := conn.WriteMessage(websocket.TextMessage, []byte(resize)); err != nil {
		t.Fatalf("write text: %v", err)
	}
	mt, gotTxt, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage || string(gotTxt) != resize {
		t.Fatalf("read text = (%d, %q, %v)", mt, string(gotTxt), err)
	}
}

func TestAuthMeCapabilities(t *testing.T) {
	policyRaw := []byte(`{
		"nexus": [
			{"principals": ["alice"], "capabilities": ["vm:exec", "key:admin"]},
			{"principals": ["bob"], "capabilities": ["vm:read"]}
		]
	}`)
	policy, err := auth.ParsePolicy(policyRaw)
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}

	mux := http.NewServeMux()
	RegisterAuthInfo(mux, func() *auth.PolicyEngine { return policy })

	callMe := func(p *auth.Principal, h http.Handler) AuthMeResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/auth/me", nil)
		if p != nil {
			req = req.WithContext(auth.WithPrincipal(req.Context(), *p))
		}
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		if rw.Code != http.StatusOK {
			t.Fatalf("GET /v1/auth/me status = %d: %s", rw.Code, rw.Body.String())
		}
		var out AuthMeResponse
		if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	admin := callMe(&auth.Principal{Subject: "alice"}, mux)
	if !admin.Authenticated || !admin.CanConsole || !admin.IsAdmin {
		t.Fatalf("expected admin capabilities, got %+v", admin)
	}

	viewer := callMe(&auth.Principal{Subject: "bob"}, mux)
	if !viewer.Authenticated || viewer.CanConsole || viewer.IsAdmin {
		t.Fatalf("expected viewer without console/admin, got %+v", viewer)
	}

	anon := callMe(nil, mux)
	if anon.Authenticated || anon.CanConsole || anon.IsAdmin {
		t.Fatalf("expected unauthenticated false when policy active, got %+v", anon)
	}

	openMux := http.NewServeMux()
	RegisterAuthInfo(openMux, nil)
	openResp := callMe(nil, openMux)
	if !openResp.CanConsole || !openResp.IsAdmin {
		t.Fatalf("expected open policy to allow console/admin, got %+v", openResp)
	}
}
