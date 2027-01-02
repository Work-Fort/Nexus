// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func panickingHandler(http.ResponseWriter, *http.Request) { panic("boom at the handler") }

// A handler panic is logged with its value and stack; the client and the log
// get nothing else of the request.
func TestWithMiddlewareLogsPanic(t *testing.T) {
	var buf bytes.Buffer
	h := WithMiddleware(http.HandlerFunc(panickingHandler), slog.New(slog.NewJSONHandler(&buf, nil)))
	req := httptest.NewRequest("GET", "/v1/drives", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != `{"title":"internal error"}` {
		t.Errorf("response = %d %q", rec.Code, rec.Body.String())
	}
	var e map[string]any
	if err := json.Unmarshal(buf.Bytes(), &e); err != nil {
		t.Fatalf("log %q: %v", buf.String(), err)
	}
	if e["msg"] != "handler panic" || e["path"] != "/v1/drives" || e["panic"] != "boom at the handler" {
		t.Errorf("logged %v", e)
	}
	if stack, _ := e["stack"].(string); !strings.Contains(stack, "panickingHandler") {
		t.Errorf("stack doesn't name the panicking handler: %q", stack)
	}
	if strings.Contains(buf.String(), "secret-token") {
		t.Errorf("the log has the request's token: %s", buf.String())
	}
}
