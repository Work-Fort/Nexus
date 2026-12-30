// SPDX-License-Identifier: Apache-2.0

package vsockinference

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// logBuffer is a concurrency-safe log sink.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// take returns the logged text and empties the buffer.
func (l *logBuffer) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.b.Reset()
	return l.b.String()
}

// Every refusal logs exactly one line of host-side metadata, and nothing the guest or the
// upstream sent, nor the host credential.
func TestProxyLogsRefusalMetadataWithoutBody(t *testing.T) {
	const canary = "CANARY"
	logs := &logBuffer{}
	f := newFixtureWith(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream", canary)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.Copy(w, r.Body) // echoes the prompt
		_, _ = io.WriteString(w, canary)
	}, func(c *Config, _ *fakeGrant) {
		c.JobID, c.Generation, c.Attempt = "job-1", "gen-1", 2
		c.Log = slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	chat := func(model, extra string) string {
		return `{"model":"` + model + `","max_tokens":10,"messages":[{"role":"user","content":"` + canary + `"}]` + extra + `}`
	}
	for _, tc := range []struct {
		name, path, body string
		status           int
		reason           string
	}{
		{"reasoning budget over limit", chatRoute, chat("m1", `,"reasoning_budget_tokens":4096`),
			http.StatusForbidden, "a token cap within 50 is required"},
		{"disallowed route", "/v1/" + canary + "?q=" + canary, chat("m1", ""),
			http.StatusForbidden, "route not allowed"},
		{"model", chatRoute, chat(canary, ""), http.StatusForbidden, "model not allowed"},
		{"unknown key", chatRoute, chat("m1", `,"`+canary+`":1`),
			http.StatusBadRequest, "body does not match the route schema"},
		{"not JSON", chatRoute, canary, http.StatusBadRequest,
			"body must be exactly one JSON object without duplicate keys"},
		{"upstream rejection", chatRoute, chat("m1", ""), http.StatusUnprocessableEntity,
			"upstream rejected the request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := post(tc.path, "vsock.local", tc.body,
				"Authorization: Bearer "+canary+"\r\n", "X-Custom: "+canary+"\r\n")
			if code := f.raw(t, req); code != tc.status {
				t.Fatalf("status %d, want %d", code, tc.status)
			}
			out := logs.take()
			for _, secret := range []string{canary, "host-secret", "4096", "Bearer"} {
				if strings.Contains(out, secret) {
					t.Errorf("log leaks %q: %s", secret, out)
				}
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(out), &got); err != nil { // also fails on a second line
				t.Fatalf("want one log line, got %q: %v", out, err)
			}
			delete(got, "time")
			want := map[string]any{"level": "WARN", "msg": "isolated inference request refused",
				"job_id": "job-1", "generation": "gen-1", "attempt": 2.0, "route": chatRoute,
				"status": float64(tc.status), "reason": tc.reason}
			if len(got) != len(want) {
				t.Errorf("logged fields %v, want %v", got, want)
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s = %v, want %v", k, got[k], v)
				}
			}
		})
	}
}
