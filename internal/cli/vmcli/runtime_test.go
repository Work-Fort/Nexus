// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRuntimeClientTimeouts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		timeout   time.Duration
		long      bool
		wantLimit time.Duration
	}{
		{"default", 0, false, 60 * time.Second},
		{"explicit", 5 * time.Second, false, 5 * time.Second},
		{"long default", 0, true, 0},
		{"long explicit", 5 * time.Second, true, 5 * time.Second},
	} {
		rt := &Runtime{Timeout: tc.timeout}
		if got := rt.httpClient(tc.long).Timeout; got != tc.wantLimit {
			t.Errorf("%s: timeout = %v, want %v", tc.name, got, tc.wantLimit)
		}
	}
}

func TestVMCreateLongRequest(t *testing.T) {
	const delay = 300 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/vms" {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"vm-1","name":"web","state":"created"}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	run := func(timeout time.Duration) error {
		cmd := newVMCmd(&Runtime{Addr: srv.URL, JSON: true, Timeout: timeout})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs([]string{"create", "web"})
		return cmd.Execute()
	}
	// No --vm-timeout: create has no overall deadline.
	if err := run(0); err != nil {
		t.Fatalf("create without --vm-timeout: %v", err)
	}
	// An explicit --vm-timeout is honoured.
	if err := run(20 * time.Millisecond); err == nil {
		t.Fatal("create with a 20ms --vm-timeout succeeded, want a timeout")
	}
}
