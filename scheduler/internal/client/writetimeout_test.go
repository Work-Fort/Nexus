package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A write that was sent and not answered in time says it may have been applied, is not sent
// again by itself, and has its own limit; a read keeps the shorter one.
func TestWriteTimeoutIsUncertainAndNotRetried(t *testing.T) {
	var posts, gets int
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			<-release
			return
		}
		gets++
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	defer close(release)
	SetWriteTimeout(300 * time.Millisecond)
	defer SetWriteTimeout(0)
	c := New(srv.URL)
	_, err := c.Do(context.Background(), http.MethodPost, "/v1/jobs", []byte("{}"))
	var u *UncertainWriteError
	if !errors.As(err, &u) || !strings.Contains(err.Error(), "may still have been applied") || !strings.Contains(err.Error(), "nexus status ID") {
		t.Fatalf("a write with no answer: %v", err)
	}
	if posts != 1 {
		t.Errorf("the write was sent %d times", posts)
	}
	if _, err := c.Do(context.Background(), http.MethodGet, "/v1/queue", nil); err != nil || gets != 1 {
		t.Errorf("a read: %v (%d)", err, gets)
	}
}

func TestWriteTimeoutDefaultAndMachinesFile(t *testing.T) {
	SetWriteTimeout(0)
	if WriteTimeout() != 60*time.Second {
		t.Errorf("default %v", WriteTimeout())
	}
	m := &Machines{WriteTimeout: 90 * time.Second}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&Machines{WriteTimeout: -1}).Validate(); err == nil {
		t.Error("a negative write_timeout was accepted")
	}
}
