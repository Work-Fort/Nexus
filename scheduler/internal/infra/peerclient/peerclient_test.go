package peerclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestLeaseCalls(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(body))
		switch {
		case r.URL.Path == "/v1/worker/leases" && r.Method == "POST":
			if string(body) == `{"bad":1}` {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(422)
				_, _ = io.WriteString(w, `{"title":"the lease is refused","detail":"server.flags: --x is not an allowed flag"}`)
				return
			}
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":"j.w","state":"pending","holder":"h/j","waiting":"its current job","worker_up":false}`)
		case r.URL.Path == "/v1/worker/leases/gone":
			http.NotFound(w, r)
		case r.URL.Path == "/v1/worker/leases/j.w/journal":
			_, _ = io.WriteString(w, "line 1\nline 2\n")
		case r.URL.Path == "/v1/worker/leases/boom":
			w.WriteHeader(502)
		default:
			_, _ = io.WriteString(w, `{"id":"j.w","state":"running","holder":"h/j","worker_up":true}`)
		}
	}))
	defer srv.Close()
	c := New(map[string]string{"periph": srv.URL + "/"}, nil)
	ctx := context.Background()

	st, err := c.RequestLease(ctx, "periph", json.RawMessage(`{"id":"j.w"}`))
	if err != nil || st.State != "pending" || st.Waiting != "its current job" {
		t.Fatalf("%+v %v", st, err)
	}
	if st, err = c.Heartbeat(ctx, "periph", "j.w"); err != nil || !st.WorkerUp {
		t.Fatalf("%+v %v", st, err)
	}
	if err := c.Release(ctx, "periph", "j.w"); err != nil {
		t.Fatal(err)
	}
	if err := c.Release(ctx, "periph", "gone"); err != nil {
		t.Fatalf("a lease the peer does not know is released: %v", err)
	}
	if _, err := c.Lease(ctx, "periph", "gone"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if text, err := c.Journal(ctx, "periph", "j.w"); err != nil || text != "line 1\nline 2\n" {
		t.Fatalf("%q %v", text, err)
	}
	_, err = c.RequestLease(ctx, "periph", json.RawMessage(`{"bad":1}`))
	var ref *domain.PeerRefusal
	if !errors.As(err, &ref) || ref.Status != 422 || !errors.Is(err, domain.ErrPeerRefused) {
		t.Fatalf("%v", err)
	}
	if _, err := c.Lease(ctx, "periph", "boom"); !errors.Is(err, domain.ErrPeerUnreachable) {
		t.Fatalf("a server error is an unreachable peer: %v", err)
	}
	if _, err := c.Lease(ctx, "other", "x"); !errors.Is(err, domain.ErrPeerRefused) {
		t.Fatalf("an unknown peer: %v", err)
	}
	if !c.Known("periph") || c.Known("other") {
		t.Fatal("Known")
	}
	srv.Close()
	if _, err := c.Lease(ctx, "periph", "j.w"); !errors.Is(err, domain.ErrPeerUnreachable) {
		t.Fatalf("a dead peer: %v", err)
	}
}
