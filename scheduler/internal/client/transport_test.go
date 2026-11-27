package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
)

// The client reaches a daemon and says clearly what is wrong when it cannot. No DNS is used:
// the daemon is at an address.
func TestClientAndConnectionErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"installed":"baseline"}`))
	}))
	defer srv.Close()
	c := &Client{base: srv.URL, http: &http.Client{Transport: Transport()}}
	var out struct{ Installed string }
	if err := c.JSON(context.Background(), "GET", "/v1/queue", nil, &out); err != nil || out.Installed != "baseline" {
		t.Fatalf("%v %+v", err, out)
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	_ = ln.Close()
	c = &Client{base: "http://" + closed, http: &http.Client{Transport: Transport()}}
	if _, err := c.Do(context.Background(), "GET", "/v1/queue", nil); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("nothing listening: %v", err)
	}
}

func TestExplain(t *testing.T) {
	for want, err := range map[string]error{
		"does not resolve":   &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true},
		"connection refused": &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"no answer in time":  context.DeadlineExceeded,
		"connection failed":  errors.New("something else"),
	} {
		if got := Explain("http://h:1", err).Error(); !strings.Contains(got, want) || !strings.Contains(got, "http://h:1") {
			t.Errorf("%v: %s", err, got)
		}
	}
}
