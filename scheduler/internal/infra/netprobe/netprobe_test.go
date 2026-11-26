package netprobe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTCPOpen(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := New()
	if !p.TCPOpen(context.Background(), l.Addr().String()) {
		t.Fatal("an open port is not seen")
	}
	addr := l.Addr().String()
	_ = l.Close()
	if p.TCPOpen(context.Background(), addr) {
		t.Fatal("a closed port is seen as open")
	}
}

func TestHTTPOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			return
		}
		http.Error(w, "loading", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	p := New()
	if !p.HTTPOK(context.Background(), srv.URL+"/ok") || p.HTTPOK(context.Background(), srv.URL+"/no") {
		t.Fatal("only a 200 is ok")
	}
	if p.HTTPOK(context.Background(), strings.Replace(srv.URL, "127.0.0.1", "127.0.0.1x", 1)) {
		t.Fatal("an address that does not resolve is not ok")
	}
}
