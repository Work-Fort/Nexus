// Package netprobe is the adapter that looks at a network address from this machine: a TCP
// connection that opens, an HTTP path that answers 200. It sends nothing else.
package netprobe

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Probe implements domain.NetProbe. Proxies are never used.
type Probe struct {
	dialer net.Dialer
	http   *http.Client
}

var _ domain.NetProbe = (*Probe)(nil)

// New returns a probe; every look gives up after the context ends or three seconds.
func New() *Probe {
	return &Probe{
		dialer: net.Dialer{Timeout: 3 * time.Second},
		http:   &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}},
	}
}

// TCPOpen reports whether a connection to hostPort opens.
func (p *Probe) TCPOpen(ctx context.Context, hostPort string) bool {
	c, err := p.dialer.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// HTTPOK reports whether GET url answers 200.
func (p *Probe) HTTPOK(ctx context.Context, url string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
