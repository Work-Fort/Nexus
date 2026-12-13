package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"syscall"
	"time"
)

// ConnectTimeout is how long one connection attempt may take.
const ConnectTimeout = 5 * time.Second

// Transport returns an HTTP transport that gives up on a connection attempt after
// ConnectTimeout. Host names are resolved by Go's standard resolver.
func Transport() *http.Transport {
	d := net.Dialer{Timeout: ConnectTimeout}
	t := &http.Transport{Proxy: nil, MaxIdleConns: 2, DialContext: d.DialContext}
	if c := tlsConfig.Load(); c != nil {
		t.TLSClientConfig = c.Clone()
	}
	return t
}

var tlsConfig atomic.Pointer[tls.Config]

// SetTLSConfig sets the client TLS config (mutual-TLS certificate, CA) every
// Transport uses from then on; nil restores the defaults.
func SetTLSConfig(c *tls.Config) { tlsConfig.Store(c) }

// Explain says in plain words why the daemon at base could not be reached.
func Explain(base string, err error) error {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns):
		return fmt.Errorf("the nexus daemon is not reachable at %s: the host name %q does not resolve (%s)", base, dns.Name, dns.Err)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("the nexus daemon is not reachable at %s: connection refused (nothing listens there; is the daemon running?)", base)
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return fmt.Errorf("the nexus daemon is not reachable at %s: no answer in time", base)
	}
	return fmt.Errorf("the nexus daemon is not reachable at %s: the connection failed", base)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
