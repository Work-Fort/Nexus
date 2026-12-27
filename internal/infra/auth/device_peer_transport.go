// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrDevicePeerEndpoint is a request to a host or scheme the device-peer
// transport has not been configured for.
var ErrDevicePeerEndpoint = errors.New("device-peer transport: endpoint not configured")

// DevicePeerEndpoint is one configured https:// endpoint of a device peer.
type DevicePeerEndpoint struct {
	URL string
	// ServerName overrides the verified TLS server name (default: the URL host).
	ServerName string
}

// DevicePeerTransport is the dedicated outbound transport for remote-device
// peer RPCs. It presents only the validated device-peer client certificate,
// verifies peer servers against its own roots with standard hostname checks,
// speaks TLS 1.3 only, adds no peer token or bearer header, and refuses any
// host:port or scheme that is not a configured endpoint. TLS session
// resumption is disabled, and when the identity rotates (or drops a rejected
// pair) every idle connection is closed, so the next request handshakes afresh
// with the new pinned key.
type DevicePeerTransport struct {
	byHost map[string]*http.Transport
	id     *DevicePeerIdentity
	mu     sync.Mutex
	gen    uint64
}

// NewDevicePeerTransport builds the transport for endpoints.
func NewDevicePeerTransport(id *DevicePeerIdentity, roots *x509.CertPool, endpoints []DevicePeerEndpoint) (*DevicePeerTransport, error) {
	if id == nil || roots == nil {
		return nil, errors.New("device-peer transport needs an identity and server roots")
	}
	t := &DevicePeerTransport{byHost: map[string]*http.Transport{}, id: id, gen: id.Generation()}
	for _, ep := range endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("device-peer endpoint %q must be an https:// URL", ep.URL)
		}
		key := hostKey(u)
		sn := strings.TrimSpace(ep.ServerName)
		if sn == "" {
			sn = u.Hostname()
		}
		if prev, dup := t.byHost[key]; dup {
			if prev.TLSClientConfig.ServerName != sn {
				return nil, fmt.Errorf("device-peer endpoint %s is configured with two server names", key)
			}
			continue
		}
		tlsCfg := &tls.Config{
			MinVersion:           tls.VersionTLS13,
			RootCAs:              roots,
			ServerName:           sn,
			GetClientCertificate: id.GetClientCertificate,
			ClientSessionCache:   nil, // no resumption: every connection proves the current key
		}
		t.byHost[key] = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	return t, nil
}

func hostKey(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// RoundTrip sends req over the configured endpoint's TLS transport. It strips
// any Authorization or peer-token header so no shared secret ever leaves on it.
func (t *DevicePeerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr, err := t.transportFor(req.URL)
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if err := t.syncIdentity(); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if req.Header.Get("Authorization") != "" || req.Header.Get(HeaderPeerToken) != "" {
		req = req.Clone(req.Context())
		req.Header.Del("Authorization")
		req.Header.Del(HeaderPeerToken)
	}
	return tr.RoundTrip(req)
}

// syncIdentity reloads the identity if its files changed and closes every
// idle connection when the served certificate was replaced or dropped. It
// fails closed when no valid pinned certificate is available.
func (t *DevicePeerTransport) syncIdentity() error {
	err := t.id.Check()
	t.mu.Lock()
	defer t.mu.Unlock()
	if g := t.id.Generation(); g != t.gen {
		t.gen = g
		t.closeIdleLocked()
	}
	return err
}

// CloseIdleConnections closes idle connections on every endpoint transport.
func (t *DevicePeerTransport) CloseIdleConnections() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closeIdleLocked()
}

func (t *DevicePeerTransport) closeIdleLocked() {
	for _, tr := range t.byHost {
		tr.CloseIdleConnections()
	}
}

func (t *DevicePeerTransport) transportFor(u *url.URL) (*http.Transport, error) {
	if u == nil || (u.Scheme != "https" && u.Scheme != "wss") {
		return nil, ErrDevicePeerEndpoint
	}
	tr, ok := t.byHost[hostKey(u)]
	if !ok {
		return nil, ErrDevicePeerEndpoint
	}
	return tr, nil
}

// TLSConfigFor returns a clone of the TLS client configuration for the
// configured endpoint u (https:// or wss://), for WebSocket dialers.
//
// The clone always offers only ALPN "http/1.1": net/http fills the shared
// TLSClientConfig.NextProtos with "h2" after the first HTTP/2 request, and a
// WebSocket handshake that negotiates h2 fails.
func (t *DevicePeerTransport) TLSConfigFor(u *url.URL) (*tls.Config, error) {
	tr, err := t.transportFor(u)
	if err != nil {
		return nil, err
	}
	if err := t.syncIdentity(); err != nil {
		return nil, err
	}
	cfg := tr.TLSClientConfig.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	return cfg, nil
}

// ErrDevicePeerRedirect is returned for any redirect a device peer answers with.
var ErrDevicePeerRedirect = errors.New("device-peer transport: redirects are refused")

// NoRedirect is an http.Client CheckRedirect that refuses every redirect.
func NoRedirect(*http.Request, []*http.Request) error { return ErrDevicePeerRedirect }
