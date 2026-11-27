package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrNoSuchHost: no resolver knows the name.
var ErrNoSuchHost = errors.New("the host name does not resolve")

// Resolver finds a host's addresses the way the rest of the system does. nexus is a
// static binary without cgo, so Go's own resolver reads /etc/resolv.conf and never asks NSS.
// On a machine where systemd-resolved knows names that plain DNS with the listed search
// domains does not (per-link search domains, a VPN's names), Go's resolver fails, and
// slowly. So the order here is: systemd-resolved over its varlink socket, then the system's
// getent, then Go's resolver. Each step has a short time limit. Answers are kept for the
// life of the process.
type Resolver struct {
	Socket  string        // systemd-resolved's varlink socket; "" skips it
	Getent  string        // the getent command; "" skips it
	Timeout time.Duration // per step
	// Fallback is the last step. nil means Go's resolver.
	Fallback func(ctx context.Context, host string) ([]string, error)

	// NoCache asks for a fresh answer every time (the daemon's allowlist keeps its own, short, cache).
	NoCache bool

	mu    sync.Mutex
	cache map[string][]string
}

// SystemResolver is the resolver the client and the MCP bridge use.
func SystemResolver() *Resolver {
	return &Resolver{Socket: "/run/systemd/resolve/io.systemd.Resolve", Getent: "getent", Timeout: 3 * time.Second}
}

// Lookup returns the host's addresses, IPv4 first.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	r.mu.Lock()
	hit := r.cache[host]
	r.mu.Unlock()
	if len(hit) > 0 && !r.NoCache {
		return hit, nil
	}
	steps := []func(context.Context, string) ([]string, error){}
	if r.Socket != "" {
		steps = append(steps, r.viaResolved)
	}
	if r.Getent != "" {
		steps = append(steps, r.viaGetent)
	}
	if r.Fallback != nil {
		steps = append(steps, r.Fallback)
	} else {
		steps = append(steps, func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		})
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			break
		}
		sctx, cancel := context.WithTimeout(ctx, r.Timeout)
		addrs, err := step(sctx, host)
		cancel()
		if err == nil && len(addrs) > 0 {
			addrs = v4First(addrs)
			if r.NoCache {
				return addrs, nil
			}
			r.mu.Lock()
			if r.cache == nil {
				r.cache = map[string][]string{}
			}
			r.cache[host] = addrs
			r.mu.Unlock()
			return addrs, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNoSuchHost, host)
}

func v4First(addrs []string) []string {
	var v4, v6 []string
	for _, a := range addrs {
		if ip := net.ParseIP(a); ip == nil {
			continue
		} else if ip.To4() != nil {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return append(v4, v6...)
}

// viaResolved asks systemd-resolved over varlink: one JSON message ended by a zero byte
// each way.
func (r *Resolver) viaResolved(ctx context.Context, host string) ([]string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", r.Socket)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req, _ := json.Marshal(map[string]any{"method": "io.systemd.Resolve.ResolveHostname", "parameters": map[string]any{"name": host}})
	if _, err := conn.Write(append(req, 0)); err != nil {
		return nil, err
	}
	raw, err := bufio.NewReader(conn).ReadBytes(0)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Error      string `json:"error"`
		Parameters struct {
			Addresses []struct {
				Raw []int `json:"address"` // the address bytes as numbers
			} `json:"addresses"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(raw[:len(raw)-1], &resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	var out []string
	for _, a := range resp.Parameters.Addresses {
		if len(a.Raw) != 4 && len(a.Raw) != 16 {
			continue
		}
		ip := make(net.IP, len(a.Raw))
		for i, b := range a.Raw {
			ip[i] = byte(b)
		}
		out = append(out, ip.String())
	}
	return out, nil
}

// viaGetent runs "getent ahosts <host>". The host is a URL's host name; one starting with
// "-" is refused so it cannot be read as an option.
func (r *Resolver) viaGetent(ctx context.Context, host string) ([]string, error) {
	if strings.HasPrefix(host, "-") {
		return nil, ErrNoSuchHost
	}
	out, err := exec.CommandContext(ctx, r.Getent, "ahosts", host).Output()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var addrs []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || seen[f[0]] || net.ParseIP(f[0]) == nil {
			continue
		}
		seen[f[0]] = true
		addrs = append(addrs, f[0])
	}
	return addrs, nil
}

// ConnectTimeout is how long one connection attempt may take.
const ConnectTimeout = 5 * time.Second

// Transport returns an HTTP transport that resolves names with r and gives up on a
// connection attempt after ConnectTimeout.
func Transport(r *Resolver) *http.Transport {
	return &http.Transport{Proxy: nil, MaxIdleConns: 2, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		addrs, err := r.Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		d := net.Dialer{Timeout: ConnectTimeout}
		var last error
		for _, a := range addrs {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(a, port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}}
}

// Explain says in plain words why the daemon at base could not be reached.
func Explain(base string, err error) error {
	var dns *net.DNSError
	switch {
	case errors.Is(err, ErrNoSuchHost) || errors.As(err, &dns):
		return fmt.Errorf("the nexus daemon is not reachable at %s: the host name does not resolve on this machine", base)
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
