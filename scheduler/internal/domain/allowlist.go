package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HostResolver is the port that finds the current addresses of a host name.
type HostResolver interface {
	Lookup(ctx context.Context, host string) ([]string, error)
}

const (
	// AllowlistCacheTTL is how long the addresses of a listed name are kept.
	AllowlistCacheTTL = 60 * time.Second
	// AllowlistLookupTimeout bounds one lookup, so a request never waits long on DNS.
	AllowlistLookupTimeout = 4 * time.Second
)

var fqdnRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)

// ParseAllowEntry reports whether an allowlist entry is an IP address (addr is set) or a fully
// qualified DNS name (name is set, without a trailing dot). A name without a dot is refused:
// the resolver's search list would expand it to some other machine.
func ParseAllowEntry(s string) (addr netip.Addr, name string, err error) {
	s = strings.TrimSpace(s)
	if a, perr := netip.ParseAddr(s); perr == nil {
		return a.WithZone("").Unmap(), "", nil
	}
	switch {
	case s == "":
		return netip.Addr{}, "", errors.New("is empty")
	case !strings.Contains(strings.TrimSuffix(s, "."), "."):
		return netip.Addr{}, "", fmt.Errorf("%q is a name without a domain: the resolver's search list may expand it to another machine; use a fully qualified name (such as head.example.internal) or an IP address", s)
	case len(s) > 253 || !fqdnRE.MatchString(s):
		return netip.Addr{}, "", fmt.Errorf("%q is not an IP address or a fully qualified DNS name (a network is not accepted)", s)
	}
	return netip.Addr{}, strings.TrimSuffix(strings.ToLower(s), "."), nil
}

// Allowlist decides whether a source address may act: it equals a listed IP address, or it is
// among the current addresses of a listed DNS name. A name's addresses are cached for a short
// time; a source that is not in the cached set makes one fresh lookup before it is refused, so
// an address change takes effect on the next request. Nothing here runs on a timer: a lookup
// happens only when a request is checked.
type Allowlist struct {
	addrs   map[netip.Addr]bool
	names   []string
	res     HostResolver
	now     func() time.Time
	onError func(name string, err error)

	mu    sync.Mutex
	cache map[string]allowCached
}

type allowCached struct {
	addrs []netip.Addr
	at    time.Time
}

// NewAllowlist builds the list from its entries (IP addresses and fully qualified names). now
// may be nil (the clock), and onError, called for each failed lookup, may be nil.
func NewAllowlist(entries []string, res HostResolver, now func() time.Time, onError func(name string, err error)) (*Allowlist, error) {
	if now == nil {
		now = time.Now
	}
	l := &Allowlist{addrs: map[netip.Addr]bool{}, res: res, now: now, onError: onError, cache: map[string]allowCached{}}
	for _, e := range entries {
		a, name, err := ParseAllowEntry(e)
		if err != nil {
			return nil, err
		}
		if name == "" {
			l.addrs[a] = true
		} else {
			l.names = append(l.names, name)
		}
	}
	if len(l.names) > 0 && res == nil {
		return nil, errors.New("a name is listed and there is no resolver")
	}
	return l, nil
}

// Empty reports whether nothing is listed.
func (l *Allowlist) Empty() bool { return len(l.addrs) == 0 && len(l.names) == 0 }

// Allowed reports whether addr may act. The error is a failed lookup of a listed name that
// left the address unexplained: the request is refused, and the error names the entry.
func (l *Allowlist) Allowed(ctx context.Context, addr netip.Addr) (bool, error) {
	addr = addr.WithZone("").Unmap()
	if l.addrs[addr] {
		return true, nil
	}
	var firstErr error
	fresh := map[string]bool{} // names looked up during this call
	for pass := 0; pass < 2; pass++ {
		for _, name := range l.names {
			if pass == 1 && fresh[name] {
				continue // looked up a moment ago: a second lookup cannot differ
			}
			got, ok := l.cached(name)
			if pass == 1 || !ok {
				var err error
				got, err = l.lookup(ctx, name)
				fresh[name] = true
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
			}
			for _, a := range got {
				if a == addr {
					return true, nil
				}
			}
		}
	}
	return false, firstErr
}

// Names returns the listed names.
func (l *Allowlist) Names() []string { return append([]string(nil), l.names...) }

func (l *Allowlist) cached(name string) ([]netip.Addr, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.cache[name]
	if !ok || l.now().Sub(c.at) >= AllowlistCacheTTL {
		return nil, false
	}
	return c.addrs, true
}

func (l *Allowlist) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	lctx, cancel := context.WithTimeout(ctx, AllowlistLookupTimeout)
	defer cancel()
	raw, err := l.res.Lookup(lctx, name)
	if err == nil && len(raw) == 0 {
		err = errors.New("no address")
	}
	if err != nil {
		err = fmt.Errorf("accept_workers_from: %q could not be resolved: %w", name, err)
		if l.onError != nil {
			l.onError(name, err)
		}
		return nil, err
	}
	var out []netip.Addr
	for _, s := range raw {
		if a, perr := netip.ParseAddr(s); perr == nil {
			out = append(out, a.WithZone("").Unmap())
		} else if ip := net.ParseIP(s); ip != nil {
			if a, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	l.mu.Lock()
	l.cache[name] = allowCached{addrs: out, at: l.now()}
	l.mu.Unlock()
	return out, nil
}
