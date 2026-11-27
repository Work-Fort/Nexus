package domain

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// fakeDNS answers from a table and counts lookups; a name that is not in it fails.
type fakeDNS struct {
	table map[string][]string
	calls int
}

func (f *fakeDNS) Lookup(_ context.Context, host string) ([]string, error) {
	f.calls++
	if a, ok := f.table[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func allowed(t *testing.T, l *Allowlist, a string) (bool, error) {
	t.Helper()
	return l.Allowed(context.Background(), netip.MustParseAddr(a))
}

func TestAllowlistListedAddress(t *testing.T) {
	dns := &fakeDNS{}
	l, err := NewAllowlist([]string{"100.64.0.1"}, dns, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowed(t, l, "100.64.0.1"); !ok {
		t.Error("a listed address is refused")
	}
	if ok, err := allowed(t, l, "100.64.0.2"); ok || err != nil {
		t.Errorf("another address: %v %v", ok, err)
	}
	if dns.calls != 0 {
		t.Errorf("addresses need no lookup (%d)", dns.calls)
	}
}

func TestAllowlistNameResolvesToTheSource(t *testing.T) {
	dns := &fakeDNS{table: map[string][]string{"head.example.internal": {"100.64.0.1", "fd00::1"}}}
	l, _ := NewAllowlist([]string{"Head.Example.Internal."}, dns, nil, nil)
	for _, a := range []string{"100.64.0.1", "fd00::1", "::ffff:100.64.0.1"} {
		if ok, err := allowed(t, l, a); !ok || err != nil {
			t.Errorf("%s: %v %v", a, ok, err)
		}
	}
	if ok, err := allowed(t, l, "100.64.0.9"); ok || err != nil {
		t.Errorf("an address the name does not have: %v %v", ok, err)
	}
}

// An address change is picked up on the next request: the source is not in the cached set, so
// the name is looked up once more before the request is refused.
func TestAllowlistAddressChangeAfterMiss(t *testing.T) {
	dns := &fakeDNS{table: map[string][]string{"head.example.internal": {"100.64.0.1"}}}
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l, _ := NewAllowlist([]string{"head.example.internal"}, dns, clk.now, nil)
	if ok, _ := allowed(t, l, "100.64.0.1"); !ok {
		t.Fatal("first address refused")
	}
	if ok, _ := allowed(t, l, "100.64.0.1"); !ok || dns.calls != 1 {
		t.Fatalf("a cached answer was looked up again (%d lookups)", dns.calls)
	}
	dns.table["head.example.internal"] = []string{"100.64.0.7"} // the VPN address changed, no time passed
	if ok, err := allowed(t, l, "100.64.0.7"); !ok || err != nil {
		t.Errorf("the new address after a miss: %v %v", ok, err)
	}
	if dns.calls != 2 {
		t.Errorf("one extra lookup expected, %d in all", dns.calls)
	}
	if ok, _ := allowed(t, l, "100.64.0.1"); ok {
		t.Error("the old address is still allowed after the name moved")
	}
}

func TestAllowlistResolutionErrorRefuses(t *testing.T) {
	dns := &fakeDNS{}
	var logged []string
	l, _ := NewAllowlist([]string{"100.64.0.1", "head.example.internal"}, dns, nil, func(name string, err error) { logged = append(logged, name) })
	ok, err := allowed(t, l, "100.64.0.9")
	if ok || err == nil || !strings.Contains(err.Error(), "head.example.internal") {
		t.Fatalf("%v %v", ok, err)
	}
	if len(logged) != 1 {
		t.Errorf("logged %v", logged)
	}
	if ok, err := allowed(t, l, "100.64.0.1"); !ok || err != nil {
		t.Errorf("a listed address needs no lookup: %v %v", ok, err)
	}
}

func TestAllowlistCacheExpiry(t *testing.T) {
	dns := &fakeDNS{table: map[string][]string{"head.example.internal": {"100.64.0.1"}}}
	clk := &fakeClock{t: time.Unix(1000, 0)}
	l, _ := NewAllowlist([]string{"head.example.internal"}, dns, clk.now, nil)
	allowed(t, l, "100.64.0.1")
	clk.t = clk.t.Add(AllowlistCacheTTL - time.Second)
	allowed(t, l, "100.64.0.1")
	if dns.calls != 1 {
		t.Fatalf("looked up inside the cache time (%d)", dns.calls)
	}
	clk.t = clk.t.Add(2 * time.Second)
	dns.table["head.example.internal"] = []string{"100.64.0.5"}
	if ok, _ := allowed(t, l, "100.64.0.5"); !ok || dns.calls != 2 {
		t.Errorf("after expiry: %v, %d lookups", ok, dns.calls)
	}
}

func TestParseAllowEntry(t *testing.T) {
	for _, s := range []string{"10.0.0.1", "fd00::2", "head.example.internal", "head.example.internal."} {
		if _, _, err := ParseAllowEntry(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for s, want := range map[string]string{"head": "without a domain", "": "empty", "10.0.0.0/8": "not an IP", "bad name.example": "not an IP", "-a.example": "not an IP"} {
		if _, _, err := ParseAllowEntry(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", s, err, want)
		}
	}
}
