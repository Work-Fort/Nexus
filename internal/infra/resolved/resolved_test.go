// SPDX-License-Identifier: Apache-2.0
package resolved

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestBuildDNSPayload(t *testing.T) {
	got, err := buildDNSPayload("127.0.0.100")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got[0].Family != 2 {
		t.Errorf("family = %d, want 2", got[0].Family)
	}
	if len(got[0].Address) != 4 {
		t.Errorf("address len = %d, want 4", len(got[0].Address))
	}
	want := []byte{127, 0, 0, 100}
	for i, b := range got[0].Address {
		if b != want[i] {
			t.Errorf("address[%d] = %d, want %d", i, b, want[i])
		}
	}
}

func TestBuildDNSPayloadInvalidIP(t *testing.T) {
	_, err := buildDNSPayload("not-an-ip")
	if err == nil {
		t.Error("expected error for invalid IP")
	}
}

func TestBuildDNSPayloadIPv6(t *testing.T) {
	_, err := buildDNSPayload("::1")
	if err == nil {
		t.Error("expected error for IPv6 address")
	}
}

func TestBuildDomainsPayload(t *testing.T) {
	got := buildDomainsPayload([]string{"nexus", "work-fort"})
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if got[0].Domain != "nexus" || !got[0].RoutingOnly {
		t.Errorf("got[0] = %+v, want {nexus, true}", got[0])
	}
	if got[1].Domain != "work-fort" || !got[1].RoutingOnly {
		t.Errorf("got[1] = %+v, want {work-fort, true}", got[1])
	}
}

// fakeHost is a host with the DNS link and resolved.
type fakeHost struct {
	ifindex    int
	unknownFor int  // calls until resolved knows the link
	ignored    bool // resolved has no scope for the link
	state      linkState

	helperErr, setErr, stateErr error
	calls                       []string
}

func (f *fakeHost) helper(command string) error {
	f.calls = append(f.calls, command)
	if f.helperErr != nil {
		return f.helperErr
	}
	f.ifindex = 0
	if command == "setup-dns-link" {
		f.ifindex = 7
	}
	return nil
}

func (f *fakeHost) known() error {
	if f.unknownFor > 0 {
		f.unknownFor--
		return callError("call", dbus.Error{Name: errNoSuchLink})
	}
	return nil
}

func (f *fakeHost) SetLink(_ context.Context, _ int, dns []dnsEntry, domains []domainEntry) error {
	f.calls = append(f.calls, "set")
	if err := errors.Join(f.known(), f.setErr); err != nil {
		return err
	}
	f.state = linkState{DNS: dns, Domains: domains}
	if !f.ignored {
		f.state.ScopesMask = scopeDNS
	}
	return nil
}

func (f *fakeHost) LinkState(context.Context, int) (linkState, error) {
	return f.state, errors.Join(f.known(), f.stateErr)
}

func (f *fakeHost) RevertLink(context.Context, int) error {
	f.calls = append(f.calls, "revert")
	return nil
}

func (f *fakeHost) Close() error { return nil }

func (f *fakeHost) ops() *Ops {
	o := NewOps("unused", "127.0.0.100", []string{"nexus", "Example."})
	o.helper = f.helper
	o.index = func() (int, error) { return f.ifindex, nil }
	o.dial = func() (client, error) { return f, nil }
	o.settle = 0
	return o
}

func TestIsRegistered(t *testing.T) {
	dns := []dnsEntry{{Family: 2, Address: []byte{127, 0, 0, 100}}}
	domains := []domainEntry{{"nexus", true}, {"example", true}}
	tests := []struct {
		name string
		host fakeHost
		want bool
	}{
		{"in use", fakeHost{ifindex: 7, state: linkState{scopeDNS, dns, domains}}, true},
		{"no link", fakeHost{state: linkState{scopeDNS, dns, domains}}, false},
		{"unknown to resolved", fakeHost{ifindex: 7, unknownFor: 1, state: linkState{scopeDNS, dns, domains}}, false},
		{"no scope", fakeHost{ifindex: 7, state: linkState{0, dns, domains}}, false},
		{"only another scope", fakeHost{ifindex: 7, state: linkState{1 << 1, dns, domains}}, false},
		{"no server", fakeHost{ifindex: 7, state: linkState{scopeDNS, nil, domains}}, false},
		{"other server", fakeHost{ifindex: 7, state: linkState{scopeDNS, []dnsEntry{{2, []byte{127, 0, 0, 9}}}, domains}}, false},
		{"missing domain", fakeHost{ifindex: 7, state: linkState{scopeDNS, dns, domains[:1]}}, false},
		{"search domain", fakeHost{ifindex: 7, state: linkState{scopeDNS, dns, []domainEntry{{"nexus", true}, {"example", false}}}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.host.ops().IsRegistered()
			if err != nil || got != tt.want {
				t.Errorf("got %v, %v, want %v", got, err, tt.want)
			}
		})
	}

	f := fakeHost{ifindex: 7, stateErr: errors.New("no resolved")}
	if _, err := f.ops().IsRegistered(); err == nil {
		t.Error("no error if resolved can't be asked")
	}
}

func TestRegister(t *testing.T) {
	f := &fakeHost{}
	o := f.ops()
	if err := o.Register(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls, " "); got != "setup-dns-link set" {
		t.Errorf("calls %q", got)
	}
	if ok, err := o.IsRegistered(); !ok || err != nil {
		t.Errorf("IsRegistered = %v, %v after Register", ok, err)
	}
}

func TestRegisterWaitsForResolved(t *testing.T) {
	f := &fakeHost{unknownFor: 2}
	o := f.ops()
	o.settle = time.Minute // not reached
	if err := o.Register(); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterErrors(t *testing.T) {
	denied := errors.New("Access denied")
	for name, f := range map[string]*fakeHost{
		"helper fails":        {helperErr: errors.New("no dummy links")},
		"access denied":       {setErr: denied},
		"link stays unknown":  {unknownFor: 100},
		"link stays ignored":  {ignored: true},
		"state can't be read": {stateErr: errors.New("gone")},
	} {
		if err := f.ops().Register(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	// An error that waiting can't fix must not be retried.
	f := &fakeHost{setErr: denied}
	o := f.ops()
	o.settle = time.Minute
	if err := o.Register(); !errors.Is(err, denied) {
		t.Errorf("err = %v, want %v", err, denied)
	}
	if got := strings.Join(f.calls, " "); got != "setup-dns-link set" {
		t.Errorf("calls %q, want one set", got)
	}
}

func TestUnregister(t *testing.T) {
	f := &fakeHost{ifindex: 7}
	if err := f.ops().Unregister(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.calls, " "); got != "remove-dns-link" {
		t.Errorf("calls %q", got)
	}

	f = &fakeHost{ifindex: 7, helperErr: errors.New("no capability")}
	if err := f.ops().Unregister(); !errors.Is(err, f.helperErr) {
		t.Errorf("err = %v, want %v", err, f.helperErr)
	}
	if got := strings.Join(f.calls, " "); got != "remove-dns-link revert" {
		t.Errorf("calls %q", got)
	}
}

func TestInvalidServer(t *testing.T) {
	o := NewOps("unused", "::1", []string{"nexus"})
	if err := o.Register(); err == nil {
		t.Error("Register: no error")
	}
	if _, err := o.IsRegistered(); err == nil {
		t.Error("IsRegistered: no error")
	}
}

// The properties of a link arrive as variants. Send some through the D-Bus
// encoding to check that they decode into linkState.
func TestDecodeLinkProperties(t *testing.T) {
	want := linkState{
		ScopesMask: scopeDNS,
		DNS:        []dnsEntry{{2, []byte{127, 0, 0, 100}}},
		Domains:    []domainEntry{{"nexus", true}, {"example", false}},
	}
	var got linkState
	for _, p := range []struct{ src, dest any }{
		{want.ScopesMask, &got.ScopesMask},
		{want.DNS, &got.DNS},
		{want.Domains, &got.Domains},
	} {
		v := dbus.MakeVariant(p.src)
		msg := &dbus.Message{
			Type: dbus.TypeMethodReply,
			Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldReplySerial: dbus.MakeVariant(uint32(1)),
				dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(v)),
			},
			Body: []any{v},
		}
		var buf bytes.Buffer
		if err := msg.EncodeTo(&buf, binary.LittleEndian); err != nil {
			t.Fatal(err)
		}
		decoded, err := dbus.DecodeMessage(&buf)
		if err != nil {
			t.Fatal(err)
		}
		var value dbus.Variant
		if err := dbus.Store(decoded.Body, &value); err != nil {
			t.Fatal(err)
		}
		if err := value.Store(p.dest); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
