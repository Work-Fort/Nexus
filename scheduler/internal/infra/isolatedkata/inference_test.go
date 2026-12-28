// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type memGrants struct {
	mu      sync.Mutex
	created []domain.ChannelGrant
	revoked map[string]string
}

func (m *memGrants) CreateChannelGrant(_ context.Context, g domain.ChannelGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.created = append(m.created, g)
	return nil
}
func (m *memGrants) CheckChannelGrant(context.Context, string, string, int, bool) (domain.ChannelGrant, error) {
	return domain.ChannelGrant{}, domain.ErrChannelNotReleased
}
func (m *memGrants) ConsumeChannelGrant(context.Context, string, string, int, int) error {
	return domain.ErrChannelNotReleased
}
func (m *memGrants) RevokeChannelGrant(_ context.Context, _, gen string, _ int, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revoked == nil {
		m.revoked = map[string]string{}
	}
	m.revoked[gen] = reason
	return nil
}

const testCA = `-----BEGIN CERTIFICATE-----
MIIBdzCCAR2gAwIBAgIBATAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDEwR0ZXN0MB4X
DTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowDzENMAsGA1UEAxMEdGVzdDBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABEhLW0D0gGZxW8hUu6Ql6g1E9e4a2B3n
-----END CERTIFICATE-----`

func binder(g *memGrants, listen func(string, uint32) (net.Listener, error), ca []byte) InferenceBinder {
	return InferenceBinder{
		Ceilings: map[string]domain.InferenceCeiling{"local": {Origin: "https://up.invalid", CAFile: "/ca.pem",
			AuthEnv: "UP_KEY", Routes: []string{"/v1/responses"}, Models: []string{"m1"}, MaxTokens: 10,
			MaxRequests: 2, MaxTokenBudget: 20, MaxConcurrency: 1, MaxRequestBytes: 1024,
			IdleTimeout: time.Second, TotalTimeout: time.Second}},
		Grants:   g,
		ReadFile: func(string) ([]byte, error) { return ca, nil },
		Getenv:   func(k string) string { return map[string]string{"UP_KEY": "secret"}[k] },
		Listen:   listen,
	}
}

func TestInferenceBinderRefusesBeforeGrant(t *testing.T) {
	g := &memGrants{}
	listened := false
	b := binder(g, func(string, uint32) (net.Listener, error) { listened = true; return nil, errors.New("x") }, []byte(testCA))
	in := ik.InferenceBind{MemberJobID: "j", Generation: "g1", Attempt: 1, Endpoint: "other", NetNSPath: "/ns", Port: 1025}
	if _, err := b.Bind(context.Background(), in); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("unallowlisted endpoint: %v", err)
	}
	in.Endpoint, in.Port = "local", 1024
	if _, err := b.Bind(context.Background(), in); err == nil {
		t.Fatal("control port accepted")
	}
	if listened || len(g.created) != 0 {
		t.Fatal("refused bind created a grant or a listener")
	}
}

// A bind failure revokes the just-created grant and returns no channel.
func TestInferenceBinderBindFailureRevokesGrant(t *testing.T) {
	g := &memGrants{}
	b := binder(g, func(string, uint32) (net.Listener, error) { return nil, errors.New("eaddrinuse") }, nil)
	in := ik.InferenceBind{MemberJobID: "j", Generation: "g1", Attempt: 1, Endpoint: "local", NetNSPath: "/ns", Port: 1025}
	// a CA that does not parse is refused before any grant
	if _, err := b.Bind(context.Background(), in); !errors.Is(err, domain.ErrChannelRefused) || len(g.created) != 0 {
		t.Fatalf("bad CA: %v %d", err, len(g.created))
	}
	b = binder(g, func(string, uint32) (net.Listener, error) { return nil, errors.New("eaddrinuse") }, selfSigned(t))
	ch, err := b.Bind(context.Background(), in)
	if ch != nil || !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("bind failure: %v %v", ch, err)
	}
	if len(g.created) != 1 || g.revoked["g1"] != "bind failed" {
		t.Fatalf("grant not revoked after bind failure: %+v %v", g.created, g.revoked)
	}
	if gr := g.created[0]; gr.Route != "/v1/responses" || gr.MaxTokens != 10 || gr.RequestBudget != 2 || gr.Endpoint != "local" {
		t.Fatalf("grant outside ceiling: %+v", gr)
	}
}

// A bound channel is served unbound: it denies until BindLiveTarget, and Revoke closes it.
func TestInferenceBinderServesUnbound(t *testing.T) {
	g := &memGrants{}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := binder(g, func(string, uint32) (net.Listener, error) { return tl, nil }, selfSigned(t))
	ch, err := b.Bind(context.Background(), ik.InferenceBind{MemberJobID: "j", Generation: "g1", Attempt: 1,
		Endpoint: "local", NetNSPath: "/ns", Port: 1025})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", tl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 1)); n != 0 {
		t.Fatal("unbound channel answered")
	}
	_ = c.Close()
	if err := ch.Revoke(context.Background(), "exit"); err != nil || !ch.Revoked() || g.revoked["g1"] != "exit" {
		t.Fatalf("revoke: %v", err)
	}
}

func selfSigned(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
