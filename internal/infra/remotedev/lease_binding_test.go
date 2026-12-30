// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// An owner-lend asks Hive with owner_lend for the recipient, and accepts only
// the "owner_lend" answer: an older Hive that ignores the field answers
// another question.
func TestHiveAuthzOwnerLend(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		allowed      bool
	}{
		{"owner_lend allowed", `{"allowed":true,"reason":"owner_lend"}`, true},
		{"older hive answers owner", `{"allowed":true,"reason":"owner"}`, false},
		{"older hive answers granted_agent", `{"allowed":true,"reason":"granted_agent"}`, false},
		{"inactive recipient", `{"allowed":false,"reason":"missing_capability"}`, false},
		{"unknown recipient", `{"allowed":false,"reason":"unknown_principal"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&got)
				_, _ = w.Write([]byte(tc.answer))
			}))
			defer srv.Close()
			h, err := NewHiveAuthz(HiveAuthzConfig{URL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			ok, _, err := h.CheckDeviceUse(context.Background(), domain.RemoteDeviceAuthzRequest{Principal: "bob", Kind: "adb", Serial: "S1", Owner: "alice", OwnerLend: true})
			if err != nil || ok != tc.allowed {
				t.Fatalf("got %v %v, want %v", ok, err, tc.allowed)
			}
			res, _ := got["resource"].(map[string]any)
			if got["owner_lend"] != true || got["principal"] != "bob" || got["capability"] != CapabilityDeviceUse || res["type"] != "device" || res["owner"] != "alice" {
				t.Fatalf("request = %v", got)
			}
		})
	}
	// A standing check never sends owner_lend.
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"allowed":true,"reason":"granted_agent"}`))
	}))
	defer srv.Close()
	h, _ := NewHiveAuthz(HiveAuthzConfig{URL: srv.URL})
	if ok, _, _ := h.CheckDeviceUse(context.Background(), domain.RemoteDeviceAuthzRequest{Principal: "bob", Kind: "adb"}); !ok {
		t.Fatal("standing check denied")
	}
	if _, set := got["owner_lend"]; set {
		t.Fatalf("standing check sent owner_lend: %v", got)
	}
}

func TestStreamBindingFromLeaseRecord(t *testing.T) {
	for _, kind := range []string{"adb", "serial", "browser"} {
		l := &lease{id: "rdl_1", generation: 7, lessee: "bob", lentBy: "alice", dev: &device{id: "rdev_1", kind: kind}}
		f, err := streamBinding(3, l)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if f.GetLeaseId() != "rdl_1" || f.GetLeaseGeneration() != 7 || f.GetKind() != kind || f.GetDeviceId() != "rdev_1" || f.GetRecipient() != "bob" || f.GetStreamId() != 3 {
			t.Fatalf("%s: frame = %v", kind, f)
		}
	}
	// No recipient or no generation: newer kinds open no stream, and the
	// binding is never sent in part.
	for _, kind := range []string{"serial", "browser"} {
		for name, l := range map[string]*lease{
			"no recipient":  {id: "rdl_1", generation: 7, dev: &device{id: "rdev_1", kind: kind}},
			"no generation": {id: "rdl_1", lessee: "bob", dev: &device{id: "rdev_1", kind: kind}},
		} {
			if f, err := streamBinding(1, l); err == nil {
				t.Fatalf("%s %s: opened %v", kind, name, f)
			}
		}
	}
	// The lender is never the recipient.
	if f, err := streamBinding(1, &lease{id: "rdl_1", generation: 2, lessee: "alice", lentBy: "alice", dev: &device{id: "rdev_1", kind: "serial"}}); err == nil {
		t.Fatalf("lender as recipient: %v", f)
	}
	// adb, bridged before the binding existed, keeps the older frame
	// without any part of the binding.
	f, err := streamBinding(1, &lease{id: "rdl_1", generation: 7, dev: &device{id: "rdev_1", kind: "adb"}})
	if err != nil || f.GetLeaseId() != "" || f.GetLeaseGeneration() != 0 || f.GetKind() != "" || f.GetRecipient() != "" {
		t.Fatalf("legacy adb: %v %v", f, err)
	}
}

func TestEndpointSnapshotDurationAndNoIdentity(t *testing.T) {
	ep := endpointView("rdl_1", "serial", "10.0.0.1:5555", nil, true)
	if !ep.GetUntilRevoked() || ep.GetExpiresAt() != "" {
		t.Fatalf("until_revoked endpoint = %v", ep)
	}
	exp := time.Now().Add(200 * 365 * 24 * time.Hour)
	ep = endpointView("rdl_1", "serial", "10.0.0.1:5555", &exp, false)
	if ep.GetUntilRevoked() || ep.GetExpiresAt() == "" {
		t.Fatalf("deadline endpoint = %v", ep)
	}
	// Neither (a run-bound lease) is never reported as until_revoked.
	if ep := endpointView("rdl_1", "adb", "10.0.0.1:5555", nil, false); ep.GetUntilRevoked() || ep.GetExpiresAt() != "" {
		t.Fatalf("run-bound endpoint = %v", ep)
	}
	raw, _ := json.Marshal(ep)
	for _, k := range []string{"recipient", "lessee", "lent_by", "owner"} {
		if strings.Contains(string(raw), k) {
			t.Fatalf("snapshot names %s: %s", k, raw)
		}
	}
}

func TestLeaseTTLDurations(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	m := New(Options{Now: func() time.Time { return now }})
	if ttl, err := m.leaseTTL(0, time.Time{}, false, DefaultStandaloneTTL); err != nil || ttl != DefaultStandaloneTTL {
		t.Fatalf("absent: %v %v, want the finite default", ttl, err)
	}
	if ttl, err := m.leaseTTL(0, time.Time{}, true, DefaultStandaloneTTL); err != nil || ttl != 0 {
		t.Fatalf("until_revoked: %v %v", ttl, err)
	}
	far := now.Add(100 * 365 * 24 * time.Hour) // beyond int32 seconds
	if ttl, err := m.leaseTTL(0, far, false, DefaultStandaloneTTL); err != nil || ttl != far.Sub(now) {
		t.Fatalf("far deadline: %v %v", ttl, err)
	}
	if ttl, err := m.leaseTTL(30*24*time.Hour, time.Time{}, false, DefaultStandaloneTTL); err != nil || ttl != 30*24*time.Hour {
		t.Fatalf("30 days: %v %v", ttl, err)
	}
	for name, c := range map[string]struct {
		ttl time.Duration
		exp time.Time
		ur  bool
	}{
		"ttl and until_revoked":        {time.Hour, time.Time{}, true},
		"expires_at and until_revoked": {0, far, true},
		"ttl and expires_at":           {time.Hour, far, false},
		"past":                         {0, now.Add(-time.Second), false},
		"negative":                     {-time.Second, time.Time{}, false},
	} {
		if _, err := m.leaseTTL(c.ttl, c.exp, c.ur, DefaultStandaloneTTL); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestAttachLedgerUntilRevokedNeverExpires(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	l := NewAttachLedger(func() time.Time { return now })
	b := AttachBinding{DeviceID: "rdev_1"}
	rec, fresh, err := l.BeginDuration("req-1", b, time.Time{}, true)
	if err != nil || !fresh || !rec.UntilRevoked || !rec.ExpiresAt.IsZero() {
		t.Fatalf("begin: %+v %v %v", rec, fresh, err)
	}
	if !l.Commit("req-1", "rdl_1", 1, "127.0.0.1:1") {
		t.Fatal("commit refused")
	}
	now = now.Add(10 * 365 * 24 * time.Hour)
	rec, fresh, err = l.BeginDuration("req-1", b, time.Time{}, true)
	if err != nil || fresh || rec.LeaseID != "rdl_1" {
		t.Fatalf("repeat after ten years: %+v %v %v", rec, fresh, err)
	}
}
