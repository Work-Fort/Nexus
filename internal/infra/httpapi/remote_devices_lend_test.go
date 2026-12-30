// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// lendServer has alice's device connected, a policy granting device:use only
// to agent-a and device:attach to admin, and a fake VM owned by bob.
func lendServer(t *testing.T) (*rdevServer, *recordingAuthz, string) {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["alice", "mallory"], "capabilities": ["vm:read"]},
		{"principals": ["agent-a"], "capabilities": ["device:use"]},
		{"principals": ["admin"], "capabilities": ["device:attach"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	az := &recordingAuthz{}
	s := newRDevServerWith(t, rdevOptions{policy: pe, authz: az})
	s.mgr.SetVMResolver(func(_ context.Context, ref string) (remotedev.VMNetwork, error) {
		return remotedev.VMNetwork{ID: "vm-" + ref, IP: "", Gateway: "127.0.0.1", Owner: "bob"}, nil
	})
	s.connect("?owner=alice", "SER1")
	return s, az, deviceID(t, s)
}

func TestOwnerLendsToVMWithoutDeviceUse(t *testing.T) {
	s, az, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	resp, body := s.doAs(mtlsCaller("alice"), http.MethodPost, path, map[string]any{"vm_id": "phone", "expires_at": exp.Format(time.RFC3339)})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner lend: %d %v", resp.StatusCode, body)
	}
	if body["lent_by"] != "alice" || body["lessee"] != "bob" || body["vm_id"] != "vm-phone" {
		t.Fatalf("lease = %v", body)
	}
	// The owner's consent is this request; Hive checks only that the
	// verified recipient (the VM's owner, never the lender) is eligible.
	if len(az.reqs) != 1 || !az.reqs[0].OwnerLend || az.reqs[0].Principal != "bob" || az.reqs[0].CallerAuthorization != "" {
		t.Fatalf("owner lend authz = %+v, want one owner_lend check for bob", az.reqs)
	}
	// The list shows lent_by, the target and the expiry.
	resp, list := s.do(http.MethodGet, "/v1/remote-devices", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d", resp.StatusCode)
	}
	l := list["devices"].([]any)[0].(map[string]any)["lease"].(map[string]any)
	if l["lent_by"] != "alice" || l["vm_id"] != "vm-phone" || l["expires_at"] != exp.Format(time.RFC3339) {
		t.Fatalf("listed lease = %v", l)
	}
}

func TestNonOwnerWithoutDeviceUseIsRefused(t *testing.T) {
	s, _, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	if resp, body := s.doAs(mtlsCaller("mallory"), http.MethodPost, path, map[string]any{"vm_id": "phone"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-owner: %d %v", resp.StatusCode, body)
	}
	if dev, _ := s.mgr.Get(id); dev.Lease != nil {
		t.Fatalf("lease = %+v", dev.Lease)
	}
	// device:use still leases, as before, through the authorizer, without lent_by.
	resp, body := s.doAs(mtlsCaller("agent-a"), http.MethodPost, path, nil)
	if resp.StatusCode != http.StatusOK || body["lent_by"] != nil || body["lessee"] != "agent-a" {
		t.Fatalf("device:use lease: %d %v", resp.StatusCode, body)
	}
}

func TestLeaseExpiryValidation(t *testing.T) {
	s, _, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	for name, b := range map[string]map[string]any{
		"both":                         {"ttl_sec": 60, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)},
		"past":                         {"expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339)},
		"until_revoked and ttl":        {"until_revoked": true, "ttl_sec": 60},
		"until_revoked and expires_at": {"until_revoked": true, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)},
		"bad":                          {"expires_at": "tomorrow"},
	} {
		if resp, body := s.doAs(mtlsCaller("alice"), http.MethodPost, path, b); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, resp.StatusCode, body)
		}
	}
}

func TestExtendLease(t *testing.T) {
	s, _, id := lendServer(t)
	path := "/v1/remote-devices/" + id + "/lease"
	if resp, body := s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"ttl_sec": 60}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no lease: %d %v", resp.StatusCode, body)
	}
	resp, lease := s.doAs(mtlsCaller("agent-a"), http.MethodPost, path, map[string]any{"ttl_sec": 60})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease: %d %v", resp.StatusCode, lease)
	}
	// The lessee is neither owner nor admin.
	for _, who := range []string{"mallory", "agent-a"} {
		if resp, body := s.doAs(mtlsCaller(who), http.MethodPatch, path, map[string]any{"ttl_sec": 3600}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s extend: %d %v", who, resp.StatusCode, body)
		}
	}
	for name, b := range map[string]map[string]any{
		"none":                  {},
		"zero":                  {"ttl_sec": 0},
		"until_revoked and ttl": {"until_revoked": true, "ttl_sec": 60},
		"ttl and expires_at":    {"ttl_sec": 60, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)},
	} {
		if resp, body := s.doAs(mtlsCaller("alice"), http.MethodPatch, path, b); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %d %v", name, resp.StatusCode, body)
		}
	}
	// No 7-day ceiling: a longer deadline is the owner's choice.
	if resp, body := s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"ttl_sec": 8 * 24 * 3600}); resp.StatusCode != http.StatusOK {
		t.Fatalf("8 days: %d %v", resp.StatusCode, body)
	}
	if resp, body := s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"ttl_sec": 3600, "lease_id": "rdl_stale"}); resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale lease id: %d %v", resp.StatusCode, body)
	}
	resp, body := s.doAs(mtlsCaller("alice"), http.MethodPatch, path, map[string]any{"ttl_sec": 3600, "lease_id": lease["lease_id"]})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner extend: %d %v", resp.StatusCode, body)
	}
	dev, _ := s.mgr.Get(id)
	if dev.Lease == nil || dev.Lease.ExpiresAt == nil || time.Until(*dev.Lease.ExpiresAt) < 50*time.Minute {
		t.Fatalf("lease = %+v", dev.Lease)
	}
	exp := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	if resp, body := s.doAs(mtlsCaller("admin"), http.MethodPatch, path, map[string]any{"expires_at": exp.Format(time.RFC3339)}); resp.StatusCode != http.StatusOK {
		t.Fatalf("admin extend: %d %v", resp.StatusCode, body)
	}
	if dev, _ := s.mgr.Get(id); !dev.Lease.ExpiresAt.Equal(exp) {
		t.Fatalf("expires_at = %v, want %v", dev.Lease.ExpiresAt, exp)
	}
	// The owner may always take it back.
	if resp, body := s.doAs(mtlsCaller("alice"), http.MethodDelete, path, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("take back: %d %v", resp.StatusCode, body)
	}
}
