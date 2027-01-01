// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const sharedPermissionsSample = `{
	// Shared policy sections outside nexus must be tolerated cleanly.
	"groups": {
		"admin": ["alice"],
		"operators": ["agent-builder"],
	},
	"channels": {
		"general": ["*"],
	},
	"hive": [
		{"principals": ["group:admin"], "roles": ["owner"]},
	],
	"nexus": [
		{
			"principals": ["group:admin"],
			"capabilities": ["*"],
			"limits": {"max_vms": 0, "max_cores": 0, "max_memory_gib": 0, "max_storage_gib": 0, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]},
		},
		{
			"principals": ["group:operators", "agent-ci"],
			"capabilities": ["vm:launch", "vm:exec", "build:submit", "drive:create"],
			"limits": {"max_vms": 2, "max_cores": 8, "max_memory_gib": 32, "max_storage_gib": 100, "vm_device_classes": ["device"]},
		},
	],
}`

func TestPolicyEngine_SharedNexusSection(t *testing.T) {
	t.Parallel()

	pe, err := ParsePolicy([]byte(sharedPermissionsSample))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	admin := Principal{Subject: "alice", AuthMethod: "apikey"}
	if ok, _ := pe.CheckCapability(admin, "key:admin"); !ok {
		t.Fatal("expected group:admin wildcard capability grant")
	}
	if ok, _ := pe.Evaluate(admin, "POST", "/v1/admin/keys"); !ok {
		t.Fatal("expected admin HTTP POST /v1/admin/keys allowed")
	}
	if lim, matched := pe.EffectiveLimits(admin); !matched || !domain.HasDeviceClass(lim.VMDeviceClasses, domain.DeviceClassGPU) || lim.MaxVMs != 0 {
		t.Fatalf("admin limits = %+v matched=%v, want unlimited + gpu=true", lim, matched)
	}

	op := Principal{Subject: "agent-builder", AuthMethod: "apikey"}
	if ok, _ := pe.CheckCapability(op, "vm:launch"); !ok {
		t.Fatal("expected operator vm:launch allowed")
	}
	if ok, _ := pe.CheckCapability(op, "key:admin"); ok {
		t.Fatal("expected operator key:admin denied")
	}
	if ok, _ := pe.Evaluate(op, "GET", "/v1/vms"); !ok {
		t.Fatal("expected operator GET /v1/vms allowed")
	}
	if ok, _ := pe.Evaluate(op, "POST", "/v1/vms"); !ok {
		t.Fatal("expected operator POST /v1/vms allowed")
	}
	if ok, _ := pe.Evaluate(op, "DELETE", "/v1/vms/vm-1"); ok {
		t.Fatal("expected operator DELETE /v1/vms/vm-1 denied (missing vm:delete)")
	}
	if ok, _ := pe.Evaluate(op, "POST", "/v1/admin/keys"); ok {
		t.Fatal("expected operator POST /v1/admin/keys denied")
	}
	lim, matched := pe.EffectiveLimits(op)
	if !matched {
		t.Fatal("expected operator limits matched")
	}
	if lim.MaxVMs != 2 || lim.MaxCores != 8 || lim.MaxMemoryGiB != 32 || lim.MaxStorageGiB != 100 || domain.HasDeviceClass(lim.VMDeviceClasses, domain.DeviceClassGPU) {
		t.Fatalf("unexpected operator limits: %+v", lim)
	}

	stranger := Principal{Subject: "stranger", AuthMethod: "apikey"}
	if ok, _ := pe.Evaluate(stranger, "GET", "/v1/vms"); ok {
		t.Fatal("expected unmatched principal denied GET /v1/vms")
	}
	if _, matched := pe.EffectiveLimits(stranger); matched {
		t.Fatal("expected unmatched principal EffectiveLimits matched=false")
	}
}

func TestPolicyEngine_EffectiveLimitsMerge(t *testing.T) {
	t.Parallel()

	pe, err := ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-a"], "capabilities": ["vm:launch"], "limits": {"max_vms": 1, "max_cores": 4, "max_memory_gib": 8, "max_storage_gib": 50, "vm_device_classes": ["device"]}},
			{"principals": ["group:gpu-users"], "capabilities": ["device:attach"], "limits": {"max_vms": 3, "max_cores": 0, "max_memory_gib": 16, "max_storage_gib": 20, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	p := Principal{Subject: "agent-a", Groups: []string{"gpu-users"}}
	lim, matched := pe.EffectiveLimits(p)
	if !matched {
		t.Fatal("expected matched=true")
	}
	if lim.MaxVMs != 3 || lim.MaxCores != 0 || lim.MaxMemoryGiB != 16 || lim.MaxStorageGiB != 50 || !domain.HasDeviceClass(lim.VMDeviceClasses, domain.DeviceClassGPU) {
		t.Fatalf("merged limits = %+v, want max_vms=3 max_cores=0 max_memory_gib=16 max_storage_gib=50 gpu=true", lim)
	}
}

func TestPolicyEngine_TimeoutsAndAdminKeysAlias(t *testing.T) {
	t.Parallel()

	if _, err := ParsePolicy([]byte(`{"nexus":[{"principals":["a"],"capabilities":["vm:launch"],"limits":{"max_idle_minutes":-1}}]}`)); err == nil {
		t.Fatal("expected error for negative max_idle_minutes")
	}
	if _, err := ParsePolicy([]byte(`{"nexus":[{"principals":["a"],"capabilities":["vm:launch"],"limits":{"max_duration_minutes":-5}}]}`)); err == nil {
		t.Fatal("expected error for negative max_duration_minutes")
	}

	pe, err := ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["key-issuer"], "capabilities": ["admin:keys"], "limits": {"max_vms": 0}},
			{"principals": ["agent-x"], "capabilities": ["vm:launch"], "limits": {"max_idle_minutes": 15, "max_duration_minutes": 60}},
			{"principals": ["group:long-jobs"], "capabilities": ["build:submit"], "limits": {"max_idle_minutes": 45, "max_duration_minutes": 0}}
		]
	}`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}

	issuer := Principal{Subject: "key-issuer", AuthMethod: "apikey"}
	if ok, _ := pe.Evaluate(issuer, "POST", "/v1/admin/keys"); !ok {
		t.Fatal("expected admin:keys to allow POST /v1/admin/keys")
	}
	if ok, _ := pe.Evaluate(issuer, "DELETE", "/v1/admin/keys/k1"); !ok {
		t.Fatal("expected admin:keys to allow DELETE /v1/admin/keys/k1")
	}
	if ok, _ := pe.Evaluate(issuer, "POST", "/v1/vms"); ok {
		t.Fatal("expected admin:keys-only principal denied POST /v1/vms")
	}

	mergedP := Principal{Subject: "agent-x", Groups: []string{"long-jobs"}}
	lim, matched := pe.EffectiveLimits(mergedP)
	if !matched {
		t.Fatal("expected matched=true")
	}
	if lim.MaxIdleMinutes != 45 || lim.MaxDurationMinutes != 0 {
		t.Fatalf("merged timeout limits = %+v, want max_idle_minutes=45 max_duration_minutes=0", lim)
	}
}

func TestEffectiveLimits_PersistentSubCeilingMerge(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{
		"groups": {"group:leads": ["alice"]},
		"nexus": [
			{"principals": ["alice"], "capabilities": ["vm:launch"], "limits": {"max_vms": 4}},
			{"principals": ["group:leads"], "capabilities": ["vm:launch"], "limits": {"allow_do_not_reap": true, "max_persistent_vms": 1, "max_persistent_cores": 2, "max_persistent_memory_gib": 2}},
			{"principals": ["bob"], "capabilities": ["vm:launch"], "limits": {"max_vms": 4}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	lim, ok := pe.EffectiveLimits(Principal{Subject: "alice"})
	if !ok || !lim.AllowDoNotReap || lim.MaxPersistentVMs != 1 || lim.MaxPersistentCores != 2 || lim.MaxPersistentMemoryGiB != 2 {
		t.Fatalf("alice limits = %+v, want allow + 1/2/2 (unset caps on non-allowing rule must not lift it)", lim)
	}
	lim, ok = pe.EffectiveLimits(Principal{Subject: "bob"})
	if !ok || lim.AllowDoNotReap || lim.MaxPersistentVMs != 0 {
		t.Fatalf("bob limits = %+v, want no do-not-reap", lim)
	}
	if _, err := ParsePolicy([]byte(`{"nexus":[{"principals":["x"],"capabilities":["vm:launch"],"limits":{"max_persistent_cores":-1}}]}`)); err == nil {
		t.Fatal("negative max_persistent_cores should be rejected")
	}
}

func TestPolicyEngine_VMLogsEventsHeartbeatAndStoppedTTL(t *testing.T) {
	t.Parallel()

	if _, err := ParsePolicy([]byte(`{"nexus":[{"principals":["a"],"capabilities":["vm:launch"],"limits":{"stopped_ttl_sec":-1}}]}`)); err == nil {
		t.Fatal("expected error for negative stopped_ttl_sec")
	}
	pe, err := ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["launcher"], "capabilities": ["vm:launch"], "limits": {"stopped_ttl_sec": 300}},
			{"principals": ["execer"], "capabilities": ["vm:exec"], "limits": {"stopped_ttl_sec": 900}},
			{"principals": ["builder"], "capabilities": ["build:submit"]}
		]
	}`))
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	for _, tc := range []struct {
		subject, method, path string
		want                  bool
	}{
		{"launcher", "GET", "/v1/vms/vm-1/logs", true},
		{"launcher", "GET", "/v1/vms/events", true},
		{"builder", "GET", "/v1/vms/vm-1/logs", true},
		{"launcher", "POST", "/v1/vms/vm-1/heartbeat", true},
		{"execer", "POST", "/v1/vms/vm-1/heartbeat", true},
		{"builder", "POST", "/v1/vms/vm-1/heartbeat", false},
		{"stranger", "GET", "/v1/vms/events", false},
	} {
		if ok, why := pe.Evaluate(Principal{Subject: tc.subject, AuthMethod: "apikey"}, tc.method, tc.path); ok != tc.want {
			t.Errorf("%s %s %s = %v (%s), want %v", tc.subject, tc.method, tc.path, ok, why, tc.want)
		}
	}
	if lim, _ := pe.EffectiveLimits(Principal{Subject: "launcher"}); lim.StoppedTTLSec != 300 {
		t.Fatalf("launcher stopped_ttl_sec = %d, want 300", lim.StoppedTTLSec)
	}
	// Across matching rules the longest stopped TTL wins.
	if lim, _ := pe.EffectiveLimits(Principal{Subject: "launcher", Groups: []string{"execer"}}); lim.StoppedTTLSec != 900 {
		t.Fatalf("merged stopped_ttl_sec = %d, want 900", lim.StoppedTTLSec)
	}
}

func TestRemoteDeviceRoutesNeedDeviceUse(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["user"], "capabilities": ["device:use"]},
		{"principals": ["other"], "capabilities": ["vm:launch"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	user := Principal{Subject: "user", AuthMethod: "oidc"}
	other := Principal{Subject: "other", AuthMethod: "oidc"}
	if ok, _ := pe.Evaluate(user, "POST", "/v1/remote-devices/rdev_1/lease"); !ok {
		t.Error("device:use denied a lease")
	}
	// The lease routes reach their handlers for any caller with a nexus rule:
	// a device's owner may lend, extend and end a lease on it without
	// device:use, and the handlers check everyone else.
	for _, m := range []string{"POST", "PATCH", "DELETE"} {
		if ok, _ := pe.Evaluate(other, m, "/v1/remote-devices/rdev_1/lease"); !ok {
			t.Errorf("%s lease did not reach the handler", m)
		}
		if ok, _ := pe.Evaluate(Principal{Subject: "nobody", AuthMethod: "oidc"}, m, "/v1/remote-devices/rdev_1/lease"); ok {
			t.Errorf("%s lease allowed a caller without a nexus rule", m)
		}
	}
	// So do the session grants, which the handlers keep to the owner.
	for _, m := range []string{"GET", "PUT"} {
		if ok, _ := pe.Evaluate(other, m, "/v1/remote-devices/rdev_1/session-grants"); !ok {
			t.Errorf("%s session-grants did not reach the handler", m)
		}
		if ok, _ := pe.Evaluate(Principal{Subject: "nobody", AuthMethod: "oidc"}, m, "/v1/remote-devices/rdev_1/session-grants"); ok {
			t.Errorf("%s session-grants allowed a caller without a nexus rule", m)
		}
	}
	if ok, _ := pe.Evaluate(other, "POST", "/v1/remote-devices/rdev_1/other"); ok {
		t.Error("vm:launch allowed another remote device route")
	}
	if ok, _ := pe.Evaluate(other, "GET", "/v1/remote-devices/connect"); !ok {
		t.Error("an authenticated caller may connect its own devices")
	}
}

func TestEffectiveLimits_AllowRoot(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["alice", "bob"], "capabilities": ["vm:launch"], "limits": {"max_vms": 4}},
			{"principals": ["alice"], "capabilities": ["vm:launch"], "limits": {"allow_root": true}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if lim, ok := pe.EffectiveLimits(Principal{Subject: "alice"}); !ok || !lim.AllowRoot {
		t.Errorf("alice limits = %+v, want allow_root OR'd across rules", lim)
	}
	if lim, ok := pe.EffectiveLimits(Principal{Subject: "bob"}); !ok || lim.AllowRoot {
		t.Errorf("bob limits = %+v, want no allow_root by default", lim)
	}
	if lim, ok := pe.EffectiveLimits(Principal{Subject: "carol"}); ok || lim.AllowRoot {
		t.Errorf("unmatched carol limits = %+v (matched %v), want no allow_root", lim, ok)
	}
	var none *PolicyEngine
	if lim, _ := none.EffectiveLimits(Principal{Subject: "x"}); !lim.AllowRoot {
		t.Errorf("no policy: limits = %+v, want allow_root", lim)
	}
}

func TestVMReadIsReadOnly(t *testing.T) {
	t.Parallel()
	pe, err := ParsePolicy([]byte(`{"nexus": [{"principals": ["registry"], "capabilities": ["` + CapVMRead + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := Principal{Subject: "registry", AuthMethod: "apikey"}
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"GET", "/v1/vms", true},
		{"HEAD", "/v1/vms", true},
		{"GET", "/v1/vms/vm-1", true},
		{"POST", "/v1/vms", false},
		{"POST", "/v1/vms/vm-1/start", false},
		{"POST", "/v1/vms/vm-1/exec", false},
		{"POST", "/v1/vms/vm-1/exec/stream", false},
		{"GET", "/v1/vms/vm-1/console", false},
		{"GET", "/v1/vms/vm-1/exec/stream", false},
		{"HEAD", "/v1/vms/vm-1/exec/stream", false},
		{"DELETE", "/v1/vms/vm-1", false},
		{"GET", "/v1/vms/vm-1/endpoints/web/metrics", false},
		{"GET", "/v1/vms/vm-1/endpoints/web/proxy", false},
		{"GET", "/v1/vms/vm-1/endpoints/web/proxy/logs", false},
		{"GET", "/v1/sd/prometheus", false},
	} {
		if ok, why := pe.Evaluate(p, tc.method, tc.path); ok != tc.want {
			t.Errorf("vm:read %s %s = %v (%s), want %v", tc.method, tc.path, ok, why, tc.want)
		}
	}
	// vm:read gives no access to env or logs.
	if a := pe.VMSecretAccess(p); a.All() || a.Allows("registry", nil) {
		t.Error("vm:read granted env access")
	}
	if a := pe.VMLogAccess(p); a.All() || a.Allows("registry", nil) {
		t.Error("vm:read granted env/logs access")
	}
}

// vm:preview reaches everything below a preview proxy, whatever the path there
// looks like, and no other route.
func TestVMPreviewRoutes(t *testing.T) {
	pe, err := ParsePolicy([]byte(`{"nexus": [
		{"principals": ["viewer"], "capabilities": ["vm:preview"]},
		{"principals": ["dev"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "vm:metrics"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	const base = "/v1/vms/vm-1/endpoints/app/proxy"
	for _, tc := range []struct {
		method, path string
		preview      bool
	}{
		{"GET", base, true},
		{"GET", base + "/", true},
		{"GET", base + "/console", true},
		{"GET", base + "/endpoints/x/metrics", true},
		{"POST", base + "/a/exec", true},
		{"PUT", base + "/owner", true},
		{"DELETE", base + "/hold", true},
		{"OPTIONS", base + "/x", true},
		{"POST", "/v1/vms/vm-1/endpoints/app/proxyx", false},
		{"DELETE", "/v1/vms/vm-1", false},
		{"DELETE", "/v1/vms/vm-1/snapshots/endpoints/app/proxy", false},
		{"POST", "/v1/vms/vm-1/exec", false},
		{"GET", "/v1/vms/vm-1/endpoints/app/metrics", false},
	} {
		for who, want := range map[string]bool{"viewer": tc.preview, "dev": !tc.preview} {
			if ok, why := pe.Evaluate(Principal{Subject: who, AuthMethod: "apikey"}, tc.method, tc.path); ok != want {
				t.Errorf("%s %s %s = %v (%s), want %v", who, tc.method, tc.path, ok, why, want)
			}
		}
	}
}
