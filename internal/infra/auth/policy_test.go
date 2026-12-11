// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"testing"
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
			"limits": {"max_vms": 0, "max_cores": 0, "max_memory_gib": 0, "max_storage_gib": 0, "gpu": true},
		},
		{
			"principals": ["group:operators", "agent-ci"],
			"capabilities": ["vm:launch", "vm:exec", "build:submit", "drive:create"],
			"limits": {"max_vms": 2, "max_cores": 8, "max_memory_gib": 32, "max_storage_gib": 100, "gpu": false},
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
	if lim, matched := pe.EffectiveLimits(admin); !matched || !lim.GPU || lim.MaxVMs != 0 {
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
	if lim.MaxVMs != 2 || lim.MaxCores != 8 || lim.MaxMemoryGiB != 32 || lim.MaxStorageGiB != 100 || lim.GPU {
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
			{"principals": ["agent-a"], "capabilities": ["vm:launch"], "limits": {"max_vms": 1, "max_cores": 4, "max_memory_gib": 8, "max_storage_gib": 50, "gpu": false}},
			{"principals": ["group:gpu-users"], "capabilities": ["device:attach"], "limits": {"max_vms": 3, "max_cores": 0, "max_memory_gib": 16, "max_storage_gib": 20, "gpu": true}}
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
	if lim.MaxVMs != 3 || lim.MaxCores != 0 || lim.MaxMemoryGiB != 16 || lim.MaxStorageGiB != 50 || !lim.GPU {
		t.Fatalf("merged limits = %+v, want max_vms=3 max_cores=0 max_memory_gib=16 max_storage_gib=50 gpu=true", lim)
	}
}
