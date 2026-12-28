// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckNodeAdmitsVM(t *testing.T) {
	inference := EvictionTaint{Key: "inference", Value: "true", Effect: "NoSchedule"}
	noLocal := EvictionTaint{Key: NodeTaintNoLocalWorkloads, Value: "true", Effect: "NoSchedule"}
	broker := EvictionTaint{Key: NodeTaintCloudBroker, Value: "true", Effect: "NoSchedule"}
	cases := []struct {
		name    string
		node    EvictionPeer
		tags    []string
		wantErr string // "" admits
	}{
		{"untainted", EvictionPeer{Name: "n1"}, nil, ""},
		{"zero value admits", EvictionPeer{}, nil, ""},
		{"cordoned", EvictionPeer{Name: "n1", Cordoned: true}, []string{"tolerate-any"}, "node n1 is cordoned"},
		{"draining", EvictionPeer{Name: "n1", Draining: true}, []string{"tolerate-any"}, "node n1 is draining"},
		{"untolerated NoSchedule", EvictionPeer{Name: "n1", Taints: []EvictionTaint{inference}}, nil, "inference=true:NoSchedule"},
		{"untolerated NoExecute", EvictionPeer{Taints: []EvictionTaint{{Key: "maint", Effect: "NoExecute"}}}, []string{"web"}, "this node has taint maint:NoExecute"},
		{"PreferNoSchedule admits", EvictionPeer{Taints: []EvictionTaint{{Key: "soft", Effect: "PreferNoSchedule"}}}, nil, ""},
		{"tolerate-key", EvictionPeer{Taints: []EvictionTaint{inference}}, []string{"tolerate-inference"}, ""},
		{"tolerate-any", EvictionPeer{Taints: []EvictionTaint{inference, {Key: "maint", Effect: "NoExecute"}}}, []string{"tolerate-any"}, ""},
		{"tolerate k=v:Effect", EvictionPeer{Taints: []EvictionTaint{inference}}, []string{"tolerate:inference=true:NoSchedule"}, ""},
		{"wrong value", EvictionPeer{Taints: []EvictionTaint{inference}}, []string{"tolerate:inference=false"}, "inference=true:NoSchedule"},
		{"wrong effect", EvictionPeer{Taints: []EvictionTaint{inference}}, []string{"tolerate:inference:NoExecute"}, "inference=true:NoSchedule"},
		{"ephemeral refuses", EvictionPeer{Ephemeral: true}, nil, "ephemeral=true:NoSchedule"},
		{"ephemeral admits evictable", EvictionPeer{Ephemeral: true}, []string{"evictable"}, ""},
		{"no-local-workloads", EvictionPeer{Name: "n1", Taints: []EvictionTaint{noLocal}}, nil, "node n1 runs no local workloads"},
		{"no-local-workloads ignores tolerate-any", EvictionPeer{Taints: []EvictionTaint{noLocal}}, []string{"tolerate-any"}, "no-local-workloads=true:NoSchedule"},
		{"no-local-workloads ignores tolerate-key", EvictionPeer{Taints: []EvictionTaint{noLocal}}, []string{"tolerate-no-local-workloads", "tolerate:no-local-workloads=true:NoSchedule"}, "runs no local workloads"},
		{"cloud-broker admits ordinary vm", EvictionPeer{Taints: []EvictionTaint{broker}}, nil, ""},
		{"cloud-broker does not mask other taints", EvictionPeer{Taints: []EvictionTaint{broker, inference}}, nil, "inference=true:NoSchedule"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckNodeAdmitsVM(tc.node, tc.tags)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want admitted, got %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNodeUnschedulable) {
				t.Fatalf("want ErrNodeUnschedulable, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not name %q", err, tc.wantErr)
			}
			for _, tg := range tc.node.Taints {
				if tg.Key == NodeTaintNoLocalWorkloads && strings.Contains(err.Error(), "tolerate") {
					t.Fatalf("no-local-workloads refusal suggests a toleration: %q", err)
				}
			}
		})
	}
}
