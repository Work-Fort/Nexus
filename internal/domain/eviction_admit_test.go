// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckNodeAdmitsVM(t *testing.T) {
	inference := EvictionTaint{Key: "inference", Value: "true", Effect: "NoSchedule"}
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
		})
	}
}
