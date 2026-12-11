// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"
)

func TestNetworkHelpers(t *testing.T) {
	t.Run("DeriveGatewayIP", func(t *testing.T) {
		gw, err := DeriveGatewayIP("10.89.1.0/24")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gw != "10.89.1.1" {
			t.Fatalf("got gateway %q, want 10.89.1.1", gw)
		}
		if _, err := DeriveGatewayIP("10.89.1.0/31"); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for /31, got %v", err)
		}
		if _, err := DeriveGatewayIP("fd00::/64"); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for IPv6, got %v", err)
		}
	})

	t.Run("CIDRsOverlap", func(t *testing.T) {
		overlap, err := CIDRsOverlap("10.88.0.0/16", "10.88.1.0/24")
		if err != nil || !overlap {
			t.Fatalf("expected overlap=true, err=nil; got %v, %v", overlap, err)
		}
		overlap, err = CIDRsOverlap("10.89.1.0/24", "10.89.2.0/24")
		if err != nil || overlap {
			t.Fatalf("expected overlap=false, err=nil; got %v, %v", overlap, err)
		}
	})

	t.Run("DeriveBridgeName", func(t *testing.T) {
		name := DeriveBridgeName("abc-123-def-456-789")
		if err := ValidateBridgeName(name); err != nil {
			t.Fatalf("derived invalid bridge name %q: %v", name, err)
		}
		if len(name) > 15 {
			t.Fatalf("bridge name too long: %q (%d)", name, len(name))
		}
	})

	t.Run("ValidateFirewallRule", func(t *testing.T) {
		valid := FirewallRule{
			ID:        "r1",
			Direction: FirewallDirectionIngress,
			Action:    FirewallActionAllow,
			Protocol:  FirewallProtocolTCP,
			Port:      443,
			CIDR:      "10.89.2.0/24",
			Priority:  10,
		}
		if err := ValidateFirewallRule(valid); err != nil {
			t.Fatalf("expected valid rule, got %v", err)
		}
		badPortProto := FirewallRule{
			ID:        "r2",
			Direction: FirewallDirectionIngress,
			Action:    FirewallActionAllow,
			Protocol:  FirewallProtocolICMP,
			Port:      80,
		}
		if err := ValidateFirewallRule(badPortProto); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for port with icmp, got %v", err)
		}
	})
}
