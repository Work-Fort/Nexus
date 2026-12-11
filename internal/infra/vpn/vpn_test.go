// SPDX-License-Identifier: Apache-2.0

package vpn

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoopProvider(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatalf("New(empty): %v", err)
	}
	if p.Name() != "none" {
		t.Fatalf("Name = %q, want none", p.Name())
	}
	st, err := p.Status(context.Background())
	if err != nil || st.Connected {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}
	if ifaces, err := p.Interfaces(context.Background()); err != nil || len(ifaces) != 0 {
		t.Fatalf("Interfaces = (%v, %v)", ifaces, err)
	}
	if err := p.AdvertiseRoutes(context.Background(), []string{"10.89.1.0/24"}); err != nil {
		t.Fatalf("AdvertiseRoutes: %v", err)
	}
}

func TestExecProviderAndResolution(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "vpn.log")
	bin := filepath.Join(dir, "nexus-vpn-fake")
	script := `#!/bin/sh
set -e
printf '%s|%s|%s|%s\n' "$*" "${NEXUS_VPN_SOCKET:-}" "${NEXUS_VPN_INTERFACE:-}" "${NEXUS_VPN_CONTROL_URL:-}" >> ` + logPath + `
case "$1" in
  status)
    echo '{"provider":"fake","connected":true,"interface":"wg0","node_ip":"100.64.0.5","advertised_routes":["10.89.1.0/24"]}'
    ;;
  interfaces)
    echo '["wg0"]'
    ;;
  advertise|withdraw)
    ;;
  *)
    echo "unknown subcommand" >&2
    exit 1
    ;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	p, err := New(Config{
		Provider:   "fake",
		HelperBin:  bin,
		SocketPath: "/tmp/fake.sock",
		Interface:  "wg0",
		ControlURL: "https://headscale.example",
	})
	if err != nil {
		t.Fatalf("New(fake): %v", err)
	}
	ctx := context.Background()
	st, err := p.Status(ctx)
	if err != nil || !st.Connected || st.Interface != "wg0" || st.NodeIP != "100.64.0.5" {
		t.Fatalf("Status = (%+v, %v)", st, err)
	}
	ifaces, err := p.Interfaces(ctx)
	if err != nil || len(ifaces) != 1 || ifaces[0] != "wg0" {
		t.Fatalf("Interfaces = (%v, %v)", ifaces, err)
	}
	if err := p.AdvertiseRoutes(ctx, []string{"10.89.2.0/24"}); err != nil {
		t.Fatalf("AdvertiseRoutes: %v", err)
	}
	if err := p.WithdrawRoutes(ctx, []string{"10.89.2.0/24"}); err != nil {
		t.Fatalf("WithdrawRoutes: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if !strings.Contains(got, "advertise 10.89.2.0/24|/tmp/fake.sock|wg0|https://headscale.example") ||
		!strings.Contains(got, "withdraw 10.89.2.0/24|/tmp/fake.sock|wg0|https://headscale.example") {
		t.Fatalf("unexpected plugin env/args log:\n%s", got)
	}

	if _, err := New(Config{Provider: "missing-provider-xyz"}); err == nil {
		t.Fatal("expected error for missing plugin binary")
	}
	if _, err := New(Config{Provider: "../bad"}); err == nil {
		t.Fatal("expected error for invalid provider name")
	}
}
