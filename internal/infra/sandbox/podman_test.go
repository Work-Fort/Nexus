// SPDX-License-Identifier: Apache-2.0
package sandbox

import (
	"strings"
	"testing"
)

func TestParseAllowEntry(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw      string
		want     AllowRule
		wantFail bool
	}{
		{
			raw:  "192.168.241.2:8781",
			want: AllowRule{Target: "192.168.241.2", Proto: "tcp", Port: 8781},
		},
		{
			raw:  "192.168.241.0/24:8781/udp",
			want: AllowRule{Target: "192.168.241.0/24", Proto: "udp", Port: 8781},
		},
		{
			raw:  "[fd00:1::2]:443/TCP",
			want: AllowRule{Target: "fd00:1::2", IsV6: true, Proto: "tcp", Port: 443},
		},
		{raw: "", wantFail: true},
		{raw: "cache.internal:8781", wantFail: true},
		{raw: "192.168.241.2", wantFail: true},
		{raw: "192.168.241.2:0", wantFail: true},
		{raw: "192.168.241.2:70000", wantFail: true},
		{raw: "192.168.241.2:8781/sctp", wantFail: true},
	}

	for _, tc := range cases {
		got, err := ParseAllowEntry(tc.raw)
		if tc.wantFail {
			if err == nil {
				t.Errorf("ParseAllowEntry(%q) succeeded (%+v), want error", tc.raw, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseAllowEntry(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseAllowEntry(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
}

func TestRenderPodmanNFT(t *testing.T) {
	t.Parallel()

	rules := []AllowRule{
		{Target: "192.168.241.2", Proto: "tcp", Port: 8781},
		{Target: "fd00:1::2", IsV6: true, Proto: "tcp", Port: 443},
	}
	nft := RenderPodmanNFT(rules)

	allowV4Idx := strings.Index(nft, "ip daddr 192.168.241.2 tcp dport 8781 accept")
	dropV4Idx := strings.Index(nft, "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8 } drop")
	dnsIdx := strings.Index(nft, "ip daddr 169.254.1.1 udp dport 53 accept")
	allowV6Idx := strings.Index(nft, "ip6 daddr fd00:1::2 tcp dport 443 accept")
	dropV6Idx := strings.Index(nft, "ip6 daddr { fc00::/7, fe80::/10, ::1/128, ::ffff:0:0/96 } drop")

	if dnsIdx == -1 || allowV4Idx == -1 || dropV4Idx == -1 || allowV6Idx == -1 || dropV6Idx == -1 {
		t.Fatalf("missing expected rule in nft output:\n%s", nft)
	}
	if allowV4Idx > dropV4Idx || allowV6Idx > dropV6Idx {
		t.Fatalf("allow rules must precede drop rules:\n%s", nft)
	}
}

func TestInjectPodmanSandboxFlags(t *testing.T) {
	t.Parallel()

	in := []string{"podman", "run", "--rm", "-i", "alpine:latest", "echo", "ok"}
	got, err := InjectPodmanSandboxFlags(in, "/proc/1234/ns/net")
	if err != nil {
		t.Fatalf("InjectPodmanSandboxFlags: %v", err)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{
		"podman run --network=ns:/proc/1234/ns/net",
		"--dns=169.254.1.1",
		"--dns-search=.",
		"--cap-drop=NET_ADMIN",
		"--security-opt=no-new-privileges",
		"--rm -i alpine:latest echo ok",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("injected args %q missing %q", joined, want)
		}
	}
}
