// SPDX-License-Identifier: Apache-2.0
package cloudstage

import "testing"

const testNonce = "0123456789abcdef"

func TestMarkerRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		kind  string
		index int
		exit  int
		want  Marker
		line  string
	}{
		{"start", MarkerStart, 0, 0, Marker{Kind: MarkerStart, Index: 0}, "::nexus-step::" + testNonce + "::start::0"},
		{"start ignores exit", MarkerStart, 3, 9, Marker{Kind: MarkerStart, Index: 3}, "::nexus-step::" + testNonce + "::start::3"},
		{"end ok", MarkerEnd, 2, 0, Marker{Kind: MarkerEnd, Index: 2}, "::nexus-step::" + testNonce + "::end::2::0"},
		{"end fail", MarkerEnd, 1, 137, Marker{Kind: MarkerEnd, Index: 1, Exit: 137}, "::nexus-step::" + testNonce + "::end::1::137"},
		{"end negative exit", MarkerEnd, 4, -1, Marker{Kind: MarkerEnd, Index: 4, Exit: -1}, "::nexus-step::" + testNonce + "::end::4::-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := MarkerLine(testNonce, tt.kind, tt.index, tt.exit)
			if line != tt.line {
				t.Fatalf("MarkerLine = %q, want %q", line, tt.line)
			}
			for _, suffix := range []string{"", "\n", "\r\n", "\r\n\r\n"} {
				got, ok := ParseMarker(line+suffix, testNonce)
				if !ok || got != tt.want {
					t.Fatalf("ParseMarker(%q) = %+v, %v; want %+v", line+suffix, got, ok, tt.want)
				}
			}
		})
	}
}

func TestParseMarkerRefuses(t *testing.T) {
	good := MarkerLine(testNonce, MarkerEnd, 1, 0)
	tests := []struct {
		name  string
		line  string
		nonce string
	}{
		{"wrong nonce", good, "fedcba9876543210"},
		{"nonce prefix only", good, testNonce[:8]},
		{"empty nonce", good, ""},
		{"empty nonce line", "::nexus-step::::start::0", ""},
		{"empty line", "", testNonce},
		{"plain output", "hello world", testNonce},
		{"leading space", " " + good, testNonce},
		{"text before marker", "x" + good, testNonce},
		{"no prefix", testNonce + "::start::0", testNonce},
		{"forged without nonce", "::nexus-step::start::0", testNonce},
		{"forged other nonce", MarkerLine("aaaaaaaaaaaaaaaa", MarkerStart, 0, 0), testNonce},
		{"unknown kind", "::nexus-step::" + testNonce + "::middle::0", testNonce},
		{"start with exit", "::nexus-step::" + testNonce + "::start::0::0", testNonce},
		{"end without exit", "::nexus-step::" + testNonce + "::end::0", testNonce},
		{"end extra field", "::nexus-step::" + testNonce + "::end::0::0::0", testNonce},
		{"negative index", "::nexus-step::" + testNonce + "::start::-1", testNonce},
		{"non-numeric index", "::nexus-step::" + testNonce + "::start::one", testNonce},
		{"empty index", "::nexus-step::" + testNonce + "::start::", testNonce},
		{"non-numeric exit", "::nexus-step::" + testNonce + "::end::0::x", testNonce},
		{"trailing text", good + " trailing", testNonce},
		{"trailing space", good + " ", testNonce},
		{"too few parts", "::nexus-step::" + testNonce + "::start", testNonce},
		{"uppercase kind", "::nexus-step::" + testNonce + "::START::0", testNonce},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := ParseMarker(tt.line, tt.nonce); ok {
				t.Fatalf("ParseMarker(%q, %q) = %+v, true; want false", tt.line, tt.nonce, got)
			}
		})
	}
}
