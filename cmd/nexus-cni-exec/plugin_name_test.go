// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestValidPluginName(t *testing.T) {
	for _, n := range []string{"bridge", "host-local", "tuning", "nexus_fw.v1"} {
		if !validPluginName(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", ".", "..", "../x", "a/b", "x y"} {
		if validPluginName(n) {
			t.Errorf("%q accepted", n)
		}
	}
}
