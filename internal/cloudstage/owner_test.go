// SPDX-License-Identifier: Apache-2.0
package cloudstage

import "testing"

func TestParseOwner(t *testing.T) {
	for in, want := range map[string]Owner{
		"1001":      {UID: 1001, GID: -1},
		"1001:1001": {UID: 1001, GID: 1001},
		"0:0":       {UID: 0, GID: 0},
	} {
		got, err := ParseOwner(in)
		if err != nil || got != want {
			t.Errorf("ParseOwner(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "builder", "builder:builder", "1001:builder", "1001:", ":1001", "-1", "1001:1001:1", "99999999999"} {
		if _, err := ParseOwner(in); err == nil {
			t.Errorf("ParseOwner(%q) succeeded", in)
		}
	}
}

func TestNumericOwner(t *testing.T) {
	for in, want := range map[string]bool{"": false, "builder": false, "1001": true, "1001:100": true, "builder:100": false} {
		v, ok := NumericOwner(in)
		if ok != want || (ok && v != in) {
			t.Errorf("NumericOwner(%q) = %q, %v", in, v, ok)
		}
	}
}
