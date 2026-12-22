// SPDX-License-Identifier: Apache-2.0
package main

import "testing"

func TestRunArgs(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("run(nil) = %d", code)
	}
	if code := run([]string{"bogus"}); code != 2 {
		t.Fatalf("run(bogus) = %d", code)
	}
}
