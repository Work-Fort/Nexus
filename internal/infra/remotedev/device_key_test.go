// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"errors"
	"strings"
	"testing"
)

func TestDeviceKeyStableAndUnambiguous(t *testing.T) {
	a := DeviceKey("alice", "adb", "S1")
	if a != DeviceKey("alice", " ADB ", "S1 ") {
		t.Fatal("key not canonical")
	}
	if a == DeviceKey("alice", "adb", "S2") || a == DeviceKey("bob", "adb", "S1") {
		t.Fatal("distinct devices share a key")
	}
	if DeviceKey("ab", "c", "d") == DeviceKey("a", "bc", "d") {
		t.Fatal("field boundaries are ambiguous")
	}
	if !strings.HasPrefix(a, "rdk_") {
		t.Fatalf("key = %q", a)
	}
}

func TestValidateRegisterSetPartialFailure(t *testing.T) {
	errs := ValidateRegisterSet([]RegisterDevice{
		{Kind: "adb", Serial: "S1"},
		{Kind: "adb", Serial: ""},
		{Kind: "", Serial: "S3"},
		{Kind: "adb", Serial: "D"},
		{Kind: "ADB", Serial: "D"},
		{Kind: "adb", Serial: strings.Repeat("x", 257)},
		{Kind: "serial", Serial: "S1"},
	})
	want := []bool{true, false, false, false, false, false, true}
	for i, ok := range want {
		if ok != (errs[i] == nil) || (!ok && !errors.Is(errs[i], ErrBadDevice)) {
			t.Errorf("device %d: %v, want ok=%v", i, errs[i], ok)
		}
	}
}
