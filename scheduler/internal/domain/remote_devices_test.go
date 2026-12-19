// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"strings"
	"testing"
)

func TestParseJobRemoteDevices(t *testing.T) {
	p := &Policy{Tools: map[string]Tool{"t": {Argv: []string{"/bin/true"}}}, DefaultTopic: "x"}
	doc := func(extra string) []byte {
		return []byte(`{"owner":"o","steps":[{"tool":"t","args":[]}]` + extra + `}`)
	}
	spec, err := ParseJob(doc(`,"principal":"agent-1","remote_devices":[{"kind":"adb","owner":"alice","serial":"S1"}]`), p)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if spec.Principal != "agent-1" || len(spec.RemoteDevices) != 1 || spec.RemoteDevices[0].Serial != "S1" {
		t.Fatalf("spec = %+v", spec)
	}
	for extra, want := range map[string]string{
		`,"remote_devices":[{"kind":"ADB"}]`:                "remote device kind",
		`,"remote_devices":[{"kind":"adb"},{"kind":"adb"}]`: "asked for twice",
		`,"remote_devices":[{"kind":"adb","bogus":1}]`:      "remote_devices: a list",
		`,"remote_devices":{"kind":"adb"}`:                  "remote_devices: a list",
		`,"principal":5`:                                    "principal:",
	} {
		_, err := ParseJob(doc(extra), p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", extra, err, want)
		}
	}
}
