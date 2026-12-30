// SPDX-License-Identifier: Apache-2.0

package isolatedproto

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestDecodeIsStrict(t *testing.T) {
	good := `{"generation":"g-1","namespace":"nexus","expected_procs":[{"pid":2,"start_time":3}],"expected_scratch_dir":"/s/g-1"}`
	var r TeardownRequest
	if err := Decode(strings.NewReader(good+"\n"), &r); err != nil || r.Generation != "g-1" || r.ExpectedProcs[0].StartTime != 3 {
		t.Fatalf("%+v, %v", r, err)
	}
	for name, in := range map[string]string{
		"empty": "", "not JSON": "x", "trailing data": good + good, "trailing garbage": good + "x",
		"pid field": `{"generation":"g-1","pid":1}`, "path field": `{"generation":"g-1","path":"/etc/shadow"}`,
		"command field": `{"generation":"g-1","command":["sh"]}`,
	} {
		if err := Decode(strings.NewReader(in), &TeardownRequest{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := Decode(io.MultiReader(strings.NewReader(good), bytes.NewReader(bytes.Repeat([]byte(" "), MaxMessage))), &r); err == nil {
		t.Error("an oversized message was accepted")
	}
}

func TestIdentifiers(t *testing.T) {
	for _, g := range []string{"", ".", "..", "../g", "g/1", "G", "-g", "g_1", "g\n", strings.Repeat("g", 64)} {
		if ValidSandboxGeneration(g) {
			t.Errorf("generation %q accepted", g)
		}
	}
	for _, n := range []string{"", ".", "a/b", "../x", "-id", "a b", "a\x00b"} {
		if ValidNamespace(n) {
			t.Errorf("namespace %q accepted", n)
		}
	}
	if !ValidSandboxGeneration("g-1") || !ValidNamespace("nexus") || !ValidNamespace("nexus-test.1") {
		t.Error("ordinary identifiers refused")
	}
}
