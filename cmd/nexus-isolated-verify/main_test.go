// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
)

func TestRun(t *testing.T) {
	root := t.TempDir()
	for _, who := range []string{"self", "1"} {
		if err := os.Mkdir(filepath.Join(root, who), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{"cmdline": "init", "mountinfo": "1 0 8:1 / / rw - ext4 src rw\n"} {
			if err := os.WriteFile(filepath.Join(root, who, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	h := isolatedverify.Host{ProcRoot: root}
	const good = `{"generation":"g-1","namespace":"nexus","expected_procs":[{"pid":77,"start_time":5}],"expected_scratch_dir":"/s/g-1"}`
	var out bytes.Buffer
	if err := run(h, []string{"verify-teardown"}, strings.NewReader(good), &out); err != nil {
		t.Fatal(err)
	}
	var res isolatedproto.TeardownResult
	if err := isolatedproto.Decode(&out, &res); err != nil || res != (isolatedproto.TeardownResult{Generation: "g-1", Verified: true}) {
		t.Fatalf("%+v, %v", res, err)
	}
	for name, c := range map[string]struct {
		args    []string
		in      string
		refused bool
	}{
		"no operation":      {nil, good, true},
		"unknown operation": {[]string{"dump"}, good, true},
		"extra argument":    {[]string{"verify-teardown", "1"}, good, true},
		"pid argument":      {[]string{"verify-live", "1"}, "{}", true},
		"empty live":        {[]string{"verify-live"}, "{}", true},
		"pid field":         {[]string{"verify-live"}, `{"generation":"g-1","pid":1}`, false},
		"path field":        {[]string{"verify-teardown"}, `{"generation":"g-1","proc_root":"/tmp"}`, false},
		"trailing data":     {[]string{"verify-teardown"}, good + good, false},
	} {
		out.Reset()
		err := run(h, c.args, strings.NewReader(c.in), &out)
		if err == nil || out.Len() != 0 || c.refused && !errors.Is(err, isolatedproto.ErrRefused) {
			t.Errorf("%s: %v, output %q", name, err, out.String())
		}
	}
}
