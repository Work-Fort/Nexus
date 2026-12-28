// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseShimArgs(t *testing.T) {
	env := func(k string) string {
		if k == envShimNS {
			return "/env/ns"
		}
		return ""
	}
	c, err := parseShimArgs([]string{"--shim=/s", "--strace-log", "/log", "-namespace", "x", "--ns", "/late", "start"}, env)
	if err != nil || c.NS != "/env/ns" || c.Shim != "/s" || c.Strace != "/log" ||
		!slices.Equal(c.Args, []string{"-namespace", "x", "--ns", "/late", "start"}) {
		t.Fatalf("got %+v, %v", c, err)
	}
	c, err = parseShimArgs([]string{"--ns", "/flag", "--", "--shim", "x"}, env)
	if err != nil || c.NS != "/flag" || c.Shim != defaultKataShim || !slices.Equal(c.Args, []string{"--shim", "x"}) {
		t.Fatalf("got %+v, %v", c, err)
	}
	if _, err := parseShimArgs([]string{"--ns"}, env); err == nil {
		t.Fatal("missing value accepted")
	}
}

func TestShimID(t *testing.T) {
	for _, args := range [][]string{{"-namespace", "n", "-id", "abc-1", "start"}, {"-id=abc-1"}} {
		if id, err := shimID(args); err != nil || id != "abc-1" {
			t.Fatalf("%v: %q, %v", args, id, err)
		}
	}
	if id, err := shimID([]string{"start"}); err != nil || id != "" {
		t.Fatalf("absent id: %q, %v", id, err)
	}
	for _, bad := range []string{"", "../x", "a/b", "a..b", "-a", ".a"} {
		if _, err := shimID([]string{"-id", bad}); err == nil {
			t.Errorf("id %q accepted", bad)
		}
	}
}

func TestLookupNSFile(t *testing.T) {
	dir := t.TempDir()
	write := func(id, content string) {
		if err := os.WriteFile(filepath.Join(dir, id+".ns"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ok", "/run/x/ns\n")
	write("rel", "x/ns\n")
	write("dirty", "/run/../x\n")
	write("two", "/a\n/b\n")
	if p, err := lookupNSFile(dir, "ok"); err != nil || p != "/run/x/ns" {
		t.Fatalf("got %q, %v", p, err)
	}
	if err := os.Symlink(filepath.Join(dir, "ok.ns"), filepath.Join(dir, "link.ns")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rel", "dirty", "two", "link", "../ok"} {
		if _, err := lookupNSFile(dir, id); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
	if _, err := lookupNSFile(dir, "none"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestProbeHelpers(t *testing.T) {
	if s, err := formatProbe("socat - VSOCK-CONNECT:2:%d", 1024); err != nil || s != "socat - VSOCK-CONNECT:2:1024" {
		t.Fatalf("got %q, %v", s, err)
	}
	for _, bad := range []string{"x", "%d %d", "%s", "%d %%"} {
		if _, err := formatProbe(bad, 1); err == nil {
			t.Errorf("template %q accepted", bad)
		}
	}
	if rc, err := parseProbeRC("boom\nnexus-probe-rc=1\n"); err != nil || rc != 1 {
		t.Fatalf("got %d, %v", rc, err)
	}
	for _, bad := range []string{"", "nexus-probe-rc=127\n", "nexus-probe-rc=126"} {
		if _, err := parseProbeRC(bad); err == nil {
			t.Errorf("output %q accepted", bad)
		}
	}
	if cid, err := parseGuestCID("-device vhost-vsock-pci,vhostfd=3,guest-cid=42"); err != nil || cid != 42 {
		t.Fatalf("got %d, %v", cid, err)
	}
	if _, err := parseGuestCID("qemu"); err == nil {
		t.Fatal("missing CID accepted")
	}
	mi := "1 2 0:1 / /run/r/kp1-a rw - nsfs nsfs rw\n1 2 0:1 / /run/r/other rw - nsfs nsfs rw\n"
	if got := mountsUnder(mi, "/run/r/kp1-"); !slices.Equal(got, []string{"/run/r/kp1-a"}) {
		t.Fatalf("got %v", got)
	}
}

const testImage = "docker.io/library/busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseKataArgs(t *testing.T) {
	o, err := parseKataArgs([]string{"--image", testImage})
	if err != nil || o.guestCID != 4242 || o.ctr != "ctr" || o.runtime != "io.containerd.kata-vsock-proof.v2" {
		t.Fatalf("got %+v, %v", o, err)
	}
	for _, args := range [][]string{
		nil,
		{"--image", "docker.io/library/busybox:latest"},
		{"--image", "busybox@sha256:abc"},
		{"--image", testImage + ":latest"},
		{"--image", testImage, "--runtime", "io.containerd.kata.v2"},
		{"--image", testImage, "--guest-cid", "2"},
		{"--image", testImage, "--guest-probe", "nc"},
		{"--image", testImage, "--guest-connect", "socat - VSOCK-CONNECT:2:1024"},
		{"--image", testImage, "extra"},
	} {
		if _, err := parseKataArgs(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestFormatConnect(t *testing.T) {
	got := formatConnect("socat -u OPEN:/dev/null VSOCK-CONNECT:{cid}:{port}", 1, 1024)
	if got != "socat -u OPEN:/dev/null VSOCK-CONNECT:1:1024" {
		t.Fatal(got)
	}
}

func TestQEMUSameCIDHelpers(t *testing.T) {
	o := qemuOpts{binary: "/q", kernel: "/k", initrd: "/i", memMiB: 128}
	argv := strings.Join(qemuArgs(o, 4242, "/tmp/c", []uint32{1025, 2000}), " ")
	for _, want := range []string{"vhost-vsock-pci,guest-cid=4242", "nexus.probe=1025,2000", "-serial file:/tmp/c", "accel=kvm", "-nodefaults"} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv %q lacks %q", argv, want)
		}
	}
	if strings.Contains(argv, "-netdev") || strings.Contains(argv, "-drive") {
		t.Errorf("microVM must have no network or disk: %q", argv)
	}
	if cid, err := parseGuestCID(argv); err != nil || cid != 4242 {
		t.Fatalf("cid %d %v", cid, err)
	}
	res, done := parseConsole("boot\nnexus-probe port=1025 rc=0\r\nnexus-probe port=2000 rc=1\n")
	if done || res[1025] != 0 || res[2000] != 1 || len(res) != 2 {
		t.Fatalf("got %v %v", res, done)
	}
	if _, done := parseConsole("nexus-probe-done\n"); !done {
		t.Fatal("done not seen")
	}
}

func TestReportAggregation(t *testing.T) {
	if err := (&kataReport{}).finish(); err == nil {
		t.Fatal("empty report passed")
	}
	r := &kataReport{}
	r.add("a", func(*kataCase) error { return nil })
	if err := r.finish(); err != nil || !r.Pass {
		t.Fatalf("pass report: %v", err)
	}
	r.add("b", func(*kataCase) error { return errors.New("no") })
	if err := r.finish(); err == nil || r.Pass || r.Cases[1].Error != "no" || r.Cases[1].Pass {
		t.Fatalf("fail report: %+v, %v", r, err)
	}
}
