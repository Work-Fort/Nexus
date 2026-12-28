// SPDX-License-Identifier: Apache-2.0

package isogate

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestAwaitRelease(t *testing.T) {
	const tok = "c0ffee-1"
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	cases := map[string]struct {
		r     io.Reader
		token string
		ok    bool
	}{
		"exact token":   {strings.NewReader(ReleaseLine(tok)), tok, true},
		"eof":           {strings.NewReader(""), tok, false},
		"partial line":  {strings.NewReader("RELEASE " + tok), tok, false},
		"wrong token":   {strings.NewReader(ReleaseLine("other")), tok, false},
		"token prefix":  {strings.NewReader(ReleaseLine(tok + "x")), tok, false},
		"lowercase":     {strings.NewReader("release " + tok + "\n"), tok, false},
		"oversized":     {strings.NewReader(strings.Repeat("A", 4096) + "\n"), tok, false},
		"broken pipe":   {errReader{io.ErrClosedPipe}, tok, false},
		"empty token":   {strings.NewReader(ReleaseLine("")), "", false},
		"timeout":       {pr, tok, false},
		"trailing data": {strings.NewReader("RELEASE " + tok + " now\n"), tok, false},
	}
	for name, c := range cases {
		err := AwaitRelease(c.r, c.token, 20*time.Millisecond)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrAbort)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReport(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"proc/net", "sys/class/net/lo"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, "proc/version"), []byte("Linux version 6.18.12\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "proc/net/route"), []byte("Iface\tDestination\n"), 0o644)
	r := Report(root)
	for _, want := range []string{"Linux version 6.18.12", "== /sys/class/net\nlo\n", "== /proc/net/ipv6_route\n!error"} {
		if !strings.Contains(r, want) {
			t.Errorf("report misses %q:\n%s", want, r)
		}
	}
}

func TestFramedReport(t *testing.T) {
	framed, err := FrameReport("== /proc/version\nLinux 6.1\n")
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadFramedReport(strings.NewReader(framed + "workload output never read\n"))
	if err != nil || got != "== /proc/version\nLinux 6.1\n" {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	bad := map[string]string{
		"empty":      "",
		"no begin":   "== /proc/version\n" + ReportEnd,
		"no end":     ReportBegin + "== /proc/version\n",
		"late begin": "noise\n" + framed,
		"oversized":  ReportBegin + strings.Repeat("x\n", MaxReportBytes) + ReportEnd,
	}
	for name, in := range bad {
		if _, err := ReadFramedReport(strings.NewReader(in)); !errors.Is(err, ErrReport) {
			t.Errorf("%s: err = %v, want ErrReport", name, err)
		}
	}
	if _, err := FrameReport(strings.Repeat("x", MaxReportBytes+1)); !errors.Is(err, ErrReport) {
		t.Errorf("oversized frame accepted")
	}
	if _, err := FrameReport("a\n" + ReportEnd); !errors.Is(err, ErrReport) {
		t.Errorf("embedded end marker accepted")
	}
}
