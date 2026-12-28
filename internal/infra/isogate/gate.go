// SPDX-License-Identifier: Apache-2.0

// Package isogate is the release protocol of the pinned, host-owned gate that runs first inside
// an offline isolated sandbox. The gate reports what the guest sees, then waits on a
// host-controlled release pipe. Only an exact positive release token releases the workload.
// EOF, a broken pipe, a timeout, an oversized or malformed line, or a wrong token all abort, so
// a host crash never releases the workload.
package isogate

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// releasePrefix starts the single release line: "RELEASE <token>\n".
const releasePrefix = "RELEASE "

// maxLine bounds the release line; anything longer aborts.
const maxLine = 256

// ErrAbort: the workload must not run.
var ErrAbort = errors.New("isolated gate: release refused; aborting without running the workload")

// ReleaseLine is what the host writes to the release pipe after its release fence committed.
func ReleaseLine(token string) string { return releasePrefix + token + "\n" }

// AwaitRelease reads one release line from r and returns nil only for the exact expected token.
// The token must be non-empty. A zero timeout means no deadline beyond the reader's own.
func AwaitRelease(r io.Reader, token string, timeout time.Duration) error {
	if token == "" || strings.ContainsAny(token, " \n\r") {
		return fmt.Errorf("%w: unusable expected token", ErrAbort)
	}
	type result struct {
		line []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		br := bufio.NewReaderSize(io.LimitReader(r, maxLine+1), maxLine+1)
		line, err := br.ReadSlice('\n')
		ch <- result{append([]byte(nil), line...), err}
	}()
	var res result
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case res = <-ch:
		case <-t.C:
			return fmt.Errorf("%w: timed out waiting for release", ErrAbort)
		}
	} else {
		res = <-ch
	}
	if res.err != nil {
		return fmt.Errorf("%w: release pipe: %v", ErrAbort, res.err) // EOF and broken pipe abort
	}
	want := []byte(ReleaseLine(token))
	if len(res.line) != len(want) || subtle.ConstantTimeCompare(res.line, want) != 1 {
		return fmt.Errorf("%w: malformed or wrong release token", ErrAbort)
	}
	return nil
}

// Report framing on the gate's stdout: across a Kata microVM only stdin, stdout and stderr
// cross the VM boundary, so the report is framed by explicit markers and bounded in size.
const (
	ReportBegin    = "--- NEXUS-ISOLATED-GATE-REPORT BEGIN ---\n"
	ReportEnd      = "--- NEXUS-ISOLATED-GATE-REPORT END ---\n"
	MaxReportBytes = 64 << 10
)

// ErrReport: the guest report is missing, unframed or oversized.
var ErrReport = errors.New("isolated gate: bad guest report frame")

// FrameReport wraps a report in the begin/end markers, refusing an oversized report.
func FrameReport(report string) (string, error) {
	if len(report) > MaxReportBytes || strings.Contains(report, ReportEnd) || strings.Contains(report, ReportBegin) {
		return "", ErrReport
	}
	if report != "" && !strings.HasSuffix(report, "\n") {
		report += "\n"
	}
	return ReportBegin + report + ReportEnd, nil
}

// ReadFramedReport reads one framed report from r (the sandbox's stdout). The begin marker must
// be the first line; it reads no further than the end marker and never more than the bound.
func ReadFramedReport(r io.Reader) (string, error) {
	br := bufio.NewReader(io.LimitReader(r, int64(len(ReportBegin)+MaxReportBytes+len(ReportEnd)+1)))
	first, err := br.ReadString('\n')
	if err != nil || first != ReportBegin {
		return "", fmt.Errorf("%w: no begin marker", ErrReport)
	}
	var b strings.Builder
	for {
		line, err := br.ReadString('\n')
		if line == ReportEnd {
			return b.String(), nil
		}
		if err != nil {
			return "", fmt.Errorf("%w: no end marker: %v", ErrReport, err)
		}
		b.WriteString(line)
		if b.Len() > MaxReportBytes {
			return "", fmt.Errorf("%w: report exceeds %d bytes", ErrReport, MaxReportBytes)
		}
	}
}

// Report collects the guest's kernel, interfaces and routes for the host's verification. Missing
// files are reported as such, never guessed.
func Report(root string) string {
	var b bytes.Buffer
	read := func(name string) {
		data, err := os.ReadFile(root + name)
		if err != nil {
			fmt.Fprintf(&b, "== %s\n!error %v\n", name, err)
			return
		}
		fmt.Fprintf(&b, "== %s\n%s\n", name, strings.TrimRight(string(data), "\n"))
	}
	read("/proc/version")
	ifs, err := os.ReadDir(root + "/sys/class/net")
	fmt.Fprintf(&b, "== /sys/class/net\n")
	if err != nil {
		fmt.Fprintf(&b, "!error %v\n", err)
	}
	for _, e := range ifs {
		fmt.Fprintf(&b, "%s\n", e.Name())
	}
	read("/proc/net/route")
	read("/proc/net/ipv6_route")
	return b.String()
}
