// SPDX-License-Identifier: Apache-2.0

// Command nexus-isolated-gate is the pinned, host-owned first process of an offline isolated
// sandbox (never the image entrypoint, no user hooks):
//
//	nexus-isolated-gate [-control FD] [-release FD] [-token-env NAME] [-timeout D] -- argv...
//
// Containerd IO across a Kata microVM only carries stdin, stdout and stderr, so by default the
// framed guest report (kernel, interfaces, routes) goes to stdout and "RELEASE <token>\n" is read
// from stdin. Only the exact token execs argv; EOF, a broken pipe, a timeout or a malformed token
// exit 125 without running anything. Before exec, stdin is replaced by /dev/null so the workload
// never sees the release pipe, and the token variable is removed from the environment.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
)

const abortCode = 125

func main() {
	control := flag.Int("control", 1, "descriptor the guest report is written to")
	release := flag.Int("release", 0, "descriptor the release line is read from")
	tokenEnv := flag.String("token-env", "NEXUS_GATE_TOKEN", "environment variable holding the expected release token")
	timeout := flag.Duration("timeout", 5*time.Minute, "abort when no release arrives in time")
	flag.Parse()
	argv := flag.Args()
	token := os.Getenv(*tokenEnv)
	_ = os.Unsetenv(*tokenEnv) // the workload never sees the token
	if len(argv) == 0 {
		abort("no workload argv")
	}
	ctl := os.NewFile(uintptr(*control), "control")
	if ctl == nil {
		abort("no control descriptor")
	}
	framed, err := isogate.FrameReport(isogate.Report(""))
	if err != nil {
		abort("report: " + err.Error())
	}
	if _, err := fmt.Fprint(ctl, framed); err != nil {
		abort("write report: " + err.Error())
	}
	if *control != 1 && *control != 2 {
		_ = ctl.Close()
	}
	rel := os.NewFile(uintptr(*release), "release")
	if rel == nil {
		abort("no release descriptor")
	}
	if err := isogate.AwaitRelease(rel, token, *timeout); err != nil {
		abort(err.Error())
	}
	if *release == 0 {
		detachStdin()
	} else {
		_ = rel.Close()
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		abort("workload: " + err.Error())
	}
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		abort("exec workload: " + err.Error())
	}
}

// detachStdin points descriptor 0 at /dev/null so the workload never reads the release pipe.
func detachStdin() {
	null, err := os.Open(os.DevNull)
	if err != nil {
		abort("open " + os.DevNull + ": " + err.Error())
	}
	if err := unix.Dup2(int(null.Fd()), 0); err != nil {
		abort("detach stdin: " + err.Error())
	}
	_ = null.Close()
}

func abort(why string) {
	fmt.Fprintln(os.Stderr, "nexus-isolated-gate:", why)
	os.Exit(abortCode)
}
