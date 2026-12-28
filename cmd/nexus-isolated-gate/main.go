// SPDX-License-Identifier: Apache-2.0

// Command nexus-isolated-gate is the pinned, host-owned first process of an offline isolated
// sandbox (never the image entrypoint, no user hooks):
//
//	nexus-isolated-gate -control FD -release FD -token-env NAME -timeout D -- argv...
//
// It writes the guest report (kernel, interfaces, routes) to the control descriptor, then waits
// for "RELEASE <token>\n" on the release descriptor. Only the exact token execs argv; EOF, a
// broken pipe, a timeout or a malformed token exit 125 without running anything.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/isogate"
)

const abortCode = 125

func main() {
	control := flag.Int("control", 3, "descriptor the guest report is written to")
	release := flag.Int("release", 4, "descriptor the release line is read from")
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
	if _, err := fmt.Fprint(ctl, isogate.Report("")); err != nil {
		abort("write report: " + err.Error())
	}
	_ = ctl.Close()
	rel := os.NewFile(uintptr(*release), "release")
	if rel == nil {
		abort("no release descriptor")
	}
	if err := isogate.AwaitRelease(rel, token, *timeout); err != nil {
		abort(err.Error())
	}
	_ = rel.Close()
	path, err := exec.LookPath(argv[0])
	if err != nil {
		abort("workload: " + err.Error())
	}
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		abort("exec workload: " + err.Error())
	}
}

func abort(why string) {
	fmt.Fprintln(os.Stderr, "nexus-isolated-gate:", why)
	os.Exit(abortCode)
}
