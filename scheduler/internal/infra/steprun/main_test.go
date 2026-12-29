// SPDX-License-Identifier: Apache-2.0

package steprun

import (
	"flag"
	"fmt"
	"os"
	"testing"
)

// TestMain lets the test binary stand in for the "step-exec" supervisor (the daemon's own
// program in production) when a test sets NEXUS_TEST_STEP_EXEC.
func TestMain(m *testing.M) {
	if os.Getenv("NEXUS_TEST_STEP_EXEC") == "1" && len(os.Args) > 1 && os.Args[1] == "step-exec" {
		fs := flag.NewFlagSet("step-exec", flag.ExitOnError)
		status := fs.String("status", "", "")
		logPath := fs.String("log", "", "")
		dir := fs.String("dir", "", "")
		env := fs.String("env-file", "", "")
		argv := fs.String("argv-file", "", "")
		maxSec := fs.Int("max-seconds", 0, "")
		mem := fs.String("memory-events", "", "")
		_ = fs.Parse(os.Args[2:])
		if err := Supervise(*status, *logPath, *dir, *env, *argv, *maxSec, *mem, fs.Args()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
