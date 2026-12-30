// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Command nexus-isolated-verify verifies the processes, descriptors and mounts of an isolated
// Kata sandbox for a daemon that is not root. It carries CAP_SYS_PTRACE and nothing else, is
// installed root:nexus, mode 0750, and changes nothing.
//
//	nexus-isolated-verify verify-live      < isolatedproto.LiveRequest  3< the output directory
//	nexus-isolated-verify verify-teardown  < isolatedproto.TeardownRequest
//
// Both read one JSON request on stdin that names a sandbox generation. The shim, VMM and
// virtiofsd are found from it: a request cannot name a process to inspect or a path to read,
// and the answer describes only that sandbox. verify-live inherits the generation's open output
// directory, and compares the gate with the one installed next to this program.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/isolatedverify"
)

func main() {
	if err := run(isolatedverify.LiveHost(), os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, isolatedproto.VerifyHelper+":", err)
		os.Exit(1)
	}
}

func run(h isolatedverify.Host, args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 {
		return fmt.Errorf("%w: want exactly one operation", isolatedproto.ErrRefused)
	}
	switch args[0] {
	case "verify-live":
		var r isolatedproto.LiveRequest
		if err := isolatedproto.Decode(in, &r); err != nil {
			return err
		}
		if h.Output == nil {
			h.Output = os.NewFile(isolatedproto.OutputFD, "output")
		}
		res, err := h.VerifyLive(r)
		if err != nil {
			return err
		}
		return isolatedproto.Encode(out, res)
	case "verify-teardown":
		var r isolatedproto.TeardownRequest
		if err := isolatedproto.Decode(in, &r); err != nil {
			return err
		}
		if err := h.VerifyTeardown(r); err != nil {
			return err
		}
		return isolatedproto.Encode(out, isolatedproto.TeardownResult{Generation: r.Generation, Verified: true})
	}
	return fmt.Errorf("%w: unknown operation %q", isolatedproto.ErrRefused, args[0])
}
