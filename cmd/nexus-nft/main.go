// SPDX-License-Identifier: Apache-2.0

// nexus-nft is a privileged helper binary that holds CAP_NET_ADMIN to manage the
// isolated `inet nexus` nftables table via netlink without giving the main
// nexus daemon network capabilities.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/caps"
	"github.com/Work-Fort/Nexus/internal/infra/nftables"
)

func main() {
	runtime.LockOSThread()

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "nexus-nft: subcommand required (apply|teardown|validate|metadata-status)\n")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "validate":
		plan, err := readAndBuild(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(plan); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: encode plan: %v\n", err)
			os.Exit(1)
		}
	case "apply":
		plan, err := readAndBuild(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: %v\n", err)
			os.Exit(1)
		}
		if err := caps.RaiseAmbient(unix.CAP_NET_ADMIN); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: raise CAP_NET_ADMIN: %v\n", err)
			os.Exit(1)
		}
		if err := nftables.ApplyNetlink(plan); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: apply: %v\n", err)
			os.Exit(1)
		}
	case "metadata-status":
		// prints the live metadata block (forward addresses and output-hook cgroup rules) as JSON
		if err := caps.RaiseAmbient(unix.CAP_NET_ADMIN); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: raise CAP_NET_ADMIN: %v\n", err)
			os.Exit(1)
		}
		st, err := nftables.LiveMetadataStatusNetlink()
		if err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: metadata-status: %v\n", err)
			os.Exit(1)
		}
		if st.Forward == nil {
			st.Forward = []string{}
		}
		if st.Output == nil {
			st.Output = []nftables.LiveCgroupRule{}
		}
		if err := json.NewEncoder(os.Stdout).Encode(st); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: encode: %v\n", err)
			os.Exit(1)
		}
	case "teardown":
		if err := caps.RaiseAmbient(unix.CAP_NET_ADMIN); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: raise CAP_NET_ADMIN: %v\n", err)
			os.Exit(1)
		}
		if err := nftables.TeardownNetlink(); err != nil {
			fmt.Fprintf(os.Stderr, "nexus-nft: teardown: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "nexus-nft: unknown subcommand %q\n", os.Args[1])
		os.Exit(1)
	}
}

func readAndBuild(r io.Reader) (*nftables.RulePlan, error) {
	data, err := io.ReadAll(io.LimitReader(r, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read spec: %w", err)
	}
	var spec nftables.PolicySpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode spec: %w", err)
	}
	return nftables.BuildPlan(spec)
}
