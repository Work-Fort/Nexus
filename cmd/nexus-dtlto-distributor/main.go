// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	dtltocmd "github.com/Work-Fort/Nexus/scheduler/cmd/dtlto"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	fs := flag.NewFlagSet("nexus-dtlto-distributor", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		serverURL      = fs.String("server", getenv("NEXUS_URL"), "unified Nexus server URL (e.g. http://127.0.0.1:8377); empty runs locally")
		forceLocal     = fs.Bool("local", false, "force local subprocess execution even if NEXUS_URL is set")
		batchSize      = fs.Int("batch-size", 16, "backend tasks per shard batch")
		concurrency    = fs.Int("concurrency", 0, "max local workers or remote shards in flight (0 = automatic)")
		toolchainImage = fs.String("toolchain-image", "", "toolchain container image hint for remote cluster jobs")
		groupID        = fs.String("group-id", "", "explicit build group ID")
		serverProfile  = fs.String("server-profile", "", "scheduler server profile for remote jobs")
		toolName       = fs.String("tool", "", "scheduler tool name override for remote jobs")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: nexus-dtlto-distributor [flags] <jobs.json>")
	}

	return dtltocmd.Run(ctx, dtltocmd.Config{
		JobsPath:       fs.Arg(0),
		ServerURL:      *serverURL,
		ForceLocal:     *forceLocal,
		BatchSize:      *batchSize,
		Concurrency:    *concurrency,
		ToolchainImage: *toolchainImage,
		GroupID:        *groupID,
		ServerProfile:  *serverProfile,
		ToolName:       *toolName,
	})
}
