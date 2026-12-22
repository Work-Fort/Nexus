// SPDX-License-Identifier: Apache-2.0

// nexus-webbundle indexes any static web build for a Combine web bundle: it checks
// Combine's path rules and limits, then writes the file index (web-index.json) and the
// launch metadata (launch.json) as snake_case ProtoJSON, and prints the bundle digest.
//
//	nexus-webbundle --dir /artifacts/web --index /artifacts/web-index.json \
//	    --launch /artifacts/launch.json --project /src [--title T] [--entry index.html] [--cover p]
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Work-Fort/Nexus/pkg/webbundle"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "nexus-webbundle:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fl := flag.NewFlagSet("nexus-webbundle", flag.ContinueOnError)
	dir := fl.String("dir", "", "bundle root to index (required)")
	index := fl.String("index", "", "where to write the file index (default <dir>/../web-index.json)")
	launch := fl.String("launch", "", "where to write the launch metadata (default <dir>/../launch.json)")
	project := fl.String("project", "", "project directory with an optional nexus-launch.json")
	title := fl.String("title", "", "optional title shown to users (overrides nexus-launch.json)")
	entry := fl.String("entry", "", "entry point (default index.html)")
	cover := fl.String("cover", "", "optional cover image path in the bundle (overrides nexus-launch.json)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return fmt.Errorf("--dir is required")
	}
	root, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if *index == "" {
		*index = filepath.Join(filepath.Dir(root), "web-index.json")
	}
	if *launch == "" {
		*launch = filepath.Join(filepath.Dir(root), "launch.json")
	}
	for _, out := range []string{*index, *launch} {
		if a, err := filepath.Abs(out); err == nil && (a == root || strings.HasPrefix(a, root+string(filepath.Separator))) {
			return fmt.Errorf("%s: must be outside the bundle directory", out)
		}
	}
	opts := webbundle.LaunchOptions{ProjectDir: *project, Title: *title, EntryPoint: *entry, Cover: *cover}
	if err := webbundle.CopyCover(opts, root); err != nil {
		return err
	}
	files, err := webbundle.Scan(root, webbundle.DefaultLimits)
	if err != nil {
		return err
	}
	l, err := webbundle.BuildLaunch(opts, files, root)
	if err != nil {
		return err
	}
	ib, err := webbundle.MarshalIndex(files)
	if err != nil {
		return err
	}
	lb, err := webbundle.MarshalLaunch(l)
	if err != nil {
		return err
	}
	if err := webbundle.WriteFileAtomic(*index, ib); err != nil {
		return err
	}
	if err := webbundle.WriteFileAtomic(*launch, lb); err != nil {
		return err
	}
	var total int64
	for _, f := range files {
		total += f.Size
	}
	fmt.Printf("%d files, %d bytes, digest %s\n", len(files), total, webbundle.Digest(files, l))
	return nil
}
