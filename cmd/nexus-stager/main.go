// SPDX-License-Identifier: Apache-2.0

// Command nexus-stager runs inside a cloud task (design 7.4).
//
//	nexus-stager init   init container: copy itself to /nexus/bin, fetch the
//	                    manifest from $NEXUS_STAGE_MANIFEST_URL, unpack the source
//	nexus-stager run    main container: run the steps, upload status and outputs
//
// NEXUS_STAGE_ROOT overrides the shared volume path (default /nexus).
// NEXUS_STAGE_OWNER ("<uid>" or "<uid>:<gid>") tells init the main container's
// user, to hand the volume to; without it init leaves the volume usable by any user.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	// The profile's image may carry no CA bundle; these roots are used only
	// when the system has none.
	_ "golang.org/x/crypto/x509roots/fallback"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	"github.com/Work-Fort/Nexus/internal/cloudstage/stager"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: nexus-stager init|run|version")
		return 2
	}
	root := os.Getenv("NEXUS_STAGE_ROOT")
	if root == "" {
		root = cloudstage.DefaultRoot
	}
	self, _ := os.Executable()
	s := &stager.Stager{
		Root:    root,
		Client:  &http.Client{Timeout: 30 * time.Minute},
		Now:     time.Now,
		Out:     os.Stdout,
		Self:    self,
		Backoff: 2 * time.Second,
		Owner:   os.Getenv(cloudstage.OwnerEnv),
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	switch args[0] {
	case "init":
		return s.Init(ctx, os.Getenv(cloudstage.ManifestEnv))
	case "run":
		return s.Run(ctx)
	case "version":
		fmt.Println(version)
		return 0
	default:
		fmt.Fprintln(os.Stderr, "usage: nexus-stager init|run|version")
		return 2
	}
}
