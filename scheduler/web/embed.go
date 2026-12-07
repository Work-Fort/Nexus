//go:build !ui

// Package web holds the web page's build output for embedding in the binary.
package web

import "embed"

// Dist is empty when built without the "ui" tag. Use the dev server (mise run scheduler:dev:web)
// while working on the page; compile with -tags ui to serve the embedded build.
var Dist embed.FS
