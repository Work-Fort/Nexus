//go:build ui

// Package web holds the web page's build output for embedding in the binary.
package web

import "embed"

// Dist holds the Vite build output. Built with:
//
//	mise run scheduler:build:web
//	go build -tags ui
//
//go:embed all:dist
var Dist embed.FS
