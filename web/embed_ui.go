//go:build ui

// SPDX-License-Identifier: Apache-2.0
package web

import "embed"

// Dist holds the Vite build output. Built via:
//
//	cd web && npm run build
//	go build -tags ui
//
// Without that build, dist holds only .gitkeep and the VM service serves no page (mise run
// build embeds the scheduler's page this way; mise run build:release builds both).
//
//go:embed all:dist
var Dist embed.FS
