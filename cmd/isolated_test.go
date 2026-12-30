// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// The daemon's own export spec must be one the live verifier accepts, and read-only.
func TestKataVirtiofsExportsParse(t *testing.T) {
	specs := kataVirtiofsExports("nexus-iso-1")
	if len(specs) != 1 {
		t.Fatalf("exports: %v", specs)
	}
	if _, err := vsockproof.ParseExportSpec(specs[0]); err != nil {
		t.Fatalf("%s: %v", specs[0], err)
	}
}
