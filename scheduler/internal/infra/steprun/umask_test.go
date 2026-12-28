// SPDX-License-Identifier: Apache-2.0

package steprun

import (
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestStepUnitArgsUMask(t *testing.T) {
	args := stepUnitArgs("nexus-step-1.service", domain.StepCommand{}, []string{"true"})
	if !slices.Contains(args, "--property=UMask=0077") {
		t.Fatalf("missing UMask=0077: %v", args)
	}
	if args[0] != "--user" {
		t.Fatalf("not a user unit: %v", args)
	}
}
