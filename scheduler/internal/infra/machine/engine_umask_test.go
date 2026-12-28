// SPDX-License-Identifier: Apache-2.0

package machine

import (
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestEngineStartScriptUMask(t *testing.T) {
	got := engineStartScript(domain.EngineRun{Unit: "eng.service", Argv: []string{"x"}})
	if !strings.Contains(got, "systemd-run --user") || !strings.Contains(got, "--property=UMask=0077") {
		t.Fatalf("engine unit lacks UMask=0077: %s", got)
	}
}
