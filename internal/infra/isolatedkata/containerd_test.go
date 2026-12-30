// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/kataconf"
)

// Without its explicit Kata configuration nothing is asked of containerd (there is no client here).
func TestContainerdStartRequiresKataConfig(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "configuration.toml")} {
		if _, err := (Containerd{KataConfigPath: path}).Start(context.Background(), TaskSpec{ID: "x"}); !errors.Is(err, kataconf.ErrRefused) {
			t.Errorf("%q: %v", path, err)
		}
	}
}
