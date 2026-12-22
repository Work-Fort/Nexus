// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"strings"
	"testing"
)

func TestSecretsRoot(t *testing.T) {
	for _, dir := range []string{"", "relative/dir"} {
		if root, err := secretsRoot(dir); err == nil || strings.HasPrefix(root, "/tmp") {
			t.Errorf("runtime dir %q: root = %q, err = %v, want an error", dir, root, err)
		}
	}
	root, err := secretsRoot("/run/user/1000")
	if err != nil || root != "/run/user/1000/nexus/secrets" {
		t.Fatalf("root = %q, err = %v", root, err)
	}
}
