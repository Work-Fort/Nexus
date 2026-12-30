// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"strings"
	"testing"
)

// Reads the seed list directly, so it runs in normal CI without a PostgreSQL
// server. Without the noninteractive frontend, apt-get install can wait forever
// on a debconf prompt (tzdata) during VM init.
func TestUbuntuSystemdTemplateUsesNonInteractiveFrontend(t *testing.T) {
	for _, tmpl := range defaultTemplates {
		if tmpl.Name != "ubuntu-systemd" {
			continue
		}
		if !strings.Contains(tmpl.Script, "DEBIAN_FRONTEND=noninteractive apt-get install") {
			t.Errorf("apt-get install does not set DEBIAN_FRONTEND=noninteractive:\n%s", tmpl.Script)
		}
		return
	}
	t.Fatal("missing seeded template ubuntu-systemd")
}
