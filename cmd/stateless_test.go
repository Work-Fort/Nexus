// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/config"
	schedcmd "github.com/Work-Fort/Nexus/scheduler/cmd"
)

// The command line of a stateless broker refuses what needs the disk before it opens or makes
// any file. (The daemon's half of this test is in scheduler/cmd/daemon.)
func TestCloudModeZeroHostDisk(t *testing.T) {
	const stateless = "scheduler:\n  enabled: true\n  stateless: true\n  local_workloads: false\n"
	const db = "  db: \"postgres://nobody@127.0.0.1:1/none\"\n"
	for name, c := range map[string]struct {
		config string
		args   []string
		want   string
	}{
		"log to a file":   {"vm-enabled: false\n" + stateless + db, []string{"daemon", "--log-output", "file"}, "--log-output file"},
		"log to both":     {"vm-enabled: false\n" + stateless + db, []string{"daemon", "--log-output", "both"}, "--log-output both"},
		"vm service":      {"vm-enabled: true\n" + stateless + db, []string{"daemon"}, "vm-enabled"},
		"sqlite":          {"vm-enabled: false\n" + stateless, []string{"daemon"}, "db must be"},
		"results root":    {"vm-enabled: false\n" + stateless + db + "  results_root: /var/lib/x\n", []string{"daemon"}, "results_root"},
		"local workloads": {"vm-enabled: false\n" + strings.Replace(stateless+db, "local_workloads: false", "local_workloads: true", 1), []string{"daemon"}, "local_workloads"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(path, []byte(c.config), 0o600); err != nil {
				t.Fatal(err)
			}
			host := filepath.Join(dir, "host")
			if err := os.Mkdir(host, 0o500); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"TMPDIR", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"} {
				t.Setenv(k, filepath.Join(host, k))
			}
			if err := config.BindFlags(rootCmd.PersistentFlags()); err != nil { // another test may have reset it
				t.Fatal(err)
			}
			rootCmd.SetArgs(append([]string{"--config", path}, c.args...))
			t.Cleanup(func() {
				rootCmd.SetArgs(nil)
				f := rootCmd.PersistentFlags().Lookup("log-output")
				_ = f.Value.Set(f.DefValue)
				f.Changed = false
			})
			if err := rootCmd.Execute(); !errors.Is(err, schedcmd.ErrStateless) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want ErrStateless naming %q", err, c.want)
			}
			if err := filepath.WalkDir(host, func(path string, _ fs.DirEntry, err error) error {
				if path != host {
					t.Errorf("made on the disk: %s", path)
				}
				return err
			}); err != nil {
				t.Error(err)
			}
		})
	}
}
