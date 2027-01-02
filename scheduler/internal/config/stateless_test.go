// SPDX-License-Identifier: Apache-2.0
package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const statelessYAML = `scheduler:
  stateless: true
  local_workloads: false
  db: "postgres://u@127.0.0.1/x"
`

func loadStateless(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(statelessYAML+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		return nil, err
	}
	return cfg, cfg.Validate(path)
}

func TestStatelessConfig(t *testing.T) {
	cfg, err := loadStateless(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IsStateless() || cfg.ResultsDir() != statelessResultsRoot || cfg.ResultsRoot != "" {
		t.Errorf("stateless %v, results %q (%q)", cfg.IsStateless(), cfg.ResultsDir(), cfg.ResultsRoot)
	}
	for extra, want := range map[string]string{
		"  results_root: /var/lib/x\n":                                       "results_root",
		"  blobs: {backend: database}\n":                                     "blobs.backend",
		"  ntfy: {topic: t, sink_file: /tmp/x}\n":                            "ntfy.sink_file",
		"  runner: {step_launch: container}\n":                               "runner.step_launch",
		"  runner: {container_socket: /run/containerd/containerd.sock}\n":    "runner.container_socket",
		"  caches: {gocache_dir: /tmp/x}\n":                                  "caches.gocache_dir",
		"  cluster: {consensus: {enabled: true, node_id: a, role: voter}}\n": "cluster.consensus.enabled",
	} {
		if _, err := loadStateless(t, extra); !errors.Is(err, ErrStateless) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want ErrStateless naming %s", extra, err, want)
		}
	}
	for extra, ok := range map[string]bool{"  cloud_logs: {segment_kib: 64, max_backlog_mib: 4}\n": true,
		"  cloud_logs: {segment_kib: 63}\n": false, "  cloud_logs: {max_backlog_mib: 3}\n": false} {
		if _, err := loadStateless(t, extra); (err == nil) != ok {
			t.Errorf("%q: %v, want ok %v", extra, err, ok)
		}
	}
}

// local_workloads: false alone keeps the files it always had.
func TestBrokerOnlyIsNotStateless(t *testing.T) {
	no := false
	c := &Config{LocalWorkloads: &no, ResultsRoot: "/srv/results", DB: "/srv/nexus.db"}
	if c.IsStateless() || c.CheckStateless() != nil || c.ResultsDir() != "/srv/results" {
		t.Errorf("stateless %v, %v, %q", c.IsStateless(), c.CheckStateless(), c.ResultsDir())
	}
}
