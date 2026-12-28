// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeniedHostPathsAllowedVolumes(t *testing.T) {
	t.Cleanup(func() { setDeniedHostPaths(nil) })
	root := t.TempDir()
	home := filepath.Join(root, "home")
	alice := filepath.Join(home, "alice")
	models := filepath.Join(root, "srv", "models")
	for _, d := range []string{alice, models} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		host    string
		denied  []string
		refused bool
	}{
		{home, []string{home}, true},
		{alice, []string{home}, true},
		{root, []string{home}, true},
		{home, []string{alice}, true},
		{models, []string{home}, false},
	} {
		c := &Config{DeniedHostPaths: tc.denied, Builds: &BuildsConfig{
			AllowedVolumes: []AllowedVolumeConfig{{HostPath: tc.host, Profiles: []string{"p"}}},
		}}
		err := c.validateAllowedVolumes()
		if tc.refused != (err != nil) {
			t.Fatalf("host %q denied %v: err=%v, want refused=%v", tc.host, tc.denied, err, tc.refused)
		}
		if err != nil && !strings.Contains(err.Error(), "denied_host_paths") {
			t.Fatalf("unclear error: %v", err)
		}
	}
	c := &Config{DeniedHostPaths: []string{home}, Builds: &BuildsConfig{
		AllowedVolumes: []AllowedVolumeConfig{{HostPath: models, Profiles: []string{"p"}}},
	}}
	if err := c.validateAllowedVolumes(); err != nil {
		t.Fatal(err)
	}
	if err := c.Builds.volumeAllowed("p", alice+":/data:ro"); err == nil || !strings.Contains(err.Error(), "denied_host_paths") {
		t.Fatalf("profile volume into denied path: %v", err)
	}
}

func TestLoadReadsTopLevelDeniedHostPaths(t *testing.T) {
	t.Cleanup(func() { setDeniedHostPaths(nil) })
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("denied_host_paths: [/home, /root]\nscheduler:\n  builds: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.DeniedHostPaths, ",") != "/home,/root" {
		t.Fatalf("got %v", c.DeniedHostPaths)
	}
}
