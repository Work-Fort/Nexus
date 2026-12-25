// SPDX-License-Identifier: Apache-2.0
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckMountableHostPathRefusesDangerous(t *testing.T) {
	for _, p := range []string{"/", "/etc", "/usr/lib", "/boot", "/root", "/run", "/home", "/var/lib/containerd", "/var/lib", DataDir()} {
		if _, err := CheckMountableHostPath(p); err == nil {
			if _, statErr := os.Stat(p); statErr == nil {
				t.Errorf("%s: want refused", p)
			}
		}
	}
	if _, err := CheckMountableHostPath(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestCheckLaunchVolumesResolvesSymlinksAgain(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &BuildsConfig{AllowedVolumes: []AllowedVolumeConfig{{HostPath: dir, AllowSubpaths: true, Profiles: []string{"app"}}}}
	pc := &BuildProfileConfig{Image: "img:1", Volumes: []string{data + ":/data:ro"}}
	if why := b.ProfileNeedsNodeAdmin("app", pc); len(why) > 0 {
		t.Fatalf("at save: %v", why)
	}
	if err := b.CheckLaunchVolumes("app", pc.Volumes); err != nil {
		t.Fatal(err)
	}
	// swapped for a link to a refused folder after the profile was saved
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", data); err != nil {
		t.Fatal(err)
	}
	if err := b.CheckLaunchVolumes("app", pc.Volumes); err == nil || !strings.Contains(err.Error(), "/etc") {
		t.Fatalf("at launch: %v, want refused naming /etc", err)
	}
	if why := b.ProfileNeedsNodeAdmin("app", pc); len(why) == 0 {
		t.Fatal("at save: want refused")
	}
	// volumes outside the allowlist were set by node:admin: left alone
	if err := b.CheckLaunchVolumes("app", []string{"/srv/cache:/cache"}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckLaunchVolumesRefusesSymlinkOutsideAllowlist(t *testing.T) {
	root := t.TempDir()
	allowed := filepath.Join(root, "allowed")
	outside := filepath.Join(root, "outside")
	data := filepath.Join(allowed, "data")
	for _, d := range []string{allowed, outside, data} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	b := &BuildsConfig{AllowedVolumes: []AllowedVolumeConfig{{HostPath: allowed, AllowSubpaths: true, Profiles: []string{"app"}}}}
	vols := []string{data + ":/data:ro"}
	if err := b.CheckLaunchVolumes("app", vols); err != nil {
		t.Fatal(err)
	}
	// swapped for a link to a mountable folder that the allowlist does not grant
	if err := os.Remove(data); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, data); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckMountableHostPath(data); err != nil {
		t.Fatalf("precondition: target should be mountable: %v", err)
	}
	if err := b.CheckLaunchVolumes("app", vols); err == nil || !strings.Contains(err.Error(), "outside builds.allowed_volumes") {
		t.Fatalf("at launch: %v, want refused as outside the allowlist", err)
	}
	if why := b.ProfileNeedsNodeAdmin("app", &BuildProfileConfig{Image: "img:1", Volumes: vols}); len(why) == 0 {
		t.Fatal("at save: want refused")
	}
}

func TestValidateAllowedVolumes(t *testing.T) {
	c := &Config{Builds: &BuildsConfig{AllowedVolumes: []AllowedVolumeConfig{{HostPath: "/etc", Profiles: []string{"app"}}}}}
	if err := c.validateAllowedVolumes(); err == nil {
		t.Fatal("want /etc refused")
	}
	c.Builds.AllowedVolumes = []AllowedVolumeConfig{{HostPath: t.TempDir()}}
	if err := c.validateAllowedVolumes(); err == nil {
		t.Fatal("want profiles required")
	}
	c.Builds.AllowedVolumes[0].Profiles = []string{"app"}
	if err := c.validateAllowedVolumes(); err != nil {
		t.Fatal(err)
	}
}
