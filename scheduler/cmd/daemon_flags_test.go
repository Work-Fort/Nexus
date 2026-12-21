package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
)

// The daemon's listen flags are kept so a reload applies them to the config it reads.
func TestApplyFlagsRepeatsDaemonOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("scheduler:\n  listen: [\"127.0.0.1:8377\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &CLI{cfgPath: path}
	if _, err := c.LoadDaemon("127.0.0.1:9100"); err != nil {
		t.Fatal(err)
	}
	c.UseMTLSFlags([]string{"127.0.0.1:9101"}, "agents.example")
	fresh, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.applyFlags(fresh)
	if !slices.Equal(fresh.Listen, c.cfg.Listen) || !slices.Equal(fresh.MTLSListen, c.cfg.MTLSListen) ||
		fresh.Auth == nil || fresh.Auth.MTLS == nil || fresh.Auth.MTLS.SANSuffix != "agents.example" {
		t.Fatalf("reloaded config misses the flags: listen=%v mtls_listen=%v auth=%+v", fresh.Listen, fresh.MTLSListen, fresh.Auth)
	}
}
