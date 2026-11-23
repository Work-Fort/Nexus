package config

import (
	"strings"
	"testing"
)

// server_journal.enabled is true by default; limits.server_journal_max_mib is 256, 1 to 4096.
func TestServerJournalDefaults(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\n")
	if !c.ServerJournal.Enabled || c.Limits.ServerJournalMaxMiB != 256 {
		t.Errorf("defaults: enabled %v, max %d MiB", c.ServerJournal.Enabled, c.Limits.ServerJournalMaxMiB)
	}
	if c := load(t, "server_journal:\n  enabled: false\n"); c.ServerJournal.Enabled {
		t.Error("enabled: false was not read")
	}
	if c := load(t, "server_journal:\n  enabled: true\nlimits:\n  server_journal_max_mib: 4096\n"); !c.ServerJournal.Enabled || c.Limits.ServerJournalMaxMiB != 4096 {
		t.Errorf("read: %v %d", c.ServerJournal.Enabled, c.Limits.ServerJournalMaxMiB)
	}
}

func TestServerJournalMaxMiBRange(t *testing.T) {
	for _, ok := range []int{1, 256, 4096} {
		cfg := yieldCfg(nil, 3)
		cfg.Limits.ServerJournalMaxMiB = ok
		if err := cfg.Validate("config.yaml"); err != nil {
			t.Errorf("%d MiB: %v", ok, err)
		}
	}
	for _, bad := range []int{-1, 4097, 1 << 20} {
		cfg := yieldCfg(nil, 3)
		cfg.Limits.ServerJournalMaxMiB = bad
		if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "server_journal_max_mib") {
			t.Errorf("%d MiB: %v", bad, err)
		}
	}
	// written as 0 in the file: refused, not silently the default
	zero := load(t, "limits:\n  server_journal_max_mib: 0\n")
	cfg := yieldCfg(nil, 3)
	cfg.Limits.ServerJournalMaxMiB = zero.Limits.ServerJournalMaxMiB
	if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "server_journal_max_mib") {
		t.Errorf("0 in the file: %v", err)
	}
	// a struct that leaves it unset is the default, as the other limits are
	if err := yieldCfg(nil, 3).Validate("config.yaml"); err != nil {
		t.Errorf("unset: %v", err)
	}
}
