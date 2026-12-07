package config

import (
	"strings"
	"testing"
	"time"
)

// outputs.serve is off by default; the limits have defaults.
func TestOutputsDefaults(t *testing.T) {
	c := load(t, "listen: 127.0.0.1:8377\n")
	b, tail, f, idle := c.OutputLimits()
	if c.Outputs.Serve || b != 1<<20 || tail != 2000 || f != 4 || idle != time.Minute {
		t.Errorf("defaults: serve %v %d %d %d %v", c.Outputs.Serve, b, tail, f, idle)
	}
	c = load(t, "outputs:\n  serve: true\n  max_read_bytes: 4096\n  max_tail_lines: 10\n  max_followers: 2\n  follow_idle_seconds: 5\n")
	b, tail, f, idle = c.OutputLimits()
	if !c.Outputs.Serve || b != 4096 || tail != 10 || f != 2 || idle != 5*time.Second {
		t.Errorf("read: %v %d %d %d %v", c.Outputs.Serve, b, tail, f, idle)
	}
}

func TestOutputsRanges(t *testing.T) {
	for field, bad := range map[string][]int{
		"max_read_bytes": {-1, 64<<20 + 1}, "max_tail_lines": {-1, 100001}, "max_followers": {-1, 33}, "follow_idle_seconds": {-1, 4, 3601},
	} {
		for _, v := range bad {
			cfg := yieldCfg(nil, 3)
			switch field {
			case "max_read_bytes":
				cfg.Outputs.MaxReadBytes = v
			case "max_tail_lines":
				cfg.Outputs.MaxTailLines = v
			case "max_followers":
				cfg.Outputs.MaxFollowers = v
			default:
				cfg.Outputs.FollowIdleSeconds = v
			}
			if err := cfg.Validate("config.yaml"); err == nil || !strings.Contains(err.Error(), "outputs."+field) {
				t.Errorf("%s %d: %v", field, v, err)
			}
		}
	}
	// written as 0 in the file: refused, not silently the default
	zero := load(t, "outputs:\n  max_followers: 0\n")
	cfg := yieldCfg(nil, 3)
	cfg.Outputs.MaxFollowers = zero.Outputs.MaxFollowers
	if err := cfg.Validate("config.yaml"); err == nil {
		t.Error("max_followers: 0 was accepted")
	}
	if err := yieldCfg(nil, 3).Validate("config.yaml"); err != nil {
		t.Errorf("a config without the block: %v", err)
	}
}
