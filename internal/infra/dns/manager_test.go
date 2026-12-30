// SPDX-License-Identifier: Apache-2.0
package dns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestAddAndRemoveRecord(t *testing.T) {
	stateDir := t.TempDir()
	runtimeDir := t.TempDir()

	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus"},
			StateDir:   stateDir,
			RuntimeDir: runtimeDir,
		},
		records: make(map[string]string),
	}

	// Add two records
	if err := m.addRecord("web", "172.16.0.2"); err != nil {
		t.Fatalf("add web: %v", err)
	}
	if err := m.addRecord("db", "172.16.0.3"); err != nil {
		t.Fatalf("add db: %v", err)
	}

	// Verify hosts file
	data, err := os.ReadFile(filepath.Join(stateDir, "hosts"))
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "172.16.0.2 web.nexus web") {
		t.Errorf("hosts missing web entry:\n%s", content)
	}
	if !strings.Contains(content, "172.16.0.3 db.nexus db") {
		t.Errorf("hosts missing db entry:\n%s", content)
	}

	// Remove one
	if err := m.removeRecord("web"); err != nil {
		t.Fatalf("remove web: %v", err)
	}
	data, _ = os.ReadFile(filepath.Join(stateDir, "hosts"))
	content = string(data)
	if strings.Contains(content, "web") {
		t.Errorf("hosts still contains web after removal:\n%s", content)
	}
	if !strings.Contains(content, "db") {
		t.Errorf("hosts missing db after removing web:\n%s", content)
	}
}

func TestAddRecordMultiDomain(t *testing.T) {
	stateDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP: "172.16.0.1",
			Domains:   []string{"nexus", "work-fort"},
			StateDir:  stateDir,
		},
		records: make(map[string]string),
	}
	if err := m.addRecord("web", "172.16.0.2"); err != nil {
		t.Fatalf("add web: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "hosts"))
	if err != nil {
		t.Fatalf("read hosts: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "172.16.0.2 web.nexus web.work-fort web") {
		t.Errorf("hosts missing multi-domain entry:\n%s", content)
	}
}

func TestGenerateResolvConfDefault(t *testing.T) {
	runtimeDir := t.TempDir()

	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus"},
			RuntimeDir: runtimeDir,
		},
	}

	path, err := m.GenerateResolvConf("vm-abc", "", nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "nameserver 172.16.0.1") {
		t.Errorf("missing default nameserver:\n%s", content)
	}
	if !strings.Contains(content, "search nexus") {
		t.Errorf("missing default search:\n%s", content)
	}
}

// The umask is process-wide, so this test must not run in parallel.
func TestGenerateResolvConfModeIgnoresUmask(t *testing.T) {
	m := &Manager{cfg: Config{
		GatewayIP:  "172.16.0.1",
		Domains:    []string{"nexus"},
		RuntimeDir: t.TempDir(),
	}}
	existing := filepath.Join(m.cfg.RuntimeDir, "vm-existing.resolv.conf")
	if err := os.WriteFile(existing, []byte("stale\n"), 0o600); err != nil {
		t.Fatalf("seed existing resolv.conf: %v", err)
	}

	oldMask := syscall.Umask(0o077)
	defer syscall.Umask(oldMask)

	for _, vmID := range []string{"vm-new", "vm-existing"} {
		t.Run(vmID, func(t *testing.T) {
			path, err := m.GenerateResolvConf(vmID, "", nil)
			if err != nil {
				t.Fatalf("GenerateResolvConf: %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat resolv.conf: %v", err)
			}
			if got := info.Mode().Perm(); got != 0o644 {
				t.Errorf("mode = %o, want 644", got)
			}
		})
	}
}

func TestGenerateResolvConfCustom(t *testing.T) {
	runtimeDir := t.TempDir()

	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus"},
			RuntimeDir: runtimeDir,
		},
	}

	cfg := &domain.DNSConfig{
		Servers: []string{"172.16.0.1", "8.8.8.8"},
		Search:  []string{"nexus", "example.com"},
	}
	path, err := m.GenerateResolvConf("vm-xyz", "", cfg)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	data, _ := os.ReadFile(path)
	content := string(data)
	if !strings.Contains(content, "nameserver 172.16.0.1") {
		t.Errorf("missing first nameserver:\n%s", content)
	}
	if !strings.Contains(content, "nameserver 8.8.8.8") {
		t.Errorf("missing second nameserver:\n%s", content)
	}
	if !strings.Contains(content, "search nexus example.com") {
		t.Errorf("missing search domains:\n%s", content)
	}
}

func TestGenerateResolvConfMultiDomain(t *testing.T) {
	runtimeDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus", "work-fort"},
			RuntimeDir: runtimeDir,
		},
	}
	path, err := m.GenerateResolvConf("vm-multi", "", nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	data, _ := os.ReadFile(path)
	content := string(data)
	if !strings.Contains(content, "search nexus work-fort") {
		t.Errorf("missing multi-domain search:\n%s", content)
	}
}

func TestCleanupResolvConf(t *testing.T) {
	runtimeDir := t.TempDir()

	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			RuntimeDir: runtimeDir,
		},
	}

	path, _ := m.GenerateResolvConf("vm-cleanup", "", nil)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file should exist: %v", err)
	}

	if err := m.CleanupResolvConf("vm-cleanup"); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("file should be deleted after cleanup")
	}
}

func TestCleanupResolvConfIdempotent(t *testing.T) {
	m := &Manager{
		cfg: Config{RuntimeDir: t.TempDir()},
	}
	// Should not error even if file doesn't exist
	if err := m.CleanupResolvConf("nonexistent"); err != nil {
		t.Fatalf("cleanup nonexistent: %v", err)
	}
}

func TestWriteCorefileLoopback(t *testing.T) {
	stateDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			LoopbackIP: "127.0.0.100",
			Domains:    []string{"nexus"},
			StateDir:   stateDir,
			Upstreams:  []string{"1.1.1.1", "8.8.8.8"},
		},
	}
	if err := m.writeCorefile(); err != nil {
		t.Fatalf("writeCorefile: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "Corefile"))
	if err != nil {
		t.Fatalf("read corefile: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "bind 127.0.0.100 172.16.0.1") {
		t.Errorf("nexus zone missing dual bind:\n%s", content)
	}
	// Verify catch-all does NOT have loopback
	lines := strings.Split(content, "\n")
	inCatchAll := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == ". {" {
			inCatchAll = true
		}
		if inCatchAll && strings.Contains(line, "bind") {
			if strings.Contains(line, "127.0.0.100") {
				t.Errorf("catch-all zone should NOT bind loopback:\n%s", content)
			}
			break
		}
	}
}

func TestWriteCorefileMultiDomain(t *testing.T) {
	stateDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			LoopbackIP: "127.0.0.100",
			Domains:    []string{"nexus", "work-fort"},
			StateDir:   stateDir,
			Upstreams:  []string{"1.1.1.1"},
		},
	}
	if err := m.writeCorefile(); err != nil {
		t.Fatalf("writeCorefile: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(stateDir, "Corefile"))
	content := string(data)
	if !strings.Contains(content, "nexus work-fort {") {
		t.Errorf("corefile missing multi-domain zone:\n%s", content)
	}
}

func TestWriteCorefileNoLoopback(t *testing.T) {
	stateDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP: "172.16.0.1",
			Domains:   []string{"nexus"},
			StateDir:  stateDir,
			Upstreams: []string{"1.1.1.1"},
		},
	}
	if err := m.writeCorefile(); err != nil {
		t.Fatalf("writeCorefile: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(stateDir, "Corefile"))
	content := string(data)
	if !strings.Contains(content, "bind 172.16.0.1") {
		t.Errorf("missing gateway bind:\n%s", content)
	}
	if strings.Contains(content, "127.0.0.100") {
		t.Errorf("should not contain loopback when not configured:\n%s", content)
	}
}

func TestParseUpstreams(t *testing.T) {
	tmp := t.TempDir()
	resolvPath := filepath.Join(tmp, "resolv.conf")
	os.WriteFile(resolvPath, []byte("# comment\nnameserver 1.2.3.4\nnameserver 5.6.7.8\nsearch example.com\n"), 0644)

	got := parseUpstreamsFrom(resolvPath)
	if len(got) != 2 || got[0] != "1.2.3.4" || got[1] != "5.6.7.8" {
		t.Errorf("parseUpstreams = %v, want [1.2.3.4 5.6.7.8]", got)
	}
}

func TestParseUpstreamsFallback(t *testing.T) {
	got := parseUpstreamsFrom("/nonexistent/resolv.conf")
	if len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "8.8.8.8" {
		t.Errorf("parseUpstreams fallback = %v, want [1.1.1.1 8.8.8.8]", got)
	}
}

func TestGenerateResolvConfNetworkGateway(t *testing.T) {
	runtimeDir := t.TempDir()
	m := &Manager{
		cfg: Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus"},
			RuntimeDir: runtimeDir,
		},
	}

	path, err := m.GenerateResolvConf("vm-net", "172.20.0.1", nil)
	if err != nil {
		t.Fatalf("GenerateResolvConf: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read resolv.conf: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "nameserver 172.20.0.1") {
		t.Errorf("expected per-VM gateway 172.20.0.1 in resolv.conf:\n%s", content)
	}
	if strings.Contains(content, "nameserver 172.16.0.1") {
		t.Errorf("did not expect default gateway 172.16.0.1 when per-VM gateway is set:\n%s", content)
	}

	overridePath, err := m.GenerateResolvConf("vm-net-override", "172.20.0.1", &domain.DNSConfig{
		Servers: []string{"198.51.100.53"},
	})
	if err != nil {
		t.Fatalf("GenerateResolvConf override: %v", err)
	}
	overrideData, _ := os.ReadFile(overridePath)
	if !strings.Contains(string(overrideData), "nameserver 198.51.100.53") {
		t.Errorf("expected explicit DNS override server:\n%s", string(overrideData))
	}
}

func TestManagerLifecycleDeferredAndSplitDNS(t *testing.T) {
	tmp := t.TempDir()
	fakeCoreDNS := filepath.Join(tmp, "coredns")
	script := "#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 0.1; done\n"
	if err := os.WriteFile(fakeCoreDNS, []byte(script), 0755); err != nil {
		t.Fatalf("write fake coredns: %v", err)
	}

	// 1. Loopback-only boot when default bridge does not exist yet:
	// emits only internal zone binding loopback, omits forward / catch-all blocks.
	stateLoop := filepath.Join(tmp, "state-loop")
	runLoop := filepath.Join(tmp, "run-loop")
	mLoop, err := New(Config{
		GatewayIP:  "172.16.0.1",
		LoopbackIP: "127.0.0.100",
		Domains:    []string{"nexus"},
		StateDir:   stateLoop,
		RuntimeDir: runLoop,
		Upstreams:  []string{"198.51.100.53", "203.0.113.53"},
		Forwards: []ForwardRule{
			{Domain: "*.internal.example.", Servers: []string{"192.0.2.53"}},
		},
	})
	if err != nil {
		t.Fatalf("New loopback manager: %v", err)
	}
	mLoop.hasLocalIP = func(ip string) bool { return false }
	if err := mLoop.Start(context.Background()); err != nil {
		t.Fatalf("Start loopback manager: %v", err)
	}
	t.Cleanup(func() { _ = mLoop.Stop() })

	loopCorefile, err := os.ReadFile(filepath.Join(stateLoop, "Corefile"))
	if err != nil {
		t.Fatalf("read loop Corefile: %v", err)
	}
	loopText := string(loopCorefile)
	if !strings.Contains(loopText, "bind 127.0.0.100\n") {
		t.Errorf("expected loopback-only bind on boot:\n%s", loopText)
	}
	if strings.Contains(loopText, "172.16.0.1") || strings.Contains(loopText, ". {") || strings.Contains(loopText, "internal.example") {
		t.Errorf("did not expect inactive bridge or forward blocks at boot:\n%s", loopText)
	}

	// 2. Dynamic gateway activation with no loopback and real child process lifecycle.
	stateDyn := filepath.Join(tmp, "state-dyn")
	runDyn := filepath.Join(tmp, "run-dyn")
	mDyn, err := New(Config{
		CoreDNSBin: fakeCoreDNS,
		GatewayIP:  "172.16.0.1",
		LoopbackIP: "127.0.0.100",
		Domains:    []string{"nexus"},
		StateDir:   stateDyn,
		RuntimeDir: runDyn,
		Upstreams:  []string{"198.51.100.53"},
		Forwards: []ForwardRule{
			{Domain: "internal.example", Servers: []string{"192.0.2.53"}},
		},
	})
	if err != nil {
		t.Fatalf("New dynamic manager: %v", err)
	}

	var mu sync.Mutex
	localIPs := map[string]bool{}
	mDyn.hasLocalIP = func(ip string) bool {
		mu.Lock()
		defer mu.Unlock()
		return localIPs[ip]
	}
	mDyn.waitReady = func(_ context.Context, _ *managedProc, _ string) error { return nil }

	// Deferred start with empty loopback works cleanly when no bridge IPs exist.
	mDyn.cfg.LoopbackIP = ""
	if err := mDyn.Start(context.Background()); err != nil {
		t.Fatalf("Start deferred manager: %v", err)
	}
	t.Cleanup(func() { _ = mDyn.Stop() })

	mDyn.lifecycleMu.Lock()
	if mDyn.proc != nil {
		mDyn.lifecycleMu.Unlock()
		t.Fatal("expected CoreDNS process launch to be deferred when no bind IPs exist")
	}
	mDyn.lifecycleMu.Unlock()

	// Restore loopback and activate non-default bridge 172.20.0.1.
	mDyn.lifecycleMu.Lock()
	mDyn.cfg.LoopbackIP = "127.0.0.100"
	mDyn.lifecycleMu.Unlock()

	mu.Lock()
	localIPs["172.20.0.1"] = true
	mu.Unlock()

	if err := mDyn.EnsureGateway(context.Background(), "172.20.0.1"); err != nil {
		t.Fatalf("EnsureGateway(172.20.0.1): %v", err)
	}

	mDyn.lifecycleMu.Lock()
	if mDyn.proc == nil || mDyn.proc.cmd == nil || mDyn.proc.cmd.Process == nil {
		mDyn.lifecycleMu.Unlock()
		t.Fatal("expected CoreDNS process to start once gateway 172.20.0.1 became active")
	}
	pid1 := mDyn.proc.cmd.Process.Pid
	mDyn.lifecycleMu.Unlock()

	dynCorefile, err := os.ReadFile(filepath.Join(stateDyn, "Corefile"))
	if err != nil {
		t.Fatalf("read dyn Corefile: %v", err)
	}
	dynText := string(dynCorefile)
	if !strings.Contains(dynText, "bind 127.0.0.100 172.20.0.1") {
		t.Errorf("expected loopback + active gateway bind:\n%s", dynText)
	}
	fwIdx := strings.Index(dynText, "internal.example {")
	rootIdx := strings.Index(dynText, "\n. {")
	if fwIdx < 0 || rootIdx < 0 || fwIdx > rootIdx {
		t.Errorf("expected split-DNS block before catch-all block:\n%s", dynText)
	}
	if !strings.Contains(dynText, "forward . 192.0.2.53") || !strings.Contains(dynText, "forward . 198.51.100.53") {
		t.Errorf("missing split-DNS or catch-all upstreams:\n%s", dynText)
	}

	// Idempotent EnsureGateway does not restart the running process.
	if err := mDyn.EnsureGateway(context.Background(), "172.20.0.1"); err != nil {
		t.Fatalf("second EnsureGateway(172.20.0.1): %v", err)
	}
	mDyn.lifecycleMu.Lock()
	pid2 := mDyn.proc.cmd.Process.Pid
	mDyn.lifecycleMu.Unlock()
	if pid2 != pid1 {
		t.Errorf("expected identical PID on idempotent EnsureGateway: got %d, want %d", pid2, pid1)
	}

	// Activating a second gateway restarts CoreDNS cleanly with both gateways bound.
	mu.Lock()
	localIPs["172.16.0.1"] = true
	mu.Unlock()
	if err := mDyn.EnsureGateway(context.Background(), "172.16.0.1"); err != nil {
		t.Fatalf("EnsureGateway(172.16.0.1): %v", err)
	}
	mDyn.lifecycleMu.Lock()
	pid3 := mDyn.proc.cmd.Process.Pid
	mDyn.lifecycleMu.Unlock()
	if pid3 == pid1 {
		t.Errorf("expected new PID when active gateway set expanded")
	}
	dynCorefile2, _ := os.ReadFile(filepath.Join(stateDyn, "Corefile"))
	if !strings.Contains(string(dynCorefile2), "bind 172.16.0.1 172.20.0.1") {
		t.Errorf("expected both gateways bound in Corefile:\n%s", string(dynCorefile2))
	}

	// Removing deleted network gateway drops it from Corefile and reconciles cleanly.
	mu.Lock()
	localIPs["172.20.0.1"] = false
	mu.Unlock()
	if err := mDyn.RemoveGateway(context.Background(), "172.20.0.1"); err != nil {
		t.Fatalf("RemoveGateway(172.20.0.1): %v", err)
	}
	dynCorefile3, _ := os.ReadFile(filepath.Join(stateDyn, "Corefile"))
	if strings.Contains(string(dynCorefile3), "172.20.0.1") {
		t.Errorf("did not expect removed gateway 172.20.0.1 in Corefile:\n%s", string(dynCorefile3))
	}
	if !strings.Contains(string(dynCorefile3), "bind 172.16.0.1\n") {
		t.Errorf("expected remaining gateway 172.16.0.1 in Corefile:\n%s", string(dynCorefile3))
	}
}

func TestNewValidationErrors(t *testing.T) {
	base := func() Config {
		return Config{
			GatewayIP:  "172.16.0.1",
			Domains:    []string{"nexus"},
			StateDir:   t.TempDir(),
			RuntimeDir: t.TempDir(),
		}
	}

	tests := []struct {
		name  string
		setup func(*Config)
	}{
		{
			name: "invalid upstream",
			setup: func(c *Config) {
				c.Upstreams = []string{"not-an-ip"}
			},
		},
		{
			name: "invalid forward domain",
			setup: func(c *Config) {
				c.Forwards = []ForwardRule{{Domain: "-bad..example", Servers: []string{"192.0.2.53"}}}
			},
		},
		{
			name: "duplicate forward domain",
			setup: func(c *Config) {
				c.Forwards = []ForwardRule{
					{Domain: "internal.example", Servers: []string{"192.0.2.53"}},
					{Domain: "*.INTERNAL.EXAMPLE.", Servers: []string{"192.0.2.54"}},
				}
			},
		},
		{
			name: "collides with internal domain",
			setup: func(c *Config) {
				c.Forwards = []ForwardRule{{Domain: "nexus", Servers: []string{"192.0.2.53"}}}
			},
		},
		{
			name: "invalid forward server",
			setup: func(c *Config) {
				c.Forwards = []ForwardRule{{Domain: "internal.example", Servers: []string{"bad server"}}}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.setup(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
