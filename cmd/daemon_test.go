// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
)

// runRoot runs the nexus command with a scratch configuration, data and state directory.
func runRoot(t *testing.T, config string, args ...string) error {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		t.Setenv(k, filepath.Join(dir, k))
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	rootCmd.SetArgs(append([]string{"--config", path}, args...))
	t.Cleanup(func() { rootCmd.SetArgs(nil) })
	return rootCmd.Execute()
}

// With both halves off the daemon refuses to start and says why.
func TestDaemonWithNothingToRun(t *testing.T) {
	err := runRoot(t, "vm-enabled: false\nscheduler:\n  enabled: false\n", "daemon")
	if err == nil || !strings.Contains(err.Error(), "nothing to run") {
		t.Fatalf("got %v", err)
	}
}

// The scheduler's configuration is checked before either half starts.
func TestDaemonChecksTheSchedulerFirst(t *testing.T) {
	err := runRoot(t, "vm-enabled: false\nscheduler:\n  enabled: true\n", "daemon")
	if err == nil || !strings.Contains(err.Error(), "results_root is not set") || !strings.Contains(err.Error(), "NEXUS_SCHEDULER__RESULTS_ROOT") {
		t.Fatalf("got %v", err)
	}
}

// -l belongs to the scheduler's --selector; the VM service's --log-level has no short form.
func TestLogLevelHasNoShorthand(t *testing.T) {
	if f := rootCmd.PersistentFlags().Lookup("log-level"); f == nil || f.Shorthand != "" {
		t.Errorf("--log-level: %+v", f)
	}
	for _, name := range []string{"daemon", "export", "import", "vm", "drive", "device", "template", "network", "console", "status", "add", "config", "mcp", "step-exec"} {
		if c, _, err := rootCmd.Find([]string{name}); err != nil || c.Name() != name {
			t.Errorf("nexus %s: %v", name, err)
		}
	}
	stop, _, err := rootCmd.Find([]string{"daemon", "stop"})
	if err != nil || stop.Name() != "stop" || stop.PersistentFlags().Lookup("url") == nil {
		t.Errorf("nexus daemon stop: %v", err)
	}
}

// fakeHostDNS records the calls. It is registered only after Register.
type fakeHostDNS struct {
	registerErr error
	registered  bool
	calls       []string
}

func (f *fakeHostDNS) IsRegistered() (bool, error) {
	f.calls = append(f.calls, "check")
	return f.registered, nil
}

func (f *fakeHostDNS) Register() error {
	f.calls = append(f.calls, "register")
	f.registered = f.registerErr == nil
	return f.registerErr
}

func (f *fakeHostDNS) Unregister() error {
	f.calls = append(f.calls, "unregister")
	return nil
}

func TestHostDNSIsRegisteredBeforeTheFirstCheck(t *testing.T) {
	h, dns := &vmRuntimeHandle{}, &fakeHostDNS{}
	health := h.startHealth([]app.HealthCheck{h.registerHostDNS(dns)})
	if got := health.Status().Checks["resolved-dns"]; got.Status != app.StatusHealthy {
		t.Errorf("status right after start = %+v, want healthy", got)
	}
	h.close()
	if want := []string{"register", "check", "unregister"}; !slices.Equal(dns.calls, want) {
		t.Errorf("calls = %v, want %v", dns.calls, want)
	}
}

func TestHostDNSFailureIsNotFatal(t *testing.T) {
	h, dns := &vmRuntimeHandle{}, &fakeHostDNS{registerErr: errors.New("no dummy links")}
	health := h.startHealth([]app.HealthCheck{h.registerHostDNS(dns)})
	if got := health.Status().Checks["resolved-dns"]; got.Status != app.StatusUnhealthy {
		t.Errorf("status = %+v, want unhealthy", got)
	}
	h.close()
	// The link may exist although Register failed.
	if got := dns.calls[len(dns.calls)-1]; got != "unregister" {
		t.Errorf("last call = %q, want unregister", got)
	}
}

// A malformed --vm-timeout is an error, not silently ignored.
func TestInvalidVMTimeout(t *testing.T) {
	vm, _, err := rootCmd.Find([]string{"vm"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vm.PersistentFlags().Set("vm-timeout", "") })
	err = runRoot(t, "", "vm", "list", "--addr", "http://127.0.0.1:1", "--vm-timeout", "soon")
	if err == nil || !strings.Contains(err.Error(), "invalid --vm-timeout") {
		t.Fatalf("got %v", err)
	}
}
