package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// errHostHook stands for the nexus command's own hook (the VM service's): it must not run for
// the scheduler's commands.
var errHostHook = errors.New("the host command's hook ran")

// newRoot is a nexus command with the scheduler's commands mounted, as the real one has them.
func newRoot(t *testing.T) *cobra.Command {
	t.Helper()
	root := &cobra.Command{Use: "nexus", SilenceUsage: true, SilenceErrors: true,
		PersistentPreRunE: func(*cobra.Command, []string) error { return errHostHook }}
	Mount(root, "test")
	return root
}

// nest puts a document of the scheduler's keys under the scheduler: section.
func nest(doc string) []byte {
	var b strings.Builder
	b.WriteString("scheduler:\n")
	for _, l := range strings.Split(doc, "\n") {
		if l != "" {
			b.WriteString("  " + l)
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// Every mounted command runs the scheduler's hook or none, never the host command's; version
// and step-exec read no configuration, so a broken file does not stop them.
func TestMountedCommandsKeepTheirOwnHook(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_DATA_HOME", dir)
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("tools: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		root := newRoot(t)
		var out strings.Builder
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), err
	}
	if out, err := run("--config", bad, "version"); err != nil || out != "nexus test\n" {
		t.Errorf("version: %v %q", err, out)
	}
	status := filepath.Join(dir, "status.json")
	if _, err := run("--config", bad, "step-exec", "--status", status, "--", "true"); err != nil {
		t.Errorf("step-exec: %v", err)
	}
	if _, err := os.Stat(status); err != nil {
		t.Errorf("step-exec left no status: %v", err)
	}
	argvFile := filepath.Join(dir, "argv.json")
	if err := os.WriteFile(argvFile, []byte(`["true"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("--config", bad, "step-exec", "--status", status, "--argv-file", argvFile); err != nil {
		t.Errorf("step-exec --argv-file: %v", err)
	}
	if _, err := os.Stat(argvFile); !os.IsNotExist(err) {
		t.Errorf("step-exec left the argv file: %v", err)
	}
	if _, err := run("--config", bad, "step-exec", "--status", status); err == nil {
		t.Error("step-exec without a command is no error")
	}
	if _, err := run("--config", bad, "config", "check"); err == nil || errors.Is(err, errHostHook) || !strings.Contains(err.Error(), "under scheduler:") {
		t.Errorf("config check on a file with a top-level scheduler key: %v", err)
	}
	for _, verb := range []string{"status", "mcp", "machines"} {
		if _, err := run("--config", bad, verb); errors.Is(err, errHostHook) {
			t.Errorf("%s ran the host command's hook", verb)
		}
	}
}

// The client flags are the scheduler commands' own: -l is --selector there, and the host
// command keeps its flag set free of them.
func TestClientFlagsAreOnTheSchedulerCommands(t *testing.T) {
	root := newRoot(t)
	if root.PersistentFlags().Lookup("config") == nil {
		t.Error("--config is not on the nexus command")
	}
	for _, f := range []string{"url", "machine", "selector", "timeout"} {
		if root.PersistentFlags().Lookup(f) != nil {
			t.Errorf("--%s is on the nexus command", f)
		}
	}
	list, _, err := root.Find([]string{"list"})
	if err != nil {
		t.Fatal(err)
	}
	if f := list.PersistentFlags().ShorthandLookup("l"); f == nil || f.Name != "selector" {
		t.Errorf("-l on list: %v", f)
	}
}
