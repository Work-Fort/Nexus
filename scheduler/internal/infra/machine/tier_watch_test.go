package machine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The watched check prints the same records as Sums, leaves no mark behind, and the read script
// counts the bytes of the files done.
func TestSumsWatchedScript(t *testing.T) {
	t.Parallel()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("ionice"); err != nil {
		t.Skip("no ionice")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "m"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "m/a.bin"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.bin", filepath.Join(root, "m/l")); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(root, ".nexus-verify-1")
	out, err := exec.Command(bash, "-c", sumsWatchedScript(root, []string{"m/a.bin", "m/l"}, mark)).Output()
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	sums, err := parseSums(string(out))
	if err != nil || len(sums) != 2 || sums[0].Size != 5 || sums[0].SHA256 != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || sums[1].Link != "a.bin" {
		t.Fatalf("sums %+v, %v", sums, err)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Error("the mark was left behind")
	}
	// a mark that says 7 bytes are done and no file is being read
	if err := os.WriteFile(mark, []byte("7 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := exec.Command(bash, "-c", sumsReadScript(mark)).Output()
	if err != nil || strings.TrimSpace(string(got)) != "7" {
		t.Errorf("read: %q %v", got, err)
	}
	// no mark: nothing read
	got, err = exec.Command(bash, "-c", sumsReadScript(filepath.Join(root, ".none"))).Output()
	if err != nil || strings.TrimSpace(string(got)) != "0" {
		t.Errorf("read without a mark: %q %v", got, err)
	}
}
