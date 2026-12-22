// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/nexus-e2e/harness"
)

// requireSecretsCaps skips unless the E2E-built nexus-secrets helper has the
// capabilities it needs (sudo ./scripts/dev-setcap-loop.sh sets them).
func requireSecretsCaps(t *testing.T) {
	t.Helper()
	helper := filepath.Join(binDir, "nexus-secrets")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("getcap", helper).Output()
		if err == nil && strings.Contains(string(out), "cap_sys_admin") && strings.Contains(string(out), "cap_chown") {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Skipf("capabilities not set on %s — run: sudo ./scripts/dev-setcap-loop.sh", helper)
}

// TestSecretFilesRunc delivers secret files to a runc VM.
func TestSecretFilesRunc(t *testing.T) {
	testSecretFiles(t, "")
}

// TestSecretFilesKata delivers secret files to a Kata VM, through virtio-fs.
// NEXUS_E2E_KATA_RUNTIME names the Kata runtime handler, for example
// io.containerd.kata.v2; the test is skipped without it.
func TestSecretFilesKata(t *testing.T) {
	rt := os.Getenv("NEXUS_E2E_KATA_RUNTIME")
	if rt == "" {
		t.Skip("NEXUS_E2E_KATA_RUNTIME is not set")
	}
	testSecretFiles(t, rt)
}

func testSecretFiles(t *testing.T, runtime string) {
	requireSecretsCaps(t)
	var opts []harness.DaemonOption
	if runtime != "" {
		opts = append(opts, harness.WithRuntime(runtime))
	}
	_, c := startDaemon(t, opts...)

	// nginx:alpine stays up, and has the users nginx (101) and nobody (65534).
	const canary = "nexus-e2e-secret-canary-7c1f"
	b64 := base64.StdEncoding.EncodeToString([]byte(canary))
	vm, err := c.CreateVMRaw(fmt.Sprintf(`{"name":"test-secrets","image":"docker.io/library/nginx:alpine",
		"secret_files":[{"name":"token","content_b64":%q,"mode":256,"uid":101,"gid":101}]}`, b64))
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if len(vm.Secrets) != 1 || vm.Secrets[0] != (harness.SecretInfo{Name: "token", Mode: 0o400, UID: 101, GID: 101}) {
		t.Fatalf("secrets = %+v", vm.Secrets)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}

	sh := func(script string) *harness.ExecResult {
		t.Helper()
		var res *harness.ExecResult
		var err error
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if res, err = c.ExecVM(vm.ID, []string{"sh", "-c", script}); err == nil {
				return res
			}
		}
		t.Fatalf("exec %q: %v", script, err)
		return nil
	}
	expect := func(script, want string) {
		t.Helper()
		res := sh(script)
		if got := strings.TrimSpace(res.Stdout); res.ExitCode != 0 || got != want {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %q", script, res.ExitCode, got, res.Stderr, want)
		}
	}
	expect("stat -c '%u %g %a' /run/nexus/secrets/token", "101 101 400")
	expect("stat -c '%u %g %a' /run/nexus/secrets", "0 0 755")
	expect("su -s /bin/sh nginx -c 'cat /run/nexus/secrets/token'", canary)
	res := sh("su -s /bin/sh nobody -c 'cat /run/nexus/secrets/token'")
	if res.ExitCode == 0 || !strings.Contains(res.Stderr, "Permission denied") {
		t.Errorf("non-owner read: exit %d, stdout %q, stderr %q; want EACCES", res.ExitCode, res.Stdout, res.Stderr)
	}
	res = sh("touch /run/nexus/secrets/new")
	if res.ExitCode == 0 || !strings.Contains(res.Stderr, "Read-only") {
		t.Errorf("write as root: exit %d, stderr %q; want a read-only file system", res.ExitCode, res.Stderr)
	}

	for _, path := range []string{"/v1/vms/" + vm.ID, "/v1/vms"} {
		raw, err := c.GetRaw(path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		if strings.Contains(string(raw), canary) || strings.Contains(string(raw), b64) {
			t.Errorf("GET %s shows the secret content", path)
		}
	}

	// A start without secret_files after an explicit stop has none.
	if err := c.StopVM(vm.ID); err != nil {
		t.Fatalf("stop VM: %v", err)
	}
	got, err := c.GetVM(vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Secrets) != 0 || got.Labels["nexus.secrets"] != "" {
		t.Errorf("after stop: secrets %+v, labels %v", got.Secrets, got.Labels)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}
	expect("test -e /run/nexus/secrets && echo present || echo absent", "absent")

	// Stop and start with new secret files.
	if err := c.StopVM(vm.ID); err != nil {
		t.Fatalf("stop VM: %v", err)
	}
	other := base64.StdEncoding.EncodeToString([]byte("second"))
	if err := c.StartVMWithBody(vm.ID, fmt.Sprintf(`{"secret_files":[{"name":"cap","content_b64":%q}]}`, other)); err != nil {
		t.Fatalf("start VM with secret files: %v", err)
	}
	expect("cat /run/nexus/secrets/cap; ls /run/nexus/secrets", "second\ncap")
	expect("stat -c '%u %g %a' /run/nexus/secrets/cap", "0 0 400")
}
