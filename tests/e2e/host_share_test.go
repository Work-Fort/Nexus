// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/nexus-e2e/harness"
)

// hostSharePolicy grants alice the restricted share work, but only work/team-a;
// bob may launch VMs but attach no restricted share.
const hostSharePolicy = `{
	"nexus": [
		{"principals": ["alice"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "host-share:attach"],
		 "limits": {"allow_root": true}, "share_scope": {"shares": ["work/team-a"]}},
		{"principals": ["bob"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"], "limits": {"allow_root": true}}
	]
}`

// revokedHostSharePolicy is hostSharePolicy after alice lost her grant.
const revokedHostSharePolicy = `{
	"nexus": [
		{"principals": ["alice"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"], "limits": {"allow_root": true}},
		{"principals": ["bob"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"], "limits": {"allow_root": true}}
	]
}`

func TestRestrictedHostShares(t *testing.T) { testRestrictedHostShares(t, "") }

// TestRestrictedHostSharesKata is TestRestrictedHostShares on Kata, where the
// shares reach the VM through virtio-fs. NEXUS_E2E_KATA_RUNTIME names the Kata
// runtime handler; the test is skipped without it.
func TestRestrictedHostSharesKata(t *testing.T) {
	rt := os.Getenv("NEXUS_E2E_KATA_RUNTIME")
	if rt == "" {
		t.Skip("NEXUS_E2E_KATA_RUNTIME is not set")
	}
	testRestrictedHostShares(t, rt)
}

// testRestrictedHostShares runs a daemon with a policy and two identities:
// a granted identity attaches a writable restricted share and writes through
// it, an ungranted one is refused, a read-only share stays read-only, and
// under host-share-start-check: enforce a VM whose owner lost the grant no
// longer starts until the share is detached.
func testRestrictedHostShares(t *testing.T, runtime string) {
	host := t.TempDir()
	work := filepath.Join(host, "work")
	tools := filepath.Join(host, "tools")
	for _, dir := range []string{filepath.Join(work, "team-a"), filepath.Join(work, "team-b"), tools} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o777); err != nil { // the VM's root may not be the host's
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(tools, "readme"), []byte("tools\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shares := fmt.Sprintf(`- name: work
  host_path: %s
  container_path: /work
  read_only: false
  allow_subpaths: true
  restricted: true
- name: tools
  host_path: %s
  container_path: /tools
`, work, tools)

	opts := []harness.DaemonOption{
		harness.WithQuotaHelper(""),
		harness.WithHostShares(shares),
		harness.WithPolicy(hostSharePolicy),
		harness.WithHostShareStartCheck("enforce"),
	}
	if runtime != "" {
		opts = append(opts, harness.WithRuntime(runtime))
	}
	addr, err := harness.FreePort()
	if err != nil {
		t.Fatal(err)
	}
	d1, err := harness.StartDaemon(nexusBin, binDir, addr, opts...)
	if err != nil {
		t.Fatal(err)
	}
	local := harness.NewClient(addr)
	aliceKey, err := local.IssueKey("alice")
	if err != nil {
		d1.StopFatal(t)
		t.Fatalf("issue key: %v", err)
	}
	bobKey, err := local.IssueKey("bob")
	if err != nil {
		d1.StopFatal(t)
		t.Fatalf("issue key: %v", err)
	}
	alice, bob := local.WithToken(aliceKey), local.WithToken(bobKey)

	const image = "docker.io/library/nginx:alpine" // stays up and has sh
	create := func(c *harness.Client, name string, entries ...string) (*harness.VM, error) {
		body := fmt.Sprintf(`{"name":%q,"image":%q,"shares":[%s]}`, name, image, quoteAll(entries))
		return c.CreateVMWithBody(body)
	}
	wantNotPermitted := func(what string, err error, entry string) {
		t.Helper()
		var apiErr *harness.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != 403 || apiErr.Code != "share_not_permitted" {
			t.Fatalf("%s: %v, want 403 share_not_permitted", what, err)
		}
		if !strings.Contains(apiErr.Detail, entry) || strings.Contains(apiErr.Detail, host) {
			t.Errorf("%s: detail %q: want the entry %q and no host path", what, apiErr.Detail, entry)
		}
	}
	sh := func(c *harness.Client, id, script string) *harness.ExecResult {
		t.Helper()
		var res *harness.ExecResult
		var err error
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if res, err = c.ExecVM(id, []string{"sh", "-c", script}); err == nil {
				return res
			}
		}
		t.Fatalf("exec %q: %v", script, err)
		return nil
	}

	// An ungranted identity, and a granted one outside its scope, are refused.
	_, err = create(bob, "bob-vm", "work/team-a")
	wantNotPermitted("bob creates", err, "work/team-a")
	_, err = create(alice, "alice-b", "work/team-b")
	wantNotPermitted("alice outside her scope", err, "work/team-b")

	// The granted identity writes through the writable share; the host sees
	// it. The read-only share stays read-only.
	vm, err := create(alice, "alice-vm", "work/team-a", "tools")
	if err != nil {
		d1.StopFatal(t)
		t.Fatalf("alice creates: %v", err)
	}
	if err := alice.StartVM(vm.ID); err != nil {
		d1.StopFatal(t)
		t.Fatalf("alice starts: %v", err)
	}
	if res := sh(alice, vm.ID, "echo written > /work/team-a/out"); res.ExitCode != 0 {
		t.Errorf("write to the writable share: exit %d, stderr %q", res.ExitCode, res.Stderr)
	}
	if got, err := os.ReadFile(filepath.Join(work, "team-a", "out")); err != nil || strings.TrimSpace(string(got)) != "written" {
		t.Errorf("host file: %q, %v; want written", got, err)
	}
	if res := sh(alice, vm.ID, "cat /tools/readme"); res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "tools" {
		t.Errorf("read the read-only share: exit %d, stdout %q, stderr %q", res.ExitCode, res.Stdout, res.Stderr)
	}
	if res := sh(alice, vm.ID, "touch /tools/new"); res.ExitCode == 0 {
		t.Error("write to the read-only share succeeded")
	}
	if _, err := os.Stat(filepath.Join(tools, "new")); err == nil {
		t.Error("the read-only share's host directory changed")
	}
	if err := local.StopVM(vm.ID); err != nil {
		d1.StopFatal(t)
		t.Fatalf("stop: %v", err)
	}

	// Revoke the grant: the policy file is read at daemon start.
	if err := d1.GracefulStop(); err != nil {
		t.Logf("graceful stop: %v", err)
	}
	opts = append(opts, harness.WithPolicy(revokedHostSharePolicy))
	d2, err := harness.StartDaemonWithNamespace(nexusBin, binDir, addr, d1.Namespace(), d1.XDGDir(), opts...)
	if err != nil {
		t.Fatalf("restart daemon: %v", err)
	}
	defer d2.StopFatal(t)

	// Under enforce, the VM no longer starts, whoever starts it.
	wantNotPermitted("start after revoke", local.StartVM(vm.ID), "work/team-a")
	if got, err := local.GetVM(vm.ID); err != nil || got.State == "running" {
		t.Errorf("state after the refused start: %+v, %v", got, err)
	}
	// Detaching the share makes it start again.
	if _, err := local.PatchShares(vm.ID, nil, []string{"work/team-a"}); err != nil {
		t.Fatalf("detach: %v", err)
	}
	if err := local.StartVM(vm.ID); err != nil {
		t.Fatalf("start without the share: %v", err)
	}
	if err := local.StopVM(vm.ID); err != nil {
		t.Errorf("stop: %v", err)
	}
}

func quoteAll(entries []string) string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = fmt.Sprintf("%q", e)
	}
	return strings.Join(out, ",")
}
