// SPDX-License-Identifier: Apache-2.0
package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
)

func loadVM(t *testing.T, doc string) {
	t.Helper()
	Reset()
	t.Cleanup(Reset)
	Init()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
}

func clearEnv(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		prev, ok := os.LookupEnv(k)
		if !ok {
			continue
		}
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Setenv(k, prev); err != nil {
				t.Errorf("restore %s: %v", k, err)
			}
		})
	}
}

// The scheduler: section and the NEXUS_SCHEDULER__ variables are the scheduler's: the VM
// service's keys of the same names keep their own values.
func TestSchedulerSectionDoesNotReachVMKeys(t *testing.T) {
	clearEnv(t, "NEXUS_DB", "NEXUS_LISTEN", "NEXUS_VM_ENABLED", "NEXUS_METRICS__LISTEN_PORT")
	t.Setenv("NEXUS_SCHEDULER__LISTEN", "127.0.0.1:1")
	t.Setenv("NEXUS_SCHEDULER__DB", "/elsewhere/scheduler.db")
	t.Setenv("NEXUS_SCHEDULER__ENABLED", "false")
	loadVM(t, "listen: 127.0.0.1:8377\nscheduler:\n  enabled: true\n  listen: 127.0.0.1:8377\n  db: /elsewhere/x.db\n  metrics: {enabled: false}\n")
	if got := GetString("listen"); got != "127.0.0.1:8377" {
		t.Errorf("listen = %q", got)
	}
	if got := GetString("db"); got != "" {
		t.Errorf("db = %q", got)
	}
	if got := GetInt("metrics.listen-port"); got != DefaultMetricsPort {
		t.Errorf("metrics.listen-port = %d", got)
	}
	if !GetBool("vm-enabled") {
		t.Error("vm-enabled is not on by default")
	}
}

// vm-enabled turns the VM service off from the file or from NEXUS_VM_ENABLED.
func TestGetFlowConfig(t *testing.T) {
	load := func(doc string) FlowConfig {
		t.Helper()
		loadVM(t, doc)
		return GetFlowConfig()
	}
	if c := load(""); c != (FlowConfig{}) {
		t.Fatalf("unset: %+v", c)
	}
	want := FlowConfig{URL: "https://flow.example", CAFile: "ca.pem", CertFile: "c.pem", KeyFile: "k.pem", TokenFile: "tok"}
	if c := load("flow:\n  url: https://flow.example\n  ca_file: ca.pem\n  cert_file: c.pem\n  key_file: k.pem\n  token_file: tok\n"); c != want {
		t.Fatalf("file: %+v", c)
	}
	t.Setenv("NEXUS_FLOW__URL", "https://other.example")
	t.Setenv("NEXUS_FLOW__CA_FILE", "env.pem")
	if c := load(""); c != (FlowConfig{URL: "https://other.example", CAFile: "env.pem"}) {
		t.Fatalf("environment: %+v", c)
	}
}

func TestVMEnabled(t *testing.T) {
	clearEnv(t, "NEXUS_VM_ENABLED")
	loadVM(t, "vm-enabled: false\n")
	if GetBool("vm-enabled") {
		t.Error("vm-enabled: false in the file is not read")
	}
	t.Setenv("NEXUS_VM_ENABLED", "false")
	loadVM(t, "")
	if GetBool("vm-enabled") {
		t.Error("NEXUS_VM_ENABLED=false is not read")
	}
}

// A --config file that does not exist is no error, as a missing default file is not.
func TestLoadConfigMissingFile(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Init()
	if err := LoadConfig(filepath.Join(t.TempDir(), "absent.yaml")); err != nil {
		t.Errorf("missing file: %v", err)
	}
	if got := DefaultListenAddr; got != "127.0.0.1:8377" {
		t.Errorf("DefaultListenAddr = %q, want 127.0.0.1:8377", got)
	}
}

func TestGetHostShares(t *testing.T) {
	clearEnv(t)
	loadVM(t, `
host_shares:
  - name: ca-bundle
    host_path: /etc/ssl/certs/custom-root-ca.crt
    container_path: /etc/ssl/certs/custom-root-ca.crt
    auto_attach: true
  - name: workfort-tools
    host-path: /srv/workfort-tools
    container-path: /srv/workfort-tools
    auto-attach: false
  - name: showrunner-tts
    host_path: /srv/media/showrunner/audio/tts
    container_path: /media/tts
    read_only: false
  - name: showrunner-takes
    host-path: /srv/media/showrunner/takes
    container-path: /media/takes
    read-only: true
`)
	shares, err := GetHostShares()
	if err != nil {
		t.Fatalf("GetHostShares: %v", err)
	}
	if len(shares) != 4 {
		t.Fatalf("len(shares) = %d, want 4", len(shares))
	}
	if shares[0].Name != "ca-bundle" || shares[0].HostPath != "/etc/ssl/certs/custom-root-ca.crt" || !shares[0].AutoAttach || shares[0].ReadOnly != nil {
		t.Errorf("unexpected shares[0]: %+v", shares[0])
	}
	if shares[1].Name != "workfort-tools" || shares[1].ContainerPath != "/srv/workfort-tools" || shares[1].AutoAttach || shares[1].ReadOnly != nil {
		t.Errorf("unexpected shares[1]: %+v", shares[1])
	}
	if shares[2].ReadOnly == nil || *shares[2].ReadOnly {
		t.Errorf("expected shares[2].ReadOnly == false, got %v", shares[2].ReadOnly)
	}
	if shares[3].ReadOnly == nil || !*shares[3].ReadOnly {
		t.Errorf("expected shares[3].ReadOnly == true, got %v", shares[3].ReadOnly)
	}

	loadVM(t, `
host_shares:
  - name: bad-ro
    host_path: /srv/a
    container_path: /a
    read_only: "yes"
`)
	if _, err := GetHostShares(); err == nil {
		t.Fatal("expected error for non-boolean read_only")
	}

	loadVM(t, `
host_shares:
  - name: plain
    host_path: /srv/a
    container_path: /a
  - name: snake
    host_path: /srv/b
    container_path: /b
    allow_subpaths: true
    subpaths_only: true
  - name: kebab
    host_path: /srv/c
    container_path: /c
    allow-subpaths: true
    subpaths-only: false
`)
	shares, err = GetHostShares()
	if err != nil || len(shares) != 3 {
		t.Fatalf("GetHostShares = %+v, %v", shares, err)
	}
	for i, want := range [][2]bool{{false, false}, {true, true}, {true, false}} {
		if got := [2]bool{shares[i].AllowSubpaths, shares[i].SubpathsOnly}; got != want {
			t.Errorf("shares[%d] allow_subpaths, subpaths_only = %v, want %v", i, got, want)
		}
	}

	loadVM(t, `
host_shares:
  - name: open
    host_path: /srv/a
    container_path: /a
  - name: closed
    host_path: /srv/b
    container_path: /b
    restricted: true
`)
	shares, err = GetHostShares()
	if err != nil || len(shares) != 2 {
		t.Fatalf("GetHostShares = %+v, %v", shares, err)
	}
	if shares[0].Restricted || !shares[1].Restricted {
		t.Errorf("restricted = %v, %v, want false, true", shares[0].Restricted, shares[1].Restricted)
	}
	loadVM(t, `
host-shares:
  - name: kebab
    host-path: /srv/a
    container-path: /a
    restricted: true
`)
	if shares, err = GetHostShares(); err != nil || len(shares) != 1 || !shares[0].Restricted {
		t.Errorf("host-shares restricted: %+v, %v", shares, err)
	}
	loadVM(t, `
host_shares:
  - name: bad
    host_path: /srv/a
    container_path: /a
    restricted: "yes"
`)
	if _, err := GetHostShares(); err == nil {
		t.Fatal("expected error for non-boolean restricted")
	}

	loadVM(t, "host_shares: invalid-string\n")
	if _, err := GetHostShares(); err == nil {
		t.Fatal("expected error for malformed host_shares")
	}
}

func TestGetDNSUpstreamsAndForwards(t *testing.T) {
	clearEnv(t)
	loadVM(t, `
dns:
  upstreams:
    - " 198.51.100.53 "
    - 203.0.113.53
    - 198.51.100.53
  forwards:
    - domain: example.internal
      servers:
        - 192.0.2.53
    - domain: lab.example
      upstreams: "192.0.2.54, 192.0.2.55"
`)
	upstreams, err := GetDNSUpstreams()
	if err != nil {
		t.Fatalf("GetDNSUpstreams: %v", err)
	}
	if len(upstreams) != 2 || upstreams[0] != "198.51.100.53" || upstreams[1] != "203.0.113.53" {
		t.Fatalf("upstreams = %v, want [198.51.100.53 203.0.113.53]", upstreams)
	}

	forwards, err := GetDNSForwards()
	if err != nil {
		t.Fatalf("GetDNSForwards: %v", err)
	}
	if len(forwards) != 2 {
		t.Fatalf("len(forwards) = %d, want 2", len(forwards))
	}
	if forwards[0].Domain != "example.internal" || len(forwards[0].Servers) != 1 || forwards[0].Servers[0] != "192.0.2.53" {
		t.Errorf("unexpected forwards[0]: %+v", forwards[0])
	}
	if forwards[1].Domain != "lab.example" || len(forwards[1].Servers) != 2 || forwards[1].Servers[0] != "192.0.2.54" || forwards[1].Servers[1] != "192.0.2.55" {
		t.Errorf("unexpected forwards[1]: %+v", forwards[1])
	}

	clearEnv(t)
	loadVM(t, `
dns_upstreams:
  - 198.51.100.1
dns-forwards:
  - domain: corp.example
    servers:
      - 192.0.2.10
`)
	aliasUp, err := GetDNSUpstreams()
	if err != nil {
		t.Fatalf("alias GetDNSUpstreams: %v", err)
	}
	if len(aliasUp) != 1 || aliasUp[0] != "198.51.100.1" {
		t.Fatalf("alias upstreams = %v, want [198.51.100.1]", aliasUp)
	}
	aliasFw, err := GetDNSForwards()
	if err != nil {
		t.Fatalf("alias GetDNSForwards: %v", err)
	}
	if len(aliasFw) != 1 || aliasFw[0].Domain != "corp.example" || len(aliasFw[0].Servers) != 1 || aliasFw[0].Servers[0] != "192.0.2.10" {
		t.Fatalf("unexpected alias forwards: %+v", aliasFw)
	}

	clearEnv(t)
	loadVM(t, "dns:\n  upstreams:\n    - 12345\n")
	if _, err := GetDNSUpstreams(); err == nil {
		t.Fatal("expected error for non-string dns.upstreams element")
	}

	clearEnv(t)
	loadVM(t, "dns:\n  forwards: invalid\n")
	if _, err := GetDNSForwards(); err == nil {
		t.Fatal("expected error for malformed dns.forwards")
	}
}

// An empty dns-loopback turns host DNS off, so it must not fall back to the default.
func TestDNSLoopbackEmpty(t *testing.T) {
	clearEnv(t, "NEXUS_DNS_LOOPBACK")
	loadVM(t, "")
	if got := GetString("dns-loopback"); got != DefaultDNSLoopback {
		t.Errorf("default = %q", got)
	}
	loadVM(t, "dns-loopback: \"\"\n")
	if got := GetString("dns-loopback"); got != "" {
		t.Errorf("empty in the file = %q", got)
	}

	loadVM(t, "")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("dns-loopback", DefaultDNSLoopback, "")
	if err := BindFlags(flags); err != nil {
		t.Fatal(err)
	}
	if err := flags.Parse([]string{"--dns-loopback="}); err != nil {
		t.Fatal(err)
	}
	if got := GetString("dns-loopback"); got != "" {
		t.Errorf("empty flag = %q", got)
	}

	t.Setenv("NEXUS_DNS_LOOPBACK", "")
	loadVM(t, "")
	if got := GetString("dns-loopback"); got != "" {
		t.Errorf("empty variable = %q", got)
	}
}
