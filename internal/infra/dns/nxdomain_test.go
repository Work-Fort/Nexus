// SPDX-License-Identifier: Apache-2.0
package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	qtypeA    = 1
	qtypeTXT  = 16
	qtypeAAAA = 28

	rcodeSuccess  = 0
	rcodeNXDomain = 3
)

func TestWriteCorefileServesInternalZoneAfterHosts(t *testing.T) {
	stateDir := t.TempDir()
	m := &Manager{cfg: Config{
		GatewayIP: "172.16.0.1",
		Domains:   []string{"nexus", "example"},
		StateDir:  stateDir,
		Upstreams: []string{"192.0.2.1"},
	}}
	if err := m.writeCorefile(); err != nil {
		t.Fatalf("writeCorefile: %v", err)
	}
	corefile, err := os.ReadFile(filepath.Join(stateDir, "Corefile"))
	if err != nil {
		t.Fatalf("read Corefile: %v", err)
	}
	internal, rest, ok := strings.Cut(string(corefile), "\n}\n")
	if !ok {
		t.Fatalf("no internal server block:\n%s", corefile)
	}
	zonePath := filepath.Join(stateDir, zoneFileName)
	if !strings.Contains(internal, "fallthrough") || !strings.Contains(internal, "file "+zonePath+" {") {
		t.Errorf("internal block must fall through from hosts to the zone file:\n%s", internal)
	}
	if strings.Contains(rest, zonePath) {
		t.Errorf("only the internal block may serve the zone file:\n%s", rest)
	}
	zone, err := os.ReadFile(zonePath)
	if err != nil {
		t.Fatalf("read zone file: %v", err)
	}
	if !strings.Contains(string(zone), " IN SOA ") {
		t.Errorf("zone file has no SOA record:\n%s", zone)
	}
}

// TestCoreDNSAnswers runs the generated configuration in a real CoreDNS.
func TestCoreDNSAnswers(t *testing.T) {
	bin, err := exec.LookPath("coredns")
	if err != nil {
		t.Skip("coredns not installed")
	}

	m, err := New(Config{
		LoopbackIP: "127.0.0.1",
		Domains:    []string{"nexus", "example"},
		StateDir:   t.TempDir(),
		RuntimeDir: t.TempDir(),
		Upstreams:  []string{"192.0.2.1"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, ip := range map[string]string{"web": "172.16.0.2", "six": "fd00::2"} {
		if err := m.addRecord(name, ip); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
	}
	if err := m.writeCorefile(); err != nil {
		t.Fatalf("writeCorefile: %v", err)
	}
	addr := startCoreDNS(t, bin, filepath.Join(m.cfg.StateDir, "Corefile"))

	tests := []struct {
		desc, name string
		qtype      uint16
		rcode      int
		ip         string // expected address, empty for no answers
	}{
		{"known A", "web.nexus", qtypeA, rcodeSuccess, "172.16.0.2"},
		{"known A, second domain", "web.example", qtypeA, rcodeSuccess, "172.16.0.2"},
		{"known AAAA", "six.nexus", qtypeAAAA, rcodeSuccess, "fd00::2"},
		{"IPv4-only name has no AAAA", "web.nexus", qtypeAAAA, rcodeSuccess, ""},
		{"IPv6-only name has no A", "six.nexus", qtypeA, rcodeSuccess, ""},
		{"known name has no TXT", "web.nexus", qtypeTXT, rcodeSuccess, ""},
		{"domain itself", "nexus", qtypeA, rcodeSuccess, ""},
		{"unknown A", "missing.nexus", qtypeA, rcodeNXDomain, ""},
		{"unknown AAAA", "missing.nexus", qtypeAAAA, rcodeNXDomain, ""},
		{"unknown A, second domain", "missing.example", qtypeA, rcodeNXDomain, ""},
		// What a resolver asks when it applies the search domain to an outside name.
		{"outside name with search domain", "www.example.com.nexus", qtypeA, rcodeNXDomain, ""},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			resp, err := queryDNS(addr, tt.name, tt.qtype)
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if got := int(resp[3] & 0x0f); got != tt.rcode {
				t.Errorf("rcode = %d, want %d", got, tt.rcode)
			}
			answers := binary.BigEndian.Uint16(resp[6:8])
			authority := binary.BigEndian.Uint16(resp[8:10])
			if tt.ip == "" {
				if answers != 0 {
					t.Errorf("got %d answers, want none", answers)
				}
			} else {
				want := net.ParseIP(tt.ip)
				if v4 := want.To4(); v4 != nil {
					want = v4
				}
				if answers != 1 || !bytes.Contains(resp, want) {
					t.Errorf("got %d answers, want one with %s: %x", answers, tt.ip, resp)
				}
			}
			if tt.rcode == rcodeNXDomain && authority != 1 {
				t.Errorf("got %d authority records, want the SOA", authority)
			}
		})
	}
}

// startCoreDNS runs CoreDNS on a free loopback port until the test ends and
// returns its address once it answers.
func startCoreDNS(t *testing.T, bin, corefile string) string {
	t.Helper()
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}
	addr := probe.LocalAddr().String()
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-conf", corefile, "-dns.port", strconv.Itoa(port))
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start coredns: %v", err)
	}
	stop := func() {
		cancel()
		_ = cmd.Wait()
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := queryDNS(addr, "web.nexus", qtypeA); err == nil {
			t.Cleanup(stop)
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	t.Fatalf("coredns did not answer on %s:\n%s", addr, out.String())
	return ""
}

// queryDNS sends one UDP question and returns the raw response.
func queryDNS(addr, name string, qtype uint16) ([]byte, error) {
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}

	// Header: ID 1, recursion desired, one question.
	msg := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // class IN
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	return buf[:n], nil
}
