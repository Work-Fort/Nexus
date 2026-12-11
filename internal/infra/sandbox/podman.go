// SPDX-License-Identifier: Apache-2.0
package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// SandboxDNSAddr is the link-local DNS forwarder address configured via pasta --dns-forward inside sandboxed Podman containers.
const SandboxDNSAddr = "169.254.1.1"

// AllowRule represents a validated explicit cache/registry endpoint allowed through the Podman build sandbox firewall.
type AllowRule struct {
	Target string
	IsV6   bool
	Proto  string
	Port   int
}

// String returns the canonical "<target>:<port>/<proto>" representation of the allow rule.
func (r AllowRule) String() string {
	host := r.Target
	if r.IsV6 && !strings.Contains(host, "/") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d/%s", host, r.Port, r.Proto)
}

// ParseAllowEntry validates and normalizes a sandbox allow-list entry of the form
// "<ip-or-cidr>:<port>[/tcp|/udp]" (for IPv6 without CIDR mask, "[addr]:<port>[/proto]").
// Hostnames are rejected so DNS rebinding cannot bypass the firewall.
func ParseAllowEntry(raw string) (AllowRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return AllowRule{}, errors.New("sandbox allow entry must not be empty")
	}

	proto := "tcp"
	if slash := strings.LastIndex(s, "/"); slash != -1 {
		tail := strings.ToLower(strings.TrimSpace(s[slash+1:]))
		if tail == "tcp" || tail == "udp" {
			proto = tail
			s = strings.TrimSpace(s[:slash])
		}
	}

	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return AllowRule{}, fmt.Errorf("invalid sandbox allow entry %q (expected <ip-or-cidr>:<port>[/tcp|/udp]): %w", raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return AllowRule{}, fmt.Errorf("invalid sandbox allow port in %q (must be 1..65535)", raw)
	}

	host = strings.TrimSpace(host)
	if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return AllowRule{}, fmt.Errorf("invalid sandbox allow CIDR %q: %w", raw, err)
		}
		masked := p.Masked()
		return AllowRule{
			Target: masked.String(),
			IsV6:   masked.Addr().Is6(),
			Proto:  proto,
			Port:   port,
		}, nil
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return AllowRule{}, fmt.Errorf("sandbox allow target %q must be an IP or CIDR (hostnames disallowed): %w", host, err)
	}
	addr = addr.Unmap()
	return AllowRule{
		Target: addr.String(),
		IsV6:   addr.Is6(),
		Proto:  proto,
		Port:   port,
	}, nil
}

// RenderPodmanNFT renders a deterministic nftables ruleset for an isolated rootless Podman network namespace.
// Loopback, established flows, DNS to SandboxDNSAddr:53, and explicit allow rules come before RFC1918/CGNAT/link-local drops.
func RenderPodmanNFT(allows []AllowRule) string {
	var b strings.Builder
	b.WriteString("table inet nexus_sandbox {\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    ip daddr %s udp dport 53 accept\n", SandboxDNSAddr)
	fmt.Fprintf(&b, "    ip daddr %s tcp dport 53 accept\n", SandboxDNSAddr)
	for _, r := range allows {
		family := "ip"
		if r.IsV6 {
			family = "ip6"
		}
		proto := r.Proto
		if proto == "" {
			proto = "tcp"
		}
		fmt.Fprintf(&b, "    %s daddr %s %s dport %d accept\n", family, r.Target, proto, r.Port)
	}
	b.WriteString("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8 } drop\n")
	b.WriteString("    ip6 daddr { fc00::/7, fe80::/10, ::1/128, ::ffff:0:0/96 } drop\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// InjectPodmanSandboxFlags inserts rootless netns, sandbox DNS, and privilege-hardening flags right after "run" in podmanArgs.
func InjectPodmanSandboxFlags(podmanArgs []string, netnsPath string) ([]string, error) {
	if netnsPath == "" {
		return nil, errors.New("netns path is required")
	}
	runIdx := -1
	for i, arg := range podmanArgs {
		if i > 0 && arg == "run" {
			runIdx = i
			break
		}
	}
	if len(podmanArgs) < 2 || filepath.Base(podmanArgs[0]) != "podman" || runIdx == -1 {
		return nil, errors.New("sandbox command must invoke 'podman run ...'")
	}

	sandboxFlags := []string{
		"--network=ns:" + netnsPath,
		"--dns=" + SandboxDNSAddr,
		"--dns-search=.",
		"--cap-drop=NET_ADMIN",
		"--security-opt=no-new-privileges",
	}
	out := make([]string, 0, len(podmanArgs)+len(sandboxFlags))
	out = append(out, podmanArgs[:runIdx+1]...)
	out = append(out, sandboxFlags...)
	out = append(out, podmanArgs[runIdx+1:]...)
	return out, nil
}

// HoldSandboxNetNS loads the nftables sandbox rules inside the current network namespace,
// prints its PID to out so the parent can attach pasta, and blocks until waitIn hits EOF or ctx cancels.
func HoldSandboxNetNS(ctx context.Context, allows []AllowRule, out io.Writer, waitIn io.Reader) error {
	nftCmd := exec.CommandContext(ctx, "nft", "-f", "-")
	nftCmd.Stdin = strings.NewReader(RenderPodmanNFT(allows))
	if output, err := nftCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("load sandbox nftables rules: %w: %s", err, bytes.TrimSpace(output))
	}

	if _, err := fmt.Fprintf(out, "%d\n", os.Getpid()); err != nil {
		return fmt.Errorf("report netns holder pid: %w", err)
	}

	done := make(chan struct{})
	go func() {
		if waitIn != nil {
			_, _ = io.Copy(io.Discard, waitIn)
		}
		close(done)
	}()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

// RunPodmanSandboxed creates an isolated rootless network namespace guarded by nftables and pasta,
// runs podmanArgs joined to that netns, and cleans up the netns + pasta process when finished.
func RunPodmanSandboxed(
	ctx context.Context,
	selfExe string,
	allows []AllowRule,
	podmanArgs []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) (int, error) {
	if selfExe == "" {
		exe, err := os.Executable()
		if err != nil {
			return 1, fmt.Errorf("resolve executable: %w", err)
		}
		selfExe = exe
	}
	podmanBin, err := exec.LookPath("podman")
	if err != nil {
		return 1, fmt.Errorf("podman binary not found for sandbox execution: %w", err)
	}
	pastaBin, err := exec.LookPath("pasta")
	if err != nil {
		return 1, fmt.Errorf("pasta binary not found for rootless sandbox networking: %w", err)
	}
	if _, err := InjectPodmanSandboxFlags(podmanArgs, "/proc/1/ns/net"); err != nil {
		return 1, err
	}

	holderArgs := []string{"unshare", "unshare", "--net", selfExe, "_podman-sandbox-netns-hold"}
	for _, r := range allows {
		holderArgs = append(holderArgs, "--allow", r.String())
	}

	holder := exec.CommandContext(ctx, podmanBin, holderArgs...)
	holderIn, err := holder.StdinPipe()
	if err != nil {
		return 1, fmt.Errorf("sandbox netns stdin pipe: %w", err)
	}
	holderOut, err := holder.StdoutPipe()
	if err != nil {
		_ = holderIn.Close()
		return 1, fmt.Errorf("sandbox netns stdout pipe: %w", err)
	}
	var holderErr bytes.Buffer
	holder.Stderr = &holderErr

	if err := holder.Start(); err != nil {
		_ = holderIn.Close()
		return 1, fmt.Errorf("start sandbox netns holder: %w", err)
	}
	defer func() {
		_ = holderIn.Close()
		_ = holder.Wait()
	}()

	line, readErr := bufio.NewReader(holderOut).ReadString('\n')
	if readErr != nil && strings.TrimSpace(line) == "" {
		_ = holderIn.Close()
		_ = holder.Wait()
		return 1, fmt.Errorf("sandbox netns setup failed: %v (%s)", readErr, strings.TrimSpace(holderErr.String()))
	}
	holderPID, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || holderPID <= 0 {
		_ = holderIn.Close()
		_ = holder.Wait()
		return 1, fmt.Errorf("invalid sandbox netns holder pid %q (%s)", strings.TrimSpace(line), strings.TrimSpace(holderErr.String()))
	}

	pidFile := filepath.Join(os.TempDir(), fmt.Sprintf("nexus-pasta-%d-%d.pid", os.Getpid(), holderPID))
	_ = os.Remove(pidFile)
	pastaCmd := exec.CommandContext(ctx, pastaBin,
		"--quiet",
		"--config-net",
		"--no-map-gw",
		"-t", "none",
		"-u", "none",
		"-T", "none",
		"-U", "none",
		"--dns-forward", SandboxDNSAddr,
		"--pid", pidFile,
		strconv.Itoa(holderPID),
	)
	if out, err := pastaCmd.CombinedOutput(); err != nil {
		_ = os.Remove(pidFile)
		return 1, fmt.Errorf("start pasta for sandbox netns: %w: %s", err, bytes.TrimSpace(out))
	}
	var pastaPID int
	if rawPID, err := os.ReadFile(pidFile); err == nil {
		pastaPID, _ = strconv.Atoi(strings.TrimSpace(string(rawPID)))
	}
	_ = os.Remove(pidFile)
	defer func() {
		if pastaPID > 0 {
			if p, err := os.FindProcess(pastaPID); err == nil {
				_ = p.Kill()
			}
		}
	}()

	netnsPath := fmt.Sprintf("/proc/%d/ns/net", holderPID)
	injected, err := InjectPodmanSandboxFlags(podmanArgs, netnsPath)
	if err != nil {
		return 1, err
	}

	podCmd := exec.CommandContext(ctx, podmanBin, injected[1:]...)
	podCmd.Stdin = stdin
	podCmd.Stdout = stdout
	podCmd.Stderr = stderr
	if err := podCmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), err
		}
		return 1, err
	}
	return 0, nil
}
