// SPDX-License-Identifier: Apache-2.0

// Package dns manages internal DNS for VM name resolution via CoreDNS.
package dns

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ForwardRule configures split-DNS forwarding for a domain suffix.
type ForwardRule struct {
	Domain  string
	Servers []string
}

// zoneFileName is the zone file, in StateDir, that backs the internal domains.
const zoneFileName = "internal.zone"

// internalZone is an empty zone served after the hosts file for every internal
// domain. The hosts plugin has no SOA record, so without a plugin behind it
// CoreDNS answers SERVFAIL for unknown names. Resolvers treat that as a
// temporary failure: they retry, and some stop walking the search list. With
// this zone, unknown names get an authoritative NXDOMAIN.
//
// Names are relative, so one file serves all domains. The records follow the
// empty zones of RFC 6303, but with a zero negative-caching TTL so that a name
// looked up just before its VM is created resolves once the VM exists. The TXT
// record makes the domain itself exist: CoreDNS doesn't count SOA and NS, and
// NXDOMAIN for the domain would tell resolvers that nothing below it exists.
const internalZone = `@ 0 IN SOA @ nobody.invalid. 1 3600 1200 604800 0
@ 0 IN NS @
@ 0 IN TXT "internal names"
`

// Config holds DNS manager configuration.
type Config struct {
	CoreDNSBin string        // path to coredns binary
	DNSHelper  string        // path to nexus-dns helper (raises cap_net_bind_service)
	GatewayIP  string        // default bridge gateway IP (e.g. "172.16.0.1")
	LoopbackIP string        // loopback IP for host DNS resolution (e.g. "127.0.0.100")
	Domains    []string      // DNS domains (default: ["nexus"])
	StateDir   string        // persistent dir for Corefile + hosts
	RuntimeDir string        // runtime dir for per-VM resolv.conf files
	Upstreams  []string      // upstream DNS servers (nil/empty = auto-detect)
	Forwards   []ForwardRule // split-DNS domain forwarding rules
}

type managedProc struct {
	cmd      *exec.Cmd
	done     chan struct{}
	stopping atomic.Bool
	exited   atomic.Bool
	errMu    sync.Mutex
	exitErr  error
}

// Manager manages CoreDNS and the hosts file for internal DNS.
type Manager struct {
	cfg           Config
	recordsMu     sync.Mutex
	records       map[string]string // name -> IP
	lifecycleMu   sync.Mutex
	started       bool
	baseCtx       context.Context
	gateways      map[string]struct{}
	boundGateways []string
	proc          *managedProc
	hasLocalIP    func(string) bool
	waitReady     func(ctx context.Context, proc *managedProc, gatewayIP string) error
}

// New creates a DNS manager. Call Start() to launch CoreDNS.
func New(cfg Config) (*Manager, error) {
	if cfg.CoreDNSBin != "" {
		resolved, err := exec.LookPath(cfg.CoreDNSBin)
		if err != nil {
			return nil, fmt.Errorf("coredns binary not found at %q: %w", cfg.CoreDNSBin, err)
		}
		cfg.CoreDNSBin = resolved
	}
	if cfg.DNSHelper != "" {
		if _, err := exec.LookPath(cfg.DNSHelper); err != nil {
			return nil, fmt.Errorf("dns helper not found at %q: %w", cfg.DNSHelper, err)
		}
	}
	if err := os.MkdirAll(cfg.StateDir, 0755); err != nil {
		return nil, fmt.Errorf("create dns state dir: %w", err)
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0755); err != nil {
		return nil, fmt.Errorf("create dns runtime dir: %w", err)
	}

	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = parseUpstreams()
	} else {
		validatedUpstreams := make([]string, 0, len(cfg.Upstreams))
		for _, srv := range cfg.Upstreams {
			canon, err := validateDNSServer(srv)
			if err != nil {
				return nil, fmt.Errorf("invalid dns upstream %q: %w", srv, err)
			}
			validatedUpstreams = append(validatedUpstreams, canon)
		}
		cfg.Upstreams = validatedUpstreams
	}

	if len(cfg.Domains) == 0 {
		cfg.Domains = []string{"nexus"}
	} else {
		cfg.Domains = append([]string(nil), cfg.Domains...)
	}

	internalDomains := make(map[string]struct{}, len(cfg.Domains))
	for _, d := range cfg.Domains {
		norm := strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		if norm != "" {
			internalDomains[norm] = struct{}{}
		}
	}

	seenForwards := make(map[string]struct{}, len(cfg.Forwards))
	validatedForwards := make([]ForwardRule, 0, len(cfg.Forwards))
	for i, fw := range cfg.Forwards {
		normDomain, err := normalizeForwardDomain(fw.Domain)
		if err != nil {
			return nil, fmt.Errorf("dns forwards[%d]: %w", i, err)
		}
		if _, dup := seenForwards[normDomain]; dup {
			return nil, fmt.Errorf("dns forwards[%d]: duplicate domain %q", i, normDomain)
		}
		if _, collides := internalDomains[normDomain]; collides {
			return nil, fmt.Errorf("dns forwards[%d]: domain %q conflicts with internal dns domain", i, normDomain)
		}
		if len(fw.Servers) == 0 {
			return nil, fmt.Errorf("dns forwards[%d] (%s): at least one server is required", i, normDomain)
		}
		servers := make([]string, 0, len(fw.Servers))
		for _, srv := range fw.Servers {
			canon, err := validateDNSServer(srv)
			if err != nil {
				return nil, fmt.Errorf("dns forwards[%d] (%s): invalid server %q: %w", i, normDomain, srv, err)
			}
			servers = append(servers, canon)
		}
		seenForwards[normDomain] = struct{}{}
		validatedForwards = append(validatedForwards, ForwardRule{
			Domain:  normDomain,
			Servers: servers,
		})
	}
	cfg.Forwards = validatedForwards

	gateways := make(map[string]struct{})
	if gw := strings.TrimSpace(cfg.GatewayIP); gw != "" {
		addr, err := netip.ParseAddr(gw)
		if err != nil {
			return nil, fmt.Errorf("invalid dns gateway %q: %w", cfg.GatewayIP, err)
		}
		cfg.GatewayIP = addr.String()
		gateways[cfg.GatewayIP] = struct{}{}
	}

	return &Manager{
		cfg:        cfg,
		records:    make(map[string]string),
		gateways:   gateways,
		hasLocalIP: isLocalIP,
		waitReady:  waitForGatewayDNS,
	}, nil
}

// Start writes the hosts file and reconciles the CoreDNS process for active local gateways.
func (m *Manager) Start(ctx context.Context) error {
	m.recordsMu.Lock()
	err := m.writeHostsFile()
	m.recordsMu.Unlock()
	if err != nil {
		return fmt.Errorf("write initial hosts: %w", err)
	}

	if ctx == nil {
		ctx = context.Background()
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.gateways == nil {
		m.gateways = make(map[string]struct{})
	}
	if gw := strings.TrimSpace(m.cfg.GatewayIP); gw != "" {
		m.gateways[gw] = struct{}{}
	}
	m.started = true
	m.baseCtx = ctx
	return m.reconcileProcessLocked(ctx, "")
}

// EnsureGateway registers a gateway IP and starts or reloads CoreDNS once that IP exists locally.
func (m *Manager) EnsureGateway(ctx context.Context, gatewayIP string) error {
	trimmed := strings.TrimSpace(gatewayIP)
	if trimmed == "" {
		return nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return fmt.Errorf("invalid dns gateway %q: %w", gatewayIP, err)
	}
	canon := addr.String()

	if ctx == nil {
		ctx = context.Background()
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.gateways == nil {
		m.gateways = make(map[string]struct{})
	}
	m.gateways[canon] = struct{}{}
	if !m.started {
		return nil
	}
	return m.reconcileProcessLocked(ctx, canon)
}

// RemoveGateway deregisters a deleted network's gateway IP and reconciles CoreDNS.
func (m *Manager) RemoveGateway(ctx context.Context, gatewayIP string) error {
	trimmed := strings.TrimSpace(gatewayIP)
	if trimmed == "" {
		return nil
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return fmt.Errorf("invalid dns gateway %q: %w", gatewayIP, err)
	}
	canon := addr.String()

	if ctx == nil {
		ctx = context.Background()
	}

	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	delete(m.gateways, canon)
	if !m.started {
		return nil
	}
	return m.reconcileProcessLocked(ctx, "")
}

// Stop gracefully shuts down CoreDNS.
func (m *Manager) Stop() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.started = false
	m.stopLocked()
	return nil
}

func (m *Manager) stopLocked() {
	proc := m.proc
	m.proc = nil
	m.boundGateways = nil
	if proc == nil || proc.cmd == nil || proc.cmd.Process == nil {
		return
	}
	proc.stopping.Store(true)
	if err := proc.cmd.Process.Signal(syscall.SIGTERM); err == nil {
		select {
		case <-proc.done:
		case <-time.After(5 * time.Second):
			_ = proc.cmd.Process.Kill()
			<-proc.done
		}
	} else {
		select {
		case <-proc.done:
		default:
		}
	}
}

func (m *Manager) reconcileProcessLocked(waitCtx context.Context, waitGateway string) error {
	active := m.activeGatewaysLocked()
	hasBind := m.cfg.LoopbackIP != "" || len(active) > 0
	alive := m.proc != nil && !m.proc.exited.Load()

	if !hasBind {
		if m.proc != nil {
			m.stopLocked()
		}
		if err := m.writeCorefileForGateways(nil); err != nil {
			return fmt.Errorf("write corefile: %w", err)
		}
		m.boundGateways = nil
		log.Info("coredns deferred: no active bind address yet")
		return nil
	}

	if alive && slices.Equal(m.boundGateways, active) {
		return nil
	}

	if err := m.writeCorefileForGateways(active); err != nil {
		return fmt.Errorf("write corefile: %w", err)
	}

	if m.cfg.CoreDNSBin == "" {
		m.boundGateways = append([]string(nil), active...)
		return nil
	}

	if m.proc != nil {
		m.stopLocked()
	}

	corefilePath := filepath.Join(m.cfg.StateDir, "Corefile")
	corednsArgs := []string{"-conf", corefilePath, "-dns.port", "53"}
	runCtx := m.baseCtx
	if runCtx == nil {
		runCtx = context.Background()
	}
	var cmd *exec.Cmd
	if m.cfg.DNSHelper != "" {
		// nexus-dns <coredns-binary> [args...]
		args := append([]string{m.cfg.CoreDNSBin}, corednsArgs...)
		cmd = exec.CommandContext(runCtx, m.cfg.DNSHelper, args...)
	} else {
		cmd = exec.CommandContext(runCtx, m.cfg.CoreDNSBin, corednsArgs...)
	}
	cmd.Stdout = os.Stderr // CoreDNS logs to stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start coredns: %w", err)
	}

	proc := &managedProc{
		cmd:  cmd,
		done: make(chan struct{}),
	}
	go func() {
		waitErr := proc.cmd.Wait()
		proc.errMu.Lock()
		proc.exitErr = waitErr
		proc.errMu.Unlock()
		proc.exited.Store(true)
		if waitErr != nil && !proc.stopping.Load() {
			log.Warn("coredns exited", "err", waitErr)
		}
		close(proc.done)
	}()

	m.proc = proc
	m.boundGateways = append([]string(nil), active...)

	if waitGateway != "" && slices.Contains(active, waitGateway) && m.waitReady != nil {
		if err := m.waitReady(waitCtx, proc, waitGateway); err != nil {
			return err
		}
	}

	log.Info("coredns started", "pid", cmd.Process.Pid, "loopback", m.cfg.LoopbackIP, "gateways", active)
	return nil
}

func (m *Manager) activeGatewaysLocked() []string {
	candidates := make(map[string]struct{}, len(m.gateways)+1)
	for gw := range m.gateways {
		if gw != "" {
			candidates[gw] = struct{}{}
		}
	}
	if gw := strings.TrimSpace(m.cfg.GatewayIP); gw != "" {
		candidates[gw] = struct{}{}
	}
	var active []string
	for gw := range candidates {
		if m.hasLocalIP == nil || m.hasLocalIP(gw) {
			active = append(active, gw)
		}
	}
	sort.Strings(active)
	return active
}

// AddRecord registers a VM name->IP mapping in the hosts file.
func (m *Manager) AddRecord(_ context.Context, name, ip string) error {
	return m.addRecord(name, ip)
}

func (m *Manager) addRecord(name, ip string) error {
	m.recordsMu.Lock()
	defer m.recordsMu.Unlock()
	m.records[name] = ip
	return m.writeHostsFile()
}

// RemoveRecord removes a VM's DNS record from the hosts file.
func (m *Manager) RemoveRecord(_ context.Context, name string) error {
	return m.removeRecord(name)
}

func (m *Manager) removeRecord(name string) error {
	m.recordsMu.Lock()
	defer m.recordsMu.Unlock()
	delete(m.records, name)
	return m.writeHostsFile()
}

// GenerateResolvConf creates a resolv.conf file for a VM and returns its path.
func (m *Manager) GenerateResolvConf(vmID string, gatewayIP string, cfg *domain.DNSConfig) (string, error) {
	defaultServer := strings.TrimSpace(gatewayIP)
	if defaultServer == "" {
		defaultServer = m.cfg.GatewayIP
	}
	var servers []string
	if defaultServer != "" {
		servers = []string{defaultServer}
	}
	search := m.cfg.Domains
	if cfg != nil {
		if len(cfg.Servers) > 0 {
			servers = cfg.Servers
		}
		if len(cfg.Search) > 0 {
			search = cfg.Search
		}
	}

	var buf bytes.Buffer
	for _, s := range servers {
		fmt.Fprintf(&buf, "nameserver %s\n", s)
	}
	fmt.Fprintf(&buf, "search %s\n", strings.Join(search, " "))
	buf.WriteString("options ndots:1\n")

	path := filepath.Join(m.cfg.RuntimeDir, vmID+".resolv.conf")
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		return "", fmt.Errorf("write resolv.conf for %s: %w", vmID, err)
	}
	// WriteFile's mode is masked by the daemon's umask and ignored for existing
	// files, but non-root guest users must be able to read the mounted file.
	if err := os.Chmod(path, 0o644); err != nil {
		return "", fmt.Errorf("chmod resolv.conf for %s: %w", vmID, err)
	}
	return path, nil
}

// CleanupResolvConf removes a VM's resolv.conf file.
func (m *Manager) CleanupResolvConf(vmID string) error {
	path := filepath.Join(m.cfg.RuntimeDir, vmID+".resolv.conf")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove resolv.conf for %s: %w", vmID, err)
	}
	return nil
}

// writeHostsFile atomically writes all records to the hosts file.
// Must be called with m.recordsMu held.
func (m *Manager) writeHostsFile() error {
	var buf bytes.Buffer
	for name, ip := range m.records {
		fmt.Fprintf(&buf, "%s", ip)
		for _, d := range m.cfg.Domains {
			fmt.Fprintf(&buf, " %s.%s", name, d)
		}
		fmt.Fprintf(&buf, " %s\n", name)
	}
	return writeFileAtomic(filepath.Join(m.cfg.StateDir, "hosts"), buf.Bytes())
}

// writeCorefile generates the CoreDNS configuration file for currently active gateways.
func (m *Manager) writeCorefile() error {
	return m.writeCorefileForGateways(m.activeGatewaysLocked())
}

// writeCorefileForGateways atomically writes Corefile for loopback + activeGateways.
func (m *Manager) writeCorefileForGateways(activeGateways []string) error {
	hostsPath := filepath.Join(m.cfg.StateDir, "hosts")
	zonePath := filepath.Join(m.cfg.StateDir, zoneFileName)
	if err := writeFileAtomic(zonePath, []byte(internalZone)); err != nil {
		return fmt.Errorf("write internal zone: %w", err)
	}
	upstreams := strings.Join(m.cfg.Upstreams, " ")
	zones := strings.Join(m.cfg.Domains, " ")

	var buf bytes.Buffer
	if m.cfg.LoopbackIP == "" && len(activeGateways) == 0 {
		buf.WriteString("# waiting for active gateway interface\n")
	} else {
		var bindTargets []string
		if m.cfg.LoopbackIP != "" {
			bindTargets = append(bindTargets, m.cfg.LoopbackIP)
		}
		bindTargets = append(bindTargets, activeGateways...)
		zoneBind := strings.Join(bindTargets, " ")

		fmt.Fprintf(&buf, `%s {
    bind %s
    hosts %s {
        reload 2s
        fallthrough
    }
    file %s {
        reload 0
    }
    log
}
`, zones, zoneBind, hostsPath, zonePath)

		if len(activeGateways) > 0 {
			gwBind := strings.Join(activeGateways, " ")
			for _, fw := range m.cfg.Forwards {
				fmt.Fprintf(&buf, `
%s {
    bind %s
    forward . %s
    log
}
`, fw.Domain, gwBind, strings.Join(fw.Servers, " "))
			}

			fmt.Fprintf(&buf, `
. {
    bind %s
    forward . %s
    log
}
`, gwBind, upstreams)
		}
	}

	return writeFileAtomic(filepath.Join(m.cfg.StateDir, "Corefile"), buf.Bytes())
}

// writeFileAtomic replaces path with data through a temporary file and rename.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	return os.Rename(tmp, path)
}

func validateDNSServer(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty server address")
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.String(), nil
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.String(), nil
	}
	return "", fmt.Errorf("must be an IP address or IP:port")
}

func normalizeForwardDomain(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	if s == "" || strings.Contains(s, "..") {
		return "", fmt.Errorf("domain must be a non-empty valid domain name")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label %q in %q", label, raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid character %q in domain %q", c, raw)
			}
		}
	}
	return s, nil
}

func isLocalIP(target string) bool {
	want, err := netip.ParseAddr(strings.TrimSpace(target))
	if err != nil {
		return false
	}
	want = want.Unmap()
	if want.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		if addr.Unmap() == want {
			return true
		}
	}
	return false
}

func waitForGatewayDNS(ctx context.Context, proc *managedProc, gatewayIP string) error {
	deadline := time.Now().Add(1500 * time.Millisecond)
	target := net.JoinHostPort(gatewayIP, "53")
	for {
		select {
		case <-proc.done:
			proc.errMu.Lock()
			err := proc.exitErr
			proc.errMu.Unlock()
			return fmt.Errorf("coredns exited before ready on %s: %w", target, err)
		default:
		}
		conn, err := net.DialTimeout("tcp", target, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-proc.done:
			proc.errMu.Lock()
			waitErr := proc.exitErr
			proc.errMu.Unlock()
			return fmt.Errorf("coredns exited before ready on %s: %w", target, waitErr)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// parseUpstreams reads nameservers from /etc/resolv.conf.
func parseUpstreams() []string {
	return parseUpstreamsFrom("/etc/resolv.conf")
}

// parseUpstreamsFrom reads nameservers from a resolv.conf file.
func parseUpstreamsFrom(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return []string{"1.1.1.1", "8.8.8.8"}
	}
	defer f.Close()

	var servers []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "nameserver ") {
			ns := strings.TrimSpace(strings.TrimPrefix(line, "nameserver"))
			if ns != "" && ns != "127.0.0.53" { // skip systemd-resolved stub
				servers = append(servers, ns)
			}
		}
	}
	if len(servers) == 0 {
		return []string{"1.1.1.1", "8.8.8.8"}
	}
	return servers
}
