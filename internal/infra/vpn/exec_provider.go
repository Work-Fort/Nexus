// SPDX-License-Identifier: Apache-2.0

package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const systemLibexecDir = "/usr/lib/nexus"

// Config configures a generic VPNProvider plugin binary.
type Config struct {
	Provider   string // e.g., "tailscale", "none", ""
	HelperBin  string // optional explicit binary path override
	SocketPath string // optional daemon Unix socket override
	Interface  string // optional tunnel interface override
	ControlURL string // optional control server URL override (e.g., Headscale)
}

// ExecProvider invokes an external `nexus-vpn-<provider>` plugin binary over CLI + JSON stdout.
type ExecProvider struct {
	provider   string
	helperBin  string
	socketPath string
	iface      string
	controlURL string
}

// ResolveHelperBin resolves the helper binary path for a configured provider.
func ResolveHelperBin(cfg Config) (string, error) {
	if p := strings.TrimSpace(cfg.HelperBin); p != "" {
		if resolved, err := exec.LookPath(p); err == nil {
			return resolved, nil
		}
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("vpn helper %q not found", p)
	}
	binName := "nexus-vpn-" + strings.TrimSpace(cfg.Provider)
	sysPath := filepath.Join(systemLibexecDir, binName)
	if info, err := os.Stat(sysPath); err == nil && !info.IsDir() {
		return sysPath, nil
	}
	if resolved, err := exec.LookPath(binName); err == nil {
		return resolved, nil
	}
	return "", fmt.Errorf("vpn plugin binary %q not found in %s or PATH", binName, systemLibexecDir)
}

// NewExecProvider constructs an ExecProvider after verifying the plugin binary resolves.
func NewExecProvider(cfg Config) (*ExecProvider, error) {
	bin, err := ResolveHelperBin(cfg)
	if err != nil {
		return nil, err
	}
	return &ExecProvider{
		provider:   strings.TrimSpace(cfg.Provider),
		helperBin:  bin,
		socketPath: strings.TrimSpace(cfg.SocketPath),
		iface:      strings.TrimSpace(cfg.Interface),
		controlURL: strings.TrimSpace(cfg.ControlURL),
	}, nil
}

func (p *ExecProvider) Name() string { return p.provider }

func (p *ExecProvider) Status(ctx context.Context) (*domain.VPNStatus, error) {
	out, err := p.run(ctx, "status")
	if err != nil {
		return nil, err
	}
	var st domain.VPNStatus
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("decode vpn status: %w", err)
	}
	if st.Provider == "" {
		st.Provider = p.provider
	}
	return &st, nil
}

func (p *ExecProvider) Interfaces(ctx context.Context) ([]string, error) {
	out, err := p.run(ctx, "interfaces")
	if err != nil {
		return nil, err
	}
	var ifaces []string
	if err := json.Unmarshal(out, &ifaces); err != nil {
		return nil, fmt.Errorf("decode vpn interfaces: %w", err)
	}
	return ifaces, nil
}

func (p *ExecProvider) AdvertiseRoutes(ctx context.Context, cidrs []string) error {
	if len(cidrs) == 0 {
		return nil
	}
	args := append([]string{"advertise"}, cidrs...)
	_, err := p.run(ctx, args...)
	return err
}

func (p *ExecProvider) WithdrawRoutes(ctx context.Context, cidrs []string) error {
	if len(cidrs) == 0 {
		return nil
	}
	args := append([]string{"withdraw"}, cidrs...)
	_, err := p.run(ctx, args...)
	return err
}

func (p *ExecProvider) run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, p.helperBin, args...)
	env := os.Environ()
	if p.socketPath != "" {
		env = append(env, "NEXUS_VPN_SOCKET="+p.socketPath)
	}
	if p.iface != "" {
		env = append(env, "NEXUS_VPN_INTERFACE="+p.iface)
	}
	if p.controlURL != "" {
		env = append(env, "NEXUS_VPN_CONTROL_URL="+p.controlURL)
	}
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText == "" {
			errText = err.Error()
		}
		return nil, fmt.Errorf("%s %s: %w: %s", filepath.Base(p.helperBin), strings.Join(args, " "), err, errText)
	}
	return stdout.Bytes(), nil
}
