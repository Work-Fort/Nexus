// SPDX-License-Identifier: Apache-2.0
package transport

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultLinkPollInterval = 500 * time.Millisecond

// LinkStatus describes the live carrier and active routing mode of the primary cluster link.
type LinkStatus struct {
	Enabled          bool       `json:"enabled"`
	Mode             string     `json:"mode"`
	OverrideMode     string     `json:"override_mode,omitempty"`
	PrimaryInterface string     `json:"primary_interface,omitempty"`
	PrimaryUp        bool       `json:"primary_up"`
	ForcedFallback   bool       `json:"forced_fallback"`
	LastTransitionAt *time.Time `json:"last_transition_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
}

// LinkMonitorConfig configures carrier monitoring for an EndpointPool primary network interface.
type LinkMonitorConfig struct {
	Interface    string
	PollInterval time.Duration
	CheckFunc    func(iface string) (bool, error)
	OnDown       func(ctx context.Context)
	OnUp         func(ctx context.Context)
}

// LinkMonitor watches a primary network interface's carrier state and immediately flips an
// EndpointPool between primary and fallback URLs on undock/redock transitions.
type LinkMonitor struct {
	pool *EndpointPool
	cfg  LinkMonitorConfig

	mu           sync.Mutex
	modeOverride string // "", "primary", or "fallback"
	initialized  bool
	primaryUp    bool
	lastTrans    *time.Time
	lastErr      string
	transMu      sync.Mutex
}

// NewLinkMonitor constructs a LinkMonitor bound to pool.
func NewLinkMonitor(pool *EndpointPool, cfg LinkMonitorConfig) *LinkMonitor {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultLinkPollInterval
	}
	if cfg.CheckFunc == nil {
		cfg.CheckFunc = sysfsCarrierUp
	}
	return &LinkMonitor{
		pool: pool,
		cfg:  cfg,
	}
}

func sysfsCarrierUp(iface string) (bool, error) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false, fmt.Errorf("primary interface name is empty")
	}
	base := filepath.Join("/sys/class/net", iface)
	carrierBytes, err := os.ReadFile(filepath.Join(base, "carrier"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if strings.TrimSpace(string(carrierBytes)) != "1" {
		return false, nil
	}
	if opBytes, err := os.ReadFile(filepath.Join(base, "operstate")); err == nil {
		if strings.EqualFold(strings.TrimSpace(string(opBytes)), "down") {
			return false, nil
		}
	}
	return true, nil
}

// Run polls the interface carrier until ctx is cancelled.
func (m *LinkMonitor) Run(ctx context.Context) {
	m.Step(ctx)
	ticker := time.NewTicker(m.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Step(ctx)
		}
	}
}

// Step evaluates carrier state once and fires pool/callback transitions if state changed.
func (m *LinkMonitor) Step(ctx context.Context) {
	up, err := m.cfg.CheckFunc(m.cfg.Interface)

	m.mu.Lock()
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return
	}
	m.lastErr = ""

	if !m.initialized {
		m.initialized = true
		m.primaryUp = up
		override := m.modeOverride
		if override == "" && m.pool != nil {
			m.pool.ForceFallback(!up)
		}
		m.mu.Unlock()
		return
	}

	wasUp := m.primaryUp
	if up == wasUp {
		m.mu.Unlock()
		return
	}
	m.primaryUp = up
	now := time.Now().UTC()
	m.lastTrans = &now
	override := m.modeOverride
	m.mu.Unlock()

	if !up {
		if override == "" && m.pool != nil {
			m.pool.ForceFallback(true)
		}
		if m.cfg.OnDown != nil {
			m.dispatch(ctx, m.cfg.OnDown)
		}
		return
	}

	if override == "" && m.pool != nil {
		m.pool.ForceFallback(false)
	}
	if m.cfg.OnUp != nil {
		m.dispatch(ctx, m.cfg.OnUp)
	}
}

func (m *LinkMonitor) dispatch(ctx context.Context, fn func(context.Context)) {
	go func() {
		m.transMu.Lock()
		defer m.transMu.Unlock()
		fn(ctx)
	}()
}

// SetManualMode switches between automatic carrier tracking ("auto") or manual pinning
// ("primary" or "fallback").
func (m *LinkMonitor) SetManualMode(mode string) (LinkStatus, error) {
	norm := strings.ToLower(strings.TrimSpace(mode))
	switch norm {
	case "", "auto":
		m.mu.Lock()
		m.modeOverride = ""
		up := m.primaryUp
		init := m.initialized
		m.mu.Unlock()
		if m.pool != nil {
			if init {
				m.pool.ForceFallback(!up)
			} else {
				m.pool.ForceFallback(false)
			}
		}
	case "primary":
		m.mu.Lock()
		m.modeOverride = "primary"
		now := time.Now().UTC()
		m.lastTrans = &now
		m.mu.Unlock()
		if m.pool != nil {
			m.pool.ForceFallback(false)
		}
	case "fallback":
		m.mu.Lock()
		m.modeOverride = "fallback"
		now := time.Now().UTC()
		m.lastTrans = &now
		m.mu.Unlock()
		if m.pool != nil {
			m.pool.ForceFallback(true)
		}
	default:
		return LinkStatus{}, fmt.Errorf("invalid link mode %q: expected auto, primary, or fallback", mode)
	}
	return m.Status(), nil
}

// Status returns a snapshot of link monitor state.
func (m *LinkMonitor) Status() LinkStatus {
	if m == nil {
		return LinkStatus{Mode: "primary"}
	}
	m.mu.Lock()
	up := m.primaryUp
	override := m.modeOverride
	var transCopy *time.Time
	if m.lastTrans != nil {
		t := *m.lastTrans
		transCopy = &t
	}
	lastErr := m.lastErr
	m.mu.Unlock()

	forced := m.pool.ForcedFallback()
	mode := "primary"
	if forced {
		mode = "fallback"
	}
	return LinkStatus{
		Enabled:          m.cfg.Interface != "",
		Mode:             mode,
		OverrideMode:     override,
		PrimaryInterface: m.cfg.Interface,
		PrimaryUp:        up,
		ForcedFallback:   forced,
		LastTransitionAt: transCopy,
		LastError:        lastErr,
	}
}
