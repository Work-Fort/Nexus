// SPDX-License-Identifier: Apache-2.0

// Package external implements domain.GPUClocker by delegating device discovery,
// clock read-backs, and clock pinning/restoration to an external helper binary
// over the machine's command channel (Exec). Nothing in Nexus names a GPU vendor,
// kernel driver, or sysfs path; any hardware-specific logic lives in the helper.
//
// Helper CLI contract:
//
//	<helper> describe [--device <id>] [--fixed <d1,d2>]
//	  -> stdout JSON: {"id":"...", "domains":[{"name":"...","mhz":[...],"settable":bool}], "levels":[...], "pin_level":"..."}
//	     or {"unavailable":"<reason>"} when no usable device is available
//	<helper> read [--device <id>] [--fixed <d1,d2>]
//	  -> stdout JSON: {"level":"...", "clocks":{"<dom>": MHz}}
//	     or {"unavailable":"<reason>"}
//	[<sudo> -n] <helper> apply [--device <id>] [--fixed <d1,d2>] [--level <lvl>] [--clock <dom>=<m1,m2> ...]
//	[<sudo> -n] <helper> restore [--device <id>] [--fixed <d1,d2>] --level <lvl> [--clock <dom>=<mhz> ...]
package external

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Exec runs one shell script on the target machine and returns its standard output.
type Exec interface {
	Exec(ctx context.Context, script string) (string, error)
}

// Config configures the external GPU clocks helper plugin.
type Config struct {
	Helper       string
	Device       string
	Sudo         string
	FixedDomains []string
}

var (
	helperPathRE = regexp.MustCompile(`^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	sudoRE       = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$|^[A-Za-z0-9_.-]+$`)
	deviceRE     = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	domainRE     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,15}$`)
	levelRE      = regexp.MustCompile(`^[a-z0-9_.-]{1,32}$`)
	reasonRE     = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

const (
	execTimeout = 15 * time.Second
	rcMarker    = "__NEXUS_RC="
)

// Adapter implements domain.GPUClocker against an external plugin helper.
type Adapter struct {
	x        Exec
	cfg      Config
	fixed    map[string]bool
	fixedArg string

	mu      sync.Mutex
	checked bool
}

var _ domain.GPUClocker = (*Adapter)(nil)

// New returns an external GPU clocks adapter over the machine's command channel.
func New(x Exec, cfg Config) *Adapter {
	if cfg.Sudo == "" {
		cfg.Sudo = "sudo"
	}
	fixed := make(map[string]bool, len(cfg.FixedDomains))
	var validFixed []string
	for _, name := range cfg.FixedDomains {
		if domainRE.MatchString(name) && !fixed[name] {
			fixed[name] = true
			validFixed = append(validFixed, name)
		}
	}
	sort.Strings(validFixed)
	return &Adapter{
		x:        x,
		cfg:      cfg,
		fixed:    fixed,
		fixedArg: strings.Join(validFixed, ","),
	}
}

func unavailable(reason string) error { return &domain.GPUUnavailable{Reason: reason} }

func quote(s string) string { return "'" + s + "'" }

func (a *Adapter) run(ctx context.Context, script string) (string, error) {
	c, cancel := context.WithTimeout(ctx, execTimeout)
	defer cancel()
	return a.x.Exec(c, script)
}

func (a *Adapter) validSudo() bool {
	return a.cfg.Sudo == "none" || sudoRE.MatchString(a.cfg.Sudo)
}

// helper checks once that the helper binary is executable and, when sudo is enabled,
// that passwordless sudo permits invoking it.
func (a *Adapter) helper(ctx context.Context) error {
	a.mu.Lock()
	ok := a.checked
	a.mu.Unlock()
	if ok {
		return nil
	}
	if !helperPathRE.MatchString(a.cfg.Helper) || !a.validSudo() {
		return unavailable("helper_missing")
	}
	h := quote(a.cfg.Helper)
	var script string
	if a.cfg.Sudo == "none" {
		script = `if [ ! -x ` + h + ` ]; then echo missing; else echo ok; fi`
	} else {
		script = `if [ ! -x ` + h + ` ]; then echo missing; ` +
			`elif ` + a.cfg.Sudo + ` -n -l ` + h + ` >/dev/null 2>&1; then echo ok; else echo denied; fi`
	}
	out, err := a.run(ctx, script)
	if err != nil {
		return fmt.Errorf("check the helper: %w", err)
	}
	switch strings.TrimSpace(out) {
	case "ok":
		a.mu.Lock()
		a.checked = true
		a.mu.Unlock()
		return nil
	case "missing":
		return unavailable("helper_missing")
	default:
		return unavailable("sudo_denied")
	}
}

func (a *Adapter) baseArgs() ([]string, error) {
	var args []string
	if a.cfg.Device != "" {
		if !deviceRE.MatchString(a.cfg.Device) {
			return nil, unavailable("bad_device")
		}
		args = append(args, "--device", quote(a.cfg.Device))
	}
	if a.fixedArg != "" {
		args = append(args, "--fixed", quote(a.fixedArg))
	}
	return args, nil
}

// runQuery invokes a read-only JSON verb without privilege while preserving both
// stdout and exit status even across Exec wrappers that drop output on non-zero exit.
func (a *Adapter) runQuery(ctx context.Context, verb string) (string, int, error) {
	if !helperPathRE.MatchString(a.cfg.Helper) {
		return "", 0, unavailable("helper_missing")
	}
	args, err := a.baseArgs()
	if err != nil {
		return "", 0, err
	}
	h := quote(a.cfg.Helper)
	cmdParts := append([]string{h, verb}, args...)
	cmdLine := strings.Join(cmdParts, " ")
	script := `if [ ! -x ` + h + ` ]; then printf '{"unavailable":"helper_missing"}\n` + rcMarker + `2\n'; ` +
		`else out=$(` + cmdLine + `); rc=$?; printf '%s\n` + rcMarker + `%d\n' "$out" "$rc"; fi`
	raw, err := a.run(ctx, script)
	if err != nil {
		if unavail := parseUnavailable(raw); unavail != nil {
			return "", 0, unavail
		}
		return "", 0, fmt.Errorf("gpu helper %s: %w", verb, err)
	}
	body, rc, hasRC := splitRC(raw)
	if unavail := parseUnavailable(body); unavail != nil {
		return "", rc, unavail
	}
	if hasRC && rc != 0 {
		return "", rc, unavailable("unreadable")
	}
	return body, rc, nil
}

func splitRC(raw string) (body string, rc int, ok bool) {
	trimmed := strings.TrimRight(raw, "\r\n")
	idx := strings.LastIndex(trimmed, "\n"+rcMarker)
	start := -1
	markerOffset := 0
	if idx >= 0 {
		start = idx
		markerOffset = idx + 1 + len(rcMarker)
	} else if strings.HasPrefix(trimmed, rcMarker) {
		start = 0
		markerOffset = len(rcMarker)
	}
	if start < 0 {
		return raw, 0, false
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(trimmed[markerOffset:]))
	if err != nil {
		return raw, 0, false
	}
	return strings.TrimSpace(trimmed[:start]), parsed, true
}

func parseUnavailable(raw string) error {
	var msg struct {
		Unavailable string `json:"unavailable"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(raw)), &msg) == nil && reasonRE.MatchString(msg.Unavailable) {
		return unavailable(msg.Unavailable)
	}
	return nil
}

// Describe queries the helper for the GPU's clock domains, offered MHz levels, and pin level.
func (a *Adapter) Describe(ctx context.Context) (domain.GPUDevice, error) {
	if err := a.helper(ctx); err != nil {
		return domain.GPUDevice{}, err
	}
	body, _, err := a.runQuery(ctx, "describe")
	if err != nil {
		return domain.GPUDevice{}, err
	}
	var dev domain.GPUDevice
	if err := json.Unmarshal([]byte(body), &dev); err != nil {
		return domain.GPUDevice{}, unavailable("unreadable")
	}
	if dev.ID == "" || len(dev.Domains) == 0 {
		return domain.GPUDevice{}, unavailable("unreadable")
	}
	for i := range dev.Domains {
		if a.fixed[dev.Domains[i].Name] {
			dev.Domains[i].Settable = false
		}
	}
	return dev, nil
}

// Read returns the device's current performance level and active domain clocks.
func (a *Adapter) Read(ctx context.Context) (domain.GPUClockState, error) {
	body, _, err := a.runQuery(ctx, "read")
	if err != nil {
		return domain.GPUClockState{}, err
	}
	var st domain.GPUClockState
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		return domain.GPUClockState{}, unavailable("unreadable")
	}
	if st.Level == "" {
		return domain.GPUClockState{}, unavailable("unreadable")
	}
	return st, nil
}

// Apply sets the GPU performance level and optional domain MHz pins via the helper.
func (a *Adapter) Apply(ctx context.Context, set domain.GPUClockSetting) error {
	if err := a.helper(ctx); err != nil {
		return err
	}
	var extra []string
	level := set.Level
	if level == "" && !set.Pins() {
		level = domain.GPULevelAuto
	}
	if level != "" {
		if !levelRE.MatchString(level) {
			return fmt.Errorf("%w: invalid performance level %q", domain.ErrGPUApply, level)
		}
		extra = append(extra, "--level", quote(level))
	}
	for _, dom := range set.Domains() {
		if !domainRE.MatchString(dom) {
			return fmt.Errorf("%w: invalid clock domain %q", domain.ErrGPUApply, dom)
		}
		if a.fixed[dom] {
			return fmt.Errorf("%w: %s is not settable on this machine", domain.ErrGPUApply, dom)
		}
		mhzList := set.Clocks[dom]
		if len(mhzList) == 0 {
			continue
		}
		vals := make([]string, len(mhzList))
		for i, mhz := range mhzList {
			if mhz <= 0 {
				return fmt.Errorf("%w: %s has invalid frequency %d", domain.ErrGPUApply, dom, mhz)
			}
			vals[i] = strconv.Itoa(mhz)
		}
		extra = append(extra, "--clock", quote(dom+"="+strings.Join(vals, ",")))
	}
	return a.runPrivileged(ctx, "apply", extra)
}

// Restore puts back the recorded baseline performance level and active settable clocks.
func (a *Adapter) Restore(ctx context.Context, base domain.GPUClockState) error {
	if err := a.helper(ctx); err != nil {
		return err
	}
	level := base.Level
	if level == "" {
		level = domain.GPULevelAuto
	}
	if !levelRE.MatchString(level) {
		return fmt.Errorf("%w: invalid performance level %q", domain.ErrGPUApply, level)
	}
	extra := []string{"--level", quote(level)}
	domains := make([]string, 0, len(base.Clocks))
	for dom := range base.Clocks {
		if !a.fixed[dom] {
			domains = append(domains, dom)
		}
	}
	sort.Strings(domains)
	for _, dom := range domains {
		if !domainRE.MatchString(dom) {
			return fmt.Errorf("%w: invalid clock domain %q", domain.ErrGPUApply, dom)
		}
		mhz := base.Clocks[dom]
		if mhz <= 0 {
			return fmt.Errorf("%w: %s has invalid frequency %d", domain.ErrGPUApply, dom, mhz)
		}
		extra = append(extra, "--clock", quote(dom+"="+strconv.Itoa(mhz)))
	}
	return a.runPrivileged(ctx, "restore", extra)
}

func (a *Adapter) runPrivileged(ctx context.Context, verb string, extra []string) error {
	args, err := a.baseArgs()
	if err != nil {
		return err
	}
	var parts []string
	if a.cfg.Sudo != "none" {
		parts = append(parts, a.cfg.Sudo, "-n")
	}
	parts = append(parts, quote(a.cfg.Helper), verb)
	parts = append(parts, args...)
	parts = append(parts, extra...)
	if _, err := a.run(ctx, strings.Join(parts, " ")); err != nil {
		return fmt.Errorf("%w: the helper refused or failed: %v", domain.ErrGPUApply, err)
	}
	return nil
}
