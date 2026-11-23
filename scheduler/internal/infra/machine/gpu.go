package machine

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"nexus/internal/domain"
)

// GPUConfig says how the GPU clocks are reached. Device is a PCI address ("" finds the one
// amdgpu device). Helper is the root helper's path and Sudo the command that runs it
// without a password ("sudo"). SysRoot is where sysfs is mounted; it is "/sys" except in
// tests, and the daemon's configuration cannot change it.
type GPUConfig struct {
	Device  string
	Helper  string
	Sudo    string
	SysRoot string
}

var (
	pciRE      = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	helperRE   = regexp.MustCompile(`^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	sudoRE     = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$|^[A-Za-z0-9_.-]+$`)
	levelValRE = regexp.MustCompile(`^[a-z_]{1,24}$`)
	maskValRE  = regexp.MustCompile(`^[0-9]{1,2}( [0-9]{1,2}){0,15}$`)
)

// ValidPCI reports whether s is a PCI address in the form the helper takes.
func ValidPCI(s string) bool { return pciRE.MatchString(s) }

type gpuShell struct {
	cfg GPUConfig
	mu  sync.Mutex
	dev string
}

func (c GPUConfig) sysRoot() string {
	if c.SysRoot == "" {
		return "/sys"
	}
	return c.SysRoot
}

const gpuReadTimeout = 15 * time.Second

// quote single-quotes a value that has been checked to hold no quote.
func quote(s string) string { return "'" + s + "'" }

func (m *Shell) gpuDevice(ctx context.Context) (string, error) {
	m.gpu.mu.Lock()
	defer m.gpu.mu.Unlock()
	if m.gpu.dev != "" {
		return m.gpu.dev, nil
	}
	root := m.gpuCfg().sysRoot()
	if !helperRE.MatchString(root) {
		return "", &domain.GPUError{Reason: "no_device"}
	}
	// every amdgpu device that has a clock table, as its PCI address
	script := `R=` + quote(root) + `; for d in "$R"/class/drm/card*/device; do ` +
		`[ -e "$d/pp_dpm_sclk" ] || continue; ` +
		`[ "$(basename "$(readlink -f "$d/driver")")" = amdgpu ] || continue; ` +
		`basename "$(readlink -f "$d")"; done | sort -u`
	out, err := m.run(ctx, script, gpuReadTimeout)
	if err != nil {
		return "", err
	}
	var found []string
	for _, l := range strings.Fields(out) {
		if pciRE.MatchString(l) {
			found = append(found, l)
		}
	}
	want := m.gpuCfg().Device
	switch {
	case want != "":
		if !pciRE.MatchString(want) {
			return "", &domain.GPUError{Reason: "bad_device"}
		}
		for _, f := range found {
			if f == want {
				m.gpu.dev = want
				return want, nil
			}
		}
		return "", &domain.GPUError{Reason: "device_not_amdgpu"}
	case len(found) == 0:
		return "", &domain.GPUError{Reason: "no_device"}
	case len(found) > 1:
		return "", &domain.GPUError{Reason: "several_devices"}
	}
	m.gpu.dev = found[0]
	return m.gpu.dev, nil
}

func (m *Shell) gpuCfg() GPUConfig { return m.gpu.cfg }

func (m *Shell) GPUDevice(ctx context.Context) (string, error) { return m.gpuDevice(ctx) }

func (m *Shell) GPUHelper(ctx context.Context) error {
	c := m.gpuCfg()
	if !helperRE.MatchString(c.Helper) || !sudoRE.MatchString(c.Sudo) {
		return &domain.GPUError{Reason: "helper_missing"}
	}
	out, err := m.run(ctx, `if [ ! -x `+quote(c.Helper)+` ]; then echo missing; `+
		`elif `+c.Sudo+` -n -l `+quote(c.Helper)+` >/dev/null 2>&1; then echo ok; else echo denied; fi`, gpuReadTimeout)
	if err != nil {
		return err
	}
	switch strings.TrimSpace(out) {
	case "ok":
		return nil
	case "missing":
		return &domain.GPUError{Reason: "helper_missing"}
	}
	return &domain.GPUError{Reason: "sudo_denied"}
}

func (m *Shell) GPURead(ctx context.Context) (domain.GPUReading, error) {
	dev, err := m.gpuDevice(ctx)
	if err != nil {
		return domain.GPUReading{}, err
	}
	script := `D=` + quote(m.gpuCfg().sysRoot()+"/bus/pci/devices/"+dev) + `; echo @@level; cat "$D/` + domain.GPULevelFile + `"; ` +
		`for c in sclk mclk fclk socclk; do echo "@@$c"; cat "$D/pp_dpm_$c" 2>/dev/null || true; done`
	out, err := m.run(ctx, script, gpuReadTimeout)
	if err != nil {
		return domain.GPUReading{}, err
	}
	return ParseGPUOutput(out)
}

// ParseGPUOutput reads the output of the read script: sections starting with @@name.
func ParseGPUOutput(out string) (domain.GPUReading, error) {
	r := domain.GPUReading{Tables: map[string][]domain.GPULevel{}}
	sections := map[string]string{}
	name := ""
	for _, line := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(line, "@@"); ok {
			name = strings.TrimSpace(n)
			continue
		}
		if name != "" {
			sections[name] += line + "\n"
		}
	}
	lvl, err := domain.ParseGPULevel(sections["level"])
	if err != nil {
		return r, &domain.GPUError{Reason: "unreadable"}
	}
	r.Level = lvl
	for _, d := range domain.GPUDomains {
		t, err := domain.ParseGPUTable(sections[d])
		if err != nil {
			return r, &domain.GPUError{Reason: "unreadable"}
		}
		if len(t) > 0 {
			r.Tables[d] = t
		}
	}
	return r, nil
}

func (m *Shell) GPUWrite(ctx context.Context, file, value string) error {
	c := m.gpuCfg()
	switch {
	case file == domain.GPULevelFile:
		if !levelValRE.MatchString(value) {
			return fmt.Errorf("%w (bad performance level)", domain.ErrMachine)
		}
	case isClockFile(file):
		if !maskValRE.MatchString(value) {
			return fmt.Errorf("%w (bad level mask)", domain.ErrMachine)
		}
	default:
		return fmt.Errorf("%w (not a file the helper writes)", domain.ErrMachine)
	}
	if !helperRE.MatchString(c.Helper) || !sudoRE.MatchString(c.Sudo) {
		return &domain.GPUError{Reason: "helper_missing"}
	}
	dev, err := m.gpuDevice(ctx)
	if err != nil {
		return err
	}
	_, err = m.run(ctx, c.Sudo+` -n `+quote(c.Helper)+` set `+dev+` `+file+` `+quote(value), gpuReadTimeout)
	if err != nil {
		return fmt.Errorf("the GPU helper refused or failed: %w", err)
	}
	return nil
}

func isClockFile(f string) bool {
	for _, d := range domain.GPUDomains {
		if f == domain.GPUClockFile(d) {
			return true
		}
	}
	return false
}
