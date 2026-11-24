// Package amdgpu is the GPU clocks adapter for AMD GPUs. It reads the device's clock tables
// from sysfs without privilege and writes only through the root helper
// (cmd/nexus-amdgpu-clocks, run with "sudo -n"). Everything specific to amdgpu is here:
// the file names, the level masks, the "*" marker of the active level, the "manual" level
// that pinning needs.
//
// Both halves run on the machine's command channel (Exec): the local shell, or ssh when the
// daemon drives another machine, so the GPU is the one of the machine the jobs run on.
package amdgpu

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"nexus/internal/domain"
)

// Exec runs one fixed script on the machine and returns its standard output.
type Exec interface {
	Exec(ctx context.Context, script string) (string, error)
}

// Config says how the device is reached. Device is a PCI address ("" finds the one amdgpu
// device). Helper is the root helper's path and Sudo the command that runs it without a
// password. SysRoot is where sysfs is mounted: "/sys" except in tests. FixedDomains names
// the clocks this machine does not let nexus set (its driver refuses their writes): they
// are described as not settable, and no write names them.
type Config struct {
	Device       string
	Helper       string
	Sudo         string
	SysRoot      string
	FixedDomains []string
}

// The amdgpu clock domains, in the order they are shown, and their sysfs files.
var domains = []string{"sclk", "mclk", "fclk", "socclk"}

const (
	levelFile = "power_dpm_force_performance_level"
	pinLevel  = "manual"
)

func clockFile(domain string) string { return "pp_dpm_" + domain }

var performanceLevels = []string{"auto", "manual", "high", "low", "profile_peak"}

var (
	pciRE      = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	pathRE     = regexp.MustCompile(`^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
	sudoRE     = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$|^[A-Za-z0-9_.-]+$`)
	levelValRE = regexp.MustCompile(`^[a-z_]{1,24}$`)
	maskValRE  = regexp.MustCompile(`^[0-9]{1,2}( [0-9]{1,2}){0,15}$`)
	tableLine  = regexp.MustCompile(`^\s*([0-9]{1,2}):\s*([0-9]{1,6})\s*[Mm][Hh][Zz]\s*(\*)?\s*$`)
)

// ValidPCI reports whether s is a PCI address in the form the helper takes.
func ValidPCI(s string) bool { return pciRE.MatchString(s) }

const timeout = 15 * time.Second

// Adapter is the amdgpu implementation of domain.GPUClocker.
type Adapter struct {
	x     Exec
	cfg   Config
	fixed map[string]bool // cfg.FixedDomains
	skip  string          // the fixed domains the helper's restore is told to skip ("" for none): "sclk,mclk"

	mu      sync.Mutex
	dev     string
	checked bool // the helper was found usable
}

var _ domain.GPUClocker = (*Adapter)(nil)

// New returns the adapter over a machine's command channel.
func New(x Exec, cfg Config) *Adapter {
	if cfg.Sudo == "" {
		cfg.Sudo = "sudo"
	}
	if cfg.SysRoot == "" {
		cfg.SysRoot = "/sys"
	}
	fixed := map[string]bool{}
	for _, name := range cfg.FixedDomains {
		fixed[name] = true
	}
	// the helper's own clock names only, in the order of domains, each once
	var skip []string
	for _, name := range domains {
		if fixed[name] {
			skip = append(skip, name)
		}
	}
	return &Adapter{x: x, cfg: cfg, fixed: fixed, skip: strings.Join(skip, ",")}
}

func unavailable(reason string) error { return &domain.GPUUnavailable{Reason: reason} }

// quote single-quotes a value that has been checked to hold no quote.
func quote(s string) string { return "'" + s + "'" }

func (a *Adapter) run(ctx context.Context, script string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return a.x.Exec(c, script)
}

// device finds the amdgpu device once: the configured one, or the only one with a clock table.
func (a *Adapter) device(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.dev != "" {
		return a.dev, nil
	}
	if !pathRE.MatchString(a.cfg.SysRoot) {
		return "", unavailable("no_device")
	}
	script := `R=` + quote(a.cfg.SysRoot) + `; for d in "$R"/class/drm/card*/device; do ` +
		`[ -e "$d/` + clockFile("sclk") + `" ] || continue; ` +
		`[ "$(basename "$(readlink -f "$d/driver")")" = amdgpu ] || continue; ` +
		`basename "$(readlink -f "$d")"; done | sort -u`
	out, err := a.run(ctx, script)
	if err != nil {
		return "", fmt.Errorf("find the GPU: %w", err)
	}
	var found []string
	for _, l := range strings.Fields(out) {
		if pciRE.MatchString(l) {
			found = append(found, l)
		}
	}
	switch want := a.cfg.Device; {
	case want != "":
		if !pciRE.MatchString(want) {
			return "", unavailable("bad_device")
		}
		for _, f := range found {
			if f == want {
				a.dev = want
				return want, nil
			}
		}
		return "", unavailable("device_not_supported")
	case len(found) == 0:
		return "", unavailable("no_device")
	case len(found) > 1:
		return "", unavailable("several_devices")
	}
	a.dev = found[0]
	return a.dev, nil
}

// helper checks, once, that the root helper is installed and that sudo lets this user run
// it without a password.
func (a *Adapter) helper(ctx context.Context) error {
	a.mu.Lock()
	ok := a.checked
	a.mu.Unlock()
	if ok {
		return nil
	}
	if !pathRE.MatchString(a.cfg.Helper) || !sudoRE.MatchString(a.cfg.Sudo) {
		return unavailable("helper_missing")
	}
	out, err := a.run(ctx, `if [ ! -x `+quote(a.cfg.Helper)+` ]; then echo missing; `+
		`elif `+a.cfg.Sudo+` -n -l `+quote(a.cfg.Helper)+` >/dev/null 2>&1; then echo ok; else echo denied; fi`)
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
	}
	return unavailable("sudo_denied")
}

// Describe finds the device, checks the helper and reads the tables: the domains it has,
// their levels, and the performance levels.
func (a *Adapter) Describe(ctx context.Context) (domain.GPUDevice, error) {
	dev, err := a.device(ctx)
	if err != nil {
		return domain.GPUDevice{}, err
	}
	if err := a.helper(ctx); err != nil {
		return domain.GPUDevice{}, err
	}
	snap, err := a.snapshot(ctx, dev)
	if err != nil {
		return domain.GPUDevice{}, err
	}
	d := domain.GPUDevice{ID: dev, Levels: append([]string(nil), performanceLevels...), PinLevel: pinLevel}
	for _, name := range domains {
		if t := snap.tables[name]; len(t) > 0 {
			dom := domain.GPUDomain{Name: name, Settable: !a.fixed[name]}
			for _, l := range t {
				dom.MHz = append(dom.MHz, l.mhz)
			}
			sort.Ints(dom.MHz)
			d.Domains = append(d.Domains, dom)
		}
	}
	if len(d.Domains) == 0 {
		return d, unavailable("unreadable")
	}
	return d, nil
}

// Read returns the performance level and the active clock of each domain.
func (a *Adapter) Read(ctx context.Context) (domain.GPUClockState, error) {
	dev, err := a.device(ctx)
	if err != nil {
		return domain.GPUClockState{}, err
	}
	snap, err := a.snapshot(ctx, dev)
	if err != nil {
		return domain.GPUClockState{}, err
	}
	st := domain.GPUClockState{Level: snap.level, Clocks: map[string]int{}}
	for _, name := range domains {
		for _, l := range snap.tables[name] {
			if l.active {
				st.Clocks[name] = l.mhz
			}
		}
	}
	return st, nil
}

type tableLevel struct {
	index, mhz int
	active     bool
}

type snapshot struct {
	level  string
	tables map[string][]tableLevel
}

func (a *Adapter) snapshot(ctx context.Context, dev string) (snapshot, error) {
	script := `D=` + quote(a.cfg.SysRoot+"/bus/pci/devices/"+dev) + `; echo @@level; cat "$D/` + levelFile + `"; ` +
		`for c in ` + strings.Join(domains, " ") + `; do echo "@@$c"; cat "$D/pp_dpm_$c" 2>/dev/null || true; done`
	out, err := a.run(ctx, script)
	if err != nil {
		return snapshot{}, fmt.Errorf("read the GPU: %w", err)
	}
	return parseSnapshot(out)
}

// parseSnapshot reads the output of the read script: sections starting with @@name.
func parseSnapshot(out string) (snapshot, error) {
	snap := snapshot{tables: map[string][]tableLevel{}}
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
	snap.level = strings.TrimSpace(sections["level"])
	if !levelValRE.MatchString(snap.level) {
		return snap, unavailable("unreadable")
	}
	for _, name := range domains {
		t, err := parseTable(sections[name])
		if err != nil {
			return snap, unavailable("unreadable")
		}
		if len(t) > 0 {
			snap.tables[name] = t
		}
	}
	return snap, nil
}

// parseTable reads the text of a pp_dpm_* file ("1: 1000Mhz *"). An empty file is an empty table.
func parseTable(text string) ([]tableLevel, error) {
	var out []tableLevel
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := tableLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("a clock table line is not in the form \"N: MHz\"")
		}
		idx, _ := strconv.Atoi(m[1])
		mhz, _ := strconv.Atoi(m[2])
		out = append(out, tableLevel{index: idx, mhz: mhz, active: m[3] == "*"})
	}
	return out, nil
}

// masks maps a setting's pinned clocks to level indices: a pinned domain holds the indices
// of its MHz values, every other settable domain all its levels. A fixed domain gets no mask
// at all (it is not written), and a pin of one is refused.
func (snap snapshot) masks(pinned map[string][]int, fixed map[string]bool) (map[string][]int, error) {
	for name := range pinned {
		if fixed[name] {
			return nil, fmt.Errorf("%w: %s is not settable on this machine", domain.ErrGPUApply, name)
		}
	}
	out := map[string][]int{}
	for _, name := range domains {
		table := snap.tables[name]
		if len(table) == 0 || fixed[name] {
			continue
		}
		want, ok := pinned[name]
		if !ok {
			for _, l := range table {
				out[name] = append(out[name], l.index)
			}
			continue
		}
		for _, mhz := range want {
			found := false
			for _, l := range table {
				if l.mhz == mhz {
					out[name] = append(out[name], l.index)
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("%w: %s has no %d MHz level", domain.ErrGPUApply, name, mhz)
			}
		}
		sort.Ints(out[name])
	}
	return out, nil
}

func maskText(mask []int) string {
	s := make([]string, len(mask))
	for i, n := range mask {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, " ")
}

// Apply sets the level, then, for the pin level, the mask of each domain. The automatic
// level with no clocks is the helper's "restore".
func (a *Adapter) Apply(ctx context.Context, set domain.GPUClockSetting) error {
	level := set.Level
	if level == "" {
		level = domain.GPULevelAuto
		if set.Pins() {
			level = pinLevel
		}
	}
	return a.put(ctx, level, set.Clocks)
}

// Restore puts back a state: the automatic level through the helper's "restore", the pin level
// with each domain's active clock as its mask, any other level as it is.
// A fixed clock of the baseline is not pinned: nexus does not set it.
func (a *Adapter) Restore(ctx context.Context, base domain.GPUClockState) error {
	pinned := map[string][]int{}
	for name, mhz := range base.Clocks {
		if !a.fixed[name] {
			pinned[name] = []int{mhz}
		}
	}
	return a.put(ctx, base.Level, pinned)
}

func (a *Adapter) put(ctx context.Context, level string, pinned map[string][]int) error {
	dev, err := a.device(ctx)
	if err != nil {
		return err
	}
	if err := a.helper(ctx); err != nil {
		return err
	}
	if level == domain.GPULevelAuto {
		return a.helperRun(ctx, "restore", dev)
	}
	// the masks are worked out before anything is written
	var masks map[string][]int
	if level == pinLevel {
		snap, err := a.snapshot(ctx, dev)
		if err != nil {
			return err
		}
		if masks, err = snap.masks(pinned, a.fixed); err != nil {
			return err
		}
	}
	// a refused write names the clock it was for (its id), so the failure says where it stopped
	if err := a.helperRun(ctx, "set", dev, levelFile, level); err != nil {
		return fmt.Errorf("performance level: %w", err)
	}
	for _, name := range domains {
		if m := masks[name]; len(m) > 0 {
			if err := a.helperRun(ctx, "set", dev, clockFile(name), maskText(m)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return nil
}

// helperRun runs the root helper with checked arguments.
func (a *Adapter) helperRun(ctx context.Context, verb string, args ...string) error {
	if !pciRE.MatchString(args[0]) {
		return fmt.Errorf("%w: bad device address", domain.ErrGPUApply)
	}
	cmd := a.cfg.Sudo + " -n " + quote(a.cfg.Helper) + " " + verb + " " + args[0]
	if verb == "restore" && a.skip != "" {
		// the helper does not write the clocks the driver refuses; an old helper refuses the
		// flag (exit 2), then the plain restore is run once and the read-back judges it as before
		_, err := a.run(ctx, cmd+" --skip "+a.skip)
		if err == nil || !exitedTwo(err) {
			if err != nil {
				return fmt.Errorf("%w: the helper refused or failed: %v", domain.ErrGPUApply, err)
			}
			return nil
		}
		slog.Warn("GPU clocks: the installed helper does not take --skip (it is the old one); restoring without it, reinstall the helper", "skip", a.skip)
	}
	if verb == "set" {
		file, value := args[1], args[2]
		switch {
		case file == levelFile && levelValRE.MatchString(value):
		case isClockFile(file) && maskValRE.MatchString(value):
		default:
			return fmt.Errorf("%w: not a write the helper takes", domain.ErrGPUApply)
		}
		cmd += " " + file + " " + quote(value)
	}
	if _, err := a.run(ctx, cmd); err != nil {
		return fmt.Errorf("%w: the helper refused or failed: %v", domain.ErrGPUApply, err)
	}
	return nil
}

func isClockFile(f string) bool {
	for _, d := range domains {
		if f == clockFile(d) {
			return true
		}
	}
	return false
}

// exitedTwo reports whether a command failed with exit status 2, the helper's "refused": the
// local shell says "exit status 2" and the machine channel "(exit 2)".
func exitedTwo(err error) bool {
	m := err.Error()
	return strings.HasSuffix(m, "exit status 2") || strings.HasSuffix(m, "(exit 2)")
}
